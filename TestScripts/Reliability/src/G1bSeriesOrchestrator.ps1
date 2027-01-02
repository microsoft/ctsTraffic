<#
Purpose:
    Dot-sourced helper library loaded by `CtsReliability.psm1` implementing the
    G1B baseline series state-machine orchestrator (`Invoke-CtsG1bOfflineSeries`)
    and handle-pinned secure artifact persistence (`CtsReliability.G1bSecureArtifactStore`)
    over injected adapters and a monotonic clock.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows under
      `Set-StrictMode -Version Latest`, dot-sourced alongside sibling helpers in
      `CtsReliability.psm1`.
    - `-Apply` requires an explicit approval whose `scenarioVersion` and
      `watchdogMs` match the checked-in G1B scenario
      (`Get-CtsG1bScenarioContract`), monotonic `GetElapsedMs`/`WaitMs`, and all 11
      injected adapter scriptblocks; performs zero Hyper-V or PowerShell Direct
      cmdlet calls directly.

Post-conditions:
    - Defines `Invoke-CtsG1bOfflineSeries` and supporting artifact-store helpers
      in module scope without executing side effects on import.
    - In `-Apply` mode, runs best-effort `StopClient` and bounded server stop
      ladder cleanup on errors, persists closeout/snapshot evidence when
      `-OutputDirectory` is supplied, and returns structured series/closeout
      objects.
#>
# Strictly offline G1B baseline series state-machine orchestrator over injected adapters and a monotonic clock.
# Zero Hyper-V, PowerShell Direct, or live VM cmdlets are called here.
# Preemptive wall-clock kill of hung live guest calls is the responsibility of the future live transport adapter
# (Batches 6-7); this module enforces monotonic step deadlines, StopClient cleanup, exception-safe server stop
# ladder transitions, and G1bWatchdog cutoffs.
# Design choice on unhandled adapter exceptions: the orchestrator catches the exception, performs best-effort
# StopClient and bounded server stop ladder cleanup, persists partial closeout evidence when -OutputDirectory
# is supplied, and returns the structured failed closeout object (seriesOutcome = 'Failed', partial = $true,
# error = <message>, stopState, closeoutPath, closeoutSha256) so callers never lose failure evidence.

function Initialize-CtsG1bSecureArtifactStoreType {
    if (-not ('CtsReliability.G1bSecureArtifactStore' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability {
    public sealed class G1bPinnedRunDirectory : IDisposable {
        private SafeFileHandle _runDirHandle;
        private SafeFileHandle _snapshotsDirHandle;
        private readonly byte[] _fileSdBytes;
        private bool _disposed;

        public string RunDirectory { get; private set; }
        public string RunDirCanonicalGuidPath { get; private set; }
        public string SnapshotsDirectory { get; private set; }
        public string SnapshotsCanonicalGuidPath { get; private set; }
        public string VolumeGuidPrefix { get; private set; }

        internal G1bPinnedRunDirectory(
            SafeFileHandle runDirHandle,
            SafeFileHandle snapshotsDirHandle,
            string runDirectory,
            string runDirCanonicalGuidPath,
            string snapshotsDirectory,
            string snapshotsCanonicalGuidPath,
            string volumeGuidPrefix,
            byte[] fileSdBytes) {
            _runDirHandle = runDirHandle;
            _snapshotsDirHandle = snapshotsDirHandle;
            _fileSdBytes = fileSdBytes != null ? (byte[])fileSdBytes.Clone() : null;
            RunDirectory = runDirectory;
            RunDirCanonicalGuidPath = runDirCanonicalGuidPath;
            SnapshotsDirectory = snapshotsDirectory;
            SnapshotsCanonicalGuidPath = snapshotsCanonicalGuidPath;
            VolumeGuidPrefix = volumeGuidPrefix;
        }

        internal SafeFileHandle GetParentHandle(bool isSnapshots) {
            if (_disposed) {
                throw new ObjectDisposedException("G1bPinnedRunDirectory");
            }
            return isSnapshots ? _snapshotsDirHandle : _runDirHandle;
        }

        internal byte[] GetFileSecurityDescriptorBytes() {
            if (_disposed) {
                throw new ObjectDisposedException("G1bPinnedRunDirectory");
            }
            return _fileSdBytes;
        }

        public void Dispose() {
            if (_disposed) { return; }
            _disposed = true;
            if (_snapshotsDirHandle != null && !_snapshotsDirHandle.IsInvalid) {
                _snapshotsDirHandle.Dispose();
            }
            _snapshotsDirHandle = null;
            if (_runDirHandle != null && !_runDirHandle.IsInvalid) {
                _runDirHandle.Dispose();
            }
            _runDirHandle = null;
        }
    }

    public static class G1bSecureArtifactStore {
        private const uint FILE_LIST_DIRECTORY = 0x00000001u;
        private const uint FILE_READ_DATA = 0x00000001u;
        private const uint FILE_WRITE_DATA = 0x00000002u;
        private const uint FILE_ADD_FILE = 0x00000002u;
        private const uint FILE_APPEND_DATA = 0x00000004u;
        private const uint FILE_ADD_SUBDIRECTORY = 0x00000004u;
        private const uint FILE_READ_ATTRIBUTES = 0x00000080u;
        private const uint FILE_WRITE_ATTRIBUTES = 0x00000100u;
        private const uint DELETE = 0x00010000u;
        private const uint READ_CONTROL = 0x00020000u;
        private const uint SYNCHRONIZE = 0x00100000u;

        private const uint FILE_SHARE_READ = 0x00000001u;
        private const uint FILE_SHARE_WRITE = 0x00000002u;
        private const uint FILE_SHARE_DELETE = 0x00000004u;

        private const uint OPEN_EXISTING = 3u;
        private const uint FILE_CREATE = 2u;

        private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010u;
        private const uint FILE_ATTRIBUTE_DEVICE = 0x00000040u;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080u;
        private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400u;

        private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u;
        private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u;

        private const uint FILE_DIRECTORY_FILE = 0x00000001u;
        private const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020u;
        private const uint FILE_NON_DIRECTORY_FILE = 0x00000040u;
        private const uint FILE_OPEN_REPARSE_POINT = 0x00200000u;

        private const uint OBJ_CASE_INSENSITIVE = 0x00000040u;
        private const uint STATUS_OBJECT_NAME_COLLISION = 0xC0000035u;

        private const int FileRenameInformation = 10;
        private const int FileDispositionInfo = 4;

        private const uint FILE_TYPE_DISK = 1u;
        private const uint DRIVE_FIXED = 3u;
        private const uint VOLUME_NAME_DOS = 0x0u;
        private const uint VOLUME_NAME_GUID = 0x1u;

        [StructLayout(LayoutKind.Sequential)]
        private struct UNICODE_STRING {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct OBJECT_ATTRIBUTES {
            public int Length;
            public IntPtr RootDirectory;
            public IntPtr ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor;
            public IntPtr SecurityQualityOfService;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_STATUS_BLOCK {
            public IntPtr Status;
            public IntPtr Information;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BY_HANDLE_FILE_INFORMATION {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastAccessTime;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes,
            uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

        [DllImport("kernel32.dll")]
        private static extern uint GetFileType(SafeFileHandle hFile);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDeviceW(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveTypeW(string lpRootPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetVolumeNameForVolumeMountPointW(string lpszVolumeMountPoint, StringBuilder lpszVolumeName, uint cchBufferLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetFileInformationByHandle(
            SafeFileHandle hFile, int FileInformationClass, IntPtr lpFileInformation, uint dwBufferSize);

        [DllImport("ntdll.dll")]
        private static extern int NtCreateFile(
            out SafeFileHandle FileHandle,
            uint DesiredAccess,
            ref OBJECT_ATTRIBUTES ObjectAttributes,
            out IO_STATUS_BLOCK IoStatusBlock,
            IntPtr AllocationSize,
            uint FileAttributes,
            uint ShareAccess,
            uint CreateDisposition,
            uint CreateOptions,
            IntPtr EaBuffer,
            uint EaLength);

        [DllImport("ntdll.dll")]
        private static extern int NtSetInformationFile(
            SafeFileHandle FileHandle,
            out IO_STATUS_BLOCK IoStatusBlock,
            IntPtr FileInformation,
            uint Length,
            int FileInformationClass);

        [DllImport("ntdll.dll")]
        private static extern uint RtlNtStatusToDosError(int Status);

        private static void ValidateSafeLeafName(string leafName) {
            if (string.IsNullOrWhiteSpace(leafName) || leafName.Length > 240) {
                throw new IOException("Invalid G1B leaf name.");
            }
            if (leafName == "." || leafName == ".." || leafName.Contains("..")) {
                throw new IOException("Unsafe G1B leaf name '" + leafName + "'.");
            }
            if (leafName.EndsWith(".", StringComparison.Ordinal) || leafName.EndsWith(" ", StringComparison.Ordinal)) {
                throw new IOException("Unsafe trailing character in G1B leaf name '" + leafName + "'.");
            }
            for (int i = 0; i < leafName.Length; i++) {
                char c = leafName[i];
                if (c < 0x20 || c == '\\' || c == '/' || c == ':' || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*') {
                    throw new IOException("Invalid character in G1B leaf name '" + leafName + "'.");
                }
            }
            if (Regex.IsMatch(leafName, @"\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9])(?:\s*\.|\z)",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) {
                throw new IOException("Reserved device name cannot be used as G1B leaf name '" + leafName + "'.");
            }
        }

        public static string AssertFixedVolumeAndGetGuid(string driveRoot) {
            if (GetDriveTypeW(driveRoot) != DRIVE_FIXED) {
                throw new IOException("G1B output directory must reside on a local fixed drive ('" + driveRoot + "').");
            }
            string driveName = driveRoot.Substring(0, 2);
            StringBuilder target = new StringBuilder(4096);
            if (QueryDosDeviceW(driveName, target, (uint)target.Capacity) == 0) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot inspect drive mapping for '" + driveName + "'.");
            }
            string firstTarget = target.ToString().Split('\0')[0];
            if (firstTarget.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase) ||
                !Regex.IsMatch(firstTarget, @"\A\\Device\\HarddiskVolume[0-9]+\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) {
                throw new IOException("G1B output directory cannot use a substituted or unsupported drive mapping ('" + driveName + "').");
            }
            StringBuilder vol = new StringBuilder(128);
            if (!GetVolumeNameForVolumeMountPointW(driveRoot, vol, (uint)vol.Capacity)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot resolve canonical volume identity for '" + driveRoot + "'.");
            }
            string volStr = vol.ToString();
            if (!Regex.IsMatch(volStr, @"\A\\\\\?\\Volume\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\\\z",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)) {
                throw new IOException("G1B output directory requires a canonical fixed-volume GUID identity.");
            }
            return volStr;
        }

        private static string GetFinalPath(SafeFileHandle handle, uint flags) {
            StringBuilder sb = new StringBuilder(512);
            uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, flags);
            if (len == 0) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW failed.");
            }
            if (len >= sb.Capacity && len <= 32768) {
                sb = new StringBuilder((int)len + 1);
                len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, flags);
                if (len == 0) {
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW failed.");
                }
            }
            if (len >= sb.Capacity) {
                throw new IOException("Canonical path exceeds maximum supported length.");
            }
            return sb.ToString();
        }

        private static string VerifyDirectoryHandle(SafeFileHandle handle, string expectedDosDirPath, string expectedVolumeGuid) {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot inspect G1B directory handle '" + expectedDosDirPath + "'.");
            }
            if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
                (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                (info.FileAttributes & FILE_ATTRIBUTE_DEVICE) != 0) {
                throw new IOException("G1B directory '" + expectedDosDirPath + "' must be a non-reparse directory.");
            }
            string finalGuid = GetFinalPath(handle, VOLUME_NAME_GUID);
            string expectedGuid = expectedVolumeGuid + expectedDosDirPath.Substring(3);
            if (!String.Equals(finalGuid, expectedGuid, StringComparison.OrdinalIgnoreCase)) {
                throw new IOException("G1B directory '" + expectedDosDirPath + "' does not match its canonical fixed-volume path (reparse or alias detected).");
            }
            string finalDos = GetFinalPath(handle, VOLUME_NAME_DOS);
            string expectedDos = @"\\?\" + expectedDosDirPath;
            if (!String.Equals(finalDos, expectedDos, StringComparison.OrdinalIgnoreCase)) {
                throw new IOException("G1B directory '" + expectedDosDirPath + "' does not match its canonical DOS path.");
            }
            return finalGuid;
        }

        public static void VerifyExistingNonReparseDirectory(string dirPath, string expectedVolumeGuid) {
            SafeFileHandle h = CreateFileW(
                dirPath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h.IsInvalid) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot open G1B output directory '" + dirPath + "'.");
            }
            using (h) {
                VerifyDirectoryHandle(h, dirPath, expectedVolumeGuid);
            }
        }

        private static SafeFileHandle CreateRelativeViaNtCreateFile(
            SafeFileHandle parentHandle,
            string leafName,
            byte[] sdBytes,
            uint desiredAccess,
            uint fileAttributes,
            uint shareAccess,
            uint createOptions,
            string collisionMessage,
            string failureMessage) {
            ValidateSafeLeafName(leafName);
            bool addedRef = false;
            GCHandle sdPin = new GCHandle();
            IntPtr nameBuf = IntPtr.Zero;
            IntPtr usPtr = IntPtr.Zero;
            SafeFileHandle handle = null;
            try {
                parentHandle.DangerousAddRef(ref addedRef);
                IntPtr sdPtr = IntPtr.Zero;
                if (sdBytes != null && sdBytes.Length > 0) {
                    sdPin = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
                    sdPtr = sdPin.AddrOfPinnedObject();
                }

                nameBuf = Marshal.StringToHGlobalUni(leafName);
                UNICODE_STRING us = new UNICODE_STRING();
                us.Length = (ushort)(leafName.Length * 2);
                us.MaximumLength = (ushort)((leafName.Length + 1) * 2);
                us.Buffer = nameBuf;
                usPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                Marshal.StructureToPtr(us, usPtr, false);

                OBJECT_ATTRIBUTES oa = new OBJECT_ATTRIBUTES();
                oa.Length = Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                oa.RootDirectory = parentHandle.DangerousGetHandle();
                oa.ObjectName = usPtr;
                oa.Attributes = OBJ_CASE_INSENSITIVE;
                oa.SecurityDescriptor = sdPtr;
                oa.SecurityQualityOfService = IntPtr.Zero;

                IO_STATUS_BLOCK iosb;
                int status = NtCreateFile(
                    out handle,
                    desiredAccess,
                    ref oa,
                    out iosb,
                    IntPtr.Zero,
                    fileAttributes,
                    shareAccess,
                    FILE_CREATE,
                    createOptions,
                    IntPtr.Zero,
                    0u);

                if (status < 0) {
                    if (handle != null && !handle.IsInvalid) {
                        handle.Dispose();
                    }
                    if ((uint)status == STATUS_OBJECT_NAME_COLLISION) {
                        throw new IOException(collisionMessage);
                    }
                    int win32Err = (int)RtlNtStatusToDosError(status);
                    throw new Win32Exception(win32Err, failureMessage + " (NTSTATUS 0x" + ((uint)status).ToString("X8") + ").");
                }
                if (handle == null || handle.IsInvalid) {
                    throw new IOException(failureMessage + " (invalid handle returned).");
                }
                return handle;
            } finally {
                if (usPtr != IntPtr.Zero) { Marshal.FreeHGlobal(usPtr); }
                if (nameBuf != IntPtr.Zero) { Marshal.FreeHGlobal(nameBuf); }
                if (sdPin.IsAllocated) { sdPin.Free(); }
                if (addedRef) { parentHandle.DangerousRelease(); }
            }
        }

        private static SafeFileHandle CreatePinnedSubdirectoryRelative(
            SafeFileHandle parentHandle,
            string expectedParentGuidPath,
            string childLeafName,
            string expectedChildDosPath,
            string expectedVolumeGuid,
            byte[] dirSdBytes,
            out string childGuidPath) {
            uint dirAccess = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | READ_CONTROL | SYNCHRONIZE;
            uint dirShare = FILE_SHARE_READ | FILE_SHARE_WRITE; // Omit FILE_SHARE_DELETE to pin directory and ancestors.
            uint dirOptions = FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;

            SafeFileHandle childHandle = CreateRelativeViaNtCreateFile(
                parentHandle,
                childLeafName,
                dirSdBytes,
                dirAccess,
                FILE_ATTRIBUTE_DIRECTORY,
                dirShare,
                dirOptions,
                "G1B run directory already exists: '" + expectedChildDosPath + "'.",
                "Could not atomically create and pin G1B directory '" + expectedChildDosPath + "'");
            try {
                string verifiedGuid = VerifyDirectoryHandle(childHandle, expectedChildDosPath, expectedVolumeGuid);
                string expectedRelGuid = expectedParentGuidPath + @"\" + childLeafName;
                if (!String.Equals(verifiedGuid, expectedRelGuid, StringComparison.OrdinalIgnoreCase)) {
                    throw new IOException("Reserved G1B directory '" + expectedChildDosPath + "' canonical parent mismatch.");
                }
                childGuidPath = verifiedGuid;
                return childHandle;
            } catch {
                childHandle.Dispose();
                throw;
            }
        }

        public static G1bPinnedRunDirectory ReserveAndPinRunDirectory(string safeRoot, string runId, byte[] sdBytes) {
            string volumeGuid = AssertFixedVolumeAndGetGuid(safeRoot.Substring(0, 3));
            return ReserveAndPinRunDirectory(safeRoot, "baseline-" + runId, volumeGuid, sdBytes, null);
        }

        public static G1bPinnedRunDirectory ReserveAndPinRunDirectory(string safeRoot, string runLeafName, string volumeGuid, byte[] sdBytes) {
            return ReserveAndPinRunDirectory(safeRoot, runLeafName, volumeGuid, sdBytes, null);
        }

        public static G1bPinnedRunDirectory ReserveAndPinRunDirectory(
            string safeRoot, string runLeafName, string volumeGuid, byte[] dirSdBytes, byte[] fileSdBytes) {
            ValidateSafeLeafName(runLeafName);
            string verifiedVolGuid = AssertFixedVolumeAndGetGuid(safeRoot.Substring(0, 3));
            if (!String.Equals(verifiedVolGuid, volumeGuid, StringComparison.OrdinalIgnoreCase)) {
                throw new IOException("G1B output directory volume GUID mismatch.");
            }

            // Pin safeRoot BEFORE creating baseline-<RunId>, omitting FILE_SHARE_DELETE so neither safeRoot nor any ancestor can be swapped.
            SafeFileHandle safeRootHandle = CreateFileW(
                safeRoot,
                FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | FILE_ADD_SUBDIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                IntPtr.Zero,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                IntPtr.Zero);
            if (safeRootHandle.IsInvalid) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not pin G1B output root '" + safeRoot + "'.");
            }

            SafeFileHandle runHandle = null;
            SafeFileHandle snapHandle = null;
            using (safeRootHandle) {
                string safeRootGuidPath = VerifyDirectoryHandle(safeRootHandle, safeRoot, verifiedVolGuid);
                string runDir = Path.Combine(safeRoot, runLeafName);
                string snapDir = Path.Combine(runDir, "snapshots");

                try {
                    string runGuidPath;
                    runHandle = CreatePinnedSubdirectoryRelative(
                        safeRootHandle, safeRootGuidPath, runLeafName, runDir, verifiedVolGuid, dirSdBytes, out runGuidPath);

                    string snapGuidPath;
                    snapHandle = CreatePinnedSubdirectoryRelative(
                        runHandle, runGuidPath, "snapshots", snapDir, verifiedVolGuid, dirSdBytes, out snapGuidPath);

                    byte[] effectiveFileSd = (fileSdBytes != null && fileSdBytes.Length > 0) ? fileSdBytes : dirSdBytes;
                    return new G1bPinnedRunDirectory(
                        runHandle, snapHandle, runDir, runGuidPath, snapDir, snapGuidPath, verifiedVolGuid, effectiveFileSd);
                } catch {
                    if (snapHandle != null && !snapHandle.IsInvalid) { snapHandle.Dispose(); }
                    if (runHandle != null && !runHandle.IsInvalid) { runHandle.Dispose(); }
                    throw;
                }
            }
        }

        private static void VerifyFileHandle(SafeFileHandle handle, string expectedGuidPath) {
            if (GetFileType(handle) != FILE_TYPE_DISK) {
                throw new IOException("G1B artifact handle is not a regular disk file.");
            }
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info)) {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot inspect G1B artifact file handle.");
            }
            if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
                (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                (info.FileAttributes & FILE_ATTRIBUTE_DEVICE) != 0) {
                throw new IOException("G1B artifact must be a regular non-reparse file.");
            }
            if (info.NumberOfLinks != 1) {
                throw new IOException("G1B artifact cannot use a hard-link alias.");
            }
            string finalGuid = GetFinalPath(handle, VOLUME_NAME_GUID);
            if (!String.Equals(finalGuid, expectedGuidPath, StringComparison.OrdinalIgnoreCase)) {
                throw new IOException("G1B artifact handle canonical path mismatch.");
            }
        }

        private static void RenameHandleRelative(SafeFileHandle fileHandle, SafeFileHandle parentDirHandle, string destFileName) {
            ValidateSafeLeafName(destFileName);
            byte[] nameBytes = Encoding.Unicode.GetBytes(destFileName);
            int rootDirOffset = IntPtr.Size;
            int nameLenOffset = IntPtr.Size * 2;
            int nameOffset = IntPtr.Size * 2 + 4;
            int minStructSize = IntPtr.Size == 8 ? 24 : 16;
            int totalSize = Math.Max(minStructSize, nameOffset + nameBytes.Length);

            bool addedRef = false;
            IntPtr bufPtr = IntPtr.Zero;
            try {
                parentDirHandle.DangerousAddRef(ref addedRef);
                bufPtr = Marshal.AllocHGlobal(totalSize);
                Marshal.Copy(new byte[totalSize], 0, bufPtr, totalSize);
                Marshal.WriteIntPtr(bufPtr, rootDirOffset, parentDirHandle.DangerousGetHandle());
                Marshal.WriteInt32(bufPtr, nameLenOffset, nameBytes.Length);
                Marshal.Copy(nameBytes, 0, new IntPtr(bufPtr.ToInt64() + nameOffset), nameBytes.Length);

                IO_STATUS_BLOCK iosb;
                int status = NtSetInformationFile(fileHandle, out iosb, bufPtr, (uint)totalSize, FileRenameInformation);
                if (status < 0) {
                    if ((uint)status == STATUS_OBJECT_NAME_COLLISION) {
                        throw new IOException("G1B artifact already exists: '" + destFileName + "'.");
                    }
                    int win32Err = (int)RtlNtStatusToDosError(status);
                    throw new Win32Exception(win32Err, "Could not commit G1B artifact '" + destFileName + "' (NTSTATUS 0x" + ((uint)status).ToString("X8") + ").");
                }
            } finally {
                if (bufPtr != IntPtr.Zero) { Marshal.FreeHGlobal(bufPtr); }
                if (addedRef) { parentDirHandle.DangerousRelease(); }
            }
        }

        private static void TryMarkDeleteOnClose(SafeFileHandle fileHandle) {
            if (fileHandle == null || fileHandle.IsInvalid || fileHandle.IsClosed) { return; }
            IntPtr dispPtr = IntPtr.Zero;
            try {
                dispPtr = Marshal.AllocHGlobal(1);
                Marshal.WriteByte(dispPtr, 0, 1);
                SetFileInformationByHandle(fileHandle, FileDispositionInfo, dispPtr, 1u);
            } catch {
                // Best-effort handle-based cleanup; never fall back to path-based delete.
            } finally {
                if (dispPtr != IntPtr.Zero) { Marshal.FreeHGlobal(dispPtr); }
            }
        }

        public static string WritePinnedArtifact(G1bPinnedRunDirectory pin, bool isSnapshots, string fileName, byte[] bytes) {
            if (pin == null) { throw new ArgumentNullException("pin"); }
            ValidateSafeLeafName(fileName);

            SafeFileHandle parentHandle = pin.GetParentHandle(isSnapshots);
            string expectedParentGuid = isSnapshots ? pin.SnapshotsCanonicalGuidPath : pin.RunDirCanonicalGuidPath;
            byte[] fileSdBytes = pin.GetFileSecurityDescriptorBytes();

            // Re-verify the pinned parent handle still resolves to its canonical path.
            string currentParentGuid = GetFinalPath(parentHandle, VOLUME_NAME_GUID);
            if (!String.Equals(currentParentGuid, expectedParentGuid, StringComparison.OrdinalIgnoreCase)) {
                throw new IOException("Pinned G1B directory handle canonical path changed unexpectedly.");
            }

            byte[] payload = bytes ?? new byte[0];
            string expectedSha256;
            using (SHA256 sha = SHA256.Create()) {
                byte[] expectedHash = sha.ComputeHash(payload);
                expectedSha256 = BitConverter.ToString(expectedHash).Replace("-", "").ToLowerInvariant();
            }

            string tmpName = "g1b-tmp-" + Guid.NewGuid().ToString("N") + ".tmp";
            string expectedTmpGuid = expectedParentGuid + @"\" + tmpName;
            string expectedDestGuid = expectedParentGuid + @"\" + fileName;

            uint fileAccess = FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA |
                FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE | READ_CONTROL | SYNCHRONIZE;
            uint fileOptions = FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT;

            SafeFileHandle tmpHandle = CreateRelativeViaNtCreateFile(
                parentHandle,
                tmpName,
                fileSdBytes,
                fileAccess,
                FILE_ATTRIBUTE_NORMAL,
                0u, // Exclusive: no read, write, or delete sharing while open.
                fileOptions,
                "Temp G1B artifact already exists: '" + tmpName + "'.",
                "Could not create temp G1B artifact '" + tmpName + "'");

            bool streamOwnsTmp = false;
            try {
                VerifyFileHandle(tmpHandle, expectedTmpGuid);
                using (FileStream fs = new FileStream(tmpHandle, FileAccess.ReadWrite)) {
                    streamOwnsTmp = true;
                    try {
                        if (payload.Length > 0) {
                            fs.Write(payload, 0, payload.Length);
                        }
                        fs.Flush(true);

                        // Handle-relative atomic rename while exclusive handle stays open (ReplaceIfExists = FALSE).
                        RenameHandleRelative(tmpHandle, parentHandle, fileName);
                        VerifyFileHandle(tmpHandle, expectedDestGuid);

                        fs.Position = 0;
                        if (fs.Length != payload.LongLength) {
                            throw new IOException("Committed G1B artifact length mismatch for '" + fileName + "'.");
                        }
                        string actualSha256;
                        using (SHA256 sha = SHA256.Create()) {
                            byte[] actualHash = sha.ComputeHash(fs);
                            actualSha256 = BitConverter.ToString(actualHash).Replace("-", "").ToLowerInvariant();
                        }
                        if (!String.Equals(actualSha256, expectedSha256, StringComparison.Ordinal)) {
                            throw new IOException("Committed G1B artifact SHA-256 verification mismatch for '" + fileName + "'.");
                        }
                        return actualSha256;
                    } catch {
                        TryMarkDeleteOnClose(tmpHandle);
                        throw;
                    }
                }
            } catch {
                if (!streamOwnsTmp && tmpHandle != null && !tmpHandle.IsInvalid) {
                    TryMarkDeleteOnClose(tmpHandle);
                    tmpHandle.Dispose();
                }
                throw;
            }
        }
    }
}
'@
    }
}

function New-CtsG1bProtectedDirectorySecurityDescriptor {
    $sec = [System.Security.AccessControl.DirectorySecurity]::new()
    $sec.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($userSid, $rights, $inherit, $prop, $allow))
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($systemSid, $rights, $inherit, $prop, $allow))
    $adminSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($adminSid, $rights, $inherit, $prop, $allow))
    return $sec.GetSecurityDescriptorBinaryForm()
}

function New-CtsG1bProtectedFileSecurityDescriptor {
    $sec = [System.Security.AccessControl.FileSecurity]::new()
    $sec.SetAccessRuleProtection($true, $false)
    $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    $userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($userSid, $rights, $allow))
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($systemSid, $rights, $allow))
    $adminSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($adminSid, $rights, $allow))
    return $sec.GetSecurityDescriptorBinaryForm()
}

function Assert-CtsG1bSafeOutputRoot {
    param(
        [Parameter(Mandatory)][string]$OutputDirectory,
        [switch]$RequireExists
    )
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
        throw 'G1B output directory must be a non-empty absolute path.'
    }
    if ($OutputDirectory -match '[/<>"|?*\x00-\x1f]') {
        throw 'G1B output directory contains invalid path characters or forward slashes.'
    }
    $trimmed = $OutputDirectory.TrimEnd('\')
    if ($trimmed.Length -le 3 -or $trimmed -cnotmatch '\A[A-Za-z]:\\.+') {
        throw 'G1B output directory must be an absolute local drive path (not a bare drive root or UNC path).'
    }
    if ($trimmed.Substring(2) -match ':') {
        throw 'G1B output directory cannot contain colons after the drive letter prefix.'
    }
    $segments = $trimmed.Substring(3).Split('\')
    foreach ($seg in $segments) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..' -or
            $seg -match '[\. ]\z' -or
            $seg -match '\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9])(?:\s*\.|\z)') {
            throw "G1B output directory contains an unsafe path segment '$seg'."
        }
    }

    if (-not $RequireExists) { return $trimmed }

    Initialize-CtsG1bSecureArtifactStoreType
    $driveRoot = $trimmed.Substring(0, 3)
    $driveInfo = [IO.DriveInfo]::new($driveRoot)
    if ($driveInfo.DriveType -ne [IO.DriveType]::Fixed) {
        throw "G1B output directory must reside on a local fixed drive ('$driveRoot' is $($driveInfo.DriveType))."
    }
    $volumeGuid = [CtsReliability.G1bSecureArtifactStore]::AssertFixedVolumeAndGetGuid($driveRoot)
    if (-not [IO.Directory]::Exists($trimmed)) {
        throw "G1B output directory does not exist: '$trimmed'."
    }

    # Walk existing ancestors top-down and reject any reparse point.
    $current = $driveRoot
    $rootAttrs = [IO.File]::GetAttributes($current)
    if (($rootAttrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "G1B output root drive '$current' cannot be a reparse point."
    }
    foreach ($seg in $segments) {
        $current = [IO.Path]::Combine($current, $seg)
        $attrs = [IO.File]::GetAttributes($current)
        if (($attrs -band [IO.FileAttributes]::Directory) -eq 0 -or
            ($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "G1B output directory ancestor '$current' must be a non-reparse directory."
        }
    }
    [CtsReliability.G1bSecureArtifactStore]::VerifyExistingNonReparseDirectory($trimmed, $volumeGuid)
    return $trimmed
}

function New-CtsG1bRunDirectory {
    param(
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)][string]$RunId
    )
    if ($RunId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z') {
        throw 'G1B RunId must match [A-Za-z0-9][A-Za-z0-9_-]{0,63}.'
    }
    $safeRoot = Assert-CtsG1bSafeOutputRoot -OutputDirectory $OutputDirectory -RequireExists
    Initialize-CtsG1bSecureArtifactStoreType
    $volumeGuid = [CtsReliability.G1bSecureArtifactStore]::AssertFixedVolumeAndGetGuid($safeRoot.Substring(0, 3))
    $dirSdBytes = New-CtsG1bProtectedDirectorySecurityDescriptor
    $fileSdBytes = New-CtsG1bProtectedFileSecurityDescriptor
    return [CtsReliability.G1bSecureArtifactStore]::ReserveAndPinRunDirectory(
        $safeRoot, "baseline-$RunId", $volumeGuid, $dirSdBytes, $fileSdBytes)
}

function Write-CtsG1bArtifactFile {
    param(
        [Parameter(Mandatory)][CtsReliability.G1bPinnedRunDirectory]$RunPin,
        [Parameter(Mandatory)][string]$RelativePath,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content
    )
    if ([string]::IsNullOrWhiteSpace($RelativePath) -or [IO.Path]::IsPathRooted($RelativePath) -or
        $RelativePath -match '[/<>:"|?*\x00-\x1f]') {
        throw "Invalid G1B artifact relative path '$RelativePath'."
    }

    $allowedRootFiles = @('iteration-samples.json', 'leak-analysis.json', 'report.md', 'closeout.json')
    $isSnapshots = $false
    $fileName = $null
    $manifestRelPath = $null

    if ($RelativePath -cin $allowedRootFiles) {
        $isSnapshots = $false
        $fileName = $RelativePath
        $manifestRelPath = $RelativePath
    } elseif ($RelativePath -cmatch '\Asnapshots\\([A-Za-z0-9][A-Za-z0-9_.-]{0,127})\.json\z') {
        $stem = $Matches[1]
        if ($stem.Contains('..') -or $stem.EndsWith('.') -or
            $stem -match '\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9])(?:\.|\z)') {
            throw "Unsafe G1B snapshot artifact name '$RelativePath'."
        }
        $isSnapshots = $true
        $fileName = "$stem.json"
        $manifestRelPath = "snapshots/$fileName"
    } else {
        throw "Disallowed G1B artifact relative path '$RelativePath'."
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $bytes = $utf8NoBom.GetBytes($Content)
    $sha256 = [CtsReliability.G1bSecureArtifactStore]::WritePinnedArtifact($RunPin, $isSnapshots, $fileName, $bytes)

    return [pscustomobject][ordered]@{
        relativePath = $manifestRelPath
        sha256       = $sha256
        bytes        = [long]$bytes.Length
    }
}

function Resolve-CtsG1bSnapshotPair {
    param($RawCapture, [string]$PointName)
    if ($null -eq $RawCapture) { return $null }
    $server = $null
    $client = $null
    if (Test-CtsEvidenceMap $RawCapture) {
        $server = Get-CtsPropValue $RawCapture 'server'
        $client = Get-CtsPropValue $RawCapture 'client'
    } else {
        foreach ($item in @($RawCapture)) {
            if (-not (Test-CtsEvidenceMap $item)) { continue }
            $r = Get-CtsPropValue $item 'role'
            if ($r -ceq 'server' -and $null -eq $server) { $server = $item }
            elseif ($r -ceq 'client' -and $null -eq $client) { $client = $item }
        }
    }
    if (-not (Test-CtsEvidenceMap $server) -or -not (Test-CtsEvidenceMap $client)) {
        return $null
    }
    if ((Get-CtsPropValue $server 'role') -cne 'server' -or (Get-CtsPropValue $client 'role') -cne 'client') {
        return $null
    }
    if ((Get-CtsPropValue $server 'capturePoint') -cne $PointName -or (Get-CtsPropValue $client 'capturePoint') -cne $PointName) {
        return $null
    }
    return @{ server = $server; client = $client }
}

function Invoke-CtsG1bOfflineSeries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RunId,
        [Parameter(Mandatory)][string]$AttemptId,
        [string]$EndpointId = 'server-A',
        [string]$OutputDirectory,
        [scriptblock]$GetElapsedMs,
        [scriptblock]$WaitMs,
        [hashtable]$Adapters,
        $Approval = $null,
        [int]$PollIntervalMs = 5000,
        [int]$MeasuredIterations = 5,
        [ValidateRange(0, 5000)][long]$IntervalJitterToleranceMs = 0,
        [ValidateRange(0, [int]::MaxValue)][int]$MaxExpectedTimeLimitServerResets = 0,
        [switch]$TreatAbsentTagInCompleteSnapshotAsZero,
        [switch]$Apply
    )

    if ($RunId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z') {
        throw 'G1B RunId must match [A-Za-z0-9][A-Za-z0-9_-]{0,63}.'
    }
    if ($AttemptId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\z') {
        throw 'G1B AttemptId must match [A-Za-z0-9][A-Za-z0-9_-]{0,127}.'
    }
    if ($EndpointId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\z') {
        throw 'G1B EndpointId must match [A-Za-z0-9][A-Za-z0-9_-]{0,127}.'
    }
    if ($PollIntervalMs -le 0) { throw 'G1B PollIntervalMs must be positive.' }
    if ($MeasuredIterations -ne 5) {
        throw 'G1B v2 offline series requires MeasuredIterations = 5 to match the approved watchdog budget.'
    }
    $hasOutputDir = $PSBoundParameters.ContainsKey('OutputDirectory') -and -not [string]::IsNullOrEmpty($OutputDirectory)
    if ($hasOutputDir) {
        $null = Assert-CtsG1bSafeOutputRoot -OutputDirectory $OutputDirectory
    }

    $budget = Get-CtsG1bWatchdogBudget
    $contract = Get-CtsG1bScenarioContract
    $slotNames = @('warmup', 'iter1', 'iter2', 'iter3', 'iter4', 'iter5')
    $snapshotPoints = @('Noise0', 'Noise1', 'Noise2', 'S0', 'S1', 'S2', 'S3', 'S4', 'S5', 'PostCooldown')

    if (-not $Apply) {
        return [pscustomobject][ordered]@{
            mode            = 'PlanOnly'
            executed        = $false
            runId           = $RunId
            attemptId       = $AttemptId
            endpointId      = $EndpointId
            scenarioId      = 'G1B-CLEAN-BASELINE'
            scenarioVersion = $contract.Version
            watchdog        = $budget
            slots           = $slotNames
            snapshotPoints  = $snapshotPoints
        }
    }

    # Validate -Apply approval and required adapters BEFORE touching filesystem or calling any adapter.
    if (-not (Test-CtsEvidenceMap $Approval)) {
        throw 'G1B -Apply requires an explicit approval object.'
    }
    $appOk = Get-CtsPropValue $Approval 'approved'
    $appRun = Get-CtsPropValue $Approval 'runId'
    $appAttempt = Get-CtsPropValue $Approval 'attemptId'
    $appVer = Get-CtsPropValue $Approval 'scenarioVersion'
    $appWatchdog = Get-CtsPropValue $Approval 'watchdogMs'
    if (-not ($appOk -is [bool] -and $appOk) -or
        $appRun -isnot [string] -or $appRun -cne $RunId -or
        $appAttempt -isnot [string] -or $appAttempt -cne $AttemptId -or
        -not (Test-CtsG1bNonnegativeInteger $appVer) -or [long]$appVer -ne $contract.Version -or
        -not (Test-CtsG1bNonnegativeInteger $appWatchdog) -or [long]$appWatchdog -ne $contract.WatchdogMs) {
        throw "G1B -Apply approval must match RunId, AttemptId, scenarioVersion $($contract.Version), and watchdogMs $($contract.WatchdogMs)."
    }

    if ($null -eq $GetElapsedMs) { throw 'G1B -Apply requires -GetElapsedMs.' }
    if ($null -eq $WaitMs) { throw 'G1B -Apply requires -WaitMs.' }
    if ($null -eq $Adapters) { throw 'G1B -Apply requires -Adapters.' }

    $requiredAdapters = @(
        'StartServer', 'CheckListener', 'StartClient', 'PollClient', 'StopClient',
        'SampleIteration', 'ProbeQuiescence', 'CaptureSnapshot', 'DispatchStop',
        'PollServerExit', 'CheckRebootOrCrash'
    )
    foreach ($key in $requiredAdapters) {
        if (-not $Adapters.ContainsKey($key) -or $Adapters[$key] -isnot [scriptblock]) {
            throw "G1B -Apply requires scriptblock adapter '$key'."
        }
    }

    # Atomically reserve and handle-pin run directory before invoking any adapter.
    $runPin = if ($hasOutputDir) {
        New-CtsG1bRunDirectory -OutputDirectory $OutputDirectory -RunId $RunId
    } else { $null }
    $runDir = if ($null -ne $runPin) { $runPin.RunDirectory } else { $null }

    $maxCaptureMs = 120000L
    $seriesCtx = @{
        getElapsedMs        = $GetElapsedMs
        waitMs              = $WaitMs
        adapters            = $Adapters
        budget              = $budget
        attemptId           = $AttemptId
        endpointId          = $EndpointId
        pollIntervalMs      = $PollIntervalMs
        stopState           = New-CtsG1bStopState -AttemptId $AttemptId -EndpointId $EndpointId
        pendingIntent       = $null
        lastElapsedMs       = $null
        serverStartAttempted = $false
        clientActive        = $false
        activeSlotIndex     = -1
        activeSlotName      = $null
        bootAnchors         = [ordered]@{ server = $null; client = $null }
        serverPidAnchor     = $null
        serverRestarted     = $false
        healthFailed        = $false
        healthFailureKind   = $null
        abortReason         = $null
        refusedPhase        = $null
        unhandledError      = $null
        noiseResult         = $null
        noiseServer         = [System.Collections.Generic.List[object]]::new()
        noiseClient         = [System.Collections.Generic.List[object]]::new()
        sServer             = [System.Collections.Generic.List[object]]::new()
        sClient             = [System.Collections.Generic.List[object]]::new()
        postCooldownPair    = $null
        slotRecords         = [System.Collections.Generic.List[object]]::new()
        measuredIterations  = [System.Collections.Generic.List[object]]::new()
        s5Complete          = $false
        s5Quiescent         = $false
        s5ClientExitOk      = $false
        allSixSlotsDone     = $false
        errors              = [System.Collections.Generic.List[string]]::new()
    }
    $ctx = $seriesCtx

    $readClock = {
        param([string]$ContextName)
        $t = Read-CtsG1bMonotonicMs -GetElapsedMs $seriesCtx.getElapsedMs -PreviousMs $seriesCtx.lastElapsedMs -Context $ContextName
        $seriesCtx.lastElapsedMs = $t
        return $t
    }

    $sendStopEvent = {
        param([string]$Kind, [long]$ElapsedMs, [hashtable]$Extra = @{})
        $ev = @{
            kind       = $Kind
            sequence   = $seriesCtx.stopState.sequence + 1L
            elapsedMs  = $ElapsedMs
            attemptId  = $seriesCtx.attemptId
            endpointId = $seriesCtx.endpointId
        }
        foreach ($k in $Extra.Keys) { $ev[$k] = $Extra[$k] }
        $step = Update-CtsG1bStopState -State $seriesCtx.stopState -Event $ev
        $seriesCtx.stopState = $step.state
        if ($null -ne $step.intent) { $seriesCtx.pendingIntent = $step.intent }
        return $step
    }

    $bindBootAnchor = {
        param([string]$RoleName, $BootIdValue, [string]$Source)
        if ($BootIdValue -isnot [string] -or [string]::IsNullOrWhiteSpace($BootIdValue)) { return $true }
        if ($null -eq $seriesCtx.bootAnchors[$RoleName]) {
            $seriesCtx.bootAnchors[$RoleName] = $BootIdValue
            return $true
        }
        if ($seriesCtx.bootAnchors[$RoleName] -cne $BootIdValue) {
            $seriesCtx.healthFailed = $true
            $seriesCtx.healthFailureKind = 'RebootDetected'
            if ($null -eq $seriesCtx.abortReason) { $seriesCtx.abortReason = 'RebootDetected' }
            $seriesCtx.errors.Add("$Source detected $RoleName bootId change ($($seriesCtx.bootAnchors[$RoleName]) -> $BootIdValue).")
            return $false
        }
        return $true
    }

    $bindServerPid = {
        param($PidValue, [string]$Source)
        if ($null -eq $PidValue -or -not (Test-CtsG1bNonnegativeInteger $PidValue) -or [long]$PidValue -le 0L) { return $true }
        [long]$pv = $PidValue
        if ($null -eq $seriesCtx.serverPidAnchor) {
            $seriesCtx.serverPidAnchor = $pv
            return $true
        }
        if ($seriesCtx.serverPidAnchor -ne $pv) {
            $seriesCtx.serverRestarted = $true
            if ($null -eq $seriesCtx.abortReason) { $seriesCtx.abortReason = 'EndpointCrash' }
            $seriesCtx.errors.Add("$Source detected server PID change ($($seriesCtx.serverPidAnchor) -> $pv).")
            return $false
        }
        return $true
    }

    $checkHealth = {
        param([long]$AtMs)
        $res = & $seriesCtx.adapters.CheckRebootOrCrash $AtMs
        $null = & $readClock 'CheckRebootOrCrash'
        if ($null -eq $res) { return @{ rebooted = $false; crashed = $false; detail = $null } }
        if (-not (Test-CtsEvidenceMap $res)) {
            throw 'CheckRebootOrCrash adapter must return an object or hashtable.'
        }
        $bootIds = Get-CtsPropValue $res 'bootIds'
        if (Test-CtsEvidenceMap $bootIds) {
            $null = & $bindBootAnchor 'server' (Get-CtsPropValue $bootIds 'server') 'CheckRebootOrCrash'
            $null = & $bindBootAnchor 'client' (Get-CtsPropValue $bootIds 'client') 'CheckRebootOrCrash'
        }
        $rebooted = Get-CtsPropValue $res 'rebooted'
        $crashed = Get-CtsPropValue $res 'crashed'
        $detail = Get-CtsPropValue $res 'detail'
        if (($rebooted -is [bool] -and $rebooted) -or $seriesCtx.healthFailureKind -ceq 'RebootDetected') {
            $seriesCtx.healthFailed = $true
            $seriesCtx.healthFailureKind = 'RebootDetected'
            if ($null -eq $seriesCtx.abortReason) { $seriesCtx.abortReason = 'RebootDetected' }
            $msg = if ($detail -is [string] -and -not [string]::IsNullOrWhiteSpace($detail)) { $detail } else { 'Endpoint reboot detected.' }
            if (-not $seriesCtx.errors.Contains($msg)) { $seriesCtx.errors.Add($msg) }
            return @{ rebooted = $true; crashed = $false; detail = $msg }
        }
        if ($crashed -is [bool] -and $crashed) {
            $seriesCtx.healthFailed = $true
            $seriesCtx.healthFailureKind = 'EndpointCrash'
            if ($null -eq $seriesCtx.abortReason) { $seriesCtx.abortReason = 'EndpointCrash' }
            $msg = if ($detail -is [string] -and -not [string]::IsNullOrWhiteSpace($detail)) { $detail } else { 'Endpoint crash detected.' }
            if (-not $seriesCtx.errors.Contains($msg)) { $seriesCtx.errors.Add($msg) }
            return @{ rebooted = $false; crashed = $true; detail = $msg }
        }
        return @{ rebooted = $false; crashed = $false; detail = $null }
    }

    $validatePairAnchors = {
        param($Pair, [string]$PointName)
        $okServerBoot = & $bindBootAnchor 'server' (Get-CtsPropValue $Pair.server 'bootId') "Capture:$PointName"
        $okClientBoot = & $bindBootAnchor 'client' (Get-CtsPropValue $Pair.client 'bootId') "Capture:$PointName"
        $sp = Get-CtsPropValue $Pair.server 'serverProcess'
        $spPid = if (Test-CtsEvidenceMap $sp) { Get-CtsPropValue $sp 'pid' } else { $null }
        $okPid = & $bindServerPid $spPid "Capture:$PointName"
        return ($okServerBoot -and $okClientBoot -and $okPid)
    }

    $stopActiveClient = {
        param([string]$Reason)
        if (-not $ctx.clientActive) { return $true }
        $nowStop = & $readClock 'StopClient'
        $proven = $false
        try {
            $stopRes = & $seriesCtx.adapters.StopClient $seriesCtx.activeSlotIndex $seriesCtx.activeSlotName $nowStop $Reason
            $null = & $readClock 'StopClient:After'
            $ep = Get-CtsPropValue $stopRes 'exitProven'
            $proven = ($ep -is [bool] -and $ep)
            if (-not $proven) {
                $ctx.errors.Add("StopClient for $($ctx.activeSlotName) ($Reason) did not prove client exit.")
            }
        } catch {
            $ctx.errors.Add("StopClient for $($ctx.activeSlotName) threw: $($_.Exception.Message)")
            $proven = $false
        } finally {
            $ctx.clientActive = $false
        }
        return $proven
    }

    $normalizeServerSummary = {
        param($RawSummary, [string]$Source)
        if ($null -eq $RawSummary) { return $null }
        if ($RawSummary -isnot [string]) {
            $ctx.errors.Add("$Source returned a non-string server summary; treating summary as missing.")
            return $null
        }
        if ([string]::IsNullOrWhiteSpace($RawSummary)) {
            return $null
        }
        return $RawSummary
    }

    $runServerStopLadder = {
        if ($ctx.stopState.phase -ceq 'AwaitingStart' -or $ctx.stopState.terminal) { return }
        $allowedAbortReasons = @(
            'S5NotQuiescent', 'EndpointCrash', 'RebootDetected', 'ClientOverrun',
            'ListenerLost', 'CaptureFailed', 'CaptureOverrun', 'IntervalOverrun', 'AdapterException'
        )
        $now = & $readClock 'StopLadder:Enter'
        if ($ctx.stopState.phase -ceq 'Running') {
            if ($now -ge $budget.watchdogMs) {
                $null = & $sendStopEvent 'Tick' $now
            } elseif ($null -eq $ctx.abortReason -and $ctx.s5Complete -and $ctx.s5Quiescent -and $ctx.s5ClientExitOk) {
                $null = & $sendStopEvent 'NormalStop' $now @{
                    clientExitConfirmed = $true
                    s5Quiescent         = $true
                    s5CaptureComplete   = $true
                }
            } elseif ($ctx.abortReason -ceq 'BudgetExhausted' -and $null -ne $ctx.refusedPhase) {
                $null = & $sendStopEvent 'BudgetExhausted' $now @{ workPhase = $ctx.refusedPhase }
            } else {
                $reason = if ($null -ne $ctx.abortReason -and $ctx.abortReason -cin $allowedAbortReasons) {
                    $ctx.abortReason
                } elseif (-not $ctx.s5Quiescent) {
                    'S5NotQuiescent'
                } elseif (-not $ctx.s5Complete) {
                    'CaptureFailed'
                } else {
                    'AdapterException'
                }
                $null = & $sendStopEvent 'AbortStop' $now @{ abortReason = $reason }
            }
        }

        $stopLoopGuard = 0
        while (-not $ctx.stopState.terminal) {
            $stopLoopGuard++
            if ($stopLoopGuard -gt 10000) {
                throw 'G1B server stop ladder exceeded maximum poll iterations.'
            }
            $now = & $readClock 'StopLadder:Loop'

            if ($null -ne $ctx.pendingIntent) {
                $intent = $ctx.pendingIntent
                $ctx.pendingIntent = $null
                $dispatchRes = $null
                try {
                    $dispatchRes = & $seriesCtx.adapters.DispatchStop $intent $now
                } catch {
                    $ctx.errors.Add("DispatchStop ($($intent.kind)) threw: $($_.Exception.Message)")
                    $dispatchRes = $null
                }
                $now = & $readClock 'StopLadder:AfterDispatch'
                if (Test-CtsEvidenceMap $dispatchRes) {
                    $idLost = Get-CtsPropValue $dispatchRes 'identityLost'
                    $acked = Get-CtsPropValue $dispatchRes 'acknowledged'
                    $exited = Get-CtsPropValue $dispatchRes 'exitProven'
                    if ($idLost -is [bool] -and $idLost) {
                        $null = & $sendStopEvent 'TrackedIdentityLost' $now
                        $ctx.pendingIntent = $null
                        continue
                    }
                    $ackStep = $null
                    if ($acked -is [bool] -and $acked -and $ctx.stopState.pendingIntentId -ceq $intent.id) {
                        $ackStep = & $sendStopEvent 'RequestAcknowledged' $now @{
                            requestKind     = $intent.kind
                            intentId        = $intent.id
                            requestSequence = $intent.requestSequence
                        }
                        if ($ctx.stopState.terminal) {
                            $ctx.pendingIntent = $null
                            continue
                        }
                    }
                    if ($exited -is [bool] -and $exited -and -not $ctx.stopState.terminal) {
                        $ec = Get-CtsPropValue $dispatchRes 'exitCode'
                        $sum = & $normalizeServerSummary (Get-CtsPropValue $dispatchRes 'summary') 'DispatchStop'
                        if ($ec -is [int]) {
                            $exitStep = & $sendStopEvent 'ExitProven' $now @{ exitCode = $ec; summary = $sum }
                            if ($exitStep.state.terminal) {
                                $ctx.pendingIntent = $null
                            }
                        } else {
                            $ctx.errors.Add('DispatchStop reported exitProven without an integer exitCode.')
                            if ($null -eq $ctx.pendingIntent) {
                                $null = & $sendStopEvent 'Tick' $now
                            }
                        }
                        continue
                    }
                    if ($null -ne $ackStep -and $null -ne $ackStep.intent) {
                        continue
                    }
                }
                if (-not $ctx.stopState.terminal -and $null -eq $ctx.pendingIntent) {
                    if (($null -ne $ctx.stopState.stopUnknownAtMs -and $now -ge $ctx.stopState.stopUnknownAtMs) -or
                        (-not $ctx.stopState.forcedRequested -and $null -ne $ctx.stopState.forceAtMs -and $now -ge $ctx.stopState.forceAtMs)) {
                        $null = & $sendStopEvent 'Tick' $now
                    }
                }
                continue
            }

            $nextDeadline = if (-not $ctx.stopState.forcedRequested -and $null -ne $ctx.stopState.forceAtMs) {
                $ctx.stopState.forceAtMs
            } elseif ($null -ne $ctx.stopState.stopUnknownAtMs) {
                $ctx.stopState.stopUnknownAtMs
            } else {
                $now
            }

            if ($nextDeadline -gt $now) {
                $waitStep = [Math]::Min([long]$PollIntervalMs, $nextDeadline - $now)
                $beforeWait = $now
                & $seriesCtx.waitMs $waitStep
                $now = & $readClock 'StopLadder:AfterWait'
                if ($now -le $beforeWait) {
                    throw 'G1B stop ladder WaitMs did not advance monotonic clock.'
                }
            }

            $pollRes = $null
            try {
                $pollRes = & $seriesCtx.adapters.PollServerExit $now
            } catch {
                $ctx.errors.Add("PollServerExit threw: $($_.Exception.Message)")
                $pollRes = $null
            }
            $now = & $readClock 'StopLadder:AfterPoll'

            if (Test-CtsEvidenceMap $pollRes) {
                $idLost = Get-CtsPropValue $pollRes 'identityLost'
                $exited = Get-CtsPropValue $pollRes 'exitProven'
                if ($idLost -is [bool] -and $idLost) {
                    $null = & $sendStopEvent 'TrackedIdentityLost' $now
                    continue
                }
                if ($exited -is [bool] -and $exited) {
                    $ec = Get-CtsPropValue $pollRes 'exitCode'
                    $sum = & $normalizeServerSummary (Get-CtsPropValue $pollRes 'summary') 'PollServerExit'
                    if ($ec -is [int]) {
                        $null = & $sendStopEvent 'ExitProven' $now @{ exitCode = $ec; summary = $sum }
                        continue
                    }
                    $ctx.errors.Add('PollServerExit reported exitProven without an integer exitCode.')
                }
            }
            $null = & $sendStopEvent 'Tick' $now
        }
    }

    $serverLeakAnalysis = $null
    $clientLeakAnalysis = $null
    $seriesOutcome = 'Failed'
    $validForCalibration = $false
    $offlineContractChecksPassed = $false
    $calibrationDisqualifiers = @('InjectedOfflineAdapters')
    $closeoutPath = $null
    $closeoutSha256 = $null
    $writtenArtifacts = [System.Collections.Generic.List[object]]::new()

    try {
        # Phase 1: ListenerReady (start persistent server once; never retry StartUnknown).
        $now = & $readClock 'Phase1:Start'
        $startBudget = Get-CtsG1bBudgetDecision 'ListenerReady' $now
        if (-not $startBudget.admitted) {
            $ctx.abortReason = $startBudget.outcome
            $ctx.refusedPhase = 'ListenerReady'
            $ctx.serverStartAttempted = $false
            $null = & $sendStopEvent 'StartUnknown' $now
        } elseif ($now -ge $budget.listenerStartupMs) {
            $ctx.serverStartAttempted = $false
            $ctx.errors.Add("Initial elapsedMs ($now ms) already reached ListenerReady deadline ($($budget.listenerStartupMs) ms); StartServer was not called.")
            $null = & $sendStopEvent 'StartUnknown' $now
        } else {
            $ctx.serverStartAttempted = $true
            $startDeadlineMs = [Math]::Min([long]$startBudget.phaseDeadlineMs, [long]$budget.listenerStartupMs)
            $startRes = & $Adapters.StartServer $now $startDeadlineMs
            $now = & $readClock 'Phase1:AfterStartServer'
            $started = if (Test-CtsEvidenceMap $startRes) { Get-CtsPropValue $startRes 'started' } else { $false }
            if (Test-CtsEvidenceMap $startRes) {
                $bootIds = Get-CtsPropValue $startRes 'bootIds'
                if (Test-CtsEvidenceMap $bootIds) {
                    $null = & $bindBootAnchor 'server' (Get-CtsPropValue $bootIds 'server') 'StartServer'
                    $null = & $bindBootAnchor 'client' (Get-CtsPropValue $bootIds 'client') 'StartServer'
                }
                $null = & $bindServerPid (Get-CtsPropValue $startRes 'pid') 'StartServer'
            }
            if ($started -is [bool] -and $started) {
                if ($now -gt $budget.listenerStartupMs) {
                    $ctx.errors.Add("Server started after ListenerReady deadline ($now ms > $($budget.listenerStartupMs) ms); server stop state is StartUnknown.")
                }
                $null = & $sendStopEvent 'StartConfirmed' $now
            } else {
                $detail = if (Test-CtsEvidenceMap $startRes) { Get-CtsPropValue $startRes 'detail' } else { $null }
                if ($detail -is [string] -and -not [string]::IsNullOrWhiteSpace($detail)) { $ctx.errors.Add($detail) }
                $null = & $sendStopEvent 'StartUnknown' $now
            }
        }

        if ($ctx.stopState.phase -ceq 'Running') {
            $hStart = & $checkHealth (& $readClock 'Phase1:Health')
            $now = & $readClock 'Phase1:AfterHealth'
            if ($hStart.rebooted -or $hStart.crashed) {
                & $runServerStopLadder
            }
        }

        # Phase 2: Idle noise schedule (Noise0..Noise2).
        if ($ctx.stopState.phase -ceq 'Running' -and $null -eq $ctx.abortReason) {
            $noiseCaptureCb = {
                param($idx, $pointName, $capStartMs, $capDeadlineMs)
                $raw = & $seriesCtx.adapters.CaptureSnapshot $pointName $capStartMs $null
                $pair = Resolve-CtsG1bSnapshotPair -RawCapture $raw -PointName $pointName
                if ($null -eq $pair) { return $null }
                return $pair
            }
            $budgetGuardCb = {
                param($phaseName, $atMs)
                Get-CtsG1bBudgetDecision $phaseName $atMs
            }
            $ctx.noiseResult = Invoke-CtsG1bIdleNoiseSchedule -CaptureCallback $noiseCaptureCb `
                -GetElapsedMs { & $readClock 'NoiseSchedule' } -WaitMs $WaitMs `
                -SnapshotCount 3 -IntervalMs 60000 -MaxCaptureMs $maxCaptureMs `
                -BudgetGuard $budgetGuardCb -HealthCheck $checkHealth `
                -IntervalJitterToleranceMs $IntervalJitterToleranceMs

            foreach ($item in @($ctx.noiseResult.snapshots)) {
                $ctx.noiseServer.Add($item.server)
                $ctx.noiseClient.Add($item.client)
                $null = & $validatePairAnchors $item (Get-CtsPropValue $item.server 'capturePoint')
            }
            foreach ($ne in @($ctx.noiseResult.errors)) {
                if (-not $ctx.errors.Contains($ne)) { $ctx.errors.Add($ne) }
            }

            if ($ctx.noiseResult.outcome -cne 'Completed') {
                $ctx.refusedPhase = $ctx.noiseResult.refusedPhase
                $ctx.abortReason = switch -CaseSensitive ($ctx.noiseResult.outcome) {
                    'WatchdogExpired' { 'WatchdogExpired' }
                    'BudgetExhausted' { 'BudgetExhausted' }
                    'IntervalOverrun' { 'IntervalOverrun' }
                    'CaptureOverrun'  { 'CaptureOverrun' }
                    'CaptureFailed'   { 'CaptureFailed' }
                    'HealthFailed'    { if ($ctx.noiseResult.healthFailureKind) { $ctx.noiseResult.healthFailureKind } else { 'EndpointCrash' } }
                    default           { 'CaptureFailed' }
                }
            }
        }

        # Phase 3: Warmup + 5 measured client iterations with quiescence and S0..S5 snapshots.
        if ($ctx.stopState.phase -ceq 'Running' -and $null -eq $ctx.abortReason) {
            $completedSlots = 0
            for ($i = 0; $i -lt $slotNames.Count; $i++) {
                $slotName = $slotNames[$i]
                $now = & $readClock "Slot$i`:Start"
                $h = & $checkHealth $now
                $now = & $readClock "Slot$i`:AfterStartHealth"
                if ($h.rebooted -or $h.crashed) { break }

                $clientPhase = "Client$i"
                $clientDecision = Get-CtsG1bBudgetDecision $clientPhase $now
                if (-not $clientDecision.admitted) {
                    $ctx.abortReason = $clientDecision.outcome
                    $ctx.refusedPhase = $clientPhase
                    break
                }

                $listenerRes = & $Adapters.CheckListener $now
                $now = & $readClock "Slot$i`:AfterCheckListener"
                if ($now -ge $budget.watchdogMs) {
                    $ctx.abortReason = 'WatchdogExpired'
                    break
                }
                $listening = if (Test-CtsEvidenceMap $listenerRes) { Get-CtsPropValue $listenerRes 'listening' } else { $false }
                if (Test-CtsEvidenceMap $listenerRes) {
                    $null = & $bindServerPid (Get-CtsPropValue $listenerRes 'pid') "CheckListener:$slotName"
                }
                if (-not ($listening -is [bool] -and $listening) -or $ctx.serverRestarted) {
                    if ($null -eq $ctx.abortReason) { $ctx.abortReason = 'ListenerLost' }
                    $ctx.errors.Add("Server listener lost before $slotName.")
                    break
                }

                $clientDeadlineMs = if ($null -ne $clientDecision.phaseDeadlineMs) {
                    [Math]::Min([long]$clientDecision.phaseDeadlineMs, [long]$budget.watchdogMs)
                } else {
                    [Math]::Min($now + [long]$budget.clientSlotMs, [long]$budget.watchdogMs)
                }
                if ($now -ge $clientDeadlineMs) {
                    $ctx.abortReason = 'ClientOverrun'
                    $ctx.errors.Add("Client slot deadline expired before StartClient for $slotName ($now ms >= $clientDeadlineMs ms).")
                    break
                }
                $startClientRes = & $Adapters.StartClient $i $slotName $now $clientDeadlineMs
                $now = & $readClock "Slot$i`:AfterStartClient"
                $clientStarted = if (Test-CtsEvidenceMap $startClientRes) { Get-CtsPropValue $startClientRes 'started' } else { $false }
                if (-not ($clientStarted -is [bool] -and $clientStarted)) {
                    $ctx.abortReason = 'ClientOverrun'
                    $ctx.errors.Add("Client failed to start for $slotName.")
                    break
                }

                $ctx.clientActive = $true
                $ctx.activeSlotIndex = $i
                $ctx.activeSlotName = $slotName
                $slotSamples = [System.Collections.Generic.List[object]]::new()
                $slotMissingSamples = 0
                $clientExitConfirmed = $false
                $clientExitCode = $null
                $clientSummary = $null
                $slotAborted = $false

                $pollGuard = 0
                while ($ctx.clientActive) {
                    $pollGuard++
                    if ($pollGuard -gt 10000) { throw "Client poll loop exceeded maximum iterations for $slotName." }

                    $now = & $readClock "Slot$i`:Poll"
                    $h = & $checkHealth $now
                    $now = & $readClock "Slot$i`:AfterPollHealth"
                    if ($h.rebooted -or $h.crashed) {
                        $null = & $stopActiveClient $ctx.healthFailureKind
                        $slotAborted = $true
                        break
                    }
                    if ($now -ge $budget.watchdogMs) {
                        $ctx.abortReason = 'WatchdogExpired'
                        $null = & $stopActiveClient 'WatchdogExpired'
                        $slotAborted = $true
                        break
                    }

                    $sampleAddedMissingThisTick = $false
                    $rawSample = & $Adapters.SampleIteration $i $slotName $now
                    $now = & $readClock "Slot$i`:AfterSample"
                    if (-not (Test-CtsEvidenceMap $rawSample)) {
                        $slotMissingSamples++
                        $slotSamples.Add([pscustomobject][ordered]@{ elapsedMs = $now; status = 'Missing'; error = 'Sample returned null or invalid object.' })
                        $sampleAddedMissingThisTick = $true
                    } else {
                        $sampleErr = Get-CtsPropValue $rawSample 'error'
                        $sampleStatus = Get-CtsPropValue $rawSample 'status'
                        $hasSampleErr = ($null -ne $sampleErr -and (-not ($sampleErr -is [string]) -or -not [string]::IsNullOrWhiteSpace($sampleErr)))
                        $isExplicitMissing = ($sampleStatus -is [string] -and $sampleStatus -ceq 'Missing')
                        if ($hasSampleErr -or $isExplicitMissing) {
                            $slotMissingSamples++
                            $errText = if ($hasSampleErr) { [string]$sampleErr } else { 'Sample reported status Missing.' }
                            $slotSamples.Add([pscustomobject][ordered]@{ elapsedMs = $now; status = 'Missing'; error = $errText })
                            $sampleAddedMissingThisTick = $true
                        } else {
                            $slotSamples.Add($rawSample)
                        }
                    }

                    $pollRes = & $Adapters.PollClient $i $slotName $now
                    $now = & $readClock "Slot$i`:AfterPollClient"
                    if (-not (Test-CtsEvidenceMap $pollRes)) {
                        throw "PollClient adapter for $slotName must return an object or hashtable."
                    }
                    $pollReboot = Get-CtsPropValue $pollRes 'rebooted'
                    $pollCrash = Get-CtsPropValue $pollRes 'crashed'
                    $pollExited = Get-CtsPropValue $pollRes 'exited'
                    if ($pollReboot -is [bool] -and $pollReboot) {
                        $ctx.healthFailed = $true
                        $ctx.healthFailureKind = 'RebootDetected'
                        $ctx.abortReason = 'RebootDetected'
                        if (-not ($pollExited -is [bool] -and $pollExited)) { $null = & $stopActiveClient 'RebootDetected' }
                        else { $ctx.clientActive = $false }
                        $slotAborted = $true
                        break
                    }
                    if ($pollCrash -is [bool] -and $pollCrash) {
                        $ctx.healthFailed = $true
                        $ctx.healthFailureKind = 'EndpointCrash'
                        $ctx.abortReason = 'EndpointCrash'
                        if (-not ($pollExited -is [bool] -and $pollExited)) { $null = & $stopActiveClient 'EndpointCrash' }
                        else { $ctx.clientActive = $false }
                        $slotAborted = $true
                        break
                    }
                    if ($pollExited -is [bool] -and $pollExited) {
                        $pec = Get-CtsPropValue $pollRes 'exitCode'
                        if ($pec -is [int]) {
                            $clientExitCode = $pec
                            $clientExitConfirmed = $true
                            if ($pec -eq 0 -and $sampleAddedMissingThisTick -and $slotSamples.Count -gt 0) {
                                $slotSamples.RemoveAt($slotSamples.Count - 1)
                                $slotMissingSamples--
                            }
                        } else {
                            $ctx.errors.Add("Client exited for $slotName without an integer exitCode.")
                        }
                        $rawClientSummary = Get-CtsPropValue $pollRes 'summary'
                        if ($rawClientSummary -is [string] -and -not [string]::IsNullOrWhiteSpace($rawClientSummary)) {
                            $clientSummary = $rawClientSummary
                        } else {
                            if ($null -ne $rawClientSummary -and $rawClientSummary -isnot [string]) {
                                $ctx.errors.Add("Client exited for $slotName with a non-string summary.")
                            }
                            $clientSummary = $null
                        }
                        $ctx.clientActive = $false
                        break
                    }

                    if ($now -ge $budget.watchdogMs) {
                        $ctx.abortReason = 'WatchdogExpired'
                        $null = & $stopActiveClient 'WatchdogExpired'
                        $slotAborted = $true
                        break
                    }
                    if ($now -ge $clientDeadlineMs) {
                        $ctx.abortReason = 'ClientOverrun'
                        $null = & $stopActiveClient 'ClientOverrun'
                        $slotAborted = $true
                        break
                    }

                    $nextCap = [Math]::Min($clientDeadlineMs, [long]$budget.watchdogMs)
                    $waitStep = [Math]::Min([long]$PollIntervalMs, $nextCap - $now)
                    if ($waitStep -gt 0L) {
                        $beforeWait = $now
                        & $WaitMs $waitStep
                        $now = & $readClock "Slot$i`:AfterWait"
                        if ($now -le $beforeWait) {
                            throw "Client poll WaitMs did not advance monotonic clock for $slotName."
                        }
                    }
                }

                $validClientSampleCount = 0
                $invalidClientSampleCount = $slotMissingSamples
                foreach ($sampleObj in $slotSamples) {
                    if (-not (Test-CtsEvidenceMap $sampleObj) -or (Get-CtsPropValue $sampleObj 'status') -ceq 'Missing') {
                        continue
                    }
                    $cpObj = Get-CtsPropValue $sampleObj 'clientProcess'
                    $pb = if (Test-CtsEvidenceMap $cpObj) { Get-CtsPropValue $cpObj 'privateBytes' } else { Get-CtsPropValue $sampleObj 'privateBytes' }
                    $hc = if (Test-CtsEvidenceMap $cpObj) { Get-CtsPropValue $cpObj 'handleCount' } else { Get-CtsPropValue $sampleObj 'handleCount' }
                    $tc = if (Test-CtsEvidenceMap $cpObj) { Get-CtsPropValue $cpObj 'threadCount' } else { Get-CtsPropValue $sampleObj 'threadCount' }
                    if ((Test-CtsG1bNonnegativeInteger $pb) -and (Test-CtsG1bNonnegativeInteger $hc) -and (Test-CtsG1bNonnegativeInteger $tc)) {
                        $validClientSampleCount++
                    } else {
                        $invalidClientSampleCount++
                    }
                }
                $secondHalfSampleCount = $validClientSampleCount - [int][Math]::Floor($validClientSampleCount / 2)
                $samplingComplete = ($invalidClientSampleCount -eq 0) -and ($secondHalfSampleCount -ge 3)

                $slotRecord = [pscustomobject][ordered]@{
                    slotIndex           = $i
                    slotName            = $slotName
                    measured            = ($i -gt 0)
                    clientExitConfirmed = $clientExitConfirmed
                    clientExitCode      = $clientExitCode
                    summaryStatus       = if ($null -ne $clientSummary) { 'Present' } else { 'Missing' }
                    summary             = $clientSummary
                    samples             = @($slotSamples.ToArray())
                    missingSampleCount  = $slotMissingSamples
                    samplingComplete    = $samplingComplete
                    aborted             = $slotAborted
                    quiescence          = $null
                }
                $ctx.slotRecords.Add($slotRecord)
                if ($i -gt 0) { $ctx.measuredIterations.Add($slotRecord) }
                if ($slotAborted) { break }

                # Quiescence gate before S$i.
                $now = & $readClock "Slot$i`:BeforeQuiescence"
                $qPhase = "Quiescence$i"
                $qDecision = Get-CtsG1bBudgetDecision $qPhase $now
                if (-not $qDecision.admitted) {
                    $ctx.abortReason = $qDecision.outcome
                    $ctx.refusedPhase = $qPhase
                    break
                }

                $capturedSlotIndex = $i
                $capturedSlotName = $slotName
                $quiescence = Test-CtsG1bQuiescence `
                    -ProbeCallback { param($e, $d) & $seriesCtx.adapters.ProbeQuiescence $capturedSlotIndex $capturedSlotName $e $d } `
                    -GetElapsedMs { & $readClock "Slot$capturedSlotIndex`:Quiescence" } `
                    -WaitMs $WaitMs -ClientExitCode $clientExitCode -PollIntervalMs $PollIntervalMs `
                    -SettleMs 60000 -TimeoutMs 300000 -HealthCheck $checkHealth
                $slotRecord.quiescence = $quiescence
                if ($null -ne $quiescence.healthFailureKind) {
                    $ctx.abortReason = $quiescence.healthFailureKind
                    break
                }

                # Capture S$i even if quiescence timed out (marked NotQuiescent).
                $now = & $readClock "Slot$i`:BeforeCapture"
                $sPoint = "S$i"
                $sDecision = Get-CtsG1bBudgetDecision $sPoint $now
                if (-not $sDecision.admitted) {
                    $ctx.abortReason = $sDecision.outcome
                    $ctx.refusedPhase = $sPoint
                    break
                }

                $capStartMs = $now
                $rawSnap = & $Adapters.CaptureSnapshot $sPoint $capStartMs $quiescence
                $capEndMs = & $readClock "Slot$i`:AfterCapture"
                $capDurationMs = $capEndMs - $capStartMs
                $pair = Resolve-CtsG1bSnapshotPair -RawCapture $rawSnap -PointName $sPoint
                if ($null -eq $pair) {
                    $ctx.abortReason = 'CaptureFailed'
                    $ctx.errors.Add("CaptureSnapshot returned invalid pair for $sPoint.")
                    break
                }
                $ctx.sServer.Add($pair.server)
                $ctx.sClient.Add($pair.client)
                $anchorsOk = & $validatePairAnchors $pair $sPoint

                if ($capDurationMs -gt $maxCaptureMs) {
                    $ctx.abortReason = 'CaptureOverrun'
                    $ctx.errors.Add("Capture $sPoint exceeded $maxCaptureMs ms ($capDurationMs ms).")
                    break
                }
                if (-not $anchorsOk) { break }
                $hAfter = & $checkHealth $capEndMs
                $now = & $readClock "Slot$i`:AfterCaptureHealth"
                if ($hAfter.rebooted -or $hAfter.crashed) { break }

                $completedSlots++
                if ($i -eq ($slotNames.Count - 1)) {
                    $ctx.s5Complete = ((Get-CtsPropValue $pair.server 'status') -ceq 'Complete') -and
                        ((Get-CtsPropValue $pair.client 'status') -ceq 'Complete')
                    $ctx.s5Quiescent = ($quiescence.quiescent -is [bool] -and $quiescence.quiescent)
                    $ctx.s5ClientExitOk = $clientExitConfirmed
                    if (-not $ctx.s5Quiescent) {
                        if ($null -eq $ctx.abortReason) { $ctx.abortReason = 'S5NotQuiescent' }
                    } elseif (-not $ctx.s5Complete) {
                        if ($null -eq $ctx.abortReason) { $ctx.abortReason = 'CaptureFailed' }
                        $ctx.errors.Add('S5 snapshot bundle was incomplete.')
                    } elseif (-not $ctx.s5ClientExitOk) {
                        if ($null -eq $ctx.abortReason) { $ctx.abortReason = 'ClientOverrun' }
                        $ctx.errors.Add('S5 client exit was not confirmed with an integer exit code.')
                    }
                }
            }
            $ctx.allSixSlotsDone = ($completedSlots -eq $slotNames.Count)
        }

        # Run bounded server stop ladder if server started and not yet terminal.
        & $runServerStopLadder

        # Post-stop health check and optional PostCooldown snapshot (gated on clean stop and watchdog budget).
        if ($ctx.stopState.exitProven -and -not $ctx.stopState.watchdogExpired -and
            -not $ctx.healthFailed -and $null -eq $ctx.unhandledError -and $null -eq $ctx.abortReason) {
            $postNow = & $readClock 'PostStop:Health'
            if ($postNow -lt $budget.watchdogMs) {
                $hPost = & $checkHealth $postNow
                $postNow = & $readClock 'PostStop:AfterHealth'
                if (-not $hPost.rebooted -and -not $hPost.crashed -and $postNow -lt $budget.watchdogMs) {
                    $rawPost = & $Adapters.CaptureSnapshot 'PostCooldown' $postNow $null
                    $null = & $readClock 'PostStop:AfterPostCooldown'
                    $postPair = Resolve-CtsG1bSnapshotPair -RawCapture $rawPost -PointName 'PostCooldown'
                    if ($null -ne $postPair) {
                        $ctx.postCooldownPair = $postPair
                        $null = & $validatePairAnchors $postPair 'PostCooldown'
                    }
                }
            }
        }
    } catch {
        $ctx.unhandledError = $_.Exception.Message
        $ctx.errors.Add("Unhandled adapter exception: $($ctx.unhandledError)")
        if ($null -eq $ctx.abortReason) { $ctx.abortReason = 'AdapterException' }
        try { $null = & $stopActiveClient 'AdapterException' } catch { $ctx.errors.Add("Cleanup StopClient failed: $($_.Exception.Message)") }
        if ($ctx.serverStartAttempted -and $ctx.stopState.phase -ceq 'AwaitingStart') {
            try {
                $errNow = try { & $readClock 'Catch:StartUnknown' } catch { if ($null -ne $ctx.lastElapsedMs) { $ctx.lastElapsedMs } else { 0L } }
                $null = & $sendStopEvent 'StartUnknown' $errNow @{}
            } catch {
                $ctx.errors.Add("Cleanup StartUnknown transition failed: $($_.Exception.Message)")
            }
        }
        try { & $runServerStopLadder } catch { $ctx.errors.Add("Cleanup stop ladder failed: $($_.Exception.Message)") }
    } finally {
        try {
            # Leak characterization (always characterizationOnly = $true, acceptanceEligible = $false).
            $noiseValidFlag = if ($null -ne $ctx.noiseResult) { [bool]$ctx.noiseResult.fixedIntervalValid } else { $false }
            if ($ctx.sServer.Count -ge 3) {
                try {
                    $serverLeakAnalysis = Get-CtsG1bLeakSeriesAnalysis -Snapshots @($ctx.sServer.ToArray()) `
                        -NoiseSnapshots @($ctx.noiseServer.ToArray()) -NoiseScheduleValid $noiseValidFlag -Thresholds $null `
                        -TreatAbsentTagInCompleteSnapshotAsZero:$TreatAbsentTagInCompleteSnapshotAsZero
                } catch {
                    $ctx.errors.Add("Server leak characterization failed: $($_.Exception.Message)")
                }
            }
            if ($ctx.sClient.Count -ge 3) {
                try {
                    $clientLeakAnalysis = Get-CtsG1bLeakSeriesAnalysis -Snapshots @($ctx.sClient.ToArray()) `
                        -NoiseSnapshots @($ctx.noiseClient.ToArray()) -NoiseScheduleValid $noiseValidFlag `
                        -IterationSummaries @($ctx.measuredIterations.ToArray()) -Thresholds $null `
                        -TreatAbsentTagInCompleteSnapshotAsZero:$TreatAbsentTagInCompleteSnapshotAsZero
                } catch {
                    $ctx.errors.Add("Client leak characterization failed: $($_.Exception.Message)")
                }
            }

            # Compute overall seriesOutcome, offlineContractChecksPassed, and calibrationDisqualifiers.
            # Offline runs over injected adapters are ALWAYS validForCalibration = $false.
            $st = $ctx.stopState
            $hasAbnormalRunOutcome = ($null -ne $st.runOutcome -and $st.runOutcome -cne 'NormalStop')
            $seriesOutcome = if (-not $ctx.serverStartAttempted -and $ctx.abortReason -cin @('WatchdogExpired', 'BudgetExhausted')) {
                $ctx.abortReason
            } elseif ($st.phase -ceq 'StartUnknown' -or $st.runOutcome -ceq 'StartUnknown') {
                'StartUnknown'
            } elseif ($st.watchdogExpired -or $ctx.abortReason -ceq 'WatchdogExpired') {
                'WatchdogExpired'
            } elseif ($st.stopOutcome -ceq 'StopUnknown') {
                'StopUnknown'
            } elseif ($ctx.abortReason -ceq 'BudgetExhausted' -or $st.runOutcome -ceq 'BudgetExhausted') {
                'BudgetExhausted'
            } elseif ($null -ne $ctx.unhandledError -or $ctx.healthFailed -or $ctx.serverRestarted -or
                $null -ne $ctx.abortReason -or $hasAbnormalRunOutcome) {
                'Failed'
            } elseif ($ctx.allSixSlotsDone -and $ctx.sServer.Count -eq 6 -and $ctx.sClient.Count -eq 6 -and $st.exitProven) {
                'CompletedCharacterization'
            } else {
                'Failed'
            }

            $allNoiseComplete = ($null -ne $ctx.noiseResult) -and $ctx.noiseResult.complete -and
                $ctx.noiseResult.fixedIntervalValid -and
                $ctx.noiseServer.Count -eq 3 -and $ctx.noiseClient.Count -eq 3 -and
                (@($ctx.noiseServer | Where-Object { (Get-CtsPropValue $_ 'status') -cne 'Complete' }).Count -eq 0) -and
                (@($ctx.noiseClient | Where-Object { (Get-CtsPropValue $_ 'status') -cne 'Complete' }).Count -eq 0)
            $allSCompleteQuiescent = ($ctx.sServer.Count -eq 6) -and ($ctx.sClient.Count -eq 6) -and
                (@($ctx.sServer | Where-Object { -not ((Get-CtsPropValue $_ 'status') -ceq 'Complete' -and (Get-CtsPropValue $_ 'quiescent') -eq $true) }).Count -eq 0) -and
                (@($ctx.sClient | Where-Object { -not ((Get-CtsPropValue $_ 'status') -ceq 'Complete' -and (Get-CtsPropValue $_ 'quiescent') -eq $true) }).Count -eq 0)
            $allSixSlotsClean = ($ctx.slotRecords.Count -eq 6) -and
                (@($ctx.slotRecords | Where-Object {
                    -not $_.clientExitConfirmed -or $_.clientExitCode -isnot [int] -or $_.clientExitCode -ne 0 -or $_.aborted
                }).Count -eq 0)
            $allMeasuredOk = ($ctx.measuredIterations.Count -eq 5) -and
                (@($ctx.measuredIterations | Where-Object {
                    -not $_.clientExitConfirmed -or $_.clientExitCode -isnot [int] -or $_.clientExitCode -ne 0 -or
                    $_.summaryStatus -cne 'Present' -or -not $_.samplingComplete -or $_.missingSampleCount -gt 0 -or $_.aborted
                }).Count -eq 0)
            $bootsAnchored = ($null -ne $ctx.bootAnchors.server) -and ($null -ne $ctx.bootAnchors.client) -and
                ($null -ne $ctx.serverPidAnchor)
            $serverExitClean = ($st.stopOutcome -ceq 'StoppedClean') -and ($st.exitCode -is [int]) -and
                ($st.exitCode -ge 0) -and ($st.exitCode -le $MaxExpectedTimeLimitServerResets)

            $serverExtraReasons = @(if ($null -ne $serverLeakAnalysis) {
                $serverLeakAnalysis.inconclusiveReasons | Where-Object { $_ -cne 'UnapprovedThresholds' }
            } else { 'MissingServerLeakAnalysis' })
            $clientExtraReasons = @(if ($null -ne $clientLeakAnalysis) {
                $clientLeakAnalysis.inconclusiveReasons | Where-Object { $_ -cne 'UnapprovedThresholds' }
            } else { 'MissingClientLeakAnalysis' })
            $serverLeakStructuralOk = ($null -ne $serverLeakAnalysis) -and ($serverExtraReasons.Count -eq 0)
            $clientLeakStructuralOk = ($null -ne $clientLeakAnalysis) -and ($clientExtraReasons.Count -eq 0)

            $disqList = [System.Collections.Generic.List[string]]::new()
            $disqList.Add('InjectedOfflineAdapters')
            if ($seriesOutcome -cne 'CompletedCharacterization') { $disqList.Add("SeriesOutcome:$seriesOutcome") }
            if (-not $serverExitClean) {
                if ($MaxExpectedTimeLimitServerResets -eq 0) {
                    $disqList.Add("ServerStopNotCleanZero:$($st.stopOutcome):$($st.exitCode)")
                } else {
                    $disqList.Add("ServerStopOutOfBounds:$($st.stopOutcome):$($st.exitCode):max=$MaxExpectedTimeLimitServerResets")
                }
            }
            if (-not $allNoiseComplete) { $disqList.Add('IncompleteNoiseSchedule') }
            if (-not $allSCompleteQuiescent) { $disqList.Add('IncompleteOrNonQuiescentSeriesSnapshots') }
            if (-not $allSixSlotsClean) { $disqList.Add('IncompleteOrFailedClientSlots') }
            if (-not $allMeasuredOk) { $disqList.Add('IncompleteMeasuredIterations') }
            if (-not $bootsAnchored) { $disqList.Add('MissingIdentityAnchors') }
            if ($ctx.healthFailed) { $disqList.Add('HealthFailure') }
            if ($ctx.serverRestarted) { $disqList.Add('ServerRestarted') }
            if ($ctx.errors.Count -gt 0) { $disqList.Add('SeriesErrorsRecorded') }
            foreach ($r in $serverExtraReasons) { $disqList.Add("ServerLeak:$r") }
            foreach ($r in $clientExtraReasons) { $disqList.Add("ClientLeak:$r") }

            $offlineContractChecksPassed = ($seriesOutcome -ceq 'CompletedCharacterization') -and
                $serverExitClean -and
                $allNoiseComplete -and $allSCompleteQuiescent -and $allSixSlotsClean -and $allMeasuredOk -and
                $bootsAnchored -and (-not $ctx.healthFailed) -and (-not $ctx.serverRestarted) -and
                ($ctx.errors.Count -eq 0) -and $serverLeakStructuralOk -and $clientLeakStructuralOk
            $validForCalibration = $false
            $calibrationDisqualifiers = @($disqList.ToArray())

            if ($null -ne $runPin) {
                foreach ($b in @($ctx.noiseServer.ToArray()) + @($ctx.noiseClient.ToArray()) +
                    @($ctx.sServer.ToArray()) + @($ctx.sClient.ToArray())) {
                    $pt = Get-CtsPropValue $b 'capturePoint'
                    $rl = Get-CtsPropValue $b 'role'
                    $writtenArtifacts.Add((Write-CtsG1bArtifactFile -RunPin $runPin `
                        -RelativePath "snapshots\$pt-$rl.json" -Content (ConvertTo-Json -InputObject $b -Depth 20)))
                }
                if ($null -ne $ctx.postCooldownPair) {
                    foreach ($rl in 'server', 'client') {
                        $b = $ctx.postCooldownPair[$rl]
                        $writtenArtifacts.Add((Write-CtsG1bArtifactFile -RunPin $runPin `
                            -RelativePath "snapshots\PostCooldown-$rl.json" -Content (ConvertTo-Json -InputObject $b -Depth 20)))
                    }
                }
                $writtenArtifacts.Add((Write-CtsG1bArtifactFile -RunPin $runPin `
                    -RelativePath 'iteration-samples.json' -Content (ConvertTo-Json -InputObject @($ctx.slotRecords.ToArray()) -Depth 20)))
                $writtenArtifacts.Add((Write-CtsG1bArtifactFile -RunPin $runPin `
                    -RelativePath 'leak-analysis.json' -Content (ConvertTo-Json -InputObject ([pscustomobject][ordered]@{
                        server = $serverLeakAnalysis
                        client = $clientLeakAnalysis
                    }) -Depth 20)))

                $reportLines = @(
                    "# G1B Offline Baseline Series Report ($RunId)"
                    ''
                    "- **RunId:** $RunId"
                    "- **AttemptId:** $AttemptId"
                    "- **EndpointId:** $EndpointId"
                    "- **EvidenceProvenance:** InjectedOfflineAdapters"
                    "- **OfflineSimulationOnly:** True"
                    "- **SeriesOutcome:** $seriesOutcome"
                    "- **ValidForCalibration:** $validForCalibration"
                    "- **OfflineContractChecksPassed:** $offlineContractChecksPassed"
                    "- **CalibrationDisqualifiers:** $($calibrationDisqualifiers -join ', ')"
                    "- **StopOutcome:** $($st.stopOutcome)"
                    "- **RunOutcome:** $($st.runOutcome)"
                    "- **NoiseSnapshots:** $($ctx.noiseServer.Count) server / $($ctx.noiseClient.Count) client"
                    "- **SeriesSnapshots:** $($ctx.sServer.Count) server / $($ctx.sClient.Count) client"
                    "- **Errors:** $($ctx.errors.Count)"
                )
                $writtenArtifacts.Add((Write-CtsG1bArtifactFile -RunPin $runPin `
                    -RelativePath 'report.md' -Content (($reportLines -join "`n") + "`n")))

                $closeoutDoc = [pscustomobject][ordered]@{
                    manifestSelfExcluded        = $true
                    runId                       = $RunId
                    attemptId                   = $AttemptId
                    endpointId                  = $EndpointId
                    scenarioId                  = 'G1B-CLEAN-BASELINE'
                    scenarioVersion             = $contract.Version
                    evidenceProvenance          = 'InjectedOfflineAdapters'
                    offlineSimulationOnly       = $true
                    partial                     = ($seriesOutcome -cne 'CompletedCharacterization')
                    error                       = $ctx.unhandledError
                    seriesOutcome               = $seriesOutcome
                    validForCalibration         = $validForCalibration
                    offlineContractChecksPassed = $offlineContractChecksPassed
                    calibrationDisqualifiers    = $calibrationDisqualifiers
                    abortReason                 = $ctx.abortReason
                    refusedPhase                = $ctx.refusedPhase
                    bootAnchors                 = [pscustomobject]$ctx.bootAnchors
                    serverPidAnchor             = $ctx.serverPidAnchor
                    stopState                   = $st
                    noiseOutcome                = if ($null -ne $ctx.noiseResult) { $ctx.noiseResult.outcome } else { $null }
                    noiseScheduleValid          = $noiseValidFlag
                    slotsCompleted              = $ctx.slotRecords.Count
                    errors                      = @($ctx.errors.ToArray())
                    artifacts                   = @($writtenArtifacts.ToArray())
                }
                $closeoutMeta = Write-CtsG1bArtifactFile -RunPin $runPin `
                    -RelativePath 'closeout.json' -Content (ConvertTo-Json -InputObject $closeoutDoc -Depth 20)
                $closeoutPath = [IO.Path]::Combine($runDir, 'closeout.json')
                $closeoutSha256 = $closeoutMeta.sha256
            }
        } finally {
            if ($null -ne $runPin) {
                $runPin.Dispose()
            }
        }
    }

    return [pscustomobject][ordered]@{
        mode                        = 'Apply'
        executed                    = $true
        runId                       = $RunId
        attemptId                   = $AttemptId
        endpointId                  = $EndpointId
        scenarioId                  = 'G1B-CLEAN-BASELINE'
        scenarioVersion             = $contract.Version
        evidenceProvenance          = 'InjectedOfflineAdapters'
        offlineSimulationOnly       = $true
        seriesOutcome               = $seriesOutcome
        validForCalibration         = $validForCalibration
        offlineContractChecksPassed = $offlineContractChecksPassed
        calibrationDisqualifiers    = $calibrationDisqualifiers
        partial                     = ($seriesOutcome -cne 'CompletedCharacterization')
        error                       = $ctx.unhandledError
        abortReason                 = $ctx.abortReason
        refusedPhase                = $ctx.refusedPhase
        stopState                   = $ctx.stopState
        bootAnchors                 = [pscustomobject]$ctx.bootAnchors
        serverPidAnchor             = $ctx.serverPidAnchor
        noiseResult                 = $ctx.noiseResult
        snapshots                   = [pscustomobject][ordered]@{
            noise        = [pscustomobject][ordered]@{ server = @($ctx.noiseServer.ToArray()); client = @($ctx.noiseClient.ToArray()) }
            series       = [pscustomobject][ordered]@{ server = @($ctx.sServer.ToArray()); client = @($ctx.sClient.ToArray()) }
            postCooldown = if ($null -ne $ctx.postCooldownPair) { [pscustomobject]$ctx.postCooldownPair } else { $null }
        }
        slots                       = @($ctx.slotRecords.ToArray())
        leakAnalysis                = [pscustomobject][ordered]@{
            server = $serverLeakAnalysis
            client = $clientLeakAnalysis
        }
        errors                      = @($ctx.errors.ToArray())
        runDirectory                = $runDir
        artifacts                   = @($writtenArtifacts.ToArray())
        closeoutPath                = $closeoutPath
        closeoutSha256              = $closeoutSha256
    }
}
