#Requires -Version 5.1
<#
Purpose:
    Dot-sourced internal Windows file-custody helpers. Provides protected directory
    pinning, identity-only mutable state custody, atomic protected mutable creation,
    and original-receipt executable custody. Defines functions only on import.
Preconditions:
    Windows PowerShell 5.1 / .NET Framework 4.8 or PowerShell 7+ on Windows, with
    Add-Type available. Initialization compiles C# lazily. No elevation is required
    for current-user protected roots; administrator-only policy needs suitable
    preprovisioned authority. Paths must be direct fixed-drive DOS paths. The caller
    independently retains enrollment receipts and trusts ancestors above TrustedRoot
    unless StrictVolumeRootAcl is selected. No provider, VM, network or service is used.
Post-conditions:
    Open returns one disposable owner of retained no-delete ancestor/file handles
    or throws; partial acquisitions close in reverse order. New creates only an
    absent file with its protected descriptor atomically; failures never delete a
    partially created file. No other ACLs or existing bytes are changed. Dispose is
    idempotent. BorrowStream is synchronous, owned by custody, and must not be
    disposed by the borrower or used concurrently with verification/disposal.
    Local protected DACLs and trusted writers are prerequisites, not a race proof.
    Executable recheck is not process-creation authority: Step 3 must create
    suspended, validate the actual image section, and refuse resume on uncertainty.
    Same-SID/privileged actors, preexisting writable mappings and kernel compromise
    are outside this user-mode protection boundary. No process is created here.
#>

function Initialize-CtsPilotCustodyNative {
    [CmdletBinding()]
    param()

    $family = @('CustodyError', 'CustodyException', 'FileIdentityReceipt',
        'ProvisionReceipt', 'NativeCustody', 'DirectoryCustody', 'FileCustody')
    $loaded = @($family | Where-Object { ("CtsReliability.PilotCustody.$_" -as [type]) })
    if ($loaded.Count -eq $family.Count) { return }
    if ($loaded.Count -ne 0 -or $PSVersionTable.PSVersion -lt [version]'5.1' -or
        [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        $record = New-Object System.Management.Automation.ErrorRecord(
            (New-Object System.InvalidOperationException('Unsupported host or incomplete custody type family.')),
            'PilotCustody.InteropUnavailable', [System.Management.Automation.ErrorCategory]::NotImplemented, $null)
        $PSCmdlet.ThrowTerminatingError($record)
    }

    $source = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability.PilotCustody
{
    public enum CustodyError
    {
        InvalidArgument, InvalidPath, InvalidReceipt, UnsupportedVolume,
        UnsafeObject, UnsafeAcl, ReceiptMismatch, IdentityChanged, PathChanged,
        AclChanged, ContentChanged, SharingViolation, NativeFailure,
        InteropUnavailable, CustodyFaulted, Disposed
    }

    public sealed class CustodyException : IOException
    {
        public CustodyError Code { get; private set; }
        public int NativeErrorCode { get; private set; }
        public CustodyException(CustodyError code, string message) : this(code, message, 0) { }
        internal CustodyException(CustodyError code, string message, int native)
            : base(message) { Code = code; NativeErrorCode = native; }
    }

    public sealed class FileIdentityReceipt
    {
        public string VolumeGuid { get; private set; }
        public string DirectoryFileId { get; private set; }
        public string FileId { get; private set; }
        public FileIdentityReceipt(string volumeGuid, string directoryFileId, string fileId)
        {
            Native.ValidateIdentity(volumeGuid, directoryFileId, fileId);
            VolumeGuid = volumeGuid; DirectoryFileId = directoryFileId; FileId = fileId;
        }
    }

    public sealed class ProvisionReceipt
    {
        public string VolumeGuid { get; private set; }
        public string DirectoryFileId { get; private set; }
        public string FileId { get; private set; }
        public long ByteLength { get; private set; }
        public string Sha256 { get; private set; }
        public ProvisionReceipt(string volumeGuid, string directoryFileId,
            string fileId, long byteLength, string sha256)
        {
            Native.ValidateIdentity(volumeGuid, directoryFileId, fileId);
            if (byteLength < 0 || sha256 == null ||
                !Regex.IsMatch(sha256, @"\A[0-9A-F]{64}\z"))
                throw Native.Fail(CustodyError.InvalidReceipt, "Invalid content receipt.");
            VolumeGuid = volumeGuid; DirectoryFileId = directoryFileId;
            FileId = fileId; ByteLength = byteLength; Sha256 = sha256;
        }
    }

    internal sealed class Node : IDisposable
    {
        internal SafeFileHandle Handle;
        internal string Path, Id, Serial, Acl;
        internal bool Directory, CheckAcl;
        public void Dispose() { if (Handle != null) Handle.Dispose(); }
    }

    internal static class Native
    {
        internal const uint Read = 0x80000000, Write = 0x40000000, ReadControl = 0x20000;
        internal const uint Attributes = 0x80, ListDirectory = 1;
        internal const uint Reparse = 0x00200000, Backup = 0x02000000, WriteThrough = 0x80000000;
        internal const string SystemSid = "S-1-5-18", AdminSid = "S-1-5-32-544";
        internal const string InstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        [StructLayout(LayoutKind.Sequential)]
        internal struct FileInfo
        {
            internal uint Attributes;
            internal System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
            internal uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        }
        [StructLayout(LayoutKind.Sequential)]
        internal struct SecurityAttributes
        {
            internal int Length;
            internal IntPtr Descriptor;
            internal int Inherit;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            ref SecurityAttributes security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfo info);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetFileInformationByHandleEx(SafeFileHandle handle,
            int kind, [Out] byte[] info, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint GetFileType(SafeFileHandle handle);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,
            StringBuilder buffer, uint size, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern uint QueryDosDeviceW(string name, [Out] char[] target, int size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        internal static extern uint GetDriveTypeW(string root);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern bool GetVolumeNameForVolumeMountPointW(string root,
            StringBuilder volume, uint size);
        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern uint GetSecurityInfo(SafeFileHandle handle, int type, uint flags,
            out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
        [DllImport("advapi32.dll")]
        internal static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();
        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);
        [DllImport("kernel32.dll")]
        internal static extern IntPtr LocalFree(IntPtr memory);

        internal static CustodyException Fail(CustodyError code, string message)
        { return new CustodyException(code, message); }
        internal static CustodyException Win32(string operation)
        {
            int error = Marshal.GetLastWin32Error();
            return new CustodyException(error == 32 || error == 33 ?
                CustodyError.SharingViolation : CustodyError.NativeFailure,
                operation + ": " + new Win32Exception(error).Message, error);
        }
        internal static void ValidateIdentity(string volume, string directory, string file)
        {
            Guid guid;
            if (volume == null || !Regex.IsMatch(volume,
                @"\A\\\\\?\\Volume\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}\\\z") ||
                !Guid.TryParse(volume.Substring(11, 36), out guid) || guid == Guid.Empty ||
                !ValidId(directory) || !ValidId(file))
                throw Fail(CustodyError.InvalidReceipt, "Invalid identity receipt.");
        }
        private static bool ValidId(string id)
        { return id != null && Regex.IsMatch(id, @"\A[0-9A-F]{32}\z") && id != new string('0', 32); }
        internal static string ValidatePath(string path)
        {
            if (path == null || path.Length < 3 || path.Length > 240 ||
                !Regex.IsMatch(path, @"\A[A-Za-z]:\\"))
                throw Fail(CustodyError.InvalidPath, "An absolute direct-drive DOS path is required.");
            if (path.Length == 3) return path;
            string[] parts = path.Substring(3).Split('\\');
            foreach (string part in parts)
            {
                if (!Regex.IsMatch(part, @"\A[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\z") ||
                    part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal) ||
                    Regex.IsMatch(part, @"\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|\z)",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                    throw Fail(CustodyError.InvalidPath, "Unsafe path component.");
            }
            return path;
        }
        internal static void Contained(string root, string path, bool allowEqual)
        {
            ValidatePath(root); ValidatePath(path);
            if (String.Equals(root, path, StringComparison.Ordinal))
            {
                if (allowEqual) return;
                throw Fail(CustodyError.InvalidPath, "A file must be a strict descendant of the trusted root.");
            }
            string prefix = root.EndsWith("\\", StringComparison.Ordinal) ? root : root + "\\";
            if (!path.StartsWith(prefix, StringComparison.Ordinal))
                throw Fail(CustodyError.InvalidPath, "Path is outside the exact trusted-root spelling.");
        }
        internal static string Volume(string drive, out string device)
        {
            char[] targets = new char[32768];
            uint length = QueryDosDeviceW(drive.Substring(0, 2), targets, targets.Length);
            if (length == 0) throw Win32("QueryDosDevice");
            device = new string(targets, 0, Array.IndexOf(targets, '\0'));
            if (!Regex.IsMatch(device, @"\A\\Device\\HarddiskVolume[0-9]+\z") || GetDriveTypeW(drive) != 3)
                throw Fail(CustodyError.UnsupportedVolume, "Only direct local fixed volumes are supported.");
            StringBuilder result = new StringBuilder(128);
            if (!GetVolumeNameForVolumeMountPointW(drive, result, (uint)result.Capacity))
                throw Win32("GetVolumeNameForVolumeMountPoint");
            return CanonicalVolume(result.ToString());
        }
        private static string CanonicalVolume(string path)
        {
            if (path.Length < 49 || !path.StartsWith(@"\\?\Volume{", StringComparison.Ordinal) ||
                path[47] != '}' || path[48] != '\\')
                throw Fail(CustodyError.UnsupportedVolume, "A volume-GUID path is required.");
            Guid id;
            if (!Guid.TryParse(path.Substring(11, 36), out id) || id == Guid.Empty)
                throw Fail(CustodyError.UnsupportedVolume, "Invalid volume identity.");
            return @"\\?\Volume{" + id.ToString("D") + "}" + path.Substring(48);
        }
        internal static string FinalPath(SafeFileHandle handle)
        {
            StringBuilder buffer = new StringBuilder(32768);
            uint count = GetFinalPathNameByHandleW(handle, buffer, (uint)buffer.Capacity, 1);
            if (count == 0) throw Win32("GetFinalPathNameByHandle");
            if (count >= buffer.Capacity) throw Fail(CustodyError.PathChanged, "Final path is too long.");
            return CanonicalVolume(buffer.ToString());
        }
        internal static string CurrentUser()
        {
            SafeFileHandle token;
            if (!OpenProcessToken(GetCurrentProcess(), 8, out token))
            {
                CustodyException error = Win32("OpenProcessToken");
                if (token != null) token.Dispose();
                throw error;
            }
            using (token)
            {
                // Use the process token, never a caller-selected impersonation SID.
                using (WindowsIdentity identity = new WindowsIdentity(token.DangerousGetHandle()))
                {
                    if (identity.User == null) throw Fail(CustodyError.UnsafeAcl, "Process user SID is unavailable.");
                    return identity.User.Value;
                }
            }
        }
        private static bool Trusted(string sid, bool admin, string user)
        { return sid == SystemSid || sid == AdminSid || sid == InstallerSid || (!admin && sid == user); }
        internal static string ReadAcl(SafeFileHandle handle, bool directory, bool admin, string user)
        {
            IntPtr owner, group, dacl, sacl, descriptor;
            uint error = GetSecurityInfo(handle, 1, 5, out owner, out group, out dacl, out sacl, out descriptor);
            if (error != 0)
                throw new CustodyException(CustodyError.NativeFailure, "GetSecurityInfo failed.", (int)error);
            try
            {
                uint length = GetSecurityDescriptorLength(descriptor);
                if (length == 0 || length > 1048576)
                    throw Fail(CustodyError.UnsafeAcl, "Invalid descriptor length.");
                byte[] bytes = new byte[(int)length]; Marshal.Copy(descriptor, bytes, 0, bytes.Length);
                RawSecurityDescriptor security;
                try { security = new RawSecurityDescriptor(bytes, 0); }
                catch (ArgumentException) { throw Fail(CustodyError.UnsafeAcl, "Malformed security descriptor."); }
                if (security.Owner == null || !Trusted(security.Owner.Value, admin, user) ||
                    (security.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
                    (security.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 ||
                    security.DiscretionaryAcl == null || security.DiscretionaryAcl.Count == 0)
                    throw Fail(CustodyError.UnsafeAcl, "A trusted owner and protected nonempty DACL are required.");
                foreach (GenericAce entry in security.DiscretionaryAcl)
                {
                    CommonAce ace = entry as CommonAce;
                    if (ace == null || ace.IsCallback || ace.AceType != AceType.AccessAllowed ||
                        ace.AceQualifier != AceQualifier.AccessAllowed)
                        throw Fail(CustodyError.UnsafeAcl, "Only ordinary allow ACEs are supported.");
                    string sid = ace.SecurityIdentifier.Value;
                    bool creatorTemplate = sid == "S-1-3-0" && directory &&
                        (ace.AceFlags & AceFlags.InheritOnly) != 0 &&
                        (ace.AceFlags & (AceFlags.ObjectInherit | AceFlags.ContainerInherit)) != 0;
                    if (!creatorTemplate && !Trusted(sid, admin, user))
                        throw Fail(CustodyError.UnsafeAcl, "Untrusted DACL trustee.");
                }
                return security.GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
            }
            finally { if (descriptor != IntPtr.Zero) LocalFree(descriptor); }
        }
        internal static void Inspect(Node node, bool admin, string user, bool recheck)
        {
            if (GetFileType(node.Handle) != 1) throw Fail(CustodyError.UnsafeObject, "Not a disk object.");
            FileInfo info;
            if (!GetFileInformationByHandle(node.Handle, out info)) throw Win32("GetFileInformationByHandle");
            if ((info.Attributes & (0x400U | 0x40U)) != 0 ||
                ((info.Attributes & 0x10U) != 0) != node.Directory || (!node.Directory && info.Links != 1))
                throw Fail(CustodyError.UnsafeObject, "Wrong type, reparse/device object, or nonunique file.");
            byte[] identity = new byte[24];
            if (!GetFileInformationByHandleEx(node.Handle, 18, identity, 24))
                throw Win32("GetFileInformationByHandleEx(FileIdInfo)");
            string serial = BitConverter.ToString(identity, 0, 8).Replace("-", "");
            string id = BitConverter.ToString(identity, 8, 16).Replace("-", "");
            if (!ValidId(id)) throw Fail(CustodyError.UnsafeObject, "Unavailable file identity.");
            if (recheck && (node.Id != id || node.Serial != serial))
                throw Fail(CustodyError.IdentityChanged, "Pinned identity changed.");
            if (!String.Equals(FinalPath(node.Handle), node.Path, StringComparison.Ordinal))
                throw Fail(recheck ? CustodyError.PathChanged : CustodyError.InvalidPath, "Final path spelling differs.");
            if (node.CheckAcl)
            {
                string acl;
                try { acl = ReadAcl(node.Handle, node.Directory, admin, user); }
                catch (CustodyException e)
                {
                    if (recheck && e.Code == CustodyError.UnsafeAcl)
                        throw Fail(CustodyError.AclChanged, "Pinned ACL is no longer safe.");
                    throw;
                }
                if (recheck && node.Acl != acl) throw Fail(CustodyError.AclChanged, "Pinned owner/DACL changed.");
                node.Acl = acl;
            }
            node.Id = id; node.Serial = serial;
        }
        internal static SafeFileHandle Checked(SafeFileHandle handle)
        {
            if (!handle.IsInvalid) return handle;
            CustodyException error = Win32("CreateFile"); handle.Dispose(); throw error;
        }
        internal static SafeFileHandle CreateProtected(string path, bool admin, string user)
        {
            string sddl = "O:" + (admin ? AdminSid : user) + "G:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)" +
                (admin ? "" : "(A;;FA;;;" + user + ")");
            RawSecurityDescriptor descriptor = new RawSecurityDescriptor(sddl);
            byte[] bytes = new byte[descriptor.BinaryLength]; descriptor.GetBinaryForm(bytes, 0);
            GCHandle pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            try
            {
                SecurityAttributes security = new SecurityAttributes();
                security.Length = Marshal.SizeOf(typeof(SecurityAttributes)); security.Descriptor = pin.AddrOfPinnedObject();
                return Checked(CreateFileW(path, Read | Write | ReadControl, 0, ref security,
                    1, Reparse | WriteThrough, IntPtr.Zero));
            }
            finally { pin.Free(); }
        }
    }

    public sealed class DirectoryCustody : IDisposable
    {
        private readonly List<Node> nodes = new List<Node>();
        private readonly bool admin;
        private readonly string user, drive, device;
        public string TrustedRoot { get; private set; }
        public string DirectoryPath { get; private set; }
        public string NativeDirectoryPath { get; private set; }
        public string VolumeGuid { get; private set; }
        public string DirectoryFileId { get; private set; }
        public bool IsDisposed { get; private set; }
        public bool IsFaulted { get; private set; }
        internal string Serial { get { return nodes[nodes.Count - 1].Serial; } }
        internal bool Admin { get { return admin; } }
        internal string User { get { return user; } }

        internal DirectoryCustody(string root, string path, bool requireAdmin, bool strict)
        {
            Native.Contained(root, path, true);
            TrustedRoot = root; DirectoryPath = path; admin = requireAdmin; user = Native.CurrentUser();
            drive = path.Substring(0, 3);
            string resolvedDevice; VolumeGuid = Native.Volume(drive, out resolvedDevice); device = resolvedDevice;
            try
            {
                List<string> paths = new List<string>(); paths.Add(drive);
                if (path.Length > 3)
                {
                    int offset = 3;
                    while (true)
                    {
                        int next = path.IndexOf('\\', offset);
                        if (next < 0) { paths.Add(path); break; }
                        paths.Add(path.Substring(0, next)); offset = next + 1;
                    }
                }
                foreach (string part in paths)
                {
                    Node node = new Node();
                    node.Path = VolumeGuid + part.Substring(3); node.Directory = true;
                    node.CheckAcl = strict || part.Length >= root.Length;
                    node.Handle = Native.Checked(Native.CreateFileW(node.Path,
                        Native.ListDirectory | Native.Attributes | Native.ReadControl, 3,
                        IntPtr.Zero, 3, Native.Reparse | Native.Backup, IntPtr.Zero));
                    nodes.Add(node);
                    Native.Inspect(node, admin, user, false);
                    if (node.Serial != nodes[0].Serial)
                        throw Native.Fail(CustodyError.UnsafeObject, "Cross-volume directory chain.");
                }
                Node leaf = nodes[nodes.Count - 1];
                NativeDirectoryPath = leaf.Path; DirectoryFileId = leaf.Id;
                VerifyStillPinned();
            }
            catch { Dispose(); throw; }
        }
        internal void Guard()
        {
            if (IsDisposed) throw Native.Fail(CustodyError.Disposed, "Custody is disposed.");
            if (IsFaulted) throw Native.Fail(CustodyError.CustodyFaulted, "Custody is faulted.");
        }
        public void VerifyStillPinned()
        {
            Guard();
            try
            {
                string currentDevice;
                string currentVolume;
                try { currentVolume = Native.Volume(drive, out currentDevice); }
                catch (CustodyException e)
                {
                    if (e.Code == CustodyError.UnsupportedVolume)
                        throw Native.Fail(CustodyError.PathChanged, "Drive mapping is no longer supported.");
                    throw;
                }
                if (currentVolume != VolumeGuid || currentDevice != device)
                    throw Native.Fail(CustodyError.PathChanged, "Drive mapping changed.");
                foreach (Node node in nodes) Native.Inspect(node, admin, user, true);
            }
            catch { IsFaulted = true; throw; }
        }
        public void Dispose()
        {
            if (IsDisposed) return;
            IsDisposed = true;
            for (int i = nodes.Count - 1; i >= 0; --i) nodes[i].Dispose();
        }
    }

    public sealed class FileCustody : IDisposable
    {
        private DirectoryCustody directory;
        private Node node;
        private FileStream stream;
        public string FilePath { get; private set; }
        public string NativeFilePath { get; private set; }
        public FileIdentityReceipt IdentityReceipt { get; private set; }
        public ProvisionReceipt ContentReceipt { get; private set; }
        public bool IsExecutable { get; private set; }
        public bool CanWrite { get; private set; }
        public bool IsDisposed { get; private set; }
        public bool IsFaulted { get; private set; }

        internal FileCustody(string root, string path, FileIdentityReceipt identity,
            ProvisionReceipt content, bool create, bool admin, bool strict)
        {
            Native.Contained(root, path, false);
            FilePath = path; IsExecutable = content != null; CanWrite = !IsExecutable;
            if (!create && identity == null) throw Native.Fail(CustodyError.InvalidReceipt, "Identity receipt is required.");
            if (IsExecutable && content.ByteLength == 0)
                throw Native.Fail(CustodyError.InvalidReceipt, "Executable receipt must describe nonempty bytes.");
            try
            {
                int separator = path.LastIndexOf('\\');
                string parent = separator == 2 ? path.Substring(0, 3) : path.Substring(0, separator);
                directory = new DirectoryCustody(root, parent, admin, strict);
                NativeFilePath = directory.VolumeGuid + path.Substring(3);
                node = new Node(); node.Path = NativeFilePath; node.CheckAcl = true;
                directory.VerifyStillPinned();
                node.Handle = create ? Native.CreateProtected(NativeFilePath, admin, directory.User) :
                    Native.Checked(Native.CreateFileW(NativeFilePath,
                        Native.Read | Native.ReadControl | (CanWrite ? Native.Write : 0U),
                        IsExecutable ? 1U : 0U, IntPtr.Zero, 3,
                        Native.Reparse | (CanWrite ? Native.WriteThrough : 0U), IntPtr.Zero));
                Native.Inspect(node, admin, directory.User, false);
                if (node.Serial != directory.Serial)
                    throw Native.Fail(CustodyError.UnsafeObject, "File is on a different volume.");
                FileIdentityReceipt observed = new FileIdentityReceipt(directory.VolumeGuid,
                    directory.DirectoryFileId, node.Id);
                if (!create && (identity.VolumeGuid != observed.VolumeGuid ||
                    identity.DirectoryFileId != observed.DirectoryFileId || identity.FileId != observed.FileId))
                    throw Native.Fail(CustodyError.ReceiptMismatch, "Original enrolled identity differs.");
                IdentityReceipt = observed; ContentReceipt = content;
                stream = new FileStream(node.Handle, CanWrite ? FileAccess.ReadWrite : FileAccess.Read, 1, false);
                if (IsExecutable) CheckContent(CustodyError.ReceiptMismatch);
                VerifyStillPinned(); stream.Position = 0;
            }
            catch { Dispose(); throw; }
        }
        private void Guard()
        {
            if (IsDisposed) throw Native.Fail(CustodyError.Disposed, "Custody is disposed.");
            if (IsFaulted) throw Native.Fail(CustodyError.CustodyFaulted, "Custody is faulted.");
        }
        public FileStream BorrowStream() { Guard(); return stream; }
        public void VerifyStillPinned()
        {
            Guard();
            try
            {
                directory.VerifyStillPinned();
                Native.Inspect(node, directory.Admin, directory.User, true);
            }
            catch { IsFaulted = true; throw; }
        }
        private void CheckContent(CustodyError mismatch)
        {
            long position = stream.Position;
            try
            {
                if (stream.Length != ContentReceipt.ByteLength)
                    throw Native.Fail(mismatch, "Original byte length differs.");
                stream.Position = 0;
                using (SHA256 hash = SHA256.Create())
                {
                    byte[] buffer = new byte[65536]; long remaining = ContentReceipt.ByteLength;
                    while (remaining > 0)
                    {
                        int count = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, remaining));
                        if (count == 0) throw Native.Fail(mismatch, "Unexpected end of original bytes.");
                        hash.TransformBlock(buffer, 0, count, buffer, 0); remaining -= count;
                    }
                    hash.TransformFinalBlock(new byte[0], 0, 0);
                    if (stream.ReadByte() != -1 || stream.Length != ContentReceipt.ByteLength ||
                        BitConverter.ToString(hash.Hash).Replace("-", "") != ContentReceipt.Sha256)
                        throw Native.Fail(mismatch, "Original content digest differs.");
                }
            }
            finally { stream.Position = position; }
        }
        public void RecheckBeforeNativeCreate()
        {
            Guard();
            if (!IsExecutable) throw Native.Fail(CustodyError.InvalidArgument, "Executable custody is required.");
            try
            {
                VerifyStillPinned(); CheckContent(CustodyError.ContentChanged); VerifyStillPinned();
            }
            catch { IsFaulted = true; throw; }
        }
        public void Dispose()
        {
            if (IsDisposed) return;
            IsDisposed = true;
            try { if (stream != null) stream.Dispose(); }
            finally
            {
                try { if (node != null) node.Dispose(); }
                finally { if (directory != null) directory.Dispose(); }
            }
        }
    }

    public static class NativeCustody
    {
        public static DirectoryCustody OpenDirectory(string trustedRoot, string directoryPath,
            bool requireAdminOwner, bool strictVolumeRootAcl)
        { return new DirectoryCustody(trustedRoot, directoryPath, requireAdminOwner, strictVolumeRootAcl); }
        public static FileCustody OpenMutableFile(string trustedRoot, string filePath,
            FileIdentityReceipt receipt, bool requireAdminOwner, bool strictVolumeRootAcl)
        { return new FileCustody(trustedRoot, filePath, receipt, null, false, requireAdminOwner, strictVolumeRootAcl); }
        public static FileCustody CreateMutableFile(string trustedRoot, string filePath,
            bool requireAdminOwner, bool strictVolumeRootAcl)
        { return new FileCustody(trustedRoot, filePath, null, null, true, requireAdminOwner, strictVolumeRootAcl); }
        public static FileCustody OpenExecutable(string trustedRoot, string filePath,
            ProvisionReceipt receipt, bool requireAdminOwner, bool strictVolumeRootAcl)
        {
            if (receipt == null) throw Native.Fail(CustodyError.InvalidReceipt, "Content receipt is required.");
            FileIdentityReceipt identity = new FileIdentityReceipt(receipt.VolumeGuid, receipt.DirectoryFileId, receipt.FileId);
            return new FileCustody(trustedRoot, filePath, identity, receipt, false, requireAdminOwner, strictVolumeRootAcl);
        }
    }
}
'@
    try { Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop }
    catch {
        $record = New-Object System.Management.Automation.ErrorRecord(
            $_.Exception, 'PilotCustody.InteropUnavailable',
            [System.Management.Automation.ErrorCategory]::NotImplemented, $null)
        $PSCmdlet.ThrowTerminatingError($record)
    }
}

function ConvertTo-CtsPilotCustodyReceipt {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Value,
        [switch]$Content
    )
    $typeName = 'CtsReliability.PilotCustody.FileIdentityReceipt'
    $names = @('VolumeGuid', 'DirectoryFileId', 'FileId')
    if ($Content) {
        $typeName = 'CtsReliability.PilotCustody.ProvisionReceipt'
        $names += @('ByteLength', 'Sha256')
    }
    $type = $typeName -as [type]
    if ($Value -is $type) { return $Value }
    $actualType = [object].GetMethod('GetType').Invoke($Value, $null)
    $values = @{}
    $valid = $true
    if ($Value -is [System.Collections.IDictionary]) {
        # Restrict to concrete inert maps: arbitrary IDictionary indexers are code.
        if ($actualType -ne [hashtable] -and
            $actualType -ne [System.Collections.Specialized.OrderedDictionary]) { $valid = $false }
        else {
            foreach ($key in $Value.Keys) {
                if ($key -isnot [string] -or $names -cnotcontains $key -or $values.ContainsKey($key)) {
                    $valid = $false; break
                }
                $values[$key] = $Value[$key]
            }
        }
    }
    elseif ($Value -is [pscustomobject]) {
        foreach ($property in $Value.PSObject.Properties) {
            if ($property.MemberType -ne [System.Management.Automation.PSMemberTypes]::NoteProperty -or
                $names -cnotcontains $property.Name -or $values.ContainsKey($property.Name)) {
                $valid = $false; break
            }
            $values[$property.Name] = $property.Value
        }
    }
    else { $valid = $false }
    if ($values.Count -ne $names.Count) { $valid = $false }
    foreach ($name in $names) {
        $expected = [string]
        if ($name -ceq 'ByteLength') { $expected = [long] }
        if ($null -eq $values[$name] -or $values[$name] -isnot $expected) { $valid = $false }
    }
    if (!$valid) {
        throw [CtsReliability.PilotCustody.CustodyException]::new(
            [CtsReliability.PilotCustody.CustodyError]::InvalidReceipt, 'Receipt fields must be exact inert CLR values.')
    }
    $arguments = @($values['VolumeGuid'], $values['DirectoryFileId'], $values['FileId'])
    if ($Content) { $arguments += @($values['ByteLength'], $values['Sha256']) }
    return [Activator]::CreateInstance($type, [object[]]$arguments)
}

function Open-CtsPilotProtectedDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrustedRoot,
        [Parameter(Mandatory)][string]$DirectoryPath,
        [switch]$RequireAdminOwner,
        [switch]$StrictVolumeRootAcl
    )
    Initialize-CtsPilotCustodyNative
    return [CtsReliability.PilotCustody.NativeCustody]::OpenDirectory(
        $TrustedRoot, $DirectoryPath, $RequireAdminOwner.IsPresent, $StrictVolumeRootAcl.IsPresent)
}

function New-CtsPilotProtectedMutableFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrustedRoot,
        [Parameter(Mandatory)][string]$FilePath,
        [switch]$RequireAdminOwner,
        [switch]$StrictVolumeRootAcl
    )
    Initialize-CtsPilotCustodyNative
    return [CtsReliability.PilotCustody.NativeCustody]::CreateMutableFile(
        $TrustedRoot, $FilePath, $RequireAdminOwner.IsPresent, $StrictVolumeRootAcl.IsPresent)
}

function Open-CtsPilotProtectedMutableFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrustedRoot,
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][object]$IdentityReceipt,
        [switch]$RequireAdminOwner,
        [switch]$StrictVolumeRootAcl
    )
    Initialize-CtsPilotCustodyNative
    $identity = ConvertTo-CtsPilotCustodyReceipt -Value $IdentityReceipt
    return [CtsReliability.PilotCustody.NativeCustody]::OpenMutableFile(
        $TrustedRoot, $FilePath, $identity, $RequireAdminOwner.IsPresent, $StrictVolumeRootAcl.IsPresent)
}

function Open-CtsPilotVerifiedExecutable {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TrustedRoot,
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][object]$Receipt,
        [switch]$RequireAdminOwner,
        [switch]$StrictVolumeRootAcl
    )
    Initialize-CtsPilotCustodyNative
    $content = ConvertTo-CtsPilotCustodyReceipt -Value $Receipt -Content
    return [CtsReliability.PilotCustody.NativeCustody]::OpenExecutable(
        $TrustedRoot, $FilePath, $content, $RequireAdminOwner.IsPresent, $StrictVolumeRootAcl.IsPresent)
}
