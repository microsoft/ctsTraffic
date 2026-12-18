using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability
{
    // Scratch observation only: no image mapping, revocation, or post-release custody.
    public static class PilotOfflineExecutableCustody
    {
        private const string Leaf = "workload.fixture";
        private const int MaxBytes = 65536;
        private const uint OpenExisting = 3, OpenReparsePoint = 0x00200000, BackupSemantics = 0x02000000;
        private const uint ReadShare = 1, WriteShare = 2, DeleteShare = 4;
        private const uint DirectoryRead = 0x81, GenericRead = 0x80000000;
        private const uint WriteData = 2, Delete = 0x00010000;
        private const int SharingViolation = 32;
        private static readonly byte[] Marker = Encoding.ASCII.GetBytes("CTS-OFFLINE-EXECUTABLE-BYTES/1\n");

        public sealed class Observation
        {
            public string FileIdentity { get; private set; }
            public string Sha256 { get; private set; }
            public int Bytes { get; private set; }
            public int LeafWriteOpenError { get; private set; }
            public int LeafDeleteOpenError { get; private set; }
            public int ScratchDeleteOpenError { get; private set; }

            internal Observation(string identity, string sha256, int bytes, int write, int delete, int scratch)
            {
                FileIdentity = identity;
                Sha256 = sha256;
                Bytes = bytes;
                LeafWriteOpenError = write;
                LeafDeleteOpenError = delete;
                ScratchDeleteOpenError = scratch;
            }
        }

        // The caller supplies independent pins; this helper cannot enroll or refresh them.
        public static Observation InspectScratch(string root, string expectedFileIdentity, string expectedSha256)
        {
            if (expectedFileIdentity == null || !Regex.IsMatch(expectedFileIdentity, @"\A[0-9A-F]{48}\z") ||
                expectedFileIdentity == new string('0', 48) ||
                expectedSha256 == null || !Regex.IsMatch(expectedSha256, @"\A[0-9A-F]{64}\z"))
                throw new ArgumentException("Expected uppercase FILE_ID_INFO and SHA-256 pins.");

            string[] components = ScratchComponents(root);
            string drive = root.Substring(0, 3);
            string volume = DirectVolume(drive);
            var directories = new List<SafeFileHandle>(components.Length + 1);
            try
            {
                string directory = volume;
                directories.Add(OpenChecked(directory, true));
                foreach (string component in components)
                {
                    directory = directory.TrimEnd('\\') + "\\" + component;
                    directories.Add(OpenChecked(directory, true));
                }

                string path = directory + "\\" + Leaf;
                using (SafeFileHandle file = OpenChecked(path, false))
                using (var stream = new FileStream(file, FileAccess.Read, 1))
                {
                    string identity = FileIdentity(file);
                    if (!String.Equals(identity, expectedFileIdentity, StringComparison.Ordinal))
                        throw new IOException("Fixture file identity does not match its pin.");
                    long length = stream.Length;
                    if (length <= Marker.Length || length > MaxBytes)
                        throw new IOException("Fixture byte length is outside the allowed range.");
                    byte[] bytes = ReadExact(stream, (int)length);
                    for (int i = 0; i < Marker.Length; ++i)
                        if (bytes[i] != Marker[i])
                            throw new IOException("Expected marked inert fixture bytes, not an executable image.");

                    string digest;
                    using (SHA256 sha = SHA256.Create())
                        digest = Hex(sha.ComputeHash(bytes));
                    if (!String.Equals(digest, expectedSha256, StringComparison.Ordinal))
                        throw new IOException("Fixture SHA-256 does not match its pin.");

                    int writeError = RequireSharingDenial(path, WriteData, false);
                    int deleteError = RequireSharingDenial(path, Delete, false);
                    int scratchError = RequireSharingDenial(directory, Delete, true);

                    stream.Position = 0;
                    byte[] readback = ReadExact(stream, bytes.Length);
                    for (int i = 0; i < bytes.Length; ++i)
                        if (readback[i] != bytes[i])
                            throw new IOException("Same-handle fixture readback differs.");
                    CheckObject(file, path, false);
                    if (!String.Equals(identity, FileIdentity(file), StringComparison.Ordinal) ||
                        !String.Equals(volume, DirectVolume(drive), StringComparison.OrdinalIgnoreCase))
                        throw new IOException("Fixture identity or volume changed during inspection.");

                    return new Observation(identity, digest, bytes.Length, writeError, deleteError, scratchError);
                }
            }
            finally
            {
                for (int i = directories.Count - 1; i >= 0; --i)
                    directories[i].Dispose();
            }
        }

        private static string[] ScratchComponents(string root)
        {
            if (String.IsNullOrEmpty(root) || root.Length > 214 ||
                !Regex.IsMatch(root, @"\A[A-Za-z]:\\(?:[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\\)*" +
                    @"cts-pilot-offline-executable-[0-9a-f]{32}\z") ||
                root.EndsWith(Guid.Empty.ToString("N"), StringComparison.Ordinal))
                throw new ArgumentException("Expected a dedicated executable fixture scratch root.", "root");
            string[] parts = root.Substring(3).Split('\\');
            foreach (string part in parts)
                if (part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal) ||
                    Regex.IsMatch(part, @"\A(?:ctsReliability\z|(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?: *\.|\z))",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                    throw new ArgumentException("Unsupported scratch path component.", "root");
            return parts;
        }

        private static byte[] ReadExact(FileStream stream, int length)
        {
            var bytes = new byte[length];
            int offset = 0;
            while (offset < length)
            {
                int count = stream.Read(bytes, offset, length - offset);
                if (count == 0)
                    throw new EndOfStreamException("Fixture ended before the pinned readback length.");
                offset += count;
            }
            if (stream.ReadByte() != -1)
                throw new IOException("Fixture has bytes beyond the bounded read.");
            return bytes;
        }

        private static SafeFileHandle OpenChecked(string path, bool directory)
        {
            // LIST_DIRECTORY participates in sharing; metadata-only access would not.
            SafeFileHandle file = CreateFile(path, directory ? DirectoryRead : GenericRead,
                directory ? ReadShare | WriteShare : ReadShare, IntPtr.Zero, OpenExisting,
                OpenReparsePoint | (directory ? BackupSemantics : 0U), IntPtr.Zero);
            try
            {
                if (file.IsInvalid) throw NativeError();
                CheckObject(file, path, directory);
                return file;
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }

        private static void CheckObject(SafeFileHandle file, string path, bool directory)
        {
            var info = new uint[13]; // BY_HANDLE_FILE_INFORMATION
            if (!GetFileInformationByHandle(file, info)) throw NativeError();
            if (GetFileType(file) != 1 || (info[0] & 0x440) != 0 ||
                ((info[0] & 0x10) != 0) != directory || (!directory && info[10] != 1))
                throw new IOException("Unsupported fixture object type, attributes, or link count.");

            var canonical = new StringBuilder(512);
            uint length = GetFinalPathNameByHandle(file, canonical, (uint)canonical.Capacity, 1);
            if (length == 0) throw NativeError();
            if (length >= canonical.Capacity ||
                !String.Equals(canonical.ToString(), path, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Fixture path is not canonical for the opened handle.");
        }

        private static int RequireSharingDenial(string path, uint access, bool directory)
        {
            // OPEN_EXISTING requests access only; no write, rename, delete, or delete-on-close.
            using (SafeFileHandle probe = CreateFile(path, access, ReadShare | WriteShare | DeleteShare,
                IntPtr.Zero, OpenExisting, OpenReparsePoint | (directory ? BackupSemantics : 0U), IntPtr.Zero))
            {
                if (!probe.IsInvalid)
                    throw new IOException("A conflicting fixture access open succeeded.");
                int error = Marshal.GetLastWin32Error();
                if (error != SharingViolation) throw new Win32Exception(error);
                return error;
            }
        }

        private static string DirectVolume(string drive)
        {
            var value = new StringBuilder(32768);
            if (QueryDosDevice(drive.Substring(0, 2), value, (uint)value.Capacity) == 0)
                throw NativeError();
            if (GetDriveType(drive) != 3 ||
                !Regex.IsMatch(value.ToString().Split('\0')[0], @"\A\\Device\\HarddiskVolume[0-9]+\z",
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                throw new IOException("Fixture requires a direct local fixed drive.");

            value.Clear();
            if (!GetVolumeNameForVolumeMountPoint(drive, value, (uint)value.Capacity))
                throw NativeError();
            return value.ToString();
        }

        private static string FileIdentity(SafeFileHandle file)
        {
            var bytes = new byte[24]; // FILE_ID_INFO: volume serial and 128-bit file ID.
            if (!GetFileInformationByHandleEx(file, 18, bytes, (uint)bytes.Length))
                throw NativeError();
            return Hex(bytes);
        }

        private static string Hex(byte[] bytes) { return BitConverter.ToString(bytes).Replace("-", ""); }
        private static Win32Exception NativeError() { return new Win32Exception(Marshal.GetLastWin32Error()); }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, [Out] uint[] info);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind,
            [Out] byte[] info, uint size);
        [DllImport("kernel32.dll")]
        private static extern uint GetFileType(SafeFileHandle file);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path,
            uint capacity, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string drive, StringBuilder target, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveType(string drive);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPoint(string drive, StringBuilder name, uint capacity);
    }
}
