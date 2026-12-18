using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability
{
    // Scratch only. A trusted provisioner supplies the root and original file identity
    // from outside the scratch tree. Neither the identity nor the record authenticates it.
    // Assume stable volume/ancestor mappings and no untrusted changes to the scratch
    // tree. This is not an ACL, privileged rollback, or power-loss boundary.
    public static class PilotOfflineActivationAnchor
    {
        private const string Leaf = "activation.pilot-anchor";
        private const uint OpenExisting = 3, OpenReparsePoint = 0x00200000, BackupSemantics = 0x02000000;
        private static readonly HashSet<string> Attempted = new HashSet<string>(StringComparer.Ordinal);

        public enum Interruption { None, BeforeWrite, TornWrite, AfterReadBack }

        public sealed class Reservation
        {
            public Guid Installation { get; private set; }
            public Guid Run { get; private set; }
            public Guid Attempt { get; private set; }

            internal Reservation(Guid installation, Guid run, Guid attempt)
            {
                Installation = installation;
                Run = run;
                Attempt = attempt;
            }
        }

        // V1: exact ASCII, lowercase N-format GUIDs, LF, no BOM or optional fields.
        // Genesis (64 bytes): CTSA1| + installation + 25 ASCII zeroes + LF.
        // Occupied suffix (128 bytes): CTSO1| + installation|run|attempt| + 22 zeroes + LF.
        // Only exact genesis is admissible. No later reader interprets the reason for
        // extra bytes, and there is no reset or reconciliation entry point.
        public static Reservation ReserveScratch(string root, string originalFileIdentity, Guid installation,
            Guid run, Guid attempt, Interruption interruption)
        {
            if (installation == Guid.Empty || run == Guid.Empty || attempt == Guid.Empty ||
                !Enum.IsDefined(typeof(Interruption), interruption) ||
                string.IsNullOrEmpty(originalFileIdentity) ||
                !Regex.IsMatch(originalFileIdentity, @"\A[0-9A-F]{48}\z") ||
                originalFileIdentity == new string('0', 48))
                throw new ArgumentException("Invalid activation anchor binding.");
            string[] components = ScratchComponents(root, installation);

            // Burn the local attempt before opening anything. Loss before the first
            // write cannot emit a reservation, but may leave pristine bytes. The
            // trusted caller must not use those bytes to authorize a fresh retry.
            lock (Attempted)
                if (!Attempted.Add(originalFileIdentity))
                    throw new IOException("Activation anchor attempt already made in this process.");

            byte[] genesis = Encoding.ASCII.GetBytes("CTSA1|" + installation.ToString("N") +
                new string('0', 25) + "\n");
            byte[] occupied = Encoding.ASCII.GetBytes("CTSO1|" + installation.ToString("N") + "|" +
                run.ToString("N") + "|" + attempt.ToString("N") + "|" + new string('0', 22) + "\n");
            string drive = root.Substring(0, 3);
            string volume = DirectVolume(drive);
            var directories = new List<SafeFileHandle>(components.Length + 1);
            try
            {
                string path = volume;
                directories.Add(OpenChecked(path, true));
                foreach (string component in components)
                {
                    path = path.TrimEnd('\\') + "\\" + component;
                    directories.Add(OpenChecked(path, true));
                }

                using (SafeFileHandle file = OpenChecked(path + "\\" + Leaf, false))
                {
                    if (!String.Equals(DirectVolume(drive), volume, StringComparison.OrdinalIgnoreCase) ||
                        !String.Equals(FileIdentity(file), originalFileIdentity, StringComparison.Ordinal))
                        throw new IOException("Activation anchor custody mismatch.");

                    using (var stream = new FileStream(file, FileAccess.ReadWrite, 1))
                    {
                        if (stream.Length != genesis.Length || !ReadExact(stream, genesis))
                            throw new IOException("Activation anchor is not pristine.");
                        if (interruption == Interruption.BeforeWrite)
                            throw new IOException("Fixture interrupted before writing.");

                        int length = interruption == Interruption.TornWrite ? occupied.Length / 2 : occupied.Length;
                        stream.Write(occupied, 0, length);
                        stream.Flush(true);
                        if (interruption == Interruption.TornWrite)
                            throw new IOException("Fixture interrupted after flushing the exact prefix.");

                        stream.Position = 0;
                        if (stream.Length != genesis.Length + occupied.Length ||
                            !ReadExact(stream, genesis) || !ReadExact(stream, occupied))
                            throw new IOException("Activation anchor readback mismatch.");
                        if (interruption == Interruption.AfterReadBack)
                            throw new IOException("Fixture interrupted after readback; no reservation returned.");
                    }
                }
            }
            finally
            {
                for (int i = directories.Count - 1; i >= 0; --i)
                    directories[i].Dispose();
            }

            // Data only, never a launch permit. Every exception is a denial; no retry.
            return new Reservation(installation, run, attempt);
        }

        private static string[] ScratchComponents(string root, Guid installation)
        {
            if (String.IsNullOrEmpty(root) || root.Length > 214 ||
                !Regex.IsMatch(root, @"\A[A-Za-z]:\\(?:[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\\)*" +
                    @"cts-pilot-offline-anchor-[0-9a-f]{32}\z") ||
                !root.EndsWith("-" + installation.ToString("N"), StringComparison.Ordinal))
                throw new ArgumentException("Expected a dedicated scratch root for this installation fixture.");
            string[] parts = root.Substring(3).Split('\\');
            foreach (string part in parts)
                if (part.EndsWith(".", StringComparison.Ordinal) || part.EndsWith(" ", StringComparison.Ordinal) ||
                    Regex.IsMatch(part, @"\A(?:ctsReliability\z|(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?: *\.|\z))",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                    throw new ArgumentException("Unsupported scratch path component.");
            return parts;
        }

        private static bool ReadExact(FileStream stream, byte[] expected)
        {
            for (int i = 0; i < expected.Length; ++i)
                if (stream.ReadByte() != expected[i]) return false;
            return true;
        }

        private static SafeFileHandle OpenChecked(string path, bool directory)
        {
            // Directory LIST access participates in sharing; retaining these handles
            // denies ordinary delete/rename of the path components while the leaf is open.
            SafeFileHandle file = CreateFile(path, directory ? 0x81U : 0xC0000000U,
                directory ? 3U : 0U, IntPtr.Zero, OpenExisting,
                OpenReparsePoint | (directory ? BackupSemantics : 0U), IntPtr.Zero);
            try
            {
                if (file.IsInvalid) throw new Win32Exception();
                var info = new uint[13]; // BY_HANDLE_FILE_INFORMATION
                if (!GetFileInformationByHandle(file, info)) throw new Win32Exception();
                if ((info[0] & 0x440) != 0 || ((info[0] & 0x10) != 0) != directory ||
                    GetFileType(file) != 1 || (!directory && info[10] != 1))
                    throw new IOException("Unsupported activation anchor object.");

                var name = new StringBuilder(512);
                uint size = GetFinalPathNameByHandle(file, name, (uint)name.Capacity, 1);
                if (size == 0) throw new Win32Exception();
                if (size >= name.Capacity || !String.Equals(name.ToString(), path, StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Activation anchor path mismatch.");
                return file;
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }

        private static string DirectVolume(string drive)
        {
            var name = new StringBuilder(32768);
            if (QueryDosDevice(drive.Substring(0, 2), name, (uint)name.Capacity) == 0)
                throw new Win32Exception();
            if (!Regex.IsMatch(name.ToString().Split('\0')[0], @"\A\\Device\\HarddiskVolume[0-9]+\z",
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant) || GetDriveType(drive) != 3)
                throw new IOException("Activation anchor requires a direct fixed drive.");
            name.Clear();
            if (!GetVolumeNameForVolumeMountPoint(drive, name, (uint)name.Capacity))
                throw new Win32Exception();
            return name.ToString();
        }

        private static string FileIdentity(SafeFileHandle file)
        {
            // FILE_ID_INFO: volume serial and 128-bit file ID, raw bytes as uppercase hex.
            var identity = new byte[24];
            if (!GetFileInformationByHandleEx(file, 18, identity, (uint)identity.Length))
                throw new Win32Exception();
            return BitConverter.ToString(identity).Replace("-", "");
        }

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
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder name,
            uint capacity, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string drive, StringBuilder target, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveType(string drive);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPoint(string drive, StringBuilder name, uint capacity);
    }
}
