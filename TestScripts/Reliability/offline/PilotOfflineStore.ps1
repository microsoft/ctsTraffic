# Private, read-only admission fixture; not loaded by the module or the offline host.
. (Join-Path $PSScriptRoot 'PilotOfflineJournal.ps1')
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'src\PilotSupervisorRehearsal.ps1')

function Initialize-CtsPilotOfflineStore {
    Initialize-CtsPilotOfflineJournalInterop
    if ('CtsReliability.OfflineStoreClaim' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability {
    public sealed class OfflineStoreClaim : IDisposable {
        private readonly List<SafeFileHandle> directories = new List<SafeFileHandle>();
        private FileStream journal;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
            IntPtr security, uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll")]
        private static extern uint GetFileType(SafeFileHandle file);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, [Out] uint[] information);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int kind,
            [Out] byte[] information, uint size);

        public static string Identity(SafeFileHandle file) {
            var info = new byte[24]; // FILE_ID_INFO: volume serial and 128-bit file ID.
            if (!GetFileInformationByHandleEx(file, 18, info, (uint)info.Length))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return Convert.ToBase64String(info);
        }

        private static SafeFileHandle OpenExisting(string path, bool directory) {
            const uint OpenReparsePoint = 0x00200000, BackupSemantics = 0x02000000;
            const uint FileListDirectory = 0x00000001, ReadAttributesAndControl = 0x00020080;
            const uint GenericRead = 0x80000000, ShareReadWrite = 0x00000003;
            // Metadata access alone does not participate in share checks.
            var handle = CreateFile(path, directory ? FileListDirectory | ReadAttributesAndControl : GenericRead,
                directory ? ShareReadWrite : 0U, IntPtr.Zero, 3,
                OpenReparsePoint | (directory ? BackupSemantics : 0), IntPtr.Zero);
            try {
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                var info = new uint[13]; // BY_HANDLE_FILE_INFORMATION.
                if (!GetFileInformationByHandle(handle, info))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (GetFileType(handle) != 1 || (info[0] & 0x440) != 0 ||
                    ((info[0] & 0x10) != 0) != directory || (!directory && info[10] != 1))
                    throw new IOException("Unexpected offline store object type, reparse point, or link count.");
                return handle;
            }
            catch { handle.Dispose(); throw; }
        }

        private OfflineStoreClaim() {}
        public static OfflineStoreClaim OpenDirectories(string volume, string relativeRoot) {
            var claim = new OfflineStoreClaim();
            try {
                claim.directories.Add(OpenExisting(volume, true));
                string path = volume.TrimEnd('\\');
                foreach (string part in relativeRoot.Split('\\')) {
                    path += "\\" + part;
                    claim.directories.Add(OpenExisting(path, true));
                }
                return claim;
            }
            catch { claim.Dispose(); throw; }
        }

        public SafeFileHandle[] Directories { get { return directories.ToArray(); } }
        public FileStream Journal { get { return journal; } }

        public void ClaimJournal(string path) {
            if (directories.Count == 0 || journal != null) throw new InvalidOperationException();
            SafeFileHandle handle = OpenExisting(path, false);
            try { journal = new FileStream(handle, FileAccess.Read); }
            catch { handle.Dispose(); throw; }
        }

        public void Dispose() {
            try { if (journal != null) journal.Dispose(); }
            finally {
                for (int i = directories.Count - 1; i >= 0; --i) directories[i].Dispose();
                directories.Clear();
            }
        }
    }
}
'@
}

function Get-CtsPilotOfflineStoreState {
    param([string]$Root, [string]$EnrollmentDigest, [switch]$Enroll)

    $ErrorActionPreference = 'Stop'
    $claim = $null
    try {
        if (-not $Enroll -and $EnrollmentDigest -cnotmatch '\A[0-9a-f]{64}\z') {
            return @{ Disposition = 'Blocked'; Reason = 'EnrollmentRequired'; Claim = $null }
        }
        if ($Root.Length -gt 214 -or $Root -cnotmatch
            '\A[A-Za-z]:\\(?:[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\\)+cts-pilot-offline-store-([0-9a-f]{32})\z') {
            return @{ Disposition = 'Blocked'; Reason = 'InvalidScratchRoot'; Claim = $null }
        }
        $fixture = [guid]::ParseExact($Matches[1], 'N')
        foreach ($part in $Root.Substring(3).Split('\')) {
            if ($fixture -eq [guid]::Empty -or $part -match '[. ]$|\A(?:ctsReliability\z|CON(?:IN\$|OUT\$)?|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?: *\.|$)') {
                return @{ Disposition = 'Blocked'; Reason = 'InvalidScratchRoot'; Claim = $null }
            }
        }
        Initialize-CtsPilotOfflineStore
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User.Value }
        finally { $identity.Dispose() }
        $volume = [CtsReliability.OfflineJournalIdentity]::DirectVolume($Root.Substring(0, 3))
        $claim = [CtsReliability.OfflineStoreClaim]::OpenDirectories($volume, $Root.Substring(3))

        # Pin the path context as well as root/leaf identities. Directory handles
        # deny delete sharing and are retained until after the journal is closed.
        $fields = [Collections.Generic.List[string]]::new()
        $fields.Add('CTS-OFFLINE-ENROLLMENT/1')
        $fields.Add($Root.Substring(0, 2).ToUpperInvariant())
        $fields.Add($sid)
        $expected = $volume
        $dirs = $claim.Directories
        $parts = $Root.Substring(3).Split('\')
        for ($i = 0; $i -lt $dirs.Length; $i++) {
            if ($i -gt 0) { $expected = $expected.TrimEnd('\') + '\' + $parts[$i - 1] }
            $actual = [CtsReliability.OfflineJournalIdentity]::CanonicalPath($dirs[$i])
            if (-not [string]::Equals($actual, $expected, [StringComparison]::OrdinalIgnoreCase)) {
                return @{ Disposition = 'Blocked'; Reason = 'CustodyMismatch'; Claim = $null }
            }
            $fields.Add($actual.ToUpperInvariant())
            $fields.Add([CtsReliability.OfflineStoreClaim]::Identity($dirs[$i]))
        }
        $fields.Add((Get-CtsPilotOfflineCustodyDigest `
            ([CtsReliability.OfflineJournalIdentity]::Security($dirs[-1])) $sid))
        $leaf = $expected + '\admission.pilot-journal'
        $claim.ClaimJournal($leaf)
        $stream = $claim.Journal
        $handle = $stream.SafeFileHandle
        $actual = [CtsReliability.OfflineJournalIdentity]::CanonicalPath($handle)
        if (-not [string]::Equals($actual, $leaf, [StringComparison]::OrdinalIgnoreCase) -or
            [CtsReliability.OfflineJournalIdentity]::DirectVolume($Root.Substring(0, 3)) -ine $volume) {
            return @{ Disposition = 'Blocked'; Reason = 'CustodyMismatch'; Claim = $null }
        }
        $fields.Add($actual.ToUpperInvariant())
        $fields.Add([CtsReliability.OfflineStoreClaim]::Identity($handle))
        $fields.Add((Get-CtsPilotOfflineCustodyDigest ([CtsReliability.OfflineJournalIdentity]::Security($handle)) $sid))
        $digest = [CtsReliability.OfflineJournalIdentity]::Digest([Text.Encoding]::ASCII.GetBytes($fields -join '|'))
        if (-not $Enroll -and $digest -cne $EnrollmentDigest) {
            return @{ Disposition = 'Blocked'; Reason = 'CustodyMismatch'; Claim = $null }
        }
        $frame = New-CtsPilotOfflineJournalFrame $fixture 'c1556aa3-4431-4ab8-bfc5-def1d0f62526'
        if ($stream.Length -ne $frame.Length -or -not (Read-CtsPilotRehearsalFrame $stream $frame)) {
            return @{ Disposition = 'Blocked'; Reason = 'NonPristine'; Claim = $null }
        }
        if ($Enroll) { return @{ Disposition = 'Enrolled'; Root = $Root; EnrollmentDigest = $digest } }
        $stream.Position = 0
        $result = @{ Disposition = 'PristineClaimed'; Claim = $claim }
        $claim = $null
        return $result
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        Write-Verbose "Offline store check failed: $($cause.Message)"
        $reason = if ($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -in 32, 33) {
            'ClaimBusy'
        } else { 'StoreUnavailable' }
        return @{ Disposition = 'Blocked'; Reason = $reason; Claim = $null }
    }
    finally { if ($null -ne $claim) { $claim.Dispose() } }
}

function Register-CtsPilotOfflineStore {
    param([Parameter(Mandatory)][string]$ScratchRoot)
    Get-CtsPilotOfflineStoreState -Root $ScratchRoot -Enroll
}

function Open-CtsPilotOfflineStoreClaim {
    param([string]$EnrolledRoot, [string]$EnrollmentDigest)
    Get-CtsPilotOfflineStoreState -Root $EnrolledRoot -EnrollmentDigest $EnrollmentDigest
}
