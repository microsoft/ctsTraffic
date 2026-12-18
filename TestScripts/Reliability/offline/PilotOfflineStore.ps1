# Private admission fixtures; not loaded by the module or the standalone host.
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

        internal static SafeFileHandle OpenExisting(string path, bool directory, bool writable = false) {
            const uint OpenReparsePoint = 0x00200000, BackupSemantics = 0x02000000;
            const uint FileListDirectory = 0x00000001, ReadAttributesAndControl = 0x00020080;
            const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, ShareReadWrite = 0x00000003;
            // Metadata access alone does not participate in share checks.
            var handle = CreateFile(path, directory ? FileListDirectory | ReadAttributesAndControl :
                GenericRead | (writable ? GenericWrite : 0U),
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
                claim.FixedJournalPath = path + @"\admission.pilot-journal";
                return claim;
            }
            catch { claim.Dispose(); throw; }
        }

        public SafeFileHandle[] Directories { get { return directories.ToArray(); } }
        public FileStream Journal { get { return journal; } }
        internal string FixedJournalPath { get; private set; }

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
                FixedJournalPath = null;
            }
        }
    }

    public sealed class OfflineWritableStoreClaim : IDisposable {
        private static readonly HashSet<string> spent = new HashSet<string>(StringComparer.Ordinal);
        private readonly object gate = new object();
        private readonly OfflineStoreClaim directories;
        private readonly FileStream journal;
        private readonly Guid[] ids = new Guid[5];
        private Guid run, attempt;
        private string binding;
        private int sequence;
        private bool disposed, uncertain;

        private OfflineWritableStoreClaim(OfflineStoreClaim directories, FileStream journal, Guid fixtureId) {
            this.directories = directories;
            this.journal = journal;
            FixtureId = fixtureId;
        }

        public Guid FixtureId { get; private set; }

        // The metadata callback borrows the handle synchronously, only during admission.
        public static OfflineWritableStoreClaim Open(OfflineStoreClaim directories, Guid fixtureId, byte[] genesis,
            string enrollmentDigest, Func<SafeFileHandle, bool> matches, out string reason) {
            reason = "CustodyMismatch";
            if (genesis.Length != 512 || fixtureId == Guid.Empty ||
                directories.Journal != null || directories.FixedJournalPath == null)
                throw new ArgumentException("Invalid writable claim inputs.");
            var handle = OfflineStoreClaim.OpenExisting(directories.FixedJournalPath, false, true);
            FileStream stream = null;
            try {
                if (!matches(handle)) return null;
                stream = new FileStream(handle, FileAccess.ReadWrite, 1);
                if (!Matches(stream, 0, genesis)) { reason = "NonPristine"; return null; }
                lock (spent) {
                    if (!spent.Add(enrollmentDigest)) { reason = "AdmissionAlreadyConsumed"; return null; }
                }
                var claim = new OfflineWritableStoreClaim(directories, stream, fixtureId);
                stream = null;
                handle = null;
                reason = null;
                return claim;
            }
            finally {
                if (stream != null) stream.Dispose();
                else if (handle != null) handle.Dispose();
            }
        }

        private static bool Matches(FileStream stream, long offset, byte[] expected) {
            if (stream.Length != offset + expected.Length) return false;
            var actual = new byte[expected.Length];
            stream.Position = offset;
            for (int read = 0; read < actual.Length;) {
                int count = stream.Read(actual, read, actual.Length - read);
                if (count == 0) return false;
                read += count;
            }
            for (int i = 0; i < actual.Length; ++i)
                if (actual[i] != expected[i]) return false;
            return true;
        }

        public void AppendAndReadBack(byte[] frame, int next, Guid runId, Guid attemptId,
            Guid id, Guid parentId, string endpointBinding, string interruption) {
            lock (gate) {
                if (disposed || uncertain) throw new InvalidOperationException("Writable claim is closed or unsettled.");
                if (frame.Length != 512 || next != sequence + 1 || next > ids.Length ||
                    runId == Guid.Empty || attemptId == Guid.Empty || id == Guid.Empty ||
                    Array.IndexOf(ids, id) >= 0 ||
                    (sequence != 0 && (run != runId || attempt != attemptId)) ||
                    (parentId != (next == 3 || next == 5 ? ids[sequence - 1] : Guid.Empty)) ||
                    ((next == 3 || next == 5) && binding != endpointBinding) ||
                    (interruption.Length != 0 && (next != 1 ||
                        (interruption != "BeforeAppend" && interruption != "TornAppend" &&
                         interruption != "AfterReadBack"))))
                    throw new InvalidOperationException("Invalid enrolled journal reservation.");

                // Poison before touching the stream. Failure can leave zero, partial, or full bytes.
                uncertain = true;
                long offset = 512L * next;
                if (journal.Length != offset) throw new IOException("Enrolled journal length changed.");
                journal.Position = offset;
                if (interruption == "BeforeAppend") Environment.Exit(7);
                if (interruption == "TornAppend") {
                    journal.Write(frame, 0, 256);
                    journal.Flush(true);
                    Environment.Exit(7);
                }
                journal.Write(frame, 0, frame.Length);
                journal.Flush(true);
                if (!Matches(journal, offset, frame)) throw new IOException("Enrolled journal readback failed.");
                if (interruption == "AfterReadBack") Environment.Exit(7);
                run = runId;
                attempt = attemptId;
                binding = endpointBinding;
                ids[sequence++] = id;
                uncertain = false;
            }
        }

        public void Dispose() {
            lock (gate) {
                if (disposed) return;
                disposed = true;
                try { journal.Dispose(); }
                finally { directories.Dispose(); }
            }
        }
    }
}
'@
}

function Get-CtsPilotOfflineStoreState {
    param([string]$Root, [string]$EnrollmentDigest, [switch]$Enroll, [switch]$Writable)

    $ErrorActionPreference = 'Stop'
    $claim = $null
    try {
        if (($Enroll -and $Writable) -or (-not $Enroll -and $EnrollmentDigest -cnotmatch '\A[0-9a-f]{64}\z')) {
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
        if ($Writable) {
            $genesis = New-CtsPilotOfflineJournalFrame $fixture 'c1556aa3-4431-4ab8-bfc5-def1d0f62526'
            $validateLeaf = [Func[Microsoft.Win32.SafeHandles.SafeFileHandle,bool]]{
                param($handle)
                $actual = [CtsReliability.OfflineJournalIdentity]::CanonicalPath($handle)
                if (-not [string]::Equals($actual, $leaf, [StringComparison]::OrdinalIgnoreCase) -or
                    [CtsReliability.OfflineJournalIdentity]::DirectVolume($Root.Substring(0, 3)) -ine $volume) {
                    return $false
                }
                $fields.Add($actual.ToUpperInvariant())
                $fields.Add([CtsReliability.OfflineStoreClaim]::Identity($handle))
                $fields.Add((Get-CtsPilotOfflineCustodyDigest `
                    ([CtsReliability.OfflineJournalIdentity]::Security($handle)) $sid))
                $digest = [CtsReliability.OfflineJournalIdentity]::Digest([Text.Encoding]::ASCII.GetBytes($fields -join '|'))
                return $digest -ceq $EnrollmentDigest
            }
            [string]$reason = ''
            $writer = [CtsReliability.OfflineWritableStoreClaim]::Open($claim, $fixture,
                $genesis, $EnrollmentDigest, $validateLeaf, [ref]$reason)
            if ($null -eq $writer) { return @{ Disposition = 'Blocked'; Reason = $reason; Claim = $null } }
            $claim = $null
            return @{ Disposition = 'WritablePristineClaimed'; Claim = $writer }
        }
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

function Open-CtsPilotOfflineWritableStoreClaim {
    param([string]$EnrolledRoot, [string]$EnrollmentDigest)
    Get-CtsPilotOfflineStoreState -Root $EnrolledRoot -EnrollmentDigest $EnrollmentDigest -Writable
}
