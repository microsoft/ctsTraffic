#Requires -Version 5.1
<#
Purpose:
    Dedicated, self-confined connected guest guardian process for Slice 3B-2.
    Enforces process job confinement via PilotSelfJob.cs before any reservation
    or launch activity, verifies SHA-256 hashes of PilotSelfJob.cs and staged
    src\Pilot*.ps1 dependencies before loading them, reads the per-guardian
    shared secret from an ACL-protected guardian-secret.bin file (never from CLI
    arguments), authenticates mutually with the host supervisor via
    PilotTransportAuth, claims and spends single-use guest reservations via
    PilotGuestReservation, enforces monotonic lease deadlines with a pure-CLR
    50 ms GuardianDeadlineMonitor wrapping ResumeArbitrator, executes
    request-nonce-bound readiness probes (Server listener / Client TCP or
    performs suspended launch verification via PilotSuspendedLaunch (supporting
    opt-in createNewProcessGroup and stdoutPath/stderrPath redirection), supports
    graceful stop (named exit event / CTRL_BREAK_EVENT with bounded grace up to
    60000 ms) and forced RequestStop fallback, and returns exact ChildProcessId,
    ChildStartFileTime, ChildExitCode, Reason, SelfFenced, StopRequested, and
    StopDelivered evidence. The child command line is the ConvertTo-CtsWindowsCommandLine
    join of spec.arguments, checked against 32767 characters with the executable path.
    spec.argumentPolicy = 'ctsTraffic' (any other value is refused) gates every token through the
    ctsTraffic argument registry and is REQUIRED when the image is ctsTraffic.exe (file name, ASCII
    fold); a violation fails the launch (LaunchFailed) before the executable is opened or any process
    is created. Other images use the generic join.

Preconditions:
    - Windows PowerShell 5.1 (.NET Framework 4.8) or PowerShell 7+ on Windows.
    - Invoked as a dedicated process with -SpecPath pointing to a non-root
      fixed-drive guardian-spec.json inside an ACL-protected bundle directory.
    - PilotSelfJob.cs is co-located in $PSScriptRoot and staged src\Pilot*.ps1
      libraries plus src\SafePath.ps1 and src\CtsTrafficArguments.ps1 exist under $PSScriptRoot\src (or Spec.ScriptRoot\src) matching
      the SHA-256 digests in guardian-spec.json.
    - guardian-secret.bin exists with protected custody matching spec receipt.

Post-conditions:
    - Permanently confines this process inside a kill-on-close Win32 Job object
      via [CtsReliability.PilotSelfJob]::Enter().
    - Disposes GuardianDeadlineMonitor, PeerAuthSession, PilotGuestReservationGuard,
      VerifiedExecutable custody, PilotOriginalProcessHandle, and pipe streams in
      finally blocks, zeroing in-memory secret buffers.
    - Writes guardian-events.jsonl and guardian-result.json inside the bundle
      directory and exits 0 only when the child exited naturally (Reason='Exited')
      or cleanly after shutdown; exits 1 on watchdog loss, auth failure, probe
      failure, stop, or guardian error.
    - An arbitrator stop attempt (ResumeArbitrator.StopOutcome) is by itself
      reported as StopDelivered only when its StopDelivery is Delivered or its
      Outcome is AlreadyExited; not when it threw or was otherwise undelivered.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$SpecPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-CtsGuardianSafePath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$AllowSpaces
    )
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^[A-Za-z]:\\[^\\]') { return $false }
    if ($Path -match '["<>|?*\x00-\x1f]') { return $false }
    if (-not $AllowSpaces -and $Path -match '\s') { return $false }
    if ($Path.Substring(2) -match ':') { return $false }
    $parts = @($Path.Substring(3).Split('\'))
    foreach ($p in $parts) {
        if ([string]::IsNullOrEmpty($p) -or $p -eq '.' -or $p -eq '..') { return $false }
    }
    return $true
}

function ConvertFrom-CtsJsonValue {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [bool] -or $Value -is [int] -or $Value -is [long]) {
        return $Value
    }
    if ($Value -is [decimal]) {
        if ($Value -eq [Math]::Truncate($Value) -and $Value -ge [long]::MinValue -and $Value -le [long]::MaxValue) {
            return [long]$Value
        }
        return [double]$Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $map = @{}
        foreach ($k in $Value.Keys) {
            $map[[string]$k] = ConvertFrom-CtsJsonValue -Value $Value[$k]
        }
        return $map
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Value) {
            $list.Add((ConvertFrom-CtsJsonValue -Value $item))
        }
        return ,$list.ToArray()
    }
    if ($Value -is [psobject]) {
        $map = @{}
        foreach ($prop in $Value.PSObject.Properties) {
            if ($prop.IsGettable) {
                $map[[string]$prop.Name] = ConvertFrom-CtsJsonValue -Value $prop.Value
            }
        }
        return $map
    }
    return $Value
}

function Get-CtsFileSha256Locked {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string]$ExpectedSha256
    )
    $stream = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $actual = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToUpperInvariant()
        }
        finally {
            $sha.Dispose()
        }
        if ($actual -cne $ExpectedSha256.ToUpperInvariant()) {
            $stream.Dispose()
            throw "Bundle integrity check failed for '$FilePath': expected $ExpectedSha256, got $actual."
        }
        return $stream
    }
    catch {
        $stream.Dispose()
        throw
    }
}

function Initialize-CtsConnectedGuardianNative {
    if ('CtsReliability.PilotConnectedGuardian.GuardianDeadlineMonitor' -as [type]) { return }
    Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;

namespace CtsReliability.PilotConnectedGuardian
{
    public sealed class GuardianDeadlineMonitor : IDisposable
    {
        private readonly object sync = new object();
        private readonly object arbitrator;
        private readonly System.Reflection.MethodInfo triggerLossMethod;
        private readonly Timer timer;
        private readonly ManualResetEventSlim lossEvent = new ManualResetEventSlim(false);
        private long deadlineTicks;
        private long lastObservedTicks;
        private int fired;
        private int disposed;
        private string lossReason;

        public bool IsLost { get { return Volatile.Read(ref fired) != 0; } }
        public string LossReason { get { return Interlocked.CompareExchange(ref lossReason, null, null); } }
        public WaitHandle LossWaitHandle { get { return lossEvent.WaitHandle; } }
        public long DeadlineTicks { get { return Volatile.Read(ref deadlineTicks); } }

        public GuardianDeadlineMonitor(object resumeArbitrator, long initialDeadlineTicks, int pollMilliseconds)
        {
            if (resumeArbitrator == null) throw new ArgumentNullException("resumeArbitrator");
            if (initialDeadlineTicks <= 0) throw new ArgumentOutOfRangeException("initialDeadlineTicks");
            if (pollMilliseconds < 10 || pollMilliseconds > 250) throw new ArgumentOutOfRangeException("pollMilliseconds");

            System.Reflection.MethodInfo method = resumeArbitrator.GetType().GetMethod(
                "TryTriggerWatchdogLoss",
                System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance,
                null,
                new Type[] { typeof(string) },
                null);
            if (method == null)
            {
                throw new ArgumentException("ResumeArbitrator does not expose TryTriggerWatchdogLoss(string).", "resumeArbitrator");
            }

            long now = Stopwatch.GetTimestamp();
            if (now < 0) throw new InvalidOperationException("Monotonic stopwatch timestamp is negative.");

            arbitrator = resumeArbitrator;
            triggerLossMethod = method;
            deadlineTicks = initialDeadlineTicks;
            lastObservedTicks = now;

            if (now >= initialDeadlineTicks)
            {
                TriggerLoss("LeaseExpired");
            }
            else
            {
                timer = new Timer(OnTick, null, pollMilliseconds, pollMilliseconds);
            }
        }

        private void OnTick(object state)
        {
            if (Volatile.Read(ref disposed) != 0 || Volatile.Read(ref fired) != 0) return;
            CheckNow();
        }

        public bool CheckNow()
        {
            return CheckNow(null);
        }

        // Test seam: a per-call clock replaces Stopwatch.GetTimestamp() so a concurrent sample can be interleaved deterministically.
        // It is never stored, so the monitor's timer thread can only ever use the real clock.
        public bool CheckNow(Func<long> timestampSource)
        {
            if (Volatile.Read(ref fired) != 0) return false;
            // Read the last observation before sampling the clock: a concurrent caller can only record a later sample
            // after this point, so a sample taken now is never compared with one taken after it.
            long prev = Interlocked.Read(ref lastObservedTicks);
            long now = timestampSource != null ? timestampSource() : Stopwatch.GetTimestamp();
            if (now < 0 || now < prev)
            {
                TriggerLoss("ClockRegression");
                return false;
            }
            Interlocked.CompareExchange(ref lastObservedTicks, now, prev);
            long deadline = Volatile.Read(ref deadlineTicks);
            if (now >= deadline)
            {
                TriggerLoss("LeaseExpired");
                return false;
            }
            return true;
        }

        public void UpdateDeadline(long newDeadlineTicks)
        {
            if (newDeadlineTicks <= 0) throw new ArgumentOutOfRangeException("newDeadlineTicks");
            lock (sync)
            {
                if (Volatile.Read(ref disposed) != 0) throw new ObjectDisposedException("GuardianDeadlineMonitor");
                if (Volatile.Read(ref fired) != 0) throw new InvalidOperationException("Cannot renew an already expired monitor.");
                long now = Stopwatch.GetTimestamp();
                long current = Volatile.Read(ref deadlineTicks);
                if (now < 0 || now >= current)
                {
                    TriggerLoss("LeaseExpired");
                    throw new InvalidOperationException("Lease expired before deadline update.");
                }
                if (newDeadlineTicks <= current)
                {
                    throw new ArgumentOutOfRangeException("newDeadlineTicks", "Candidate deadline must strictly advance.");
                }
                Interlocked.Exchange(ref deadlineTicks, newDeadlineTicks);
            }
        }

        public bool TriggerLoss(string reason)
        {
            string resolved = String.IsNullOrEmpty(reason) ? "LeaseExpired" : reason;
            if (Interlocked.CompareExchange(ref fired, 1, 0) != 0)
            {
                return false;
            }
            Interlocked.CompareExchange(ref lossReason, resolved, null);
            try { lossEvent.Set(); } catch { }
            try { triggerLossMethod.Invoke(arbitrator, new object[] { resolved }); } catch { }
            Timer t = timer;
            if (t != null)
            {
                try { t.Change(Timeout.Infinite, Timeout.Infinite); } catch { }
            }
            return true;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            if (timer != null)
            {
                try { timer.Dispose(); } catch { }
            }
            try { lossEvent.Dispose(); } catch { }
        }
    }

    public static class GuardianNative
    {
        private const uint CtrlBreakEvent = 1U;
        private const string SystemSid = "S-1-5-18";
        private const string AdminSid = "S-1-5-32-544";
        private const uint PipeAccessDuplex = 0x00000003U;
        private const uint FileFlagFirstPipeInstance = 0x00080000U;
        private const uint PipeTypeByte = 0x00000000U;
        private const uint PipeReadModeByte = 0x00000000U;
        private const uint PipeWait = 0x00000000U;
        private const uint PipeRejectRemoteClients = 0x00000008U;
        private const uint GenericAll = 0x10000000U;

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetConsoleCtrlHandler(IntPtr handlerRoutine, [MarshalAs(UnmanagedType.Bool)] bool add);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetConsoleWindow();

        [DllImport("kernel32.dll")]
        private static extern uint GetConsoleCP();

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern Microsoft.Win32.SafeHandles.SafePipeHandle CreateNamedPipeW(
            string lpName,
            uint dwOpenMode,
            uint dwPipeMode,
            uint nMaxInstances,
            uint nOutBufferSize,
            uint nInBufferSize,
            uint nDefaultTimeOut,
            ref SecurityAttributes lpSecurityAttributes);

        public static bool TrySendCtrlBreak(uint childProcessId)
        {
            return TrySendCtrlBreak(childProcessId, false);
        }

        public static bool TrySendCtrlBreak(uint childProcessId, bool childHasOwnProcessGroup)
        {
            try
            {
                if (childProcessId == 0U) return false;
                if (!childHasOwnProcessGroup)
                {
                    if (GetConsoleWindow() == IntPtr.Zero) return false;
                }
                else
                {
                    if (GetConsoleWindow() == IntPtr.Zero && GetConsoleCP() == 0U) return false;
                }
                SetConsoleCtrlHandler(IntPtr.Zero, true);
                return GenerateConsoleCtrlEvent(CtrlBreakEvent, childProcessId);
            }
            catch
            {
                return false;
            }
        }

        public static NamedPipeServerStream CreateProtectedPipeServer(string pipeName, bool requireAdminOwner)
        {
            string userSid = WindowsIdentity.GetCurrent().User.Value;
            SecurityIdentifier sys = new SecurityIdentifier(SystemSid);
            SecurityIdentifier adm = new SecurityIdentifier(AdminSid);
            SecurityIdentifier usr = new SecurityIdentifier(userSid);
            SecurityIdentifier owner = requireAdminOwner ? adm : usr;

            bool addUser = !requireAdminOwner && userSid != SystemSid && userSid != AdminSid;
            RawAcl dacl = new RawAcl(2, addUser ? 3 : 2);
            int idx = 0;
            dacl.InsertAce(idx++, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)GenericAll), sys, false, null));
            dacl.InsertAce(idx++, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)GenericAll), adm, false, null));
            if (addUser)
            {
                dacl.InsertAce(idx++, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)GenericAll), usr, false, null));
            }
            RawSecurityDescriptor sd = new RawSecurityDescriptor(
                ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected,
                owner,
                null,
                null,
                dacl);
            byte[] sdBytes = new byte[sd.BinaryLength];
            sd.GetBinaryForm(sdBytes, 0);

            GCHandle pin = GCHandle.Alloc(sdBytes, GCHandleType.Pinned);
            Microsoft.Win32.SafeHandles.SafePipeHandle handle = null;
            try
            {
                SecurityAttributes sa = new SecurityAttributes();
                sa.nLength = Marshal.SizeOf(typeof(SecurityAttributes));
                sa.lpSecurityDescriptor = pin.AddrOfPinnedObject();
                sa.bInheritHandle = 0;

                handle = CreateNamedPipeW(
                    @"\\.\pipe\" + pipeName,
                    PipeAccessDuplex | FileFlagFirstPipeInstance,
                    PipeTypeByte | PipeReadModeByte | PipeWait | PipeRejectRemoteClients,
                    1U,
                    65536U,
                    65536U,
                    0U,
                    ref sa);
                if (handle == null || handle.IsInvalid)
                {
                    int err = Marshal.GetLastWin32Error();
                    if (handle != null) handle.Dispose();
                    throw new System.ComponentModel.Win32Exception(err, "CreateNamedPipeW failed for protected guardian pipe.");
                }
                NamedPipeServerStream server = new NamedPipeServerStream(PipeDirection.InOut, false, false, handle);
                handle = null;
                return server;
            }
            finally
            {
                pin.Free();
                if (handle != null) handle.Dispose();
            }
        }
    }
}
'@
}

if (-not (Test-CtsGuardianSafePath -Path $SpecPath -AllowSpaces)) {
    throw "Invalid guardian specification path: '$SpecPath'."
}

$bundleDirectory = [System.IO.Path]::GetFullPath((Split-Path -Parent $SpecPath)).TrimEnd('\')
$specBytes = [System.IO.File]::ReadAllBytes($SpecPath)
$specRaw = [System.Text.Encoding]::UTF8.GetString($specBytes)
$spec = ConvertFrom-CtsJsonValue -Value (ConvertFrom-Json -InputObject $specRaw -ErrorAction Stop)
if ($spec -isnot [hashtable]) { throw 'Guardian specification JSON must decode to an object.' }

foreach ($reqKey in @(
    'version', 'role', 'runId', 'attemptId', 'epoch', 'vmId', 'bootId', 'guardianPin',
    'reservationId', 'hostInstallation', 'guestInstallation', 'specHash', 'executableHash',
    'executablePath', 'workingDirectory', 'arguments', 'reservationDirectory',
    'reservationFileReceipt', 'secretFilePath', 'secretFileReceipt', 'secretSha256',
    'scriptHashes', 'requireAdminOwner', 'strictVolumeRootAcl', 'pipeMode',
    'minimumFreeMemoryBytes', 'minimumFreeDiskBytes', 'gracefulStopTimeoutMs',
    'maxLeaseMs', 'maxListenerAgeMs'
)) {
    if (-not $spec.ContainsKey($reqKey)) {
        throw "Guardian specification is missing required field '$reqKey'."
    }
}

$role = [string]$spec['role']
if ($role -cnotin @('Server', 'Client')) { throw "Invalid guardian role '$role'." }
$pipeMode = [string]$spec['pipeMode']
if ($pipeMode -cnotin @('Stdio', 'NamedPipe')) { throw "Invalid guardian pipeMode '$pipeMode'." }
$requireAdminOwner = [bool]$spec['requireAdminOwner']
$strictVolumeRootAcl = [bool]$spec['strictVolumeRootAcl']

$scriptHashes = $spec['scriptHashes']
if ($scriptHashes -isnot [hashtable]) { throw 'Guardian scriptHashes must be an object.' }

$scriptBase = if ($spec.ContainsKey('scriptBasePath') -and -not [string]::IsNullOrWhiteSpace([string]$spec['scriptBasePath'])) {
    [System.IO.Path]::GetFullPath([string]$spec['scriptBasePath']).TrimEnd('\')
} else {
    $bundleDirectory
}

# Catch #5: Verify PilotSelfJob.cs hash and load it BEFORE calling [CtsReliability.PilotSelfJob]::Enter().
$selfJobPath = Join-Path $PSScriptRoot 'PilotSelfJob.cs'
if (-not $scriptHashes.ContainsKey('PilotSelfJob.cs')) {
    throw 'Guardian scriptHashes must include PilotSelfJob.cs.'
}
$selfJobStream = Get-CtsFileSha256Locked -FilePath $selfJobPath -ExpectedSha256 ([string]$scriptHashes['PilotSelfJob.cs'])
try {
    if (-not ('CtsReliability.PilotSelfJob' -as [type])) {
        Add-Type -Path $selfJobPath -ErrorAction Stop
    }
}
finally {
    $selfJobStream.Dispose()
}
if (-not ('CtsReliability.PilotSelfJob' -as [type])) {
    throw 'CtsReliability.PilotSelfJob type did not load.'
}

$eventsPath = Join-Path $bundleDirectory 'guardian-events.jsonl'
$resultPath = Join-Path $bundleDirectory 'guardian-result.json'
$eventsStream = $null
$eventsWriter = $null
$resultStream = $null

$selfFenced = $false
$reason = 'GuardianError'
$detail = $null
$childProcessId = $null
$childStartFileTime = $null
$childExitCode = $null
$stopRequested = $false
$stopDelivered = $false
$verifiedNtPath = $null
$verifiedDosPath = $null
$childIsWow64 = $null
$startIdOut = $null
$childPinOut = $null
$startedBindingWire = $null

$bundleCustody = $null
$secretCustody = $null
$exeCustody = $null
$authSession = $null
$guard = $null
$arbitrator = $null
$deadlineMonitor = $null
$suspendedSession = $null
$launchResult = $null
$originalHandle = $null
$pipeServer = $null
$secretBytes = $null
$seenProbeNonces = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
$lastClientProbeTicks = [long]0
$lastClientProbeNonce = $null
$serverStartedBinding = $null

function Write-GuardianEvent {
    param([Parameter(Mandatory)][hashtable]$Entry)
    if ($null -eq $script:eventsWriter) { return }
    $record = [ordered]@{ utc = [DateTime]::UtcNow.ToString('o') }
    foreach ($k in $Entry.Keys) { $record[$k] = $Entry[$k] }
    $script:eventsWriter.WriteLine(($record | ConvertTo-Json -Compress -Depth 10))
    $script:eventsWriter.Flush()
}

function Send-GuardianMessage {
    param(
        [Parameter(Mandatory)][System.IO.TextWriter]$Writer,
        [Parameter(Mandatory)][hashtable]$Message
    )
    $json = ConvertTo-Json -InputObject $Message -Compress -Depth 20
    $Writer.WriteLine($json)
    $Writer.Flush()
}

function Read-GuardianMessage {
    param([Parameter(Mandatory)][System.IO.TextReader]$Reader)
    $line = $Reader.ReadLine()
    if ($null -eq $line) { return $null }
    if ([string]::IsNullOrWhiteSpace($line)) { return @{} }
    $obj = ConvertFrom-CtsJsonValue -Value (ConvertFrom-Json -InputObject $line -ErrorAction Stop)
    if ($obj -isnot [hashtable]) { throw 'Protocol message must be a JSON object.' }
    return $obj
}

function New-AuthEnvelope {
    param(
        [Parameter(Mandatory)][string]$FrameType,
        [Parameter(Mandatory)][hashtable]$Body
    )
    $json = ConvertTo-Json -InputObject $Body -Compress -Depth 15
    $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes($json)
    $frame = Protect-CtsPilotAuthenticatedFrame -Session $script:authSession -FrameType $FrameType -Payload $payloadBytes
    return @{
        type = 'AuthFrame'
        frame = $frame
    }
}

function Read-AuthEnvelope {
    param(
        [Parameter(Mandatory)][hashtable]$Message,
        [string[]]$AllowedTypes
    )
    if (-not $Message.ContainsKey('type') -or $Message['type'] -cne 'AuthFrame' -or -not $Message.ContainsKey('frame')) {
        throw 'AuthFailed: unauthenticated or malformed protocol message.'
    }
    $unprotected = Unprotect-CtsPilotAuthenticatedFrame -Session $script:authSession -Frame $Message['frame']
    $ft = [string]$unprotected['FrameType']
    if ($null -ne $AllowedTypes -and $AllowedTypes.Count -gt 0 -and $ft -cnotin $AllowedTypes) {
        throw "AuthFailed: unexpected frame type '$ft'."
    }
    $bodyText = [System.Text.Encoding]::UTF8.GetString([byte[]]$unprotected['Payload'])
    $body = ConvertFrom-CtsJsonValue -Value (ConvertFrom-Json -InputObject $bodyText -ErrorAction Stop)
    if ($body -isnot [hashtable]) { throw 'AuthFailed: authenticated frame body must be an object.' }
    return @{
        FrameType = $ft
        Seq = [long]$unprotected['Seq']
        Body = $body
    }
}

function ConvertTo-SignedInt32 {
    param([Parameter(Mandatory)][uint32]$Value)
    return [BitConverter]::ToInt32([BitConverter]::GetBytes($Value), 0)
}

function ConvertTo-FiniteStartedBindingFromHashtable {
    param([Parameter(Mandatory)][hashtable]$Map)
    $b = $Map['Binding']
    $fb = [CtsFiniteBinding]::new()
    $fb.Run = [guid]$b['Run']
    $fb.Attempt = [guid]$b['Attempt']
    $fb.Epoch = [long]$b['Epoch']
    $fb.Role = [CtsFiniteRole][string]$b['Role']
    $fb.Vm = [guid]$b['Vm']
    $fb.Boot = [guid]$b['Boot']
    $fb.SpecHash = [string]$b['SpecHash']
    $fb.ExecutableHash = [string]$b['ExecutableHash']
    $fb.GuardianPin = [guid]$b['GuardianPin']
    $fb.Reservation = [guid]$b['Reservation']

    $sb = [CtsFiniteStartedBinding]::new()
    $sb.Binding = $fb
    $sb.Start = [guid]$Map['Start']
    $sb.ChildPin = [guid]$Map['ChildPin']
    $sb.Created = [long]$Map['Created']
    return $sb
}

function Test-CtsGuardianStopIssued {
    # True only when the arbitrator's RequestStop delivered the stop or found the child already exited.
    param([AllowNull()][object]$Arbitrator)
    if ($null -eq $Arbitrator -or -not $Arbitrator.PostResumeStopIssued) { return $false }
    $outcome = $Arbitrator.StopOutcome
    if ($null -eq $outcome -or $outcome -is [Exception]) { return $false }
    return $outcome.StopDelivery -eq [CtsReliability.PilotOriginalProcessDelivery]::Delivered -or
        $outcome.Outcome -eq [CtsReliability.PilotOriginalProcessOutcome]::AlreadyExited
}

function Invoke-GracefulAndForcedStop {
    param([Parameter(Mandatory)][string]$StopReason)
    $script:stopRequested = $true
    if ($null -eq $script:originalHandle) {
        if ($null -ne $script:arbitrator) {
            $null = $script:arbitrator.TryTriggerWatchdogLoss($StopReason)
        }
        return
    }

    $id = $script:originalHandle.Identity
    $obs = $script:originalHandle.Observe($id)
    if ($obs.OriginalExitObserved) {
        $script:childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
        $script:stopDelivered = $false
        return
    }

    # Attempt graceful signal first: named exit event (if configured) and/or CTRL_BREAK_EVENT
    if ($spec.ContainsKey('gracefulStopEventName') -and -not [string]::IsNullOrWhiteSpace([string]$spec['gracefulStopEventName'])) {
        try {
            $ev = [System.Threading.EventWaitHandle]::OpenExisting([string]$spec['gracefulStopEventName'])
            try { $null = $ev.Set() } finally { $ev.Dispose() }
        }
        catch {}
    }
    if ($null -ne $script:childProcessId) {
        $hasOwnGroup = $spec.ContainsKey('createNewProcessGroup') -and [bool]$spec['createNewProcessGroup']
        $null = [CtsReliability.PilotConnectedGuardian.GuardianNative]::TrySendCtrlBreak([uint32]$script:childProcessId, $hasOwnGroup)
    }

    $graceMs = [int]$spec['gracefulStopTimeoutMs']
    if ($graceMs -lt 100) { $graceMs = 100 }
    if ($graceMs -gt 60000) { $graceMs = 60000 }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $graceMs) {
        $obs = $script:originalHandle.Observe($id)
        if ($obs.OriginalExitObserved) {
            $script:childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
            $script:stopDelivered = $true
            return
        }
        [System.Threading.Thread]::Sleep(50)
    }

    # Fallback: forced RequestStop through ResumeArbitrator -> PilotOriginalProcessHandle.RequestStop
    if ($null -ne $script:arbitrator) {
        $null = $script:arbitrator.TryTriggerWatchdogLoss($StopReason)
    }
    $req = $script:originalHandle.RequestStop($id, [uint32]1)
    if ($req.StopDelivery -eq [CtsReliability.PilotOriginalProcessDelivery]::Delivered -or
        $req.Outcome -eq [CtsReliability.PilotOriginalProcessOutcome]::AlreadyExited -or
        (Test-CtsGuardianStopIssued $script:arbitrator)) {
        $script:stopDelivered = $true
    }

    $forceWait = [System.Diagnostics.Stopwatch]::StartNew()
    while ($forceWait.ElapsedMilliseconds -lt 10000) {
        $obs = $script:originalHandle.Observe($id)
        if ($obs.OriginalExitObserved) {
            $script:childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
            $script:stopDelivered = $true
            return
        }
        [System.Threading.Thread]::Sleep(50)
    }
    throw "Child did not exit after forced RequestStop ($StopReason)."
}

try {
    $eventsStream = [System.IO.File]::Open($eventsPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
    $eventsWriter = [System.IO.StreamWriter]::new($eventsStream, [System.Text.UTF8Encoding]::new($false))
    $resultStream = [System.IO.File]::Open($resultPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)

    # Permanently confine this guardian process inside kill-on-close Job object.
    [CtsReliability.PilotSelfJob]::Enter()
    $script:selfFenced = $true
    Write-GuardianEvent @{ type = 'self_fenced'; pid = $PID; role = $role }

    # Verify SHA-256 of every dependency script while holding FileShare.Read before dot-sourcing.
    $depScripts = @(
        'src\PilotCustodyNative.ps1',
        'src\PilotOriginalProcessHandle.ps1',
        'src\PilotFiniteFence.ps1',
        'src\PilotGuestReservation.ps1',
        'src\PilotSuspendedLaunch.ps1',
        'src\PilotTransportAuth.ps1',
        'src\SafePath.ps1',
        'src\CtsTrafficArguments.ps1'
    )
    foreach ($rel in $depScripts) {
        if (-not $scriptHashes.ContainsKey($rel)) {
            throw "Guardian scriptHashes is missing required dependency '$rel'."
        }
        $fullDep = Join-Path $scriptBase $rel
        $depLock = Get-CtsFileSha256Locked -FilePath $fullDep -ExpectedSha256 ([string]$scriptHashes[$rel])
        try {
            . $fullDep
        }
        finally {
            $depLock.Dispose()
        }
    }

    Initialize-CtsPilotCustodyNative
    Initialize-CtsPilotOriginalProcessHandleType
    Initialize-CtsPilotGuestReservationType
    Initialize-CtsPilotSuspendedLaunchType
    Initialize-CtsPilotTransportAuthType
    Initialize-CtsConnectedGuardianNative

    # Verify bundle directory custody and read ACL-protected guardian-secret.bin (never from CLI).
    $bundleCustody = Open-CtsPilotProtectedDirectory -TrustedRoot $bundleDirectory -DirectoryPath $bundleDirectory `
        -RequireAdminOwner:$requireAdminOwner -StrictVolumeRootAcl:$strictVolumeRootAcl
    $bundleCustody.VerifyStillPinned()

    $secretPath = [string]$spec['secretFilePath']
    $secretCustody = Open-CtsPilotProtectedMutableFile -TrustedRoot $bundleDirectory -FilePath $secretPath `
        -IdentityReceipt $spec['secretFileReceipt'] -RequireAdminOwner:$requireAdminOwner -StrictVolumeRootAcl:$strictVolumeRootAcl
    $sStream = $null
    try {
        $secretCustody.VerifyStillPinned()
        $sStream = $secretCustody.BorrowStream()
        if ($sStream.Length -lt 32 -or $sStream.Length -gt 4096) {
            throw 'Guardian secret file length is out of bounds.'
        }
        $secretBytes = New-Object byte[] ([int]$sStream.Length)
        $sStream.Position = 0
        $readDone = 0
        while ($readDone -lt $secretBytes.Length) {
            $n = $sStream.Read($secretBytes, $readDone, $secretBytes.Length - $readDone)
            if ($n -le 0) { throw 'Unexpected EOF reading guardian-secret.bin.' }
            $readDone += $n
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $actualSecretHash = ([BitConverter]::ToString($sha.ComputeHash($secretBytes))).Replace('-', '').ToUpperInvariant()
        }
        finally {
            $sha.Dispose()
        }
        if ($actualSecretHash -cne ([string]$spec['secretSha256']).ToUpperInvariant()) {
            throw 'Guardian secret SHA-256 does not match guardian-spec.json.'
        }
    }
    finally {
        if ($null -ne $sStream) {
            try {
                $wipeLen = [int][Math]::Min([long]$sStream.Length, 4096L)
                if ($wipeLen -gt 0) {
                    $zero = [byte[]]::new($wipeLen)
                    $sStream.Position = 0
                    $sStream.Write($zero, 0, $zero.Length)
                }
                $sStream.SetLength(0)
                $sStream.Flush($true)
            }
            catch {}
        }
        if ($null -ne $secretCustody) {
            try { $secretCustody.Dispose() } catch {}
        }
    }

    $authSession = New-CtsPilotPeerAuthSession `
        -SharedSecret $secretBytes `
        -Role 'Guest' `
        -Direction $role `
        -RunId ([guid]$spec['runId']) `
        -AttemptId ([guid]$spec['attemptId']) `
        -Epoch ([long]$spec['epoch']) `
        -VmId ([guid]$spec['vmId']) `
        -BootId ([guid]$spec['bootId']) `
        -GuardianPin ([guid]$spec['guardianPin'])

    $roleBindingMap = @{
        HostInstallation = [string]$spec['hostInstallation']
        GuestInstallation = [string]$spec['guestInstallation']
        Run = [string]$spec['runId']
        Attempt = [string]$spec['attemptId']
        Epoch = [long]$spec['epoch']
        Role = $role
        Vm = [string]$spec['vmId']
        Boot = [string]$spec['bootId']
        SpecHash = [string]$spec['specHash']
        ExecutableHash = [string]$spec['executableHash']
        GuardianPin = [string]$spec['guardianPin']
        Reservation = [string]$spec['reservationId']
    }

    $reader = $null
    $writer = $null
    if ($pipeMode -ceq 'Stdio') {
        $reader = [System.Console]::In
        $writer = [System.Console]::Out
        Send-GuardianMessage -Writer $writer -Message @{
            type = 'Ready'
            role = $role
            guardianPid = $PID
            selfFenced = $script:selfFenced
            clockFrequency = [long][System.Diagnostics.Stopwatch]::Frequency
        }
    }
    else {
        $pipeName = [string]$spec['pipeName']
        if ($pipeName -cnotmatch '\ActsPilotGuardian-[0-9a-f]{32}\z') {
            throw 'Invalid guardian NamedPipe name.'
        }
        $pipeServer = [CtsReliability.PilotConnectedGuardian.GuardianNative]::CreateProtectedPipeServer($pipeName, $requireAdminOwner)
        Write-GuardianEvent @{ type = 'pipe_listening'; pipeName = $pipeName }
        $pipeServer.WaitForConnection()
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        $reader = [System.IO.StreamReader]::new($pipeServer, $utf8NoBom, $false, 65536, $true)
        $writer = [System.IO.StreamWriter]::new($pipeServer, $utf8NoBom, 65536, $true)
    }

    Write-GuardianEvent @{ type = 'transport_ready'; pipeMode = $pipeMode }

    # Mutual challenge-response authentication phase (mandatory before any other command)
    $challengeMsg = Read-GuardianMessage -Reader $reader
    if ($null -eq $challengeMsg -or $challengeMsg['type'] -cne 'AuthChallenge' -or -not $challengeMsg.ContainsKey('challenge')) {
        throw 'AuthFailed: expected AuthChallenge.'
    }
    $guestChallenge = New-CtsPilotPeerChallenge -Session $authSession
    $guestResponse = New-CtsPilotPeerResponse -Session $authSession -PeerChallenge $challengeMsg['challenge']
    Send-GuardianMessage -Writer $writer -Message @{
        type = 'AuthChallengeResponse'
        challenge = $guestChallenge
        response = $guestResponse
    }

    $authCompleteMsg = Read-GuardianMessage -Reader $reader
    if ($null -eq $authCompleteMsg -or $authCompleteMsg['type'] -cne 'AuthComplete' -or -not $authCompleteMsg.ContainsKey('response')) {
        throw 'AuthFailed: expected AuthComplete.'
    }
    $null = Complete-CtsPilotPeerAuthentication -Session $authSession -PeerResponse $authCompleteMsg['response']
    Write-GuardianEvent @{ type = 'authenticated' }

    Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'AuthReady' -Body @{
        role = $role
        guardianPid = $PID
        selfFenced = $script:selfFenced
        clockFrequency = [long][System.Diagnostics.Stopwatch]::Frequency
        localTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
    })

    # Authenticated command loop
    $keepRunning = $true
    while ($keepRunning) {
        $msg = Read-GuardianMessage -Reader $reader
        if ($null -eq $msg) {
            if ($null -ne $script:originalHandle) {
                $obs = $script:originalHandle.Observe($script:originalHandle.Identity)
                if (-not $obs.OriginalExitObserved) {
                    $reason = 'MonitorLost'
                    Invoke-GracefulAndForcedStop -StopReason 'MonitorLost'
                }
                else {
                    $script:childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
                    if ($reason -eq 'GuardianError') { $reason = 'Exited' }
                }
            }
            break
        }

        # LeaseRenewalGrant is an authenticated PeerAuthSession frame consumed directly by Complete-CtsPilotGuestRenewal.
        if ($msg.ContainsKey('type') -and $msg['type'] -ceq 'AuthFrame' -and
            $msg.ContainsKey('frame') -and ($msg['frame'] -is [hashtable]) -and
            $msg['frame'].ContainsKey('FrameType') -and [string]$msg['frame']['FrameType'] -ceq 'LeaseRenewalGrant') {
            if ($null -eq $guard -or $null -eq $deadlineMonitor) { throw 'ReservationDenied: not claimed.' }
            $nowTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
            $comp = Complete-CtsPilotGuestRenewal -GuestSession $authSession -HostGrantFrame $msg['frame'] -LocalNowTicks $nowTicks
            $acc = $guard.AcceptRenewal($roleBindingMap, [guid]$comp.RenewalId)
            if ($acc.Outcome -ne [PilotGuestReservationOutcome]::Renewed) {
                throw "ReservationDenied: AcceptRenewal returned $($acc.Outcome) ($($acc.Reason))."
            }
            $deadlineMonitor.UpdateDeadline([long]$acc.LeaseDeadlineTimestamp)
            Write-GuardianEvent @{ type = 'renewed'; deadlineTicks = [long]$acc.LeaseDeadlineTimestamp }
            Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'RenewCompleted' -Body @{
                renewed = $true
                deadlineTicks = [long]$acc.LeaseDeadlineTimestamp
            })
            continue
        }

        $env = Read-AuthEnvelope -Message $msg -AllowedTypes @(
            'Claim', 'RenewStart', 'ProbeReadiness',
            'SpendAndLaunch', 'PollStatus', 'StopChild', 'Shutdown'
        )
        $body = $env.Body

        switch -CaseSensitive ($env.FrameType) {
            'Claim' {
                if ($null -ne $guard) { throw 'ReservationDenied: guard already claimed.' }
                $hostUseReceipt = $body['hostUseReceipt']
                $leaseDurationMs = [long]$body['leaseDurationMs']
                $maxLeaseMs = [long]$spec['maxLeaseMs']
                $maxListenerAgeMs = [long]$spec['maxListenerAgeMs']
                if ($leaseDurationMs -le 0 -or $leaseDurationMs -gt $maxLeaseMs) {
                    throw 'ReservationDenied: requested lease duration exceeds maxLeaseMs.'
                }
                $freq = [long][System.Diagnostics.Stopwatch]::Frequency
                $ticksPerMs = [long][Math]::Floor($freq / 1000)
                if ($ticksPerMs -le 0) { $ticksPerMs = 1 }
                $maxLeaseTicks = [long]($maxLeaseMs * $ticksPerMs)
                $maxListenerTicks = [long]($maxListenerAgeMs * $ticksPerMs)
                $nowTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
                $leaseDeadlineTicks = [long]($nowTicks + ($leaseDurationMs * $ticksPerMs))

                $origServer = $null
                if ($role -ceq 'Client') {
                    if (-not $body.ContainsKey('originalServer') -or $null -eq $body['originalServer']) {
                        throw 'ReservationDenied: Client Claim requires originalServer started binding.'
                    }
                    $origServer = ConvertTo-FiniteStartedBindingFromHashtable -Map $body['originalServer']
                    $serverStartedBinding = $origServer
                }

                $guard = New-CtsPilotGuestReservationGuardConnected `
                    -TrustedRootPath ([string]$spec['reservationDirectory']) `
                    -FileReceipt $spec['reservationFileReceipt'] `
                    -Binding $roleBindingMap `
                    -HostUseReceipt $hostUseReceipt `
                    -OriginalServer $origServer `
                    -LeaseDeadlineTimestamp $leaseDeadlineTicks `
                    -MaximumLeaseTicks $maxLeaseTicks `
                    -MaximumListenerAgeTicks $maxListenerTicks `
                    -RequireAdminOwner:$requireAdminOwner `
                    -StrictVolumeRootAcl:$strictVolumeRootAcl `
                    -ConnectedContract

                $arbitrator = New-CtsPilotSuspendedResumeArbitrator
                # Catch #2: Wrap Timer in pure-CLR GuardianDeadlineMonitor checking Stopwatch.GetTimestamp() >= Volatile.Read(deadline)
                $deadlineMonitor = [CtsReliability.PilotConnectedGuardian.GuardianDeadlineMonitor]::new(
                    $arbitrator, $leaseDeadlineTicks, 50)

                Write-GuardianEvent @{ type = 'claimed'; deadlineTicks = $leaseDeadlineTicks }
                Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'Claimed' -Body @{
                    claimed = $true
                    deadlineTicks = $leaseDeadlineTicks
                    clockFrequency = $freq
                })
            }

            'RenewStart' {
                if ($null -eq $guard -or $null -eq $deadlineMonitor) { throw 'ReservationDenied: not claimed.' }
                if (-not $deadlineMonitor.CheckNow()) { throw 'LeaseExpired: guardian deadline monitor expired.' }
                $chal = $guard.IssueRenewalChallenge()
                if ($chal.Outcome -ne [PilotGuestReservationOutcome]::RenewalChallengeIssued) {
                    throw "ReservationDenied: IssueRenewalChallenge returned $($chal.Outcome) ($($chal.Reason))."
                }
                $nowTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
                $bridgedFrame = New-CtsPilotBridgedRenewalChallenge `
                    -Session $authSession `
                    -RenewalId ([guid]$chal.Challenge) `
                    -LocalNowTicks $nowTicks `
                    -CurrentDeadlineTicks ([long]$chal.LeaseDeadlineTimestamp) `
                    -CandidateDeadlineTicks ([long]$chal.ChallengeDeadlineTimestamp)

                Send-GuardianMessage -Writer $writer -Message @{
                    type = 'AuthFrame'
                    frame = $bridgedFrame
                }
            }

            'StopChild' {
                $mode = if ($body.ContainsKey('mode')) { [string]$body['mode'] } else { 'Graceful' }
                $stopReason = if ($body.ContainsKey('reason') -and -not [string]::IsNullOrWhiteSpace([string]$body['reason'])) { [string]$body['reason'] } else { 'StopRequested' }
                $alreadyExited = $false
                if ($null -ne $originalHandle) {
                    $preObs = $originalHandle.Observe($originalHandle.Identity)
                    if ($preObs.OriginalExitObserved) {
                        $alreadyExited = $true
                        $childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$preObs.ExitCode)
                        if ($reason -eq 'GuardianError') { $reason = 'Exited' }
                    }
                }
                if (-not $alreadyExited) {
                    if ($mode -ceq 'Force') {
                        $stopRequested = $true
                        if ($null -ne $arbitrator) { $null = $arbitrator.TryTriggerWatchdogLoss($stopReason) }
                        if ($null -ne $originalHandle) {
                            $req = $originalHandle.RequestStop($originalHandle.Identity, [uint32]1)
                            if ($req.StopDelivery -eq [CtsReliability.PilotOriginalProcessDelivery]::Delivered -or
                                $req.Outcome -eq [CtsReliability.PilotOriginalProcessOutcome]::AlreadyExited -or
                                (Test-CtsGuardianStopIssued $arbitrator)) {
                                $stopDelivered = $true
                            }
                            $fw = [System.Diagnostics.Stopwatch]::StartNew()
                            while ($fw.ElapsedMilliseconds -lt 10000) {
                                $obs = $originalHandle.Observe($originalHandle.Identity)
                                if ($obs.OriginalExitObserved) {
                                    $childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
                                    break
                                }
                                [System.Threading.Thread]::Sleep(50)
                            }
                        }
                    }
                    else {
                        Invoke-GracefulAndForcedStop -StopReason $stopReason
                    }
                    if ($reason -eq 'GuardianError') { $reason = $stopReason }
                }
                Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'StopCompleted' -Body @{
                    childProcessId = $childProcessId
                    childStartFileTime = $childStartFileTime
                    childExitCode = $childExitCode
                    reason = $reason
                    selfFenced = $script:selfFenced
                    stopRequested = $stopRequested
                    stopDelivered = $stopDelivered
                    startId = $startIdOut
                    childPin = $childPinOut
                    startedBinding = $script:startedBindingWire
                })
            }

            'ProbeReadiness' {
                if ($null -eq $guard -or $null -eq $deadlineMonitor) { throw 'ProbeFailed: not claimed.' }
                if (-not $deadlineMonitor.CheckNow()) { throw 'LeaseExpired: deadline expired before probe.' }
                $probeNonce = [string]$body['probeNonce']
                if ($probeNonce -cnotmatch '\A[0-9a-f]{32}\z' -or -not $seenProbeNonces.Add($probeNonce)) {
                    throw 'ProbeFailed: ProbeNonce must be a unique 32-hex nonce.'
                }

                if ($role -ceq 'Server') {
                    if ($null -eq $childProcessId) { throw 'ProbeFailed: Server child has not launched.' }
                    $srvAddr = [string]$body['serverAddress']
                    $srvPort = [int]$body['serverPort']
                    $expectedIp = [System.Net.IPAddress]::Parse($srvAddr)
                    $conns = @(Get-CimInstance -Namespace 'root\StandardCimv2' -ClassName 'MSFT_NetTCPConnection' `
                        -Filter "State = 2 AND LocalPort = $srvPort" -ErrorAction Stop)
                    $matched = @($conns | Where-Object {
                        $lip = $null
                        [System.Net.IPAddress]::TryParse([string]$_.LocalAddress, [ref]$lip) -and
                        $lip.Equals($expectedIp) -and [int]$_.OwningProcess -eq [int]$childProcessId
                    })
                    $listening = ($matched.Count -gt 0)
                    $obsTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
                    Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'ProbeReadinessResponse' -Body @{
                        probeNonce = $probeNonce
                        role = 'Server'
                        listening = $listening
                        ready = $listening
                        address = $srvAddr
                        port = $srvPort
                        childProcessId = [int]$childProcessId
                        observedTicks = $obsTicks
                    })
                }
                else {
                    $srvAddr = [string]$body['serverAddress']
                    $cliAddr = if ($body.ContainsKey('clientAddress') -and $null -ne $body['clientAddress']) { [string]$body['clientAddress'] } else { '' }
                    $probePort = if ($body.ContainsKey('probePort')) { [int]$body['probePort'] } else { 0 }
                    $probeTimeoutMs = if ($body.ContainsKey('probeTimeoutMs')) { [int]$body['probeTimeoutMs'] } else { 3000 }
                    if ($probeTimeoutMs -lt 100 -or $probeTimeoutMs -gt 30000) { $probeTimeoutMs = 3000 }

                    $ready = $false
                    $probeMode = ''
                    $probeDetail = ''
                    if ($probePort -gt 0) {
                        $probeMode = 'TcpConnect'
                        $tcp = $null
                        try {
                            $targetIp = [System.Net.IPAddress]::Parse($srvAddr)
                            if (-not [string]::IsNullOrEmpty($cliAddr)) {
                                $localEp = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($cliAddr), 0)
                                $tcp = [System.Net.Sockets.TcpClient]::new($localEp)
                            }
                            else {
                                $tcp = [System.Net.Sockets.TcpClient]::new($targetIp.AddressFamily)
                            }
                            $ar = $tcp.BeginConnect($targetIp, $probePort, $null, $null)
                            $signaled = $ar.AsyncWaitHandle.WaitOne($probeTimeoutMs)
                            if ($signaled) {
                                $tcp.EndConnect($ar)
                                $ready = $tcp.Connected
                            }
                            else {
                                $probeDetail = "TcpConnect timed out after $probeTimeoutMs ms."
                            }
                        }
                        catch {
                            $probeDetail = $_.Exception.Message
                        }
                        finally {
                            if ($null -ne $tcp) { $tcp.Close() }
                        }
                    }
                    else {
                        # ProbePort == 0: MUST NOT touch target TCP port (avoid incrementing ctsTraffic -ServerExitLimit).
                        # Verify Route + ICMP Echo + Neighbor entry.
                        $probeMode = 'RouteIcmpNeighbor'
                        $targetIp = [System.Net.IPAddress]::Parse($srvAddr)
                        $family = if ($targetIp.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { 'IPv6' } else { 'IPv4' }
                        $routeResults = @(Find-NetRoute -RemoteIPAddress $srvAddr -ErrorAction Stop)
                        $addrs = @($routeResults | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetIPAddress' })
                        $routes = @($routeResults | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' })
                        if ($addrs.Count -ne 1 -or $routes.Count -ne 1 -or $addrs[0].InterfaceIndex -ne $routes[0].InterfaceIndex) {
                            throw 'ProbeFailed: Client Find-NetRoute did not resolve a unique source address and route.'
                        }
                        if (-not [string]::IsNullOrEmpty($cliAddr)) {
                            $expectedCliIp = [System.Net.IPAddress]::Parse($cliAddr)
                            $selectedIp = [System.Net.IPAddress]::Parse([string]$addrs[0].IPAddress)
                            if (-not $selectedIp.Equals($expectedCliIp)) {
                                throw "ProbeFailed: Selected route source '$($addrs[0].IPAddress)' does not match ClientAddress '$cliAddr'."
                            }
                        }
                        $adapter = Get-NetAdapter -InterfaceIndex ([int]$addrs[0].InterfaceIndex) -ErrorAction Stop
                        if ($adapter.Status -ine 'Up') {
                            throw "ProbeFailed: Client adapter '$($adapter.Name)' status is '$($adapter.Status)'."
                        }
                        $ping = [System.Net.NetworkInformation.Ping]::new()
                        try {
                            $reply = $ping.Send($targetIp, $probeTimeoutMs)
                            if ($reply.Status -ne [System.Net.NetworkInformation.IPStatus]::Success) {
                                $probeDetail = "ICMP Echo failed with status $($reply.Status)."
                            }
                            else {
                                $neighbors = @(Get-NetNeighbor -AddressFamily $family -InterfaceIndex ([int]$addrs[0].InterfaceIndex) -IPAddress $srvAddr -ErrorAction SilentlyContinue)
                                $validNeighbor = @($neighbors | Where-Object { $_.State -ne 'Unreachable' })
                                if ($validNeighbor.Count -ge 1) {
                                    $ready = $true
                                    $probeDetail = "NeighborState=$($validNeighbor[0].State)"
                                }
                                else {
                                    $probeDetail = 'Neighbor entry missing or Unreachable after ICMP Echo.'
                                }
                            }
                        }
                        finally {
                            $ping.Dispose()
                        }
                    }

                    $obsTicks = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
                    if ($ready) {
                        $lastClientProbeTicks = $obsTicks
                        $lastClientProbeNonce = $probeNonce
                    }
                    Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'ProbeReadinessResponse' -Body @{
                        probeNonce = $probeNonce
                        role = 'Client'
                        ready = $ready
                        probeMode = $probeMode
                        detail = $probeDetail
                        observedTicks = $obsTicks
                    })
                }
            }

            'SpendAndLaunch' {
                if ($null -eq $guard -or $null -eq $deadlineMonitor -or $null -eq $arbitrator) {
                    throw 'LaunchFailed: guardian must Claim before SpendAndLaunch.'
                }
                if ($null -ne $launchResult) { throw 'LaunchFailed: child already launched.' }
                if (-not $deadlineMonitor.CheckNow()) { throw 'LeaseExpired: deadline expired before launch.' }

                $startId = [guid]$body['startId']
                $childPin = [guid]$body['childPin']

                if ($role -ceq 'Client') {
                    if ($lastClientProbeTicks -le 0 -or [string]::IsNullOrEmpty($lastClientProbeNonce)) {
                        throw 'ProbeFailed: Client pre-spend readiness probe has not succeeded.'
                    }
                }

                $exePath = [string]$spec['executablePath']
                $exeRoot = if ($spec.ContainsKey('executableTrustedRoot') -and -not [string]::IsNullOrWhiteSpace([string]$spec['executableTrustedRoot'])) {
                    [string]$spec['executableTrustedRoot']
                } else {
                    Split-Path -Parent $exePath
                }
                if (-not $spec.ContainsKey('executableReceipt')) {
                    throw 'LaunchFailed: guardian-spec.json is missing executableReceipt.'
                }
                $rawExeReceipt = $spec['executableReceipt']
                $exeReceipt = @{
                    VolumeGuid = [string]$rawExeReceipt['VolumeGuid']
                    DirectoryFileId = [string]$rawExeReceipt['DirectoryFileId']
                    FileId = [string]$rawExeReceipt['FileId']
                    ByteLength = [long]$rawExeReceipt['ByteLength']
                    Sha256 = ([string]$rawExeReceipt['Sha256']).ToUpperInvariant()
                }
                # Argument policy is bound to the image, decided before the executable is opened: argumentPolicy 'ctsTraffic'
                # (ordinal) selects the registry gate; any other value is refused for every image; the ctsTraffic.exe image
                # (file name folded with an ASCII-only A-Z fold, trailing dots and spaces ignored as Windows does, a '~' or ':' in the
                # file name treated as a possible alias of it) REQUIRES the policy; other images use the generic join with no policy.
                $argumentPolicy = if ($spec.ContainsKey('argumentPolicy')) { $spec['argumentPolicy'] } else { $null }
                if ($null -ne $argumentPolicy -and ($argumentPolicy -isnot [string] -or -not [string]::Equals($argumentPolicy, 'ctsTraffic', [System.StringComparison]::Ordinal))) {
                    throw 'LaunchFailed: guardian-spec.json argumentPolicy has an unknown value.'
                }
                $registryGate = $null -ne $argumentPolicy
                $exeLeaf = $exePath.Substring($exePath.LastIndexOfAny([char[]]@([char]92, [char]47)) + 1).TrimEnd([char[]]@([char]46, [char]32))
                $foldedLeaf = [System.Text.StringBuilder]::new()
                foreach ($leafChar in $exeLeaf.ToCharArray()) {
                    $leafCode = [int]$leafChar
                    if ($leafCode -ge 65 -and $leafCode -le 90) { $leafCode += 32 }
                    [void]$foldedLeaf.Append([char]$leafCode)
                }
                $imageIsCtsTraffic = [string]::Equals($foldedLeaf.ToString(), 'ctstraffic.exe', [System.StringComparison]::Ordinal) -or
                    $exeLeaf.IndexOfAny([char[]]@([char]126, [char]58)) -ge 0
                if ($imageIsCtsTraffic -and -not $registryGate) {
                    throw 'LaunchFailed: guardian-spec.json argumentPolicy ctsTraffic is required for the ctsTraffic.exe image.'
                }
                $exeCustody = Open-CtsPilotVerifiedExecutable -TrustedRoot $exeRoot -FilePath $exePath `
                    -Receipt $exeReceipt -RequireAdminOwner:$requireAdminOwner -StrictVolumeRootAcl:$strictVolumeRootAcl

                try { $argString = ConvertTo-CtsWindowsCommandLine -Argv @($spec['arguments']) -CtsTrafficRegistry:$registryGate -ApplicationPath $exePath }
                catch { throw "LaunchFailed: argument vector rejected at the launch boundary: $($_.Exception.Message)" }
                $baselineEnv = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
                $baselineEnv['SystemRoot'] = 'C:\Windows'
                $baselineEnv['WINDIR'] = 'C:\Windows'
                $baselineEnv['SystemDrive'] = 'C:'
                $baselineEnv['PATH'] = 'C:\Windows\System32;C:\Windows'
                $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($bk in $baselineEnv.Keys) {
                    $childEnv[$bk] = $baselineEnv[$bk]
                }
                if ($spec.ContainsKey('environmentVariables') -and $null -ne $spec['environmentVariables']) {
                    $specEnv = $spec['environmentVariables']
                    if ($specEnv -isnot [System.Collections.IDictionary] -or $specEnv.Count -ne $baselineEnv.Count) {
                        throw 'LaunchFailed: guardian-spec.json environmentVariables must match the fixed Windows baseline.'
                    }
                    foreach ($envKey in $specEnv.Keys) {
                        $k = $envKey -as [string]
                        $v = $specEnv[$envKey] -as [string]
                        if ([string]::IsNullOrEmpty($k) -or $null -eq $v -or -not $baselineEnv.Contains($k) -or $v -cne $baselineEnv[$k]) {
                            throw 'LaunchFailed: guardian-spec.json environmentVariables must match the fixed Windows baseline.'
                        }
                    }
                }
                $launchSpec = New-CtsPilotLaunchSpec -ApplicationPath $exePath -Arguments $argString `
                    -WorkingDirectory ([string]$spec['workingDirectory']) -EnvironmentVariables $childEnv
                if ($launchSpec.SpecSha256 -cne ([string]$spec['specHash']).ToUpperInvariant()) {
                    throw 'LaunchFailed: LaunchSpec SHA-256 mismatch.'
                }

                $finiteRoleBinding = [CtsFiniteBinding]::new()
                $finiteRoleBinding.Run = [guid]$spec['runId']
                $finiteRoleBinding.Attempt = [guid]$spec['attemptId']
                $finiteRoleBinding.Epoch = [long]$spec['epoch']
                $finiteRoleBinding.Role = [CtsFiniteRole]$role
                $finiteRoleBinding.Vm = [guid]$spec['vmId']
                $finiteRoleBinding.Boot = [guid]$spec['bootId']
                $finiteRoleBinding.SpecHash = $launchSpec.SpecSha256
                $finiteRoleBinding.ExecutableHash = $exeCustody.ContentReceipt.Sha256
                $finiteRoleBinding.GuardianPin = [guid]$spec['guardianPin']
                $finiteRoleBinding.Reservation = [guid]$spec['reservationId']

                $script:pendingHostUseReceipt = $body['hostUseReceipt']
                $createNewGroup = $spec.ContainsKey('createNewProcessGroup') -and [bool]$spec['createNewProcessGroup']
                $stdoutRedirectPath = if ($spec.ContainsKey('stdoutPath') -and $null -ne $spec['stdoutPath']) { [string]$spec['stdoutPath'] } else { '' }
                $stderrRedirectPath = if ($spec.ContainsKey('stderrPath') -and $null -ne $spec['stderrPath']) { [string]$spec['stderrPath'] } else { '' }
                $suspendedSession = Start-CtsPilotSuspendedSession `
                    -Custody $exeCustody `
                    -LaunchSpec $launchSpec `
                    -RoleBinding $finiteRoleBinding `
                    -StartId $startId `
                    -ChildPin $childPin `
                    -CreateNewProcessGroup:$createNewGroup `
                    -StdoutPath $stdoutRedirectPath `
                    -StderrPath $stderrRedirectPath

                $preResumeGate = {
                    if (-not $script:deadlineMonitor.CheckNow()) {
                        throw 'LeaseExpired: guardian deadline monitor triggered before ResumeThread.'
                    }
                    $listenerObj = if ($script:role -ceq 'Client') { $script:serverStartedBinding } else { $null }
                    $listenerTicks = if ($script:role -ceq 'Client') { $script:lastClientProbeTicks } else { [long]0 }
                    $spend = $script:guard.ReserveNativeCreateIntent(
                        $script:roleBindingMap,
                        $script:pendingHostUseReceipt,
                        $script:exeCustody,
                        $listenerObj,
                        $listenerTicks)
                    if ($spend.Outcome -ne [PilotGuestReservationOutcome]::NativeCreateIntentRecorded) {
                        throw "ReservationDenied: ReserveNativeCreateIntent returned $($spend.Outcome) ($($spend.Reason))."
                    }
                }

                $launchResult = Complete-CtsPilotSuspendedLaunch `
                    -Session $suspendedSession `
                    -Arbitrator $arbitrator `
                    -PreResumeGate $preResumeGate

                $originalHandle = $launchResult.OriginalProcessHandle
                $bind = $guard.BindOriginalChild($launchResult.StartedBinding)
                if ($bind.Outcome -ne [PilotGuestReservationOutcome]::OriginalChildBound) {
                    $null = $arbitrator.TryTriggerWatchdogLoss('BindFailed')
                    throw "ReservationDenied: BindOriginalChild returned $($bind.Outcome) ($($bind.Reason))."
                }

                $childProcessId = [int]$launchResult.ProcessId
                $childStartFileTime = '0x{0:x16}' -f ([long]$launchResult.CreationFileTimeUtc)
                $verifiedNtPath = [string]$launchResult.VerifiedNtPath
                $verifiedDosPath = [string]$launchResult.VerifiedDosPath
                $childIsWow64 = [bool]$launchResult.ChildIsWow64
                $startIdOut = $startId.ToString('D')
                $childPinOut = $childPin.ToString('D')

                Write-GuardianEvent @{
                    type = 'child_started'
                    childProcessId = $childProcessId
                    childStartFileTime = $childStartFileTime
                    verifiedDosPath = $verifiedDosPath
                }

                $startedBindingWire = @{
                    Binding = @{
                        Run = $launchResult.StartedBinding.Binding.Run.ToString('D')
                        Attempt = $launchResult.StartedBinding.Binding.Attempt.ToString('D')
                        Epoch = [long]$launchResult.StartedBinding.Binding.Epoch
                        Role = $launchResult.StartedBinding.Binding.Role.ToString()
                        Vm = $launchResult.StartedBinding.Binding.Vm.ToString('D')
                        Boot = $launchResult.StartedBinding.Binding.Boot.ToString('D')
                        SpecHash = $launchResult.StartedBinding.Binding.SpecHash
                        ExecutableHash = $launchResult.StartedBinding.Binding.ExecutableHash
                        GuardianPin = $launchResult.StartedBinding.Binding.GuardianPin.ToString('D')
                        Reservation = $launchResult.StartedBinding.Binding.Reservation.ToString('D')
                    }
                    Start = $launchResult.StartedBinding.Start.ToString('D')
                    ChildPin = $launchResult.StartedBinding.ChildPin.ToString('D')
                    Created = [long]$launchResult.StartedBinding.Created
                }

                Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'ChildStarted' -Body @{
                    childProcessId = $childProcessId
                    childStartFileTime = $childStartFileTime
                    verifiedNtPath = $verifiedNtPath
                    verifiedDosPath = $verifiedDosPath
                    childIsWow64 = $childIsWow64
                    selfFenced = $script:selfFenced
                    startedBinding = $startedBindingWire
                })
            }

            'PollStatus' {
                $exited = $false
                $lost = $false
                if ($null -ne $deadlineMonitor -and -not $deadlineMonitor.CheckNow()) {
                    $lost = $true
                    $reason = $deadlineMonitor.LossReason
                    if ($arbitrator.PostResumeStopIssued) {
                        $stopRequested = $true
                        if (Test-CtsGuardianStopIssued $arbitrator) { $stopDelivered = $true }
                    }
                }
                if ($null -ne $guard) {
                    $tick = $guard.Tick()
                    if ($tick.Outcome -ne [PilotGuestReservationOutcome]::LeaseValid -and -not $lost) {
                        $lost = $true
                        $reason = if (-not [string]::IsNullOrEmpty($tick.Reason)) { $tick.Reason } else { 'WatchdogLost' }
                        if ($null -ne $arbitrator) {
                            $null = $arbitrator.TryTriggerWatchdogLoss($reason)
                            if ($arbitrator.PostResumeStopIssued) {
                                $stopRequested = $true
                                if (Test-CtsGuardianStopIssued $arbitrator) { $stopDelivered = $true }
                            }
                        }
                    }
                }
                if ($null -ne $originalHandle) {
                    $obs = $originalHandle.Observe($originalHandle.Identity)
                    if ($obs.OriginalExitObserved) {
                        $exited = $true
                        $childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
                        if (-not $lost -and -not $stopRequested) {
                            $reason = 'Exited'
                        }
                    }
                }
                Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'Status' -Body @{
                    exited = $exited
                    lost = $lost
                    reason = $reason
                    childProcessId = $childProcessId
                    childStartFileTime = $childStartFileTime
                    childExitCode = $childExitCode
                    selfFenced = $script:selfFenced
                    stopRequested = $stopRequested
                    stopDelivered = $stopDelivered
                })
            }

            'Shutdown' {
                if ($null -ne $originalHandle) {
                    $obs = $originalHandle.Observe($originalHandle.Identity)
                    if ($obs.OriginalExitObserved) {
                        $childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
                        if ($reason -eq 'GuardianError' -and -not $stopRequested) { $reason = 'Exited' }
                    }
                    else {
                        if ($reason -eq 'GuardianError') { $reason = 'StopRequested' }
                        Invoke-GracefulAndForcedStop -StopReason $reason
                    }
                }
                elseif ($reason -eq 'GuardianError') {
                    $reason = 'Exited'
                }

                Send-GuardianMessage -Writer $writer -Message (New-AuthEnvelope -FrameType 'FinalResult' -Body @{
                    ChildProcessId = $childProcessId
                    ChildStartFileTime = $childStartFileTime
                    ChildExitCode = $childExitCode
                    Reason = $reason
                    SelfFenced = $script:selfFenced
                    StopRequested = $stopRequested
                    StopDelivered = $stopDelivered
                    Detail = $detail
                    GuardianProcessId = $PID
                    StartId = $startIdOut
                    ChildPin = $childPinOut
                    StartedBinding = $script:startedBindingWire
                })
                $keepRunning = $false
                break
            }
        }
    }
}
catch {
    $detail = $_.Exception.Message
    if ($detail -like 'AuthFailed:*') { $reason = 'AuthFailed' }
    elseif ($detail -like 'LeaseExpired:*') { $reason = 'LeaseExpired' }
    elseif ($detail -like 'ReservationDenied:*') { $reason = 'ReservationDenied' }
    elseif ($detail -like 'ProbeFailed:*') { $reason = 'ProbeFailed' }
    elseif ($detail -like 'LaunchFailed:*') { $reason = 'LaunchFailed' }
    elseif ($detail -like 'MonitorLost:*') { $reason = 'MonitorLost' }
    else { $reason = 'GuardianError' }
    Write-GuardianEvent @{ type = 'error'; reason = $reason; detail = $detail }
}
finally {
    if ($null -ne $deadlineMonitor) {
        try { $deadlineMonitor.Dispose() } catch {}
    }
    if ($null -ne $originalHandle) {
        try {
            $obs = $originalHandle.Observe($originalHandle.Identity)
            if (-not $obs.OriginalExitObserved) {
                $stopRequested = $true
                if ($null -ne $arbitrator) { $null = $arbitrator.TryTriggerWatchdogLoss($reason) }
                $req = $originalHandle.RequestStop($originalHandle.Identity, [uint32]1)
                if ($req.StopDelivery -eq [CtsReliability.PilotOriginalProcessDelivery]::Delivered -or
                    $req.Outcome -eq [CtsReliability.PilotOriginalProcessOutcome]::AlreadyExited -or
                    (Test-CtsGuardianStopIssued $arbitrator)) {
                    $stopDelivered = $true
                }
                $fw = [System.Diagnostics.Stopwatch]::StartNew()
                while ($fw.ElapsedMilliseconds -lt 10000) {
                    $obs = $originalHandle.Observe($originalHandle.Identity)
                    if ($obs.OriginalExitObserved) {
                        $childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
                        break
                    }
                    [System.Threading.Thread]::Sleep(50)
                }
            }
            else {
                $childExitCode = ConvertTo-SignedInt32 -Value ([uint32]$obs.ExitCode)
            }
        }
        catch {}
        try { $originalHandle.Dispose() } catch {}
    }
    if ($null -ne $suspendedSession) { try { $suspendedSession.Dispose() } catch {} }
    if ($null -ne $guard) { try { $guard.Dispose() } catch {} }
    if ($null -ne $exeCustody) { try { $exeCustody.Dispose() } catch {} }
    if ($null -ne $secretCustody) { try { $secretCustody.Dispose() } catch {} }
    if ($null -ne $bundleCustody) { try { $bundleCustody.Dispose() } catch {} }
    if ($null -ne $authSession) { try { $authSession.Dispose() } catch {} }
    if ($null -ne $pipeServer) { try { $pipeServer.Dispose() } catch {} }

    $finalResult = [ordered]@{
        ChildProcessId = $childProcessId
        ChildStartFileTime = $childStartFileTime
        ChildExitCode = $childExitCode
        Reason = $reason
        SelfFenced = $script:selfFenced
        StopRequested = $stopRequested
        StopDelivered = $stopDelivered
        Detail = $detail
        GuardianProcessId = $PID
        Role = $role
        RunId = [string]$spec['runId']
        AttemptId = [string]$spec['attemptId']
        Epoch = [long]$spec['epoch']
        StartId = $startIdOut
        ChildPin = $childPinOut
        VerifiedNtPath = $verifiedNtPath
        VerifiedDosPath = $verifiedDosPath
        ChildIsWow64 = $childIsWow64
        StartedBinding = $startedBindingWire
    }

    if ($null -ne $secretBytes -and $secretBytes.Length -gt 0) {
        $hmac = $null
        try {
            $inv = [System.Globalization.CultureInfo]::InvariantCulture
            $canonRunId = [string]$finalResult['RunId']
            $canonAttemptId = [string]$finalResult['AttemptId']
            $canonEpoch = ([long]$finalResult['Epoch']).ToString($inv)
            $canonRole = [string]$finalResult['Role']
            $canonStartId = if ($null -ne $startIdOut) { [string]$startIdOut } else { '' }
            $canonChildPin = if ($null -ne $childPinOut) { [string]$childPinOut } else { '' }
            $canonPid = if ($null -ne $childProcessId) { ([long]$childProcessId).ToString($inv) } else { '' }
            $canonStartFt = if ($null -ne $childStartFileTime) { [string]$childStartFileTime } else { '' }
            $canonExitCode = if ($null -ne $childExitCode) { ([long]$childExitCode).ToString($inv) } else { '' }
            $canonReason = if ($null -ne $reason) { [string]$reason } else { '' }
            $canonStartedCreated = ''
            $canonStartedSpecHash = ''
            if ($null -ne $startedBindingWire -and ($startedBindingWire -is [System.Collections.IDictionary])) {
                if ($startedBindingWire.Contains('Created') -and $null -ne $startedBindingWire['Created']) {
                    $canonStartedCreated = ([long]$startedBindingWire['Created']).ToString($inv)
                }
                if ($startedBindingWire.Contains('Binding') -and ($startedBindingWire['Binding'] -is [System.Collections.IDictionary]) -and
                    $startedBindingWire['Binding'].Contains('SpecHash') -and $null -ne $startedBindingWire['Binding']['SpecHash']) {
                    $canonStartedSpecHash = [string]$startedBindingWire['Binding']['SpecHash']
                }
            }
            $canonicalResult = "CTS-FINAL-RESULT/1|$canonRunId|$canonAttemptId|$canonEpoch|$canonRole|$canonStartId|$canonChildPin|$canonPid|$canonStartFt|$canonExitCode|$canonReason|$canonStartedCreated|$canonStartedSpecHash"
            $canonicalBytes = [System.Text.Encoding]::UTF8.GetBytes($canonicalResult)
            $hmac = [System.Security.Cryptography.HMACSHA256]::new($secretBytes)
            $macBytes = $hmac.ComputeHash($canonicalBytes)
            $finalResult['ResultHmacSha256'] = ([BitConverter]::ToString($macBytes)).Replace('-', '').ToUpperInvariant()
        }
        catch {}
        finally {
            if ($null -ne $hmac) { $hmac.Dispose() }
            [Array]::Clear($secretBytes, 0, $secretBytes.Length)
            $secretBytes = $null
        }
    }

    if ($null -ne $eventsWriter) {
        try {
            Write-GuardianEvent @{ type = 'finished'; reason = $reason; childExitCode = $childExitCode; stopRequested = $stopRequested; stopDelivered = $stopDelivered }
        }
        catch {}
        try { $eventsWriter.Dispose() } catch {}
    }
    if ($null -ne $resultStream) {
        try {
            $resBytes = [System.Text.Encoding]::UTF8.GetBytes(($finalResult | ConvertTo-Json -Compress -Depth 10))
            $resultStream.Write($resBytes, 0, $resBytes.Length)
            $resultStream.Flush($true)
        }
        catch {}
        try { $resultStream.Dispose() } catch {}
    }
    try { [System.Console]::Out.Flush() } catch {}
    try { [System.Console]::Error.Flush() } catch {}
}

if ($reason -cne 'Exited') { exit 1 }
exit 0
