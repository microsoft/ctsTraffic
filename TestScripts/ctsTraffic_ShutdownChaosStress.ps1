#Requires -Version 5.1

<#
.SYNOPSIS
    Shutdown chaos stress harness for ctsTraffic across IOCP, ReadWriteFile, RioIocp,
    blocking accept/connect, paced/burst timers, and UDP MediaStream under cdb.exe.

.DESCRIPTION
    Purpose:
        Standalone shutdown-chaos stress runner (not intended to be dot-sourced) that
        exercises abrupt and scheduled shutdown races across six scenarios (T1-T6) and
        up to six build tiers (Verifier, Debug, Asan, Release, Win32Debug, Win32Release).
        Every round runs server and client peers under cdb.exe (when -CdbPath exists)
        via a lightweight helper launcher (LaunchTarget.exe) that isolates each target
        ctsTraffic process in its own hidden console and Win32 process group. This lets
        SendCtrlBreak.exe deliver CTRL_BREAK_EVENT directly to a target without ever
        interrupting cdb.exe or the parent harness, even in headless/redirected terminals.
        Supports three randomized interrupt modes (-TimeLimit, isolated CTRL_BREAK_EVENT,
        and asymmetric peer hard-kill with clean survivor teardown), proportional time
        budgeting across tiers (-DurationMinutes, default 80, overnight-ready), stop-early
        failure capping (-MaxFailures, default 5), and a fast preflight (-SelfTest).
        TCP rounds using blocking -Conn:connect (T2 when connect is selected, and T4
        when an active client is spawned) cap client -Connections to 1..8 and apply a
        minimum 90s deadlock-detection watchdog grace ([Math]::Max($GraceSeconds, 90))
        to allow real-world blocking connect()/teardown completion; ConnectEx concurrency
        and fail-fast -SelfTest grace are unchanged.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ on 64-bit Windows.
        - Inbox .NET Framework 4.x C# compiler (csc.exe under Framework64 or Framework)
          available to build small per-run helper executables in -OutputRoot\bin.
        - Built ctsTraffic.exe binaries present for every requested entry in -Tiers
          (unless -SkipMissingTiers is specified):
            * Verifier     : <RepoRoot>\x64\Release\ctsTraffic.exe (+ optional .pdb)
            * Release      : <RepoRoot>\x64\Release\ctsTraffic.exe
            * Debug        : <RepoRoot>\x64\Debug\ctsTraffic.exe
            * Asan         : -AsanExePath (default %TEMP%\ctsTraffic_asan_x64\ctsTraffic.exe)
            * Win32Debug   : <RepoRoot>\Win32\Debug\ctsTraffic.exe
            * Win32Release : <RepoRoot>\Win32\Release\ctsTraffic.exe
        - For Verifier tier, Application Verifier IFEO settings should already be
          configured for ctsTraffic_verifier.exe (inspected read-only; never modified).
        - Debugger at -CdbPath (default c:\debuggers\cdb.exe) for automatic crash and
          non-invasive (-pv) hang full-memory dumps. Required for -SelfTest; if absent
          in normal mode, the harness logs a warning and falls back to dbghelp.dll
          MiniDumpWriteDump on hangs.
        - Loopback 127.0.0.1 TCP/UDP ports available in range 44500..49500 and adequate
          free disk space under -OutputRoot for full-memory dumps when failures occur.
        - No elevation required unless inspecting protected processes; never modifies
          registry/IFEO or host configuration.

    Post-conditions:
        - Creates -OutputRoot with bin\ (staged ctsTraffic_verifier.exe + ctsTraffic.pdb
          and helper executables) and config.json; normal chaos runs also write runs.csv,
          summary.json, and summary.txt, while -SelfTest writes selftest\selftest_results.json.
        - Preserves every failure (up to -MaxFailures) under
          <OutputRoot>\failures\fail_<NNN>_<tier>_<scenario>_<kind>\ with full .dmp
          file(s) ({role}.dmp and/or {role}_hang.dmp), cdb/stdout/stderr logs, failure.json,
          and standalone repro.ps1.
        - Deletes per-round scratch folders for passing rounds so overnight runs stay
          bounded on disk. Leaves -OutputRoot artifacts on disk for inspection.
        - Stops only process IDs spawned by this script run in a finally block; never
          terminates unrelated processes and never modifies registry/IFEO state.
        - Exits 0 when all checks/rounds pass with zero failures; exits 1 on any
          detected failure (crash, hang, assert, verifier stop, invalid args, port leak,
          or failed -SelfTest check); exits 2 on invalid preconditions or harness error.

.PARAMETER RepoRoot
    Root directory of the ctsTraffic repository. Defaults to the parent of $PSScriptRoot.

.PARAMETER OutputRoot
    Directory where staged binaries, logs, summary reports, and failure bundles are
    written. Defaults to %TEMP%\ctsTraffic_ShutdownChaos_<yyyyMMdd_HHmmss>.

.PARAMETER DurationMinutes
    Total wall-clock time budget in minutes divided proportionally across active -Tiers.
    Default is 80 (e.g., 480 for an 8-hour overnight run).

.PARAMETER MaxFailures
    Maximum number of failure bundles to capture before stopping new rounds immediately.
    Default is 5.

.PARAMETER Seed
    Deterministic PRNG seed for scenario/parameter/timing replay. 0 auto-generates and
    logs a seed in config.json and summary.json.

.PARAMETER Tiers
    Build tiers to execute. Supported values: Verifier, Debug, Asan, Release, Win32Debug,
    Win32Release. Default: Verifier, Debug, Asan, Release.

.PARAMETER Scenarios
    Scenarios to include from T1..T6. Default: T1, T2, T3, T4, T5, T6.

.PARAMETER AsanExePath
    Path to the x64 ASan-instrumented ctsTraffic.exe. Defaults to
    %TEMP%\ctsTraffic_asan_x64\ctsTraffic.exe.

.PARAMETER CdbPath
    Path to cdb.exe. Defaults to c:\debuggers\cdb.exe.

.PARAMETER GraceSeconds
    Watchdog grace period in seconds after a scheduled interrupt before classifying a
    peer as hung and capturing a full hang dump. Default is 60. Active-client TCP
    blocking -Conn:connect rounds (T2 and T4) enforce a minimum 90s floor
    ([Math]::Max($GraceSeconds, 90)) to accommodate real-world blocking connect()
    retries and teardown.

.PARAMETER SelfTest
    Runs a fast (~60-90s) preflight verifying: (1) Application Verifier DLLs load on
    staged ctsTraffic_verifier.exe, (2) isolated CTRL_BREAK_EVENT reaches child
    ctsTraffic.exe under cdb.exe without interrupting the harness, (3) -TimeLimit clean
    exit under cdb.exe, and (4) full .dmp capture for both non-invasive hang (-pv) and
    synthetic crash break under cdb.exe.

.PARAMETER SkipMissingTiers
    When explicitly specified, skips requested tiers whose binary is absent on disk
    instead of failing fast at startup.

.EXAMPLE
    .\TestScripts\ctsTraffic_ShutdownChaosStress.ps1 -SelfTest

.EXAMPLE
    .\TestScripts\ctsTraffic_ShutdownChaosStress.ps1 -DurationMinutes 80 -MaxFailures 5

.EXAMPLE
    .\TestScripts\ctsTraffic_ShutdownChaosStress.ps1 -DurationMinutes 480 -Seed 123456789 -Tiers Verifier,Debug,Asan,Release

.NOTES
    Known deferred Workstream 5 behavior: ReadWriteFile server status-only
    ERROR_NETNAME_DELETED messages during abrupt shutdown are tracked separately as
    KnownWs5Count and never mask crashes, hangs, assertions, or Verifier stops.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = '',

    [string]$OutputRoot = (Join-Path $env:TEMP ('ctsTraffic_ShutdownChaos_' + (Get-Date -Format 'yyyyMMdd_HHmmss'))),

    [ValidateRange(0.1, 10080.0)]
    [double]$DurationMinutes = 80,

    [ValidateRange(1, 1000)]
    [int]$MaxFailures = 5,

    [int]$Seed = 0,

    [ValidateSet('Verifier', 'Debug', 'Asan', 'Release', 'Win32Debug', 'Win32Release')]
    [string[]]$Tiers = @('Verifier', 'Debug', 'Asan', 'Release'),

    [ValidateSet('T1', 'T2', 'T3', 'T4', 'T5', 'T6')]
    [string[]]$Scenarios = @('T1', 'T2', 'T3', 'T4', 'T5', 'T6'),

    [string]$AsanExePath = (Join-Path $env:TEMP 'ctsTraffic_asan_x64\ctsTraffic.exe'),

    [string]$CdbPath = 'c:\debuggers\cdb.exe',

    [ValidateRange(3, 600)]
    [int]$GraceSeconds = 60,

    [switch]$SelfTest,

    [switch]$SkipMissingTiers
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $scriptDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $PSScriptRoot
    }
    elseif (-not [string]::IsNullOrWhiteSpace($MyInvocation.MyCommand.Path)) {
        Split-Path -Parent $MyInvocation.MyCommand.Path
    }
    else {
        (Get-Location).Path
    }
    $RepoRoot = Split-Path -Parent $scriptDir
}

# Normalize user-supplied or default relative paths to full filesystem paths so child
# working directories and repro scripts never depend on the caller's cwd.
if (-not [string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RepoRoot)
}
if (-not [string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
}
if (-not [string]::IsNullOrWhiteSpace($AsanExePath)) {
    $AsanExePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($AsanExePath)
}
if (-not [string]::IsNullOrWhiteSpace($CdbPath)) {
    $CdbPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CdbPath)
}

# ============================================================================
# Script-scoped state (cleanup tracks ONLY PIDs launched by this script)
# ============================================================================
$script:ScriptStartTimeUtc = [DateTime]::UtcNow
$script:TrackedPids = [System.Collections.Generic.Dictionary[int, hashtable]]::new()
$script:AllowedTrackedProcessNames = @(
    'cdb',
    'LaunchTarget',
    'SendCtrlBreak',
    'SyntheticCrash',
    'ctsTraffic',
    'ctsTraffic_verifier'
)
$script:RunRecords = [System.Collections.Generic.List[object]]::new()
$script:Failures = [System.Collections.Generic.List[object]]::new()
$script:KnownWs5Count = 0
$script:StoppedEarlyByMaxFailures = $false
$script:PortCursor = 44500
$script:PortRangeMin = 44500
$script:PortRangeMax = 49500
$script:LaunchTargetExe = $null
$script:SendCtrlBreakExe = $null
$script:SyntheticCrashExe = $null
$script:UseCdb = $false
$script:HostHasRss = $false
$script:IfeoInfo = $null
$script:EffectiveSeed = 0

$script:TierWeights = @{
    'Verifier'     = 20.0
    'Debug'        = 25.0
    'Asan'         = 25.0
    'Release'      = 30.0
    'Win32Debug'   = 15.0
    'Win32Release' = 15.0
}

$script:CrashSignaturePatterns = @(
    '=== CDB_CRASH_DUMP_START ===',
    'VERIFIER STOP',
    # Omit bare 'Access violation' so first-chance handled AVs under -xd av do not false-positive;
    # unhandled AVs hit 'Second chance', '=== CDB_CRASH_DUMP_START ===', or 'Unhandled exception'.
    'Second chance',
    'Break instruction',
    'STATUS_STACK_BUFFER_OVERRUN',
    '0xc0000409',
    '0xc0000374',
    '0xc0000005',
    '0xc0000602',
    'AddressSanitizer',
    'Assertion failed',
    'FAIL_FAST',
    'DebugBreak',
    'ctsTraffic failed:',
    'Unhandled exception'
)

$script:InvalidArgPatterns = @(
    'Invalid argument specified:',
    'For more information on command line options, specify -Help'
)

# ============================================================================
# Logging & Process Tracking Helpers
# ============================================================================
function Write-Log {
    param(
        [Parameter(Mandatory)]
        [string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'PASS', 'FAIL')]
        [string]$Level = 'INFO'
    )
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss.fff')
    $line = '[{0}] [{1}] {2}' -f $ts, $Level, $Message
    switch ($Level) {
        'ERROR' { Write-Host $line -ForegroundColor Red }
        'FAIL'  { Write-Host $line -ForegroundColor Red }
        'WARN'  { Write-Host $line -ForegroundColor Yellow }
        'PASS'  { Write-Host $line -ForegroundColor Green }
        default { Write-Host $line }
    }
}

function Register-TrackedPid {
    param(
        [int]$ProcessId,
        [string]$ExpectedName = '',
        [System.Diagnostics.Process]$Process = $null
    )
    if ($ProcessId -le 0 -or $ProcessId -eq $PID) { return }

    $normExpected = if (-not [string]::IsNullOrWhiteSpace($ExpectedName)) {
        [System.IO.Path]::GetFileNameWithoutExtension($ExpectedName)
    }
    else {
        ''
    }
    $startTimeUtc = $null

    $procObj = $Process
    if ($null -eq $procObj) {
        try {
            $procObj = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
        }
        catch {
            $procObj = $null
        }
    }

    if ($null -ne $procObj) {
        if ([string]::IsNullOrWhiteSpace($normExpected)) {
            try { $normExpected = [System.IO.Path]::GetFileNameWithoutExtension($procObj.ProcessName) } catch { }
        }
        try {
            $startTimeUtc = $procObj.StartTime.ToUniversalTime()
        }
        catch {
            $startTimeUtc = $null
        }
    }

    if ($script:TrackedPids.ContainsKey($ProcessId)) {
        $existing = $script:TrackedPids[$ProcessId]
        if (-not [string]::IsNullOrWhiteSpace($normExpected)) {
            $existing['ExpectedName'] = $normExpected
        }
        if ($null -ne $startTimeUtc -and $null -eq $existing['StartTimeUtc']) {
            $existing['StartTimeUtc'] = $startTimeUtc
        }
    }
    else {
        $script:TrackedPids[$ProcessId] = @{
            ExpectedName = $normExpected
            StartTimeUtc = $startTimeUtc
        }
    }
}

function Unregister-TrackedPid {
    param([int]$ProcessId)
    if ($ProcessId -gt 0) {
        [void]$script:TrackedPids.Remove($ProcessId)
    }
}

function Stop-TrackedPid {
    param([int]$ProcessId)
    if ($ProcessId -le 0 -or $ProcessId -eq $PID) { return }
    $meta = $null
    if ($script:TrackedPids.ContainsKey($ProcessId)) {
        $meta = $script:TrackedPids[$ProcessId]
    }
    try {
        $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
        if ($null -ne $proc -and -not $proc.HasExited) {
            $liveName = [System.IO.Path]::GetFileNameWithoutExtension($proc.ProcessName)

            $inAllowlist = $false
            foreach ($allowed in $script:AllowedTrackedProcessNames) {
                if ([string]::Equals($liveName, $allowed, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $inAllowlist = $true
                    break
                }
            }
            $expectedName = if ($null -ne $meta) { [string]$meta['ExpectedName'] } else { '' }
            $nameMatches = $inAllowlist -and (
                [string]::IsNullOrWhiteSpace($expectedName) -or
                [string]::Equals($liveName, $expectedName, [System.StringComparison]::OrdinalIgnoreCase)
            )
            if (-not $nameMatches) {
                Write-Log -Level WARN -Message ("Skipping Stop-Process for PID {0}: live process '{1}' does not match allowlist/expected '{2}' (PID recycled)." -f $ProcessId, $liveName, $expectedName)
                return
            }

            $liveStartUtc = $null
            try {
                $liveStartUtc = $proc.StartTime.ToUniversalTime()
            }
            catch {
                $liveStartUtc = $null
            }
            if ($null -eq $liveStartUtc) {
                $alreadyExited = $false
                try { $alreadyExited = $proc.HasExited } catch { $alreadyExited = $true }
                if (-not $alreadyExited) {
                    Write-Log -Level WARN -Message ("Skipping Stop-Process for PID {0} ('{1}'): could not read process StartTime to verify PID identity." -f $ProcessId, $liveName)
                }
                return
            }

            $recordedStartUtc = if ($null -ne $meta) { $meta['StartTimeUtc'] } else { $null }
            if ($null -ne $recordedStartUtc) {
                $deltaSec = [Math]::Abs(($liveStartUtc - $recordedStartUtc).TotalSeconds)
                if ($deltaSec -gt 2.0) {
                    Write-Log -Level WARN -Message ("Skipping Stop-Process for PID {0} ('{1}'): StartTime delta {2:F2}s exceeds +/-2s tolerance (PID recycled)." -f $ProcessId, $liveName, $deltaSec)
                    return
                }
            }
            elseif ($liveStartUtc -lt $script:ScriptStartTimeUtc) {
                Write-Log -Level WARN -Message ("Skipping Stop-Process for PID {0} ('{1}'): StartTime predates script start (PID recycled)." -f $ProcessId, $liveName)
                return
            }

            Stop-Process -Id $ProcessId -Force -ErrorAction SilentlyContinue
            try { [void]$proc.WaitForExit(3000) } catch { }
        }
    }
    catch {
        # Best-effort cleanup for already-exited PIDs.
    }
    finally {
        Unregister-TrackedPid -ProcessId $ProcessId
    }
}

function Stop-AllTrackedProcesses {
    $pids = @($script:TrackedPids.Keys)
    foreach ($trackedId in $pids) {
        Stop-TrackedPid -ProcessId $trackedId
    }
}

function ConvertTo-Win32ArgString {
    param([string[]]$Arguments)
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($arg in $Arguments) {
        if ($null -eq $arg) {
            $parts.Add('""')
            continue
        }
        if ($arg.Length -eq 0) {
            $parts.Add('""')
            continue
        }
        if ($arg -notmatch '[\s"]') {
            $parts.Add($arg)
            continue
        }
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.Append('"')
        $backslashes = 0
        for ($i = 0; $i -lt $arg.Length; $i++) {
            $ch = $arg[$i]
            if ($ch -eq '\') {
                $backslashes++
            }
            elseif ($ch -eq '"') {
                [void]$sb.Append('\', ($backslashes * 2) + 1)
                [void]$sb.Append('"')
                $backslashes = 0
            }
            else {
                if ($backslashes -gt 0) {
                    [void]$sb.Append('\', $backslashes)
                    $backslashes = 0
                }
                [void]$sb.Append($ch)
            }
        }
        if ($backslashes -gt 0) {
            [void]$sb.Append('\', $backslashes * 2)
        }
        [void]$sb.Append('"')
        $parts.Add($sb.ToString())
    }
    return ($parts -join ' ')
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Content
    )
    $enc = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($Path, $Content, $enc)
}

function Read-TextFileSafe {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return ''
    }
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $sr = [System.IO.StreamReader]::new($fs)
            try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
        }
        finally { $fs.Dispose() }
    }
    catch {
        return ''
    }
}

# ============================================================================
# Native Helpers: MiniDumpWriteDump (in-memory) + LaunchTarget / SendCtrlBreak
# ============================================================================
function Initialize-DumpHelperType {
    if ('CtsShutdownChaos.DumpHelper' -as [type]) {
        return
    }
    $source = @'
using System;
using System.IO;
using System.Runtime.InteropServices;

namespace CtsShutdownChaos
{
    public static class DumpHelper
    {
        private const uint PROCESS_QUERY_INFORMATION = 0x0400;
        private const uint PROCESS_VM_READ = 0x0010;
        private const uint PROCESS_DUP_HANDLE = 0x0040;
        // MiniDumpWithFullMemory | MiniDumpWithHandleData | MiniDumpWithUnloadedModules |
        // MiniDumpWithFullMemoryInfo | MiniDumpWithThreadInfo
        private const uint FULL_DUMP_TYPE = 0x00001826;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("dbghelp.dll", SetLastError = true)]
        private static extern bool MiniDumpWriteDump(
            IntPtr hProcess,
            uint ProcessId,
            IntPtr hFile,
            uint DumpType,
            IntPtr ExceptionParam,
            IntPtr UserStreamParam,
            IntPtr CallbackParam);

        public static int WriteFullDump(int pid, string dumpPath)
        {
            IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE, false, pid);
            if (hProc == IntPtr.Zero)
            {
                return Marshal.GetLastWin32Error();
            }
            try
            {
                using (FileStream fs = new FileStream(dumpPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    bool ok = MiniDumpWriteDump(
                        hProc,
                        (uint)pid,
                        fs.SafeFileHandle.DangerousGetHandle(),
                        FULL_DUMP_TYPE,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        IntPtr.Zero);
                    return ok ? 0 : Marshal.GetLastWin32Error();
                }
            }
            finally
            {
                CloseHandle(hProc);
            }
        }
    }
}
'@
    Add-Type -TypeDefinition $source -Language CSharp
}

function Get-CscCompilerPath {
    $winDir = [Environment]::GetFolderPath('Windows')
    $candidates = @(
        (Join-Path $winDir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        (Join-Path $winDir 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    throw 'Could not locate inbox .NET Framework 4.x csc.exe required to compile helper executables.'
}

function Compile-HelperExe {
    param(
        [Parameter(Mandatory)][string]$CscPath,
        [Parameter(Mandatory)][string]$SourceText,
        [Parameter(Mandatory)][string]$OutputExePath
    )
    $csPath = [System.IO.Path]::ChangeExtension($OutputExePath, '.cs')
    Write-Utf8NoBom -Path $csPath -Content $SourceText
    $out = & $CscPath /nologo /optimize+ /platform:anycpu /target:exe ("/out:$OutputExePath") $csPath 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $OutputExePath -PathType Leaf)) {
        throw ("Failed to compile helper '{0}': {1}" -f $OutputExePath, (($out | ForEach-Object { $_.ToString() }) -join ' '))
    }
    Remove-Item -LiteralPath $csPath -Force -ErrorAction SilentlyContinue
}

function Initialize-HelperExecutables {
    param([Parameter(Mandatory)][string]$BinDir)
    $cscPath = Get-CscCompilerPath

    # LaunchTarget.exe: spawns target in its own hidden console & process group with
    # redirected stdout/stderr files, records exact target PID + exit code, and waits.
    # Because cdb.exe runs with -o -g -G, cdb debugs ctsTraffic.exe from instruction 0
    # while remaining completely off ctsTraffic.exe's console!
    $launchTargetSource = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class Program
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint CREATE_ALWAYS = 2;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;

    private const uint CREATE_NEW_CONSOLE = 0x00000010;
    private const uint CREATE_NEW_PROCESS_GROUP = 0x00000200;
    private const int STARTF_USESHOWWINDOW = 0x00000001;
    private const int STARTF_USESTDHANDLES = 0x00000100;
    private const short SW_HIDE = 0;
    private const uint INFINITE = 0xFFFFFFFF;
    private static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        ref SECURITY_ATTRIBUTES lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(
        string lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private static string QuoteArg(string arg)
    {
        if (string.IsNullOrEmpty(arg)) return "\"\"";
        bool needsQuotes = false;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == ' ' || c == '\t' || c == '"')
            {
                needsQuotes = true;
                break;
            }
        }
        if (!needsQuotes) return arg;
        StringBuilder sb = new StringBuilder();
        sb.Append('"');
        int bs = 0;
        for (int i = 0; i < arg.Length; i++)
        {
            char c = arg[i];
            if (c == '\\')
            {
                bs++;
            }
            else if (c == '"')
            {
                sb.Append('\\', bs * 2 + 1);
                sb.Append('"');
                bs = 0;
            }
            else
            {
                if (bs > 0)
                {
                    sb.Append('\\', bs);
                    bs = 0;
                }
                sb.Append(c);
            }
        }
        if (bs > 0) sb.Append('\\', bs * 2);
        sb.Append('"');
        return sb.ToString();
    }

    public static int Main(string[] args)
    {
        if (args.Length < 5)
        {
            Console.Error.WriteLine("Usage: LaunchTarget <pidFile> <exitCodeFile> <stdoutLog> <stderrLog> <targetExe> [args...]");
            return 2;
        }

        string pidFile = args[0];
        string exitCodeFile = args[1];
        string stdoutLog = args[2];
        string stderrLog = args[3];
        string targetExe = args[4];

        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
        sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
        sa.lpSecurityDescriptor = IntPtr.Zero;
        sa.bInheritHandle = true;

        IntPtr hNull = CreateFileW("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, ref sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        IntPtr hOut = CreateFileW(stdoutLog, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, ref sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        IntPtr hErr = CreateFileW(stderrLog, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, ref sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
        if (hNull == INVALID_HANDLE_VALUE || hOut == INVALID_HANDLE_VALUE || hErr == INVALID_HANDLE_VALUE)
        {
            int err = Marshal.GetLastWin32Error();
            if (hNull != INVALID_HANDLE_VALUE) CloseHandle(hNull);
            if (hOut != INVALID_HANDLE_VALUE) CloseHandle(hOut);
            if (hErr != INVALID_HANDLE_VALUE) CloseHandle(hErr);
            Console.Error.WriteLine("CreateFileW failed: " + err);
            return err != 0 ? err : 1;
        }

        StringBuilder cmdLine = new StringBuilder();
        cmdLine.Append(QuoteArg(targetExe));
        for (int i = 5; i < args.Length; i++)
        {
            cmdLine.Append(' ');
            cmdLine.Append(QuoteArg(args[i]));
        }

        STARTUPINFO si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        si.hStdInput = hNull;
        si.hStdOutput = hOut;
        si.hStdError = hErr;

        PROCESS_INFORMATION pi;
        bool created = CreateProcessW(
            targetExe,
            cmdLine,
            IntPtr.Zero,
            IntPtr.Zero,
            true,
            CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP,
            IntPtr.Zero,
            Environment.CurrentDirectory,
            ref si,
            out pi);

        CloseHandle(hNull);
        CloseHandle(hOut);
        CloseHandle(hErr);

        if (!created)
        {
            int err = Marshal.GetLastWin32Error();
            Console.Error.WriteLine("CreateProcessW failed: " + err);
            return err != 0 ? err : 1;
        }

        try
        {
            File.WriteAllText(pidFile, pi.dwProcessId.ToString());
            WaitForSingleObject(pi.hProcess, INFINITE);
            uint exitCode = 0;
            GetExitCodeProcess(pi.hProcess, out exitCode);
            File.WriteAllText(exitCodeFile, exitCode.ToString());
            return unchecked((int)exitCode);
        }
        finally
        {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}
'@

    # SendCtrlBreak.exe: attaches ONLY to the target process's isolated hidden console,
    # ignores CTRL_BREAK_EVENT itself, and delivers CTRL_BREAK_EVENT to the target group.
    $sendCtrlBreakSource = @'
using System;
using System.Runtime.InteropServices;

public static class Program
{
    private const uint CTRL_BREAK_EVENT = 1;

    private delegate bool ConsoleCtrlDelegate(uint ctrlType);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeConsole();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate HandlerRoutine, bool Add);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);

    private static readonly ConsoleCtrlDelegate s_ignoreHandler = delegate(uint ctrlType) { return true; };

    public static int Main(string[] args)
    {
        if (args.Length < 1) return 2;
        uint attachPid;
        if (!uint.TryParse(args[0], out attachPid) || attachPid == 0) return 2;
        uint groupId = attachPid;
        if (args.Length >= 2)
        {
            uint parsedGroup;
            if (!uint.TryParse(args[1], out parsedGroup)) return 2;
            groupId = parsedGroup;
        }

        FreeConsole();
        if (!AttachConsole(attachPid))
        {
            return Marshal.GetLastWin32Error();
        }
        SetConsoleCtrlHandler(s_ignoreHandler, true);
        if (!GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, groupId))
        {
            int err = Marshal.GetLastWin32Error();
            if (groupId != 0 && GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0))
            {
                return 0;
            }
            return err != 0 ? err : 1;
        }
        return 0;
    }
}
'@

    # SyntheticCrash.exe: tiny SelfTest-only target that invokes Win32 DebugBreak()
    # to prove cdb.exe crash-break .dump /ma capture works end-to-end.
    $syntheticCrashSource = @'
using System;
using System.Runtime.InteropServices;

public static class Program
{
    [DllImport("kernel32.dll")]
    private static extern void DebugBreak();

    public static int Main(string[] args)
    {
        Console.WriteLine("SyntheticCrash: invoking DebugBreak for SelfTest dump validation.");
        Console.Out.Flush();
        DebugBreak();
        return 0;
    }
}
'@

    $script:LaunchTargetExe = Join-Path $BinDir 'LaunchTarget.exe'
    $script:SendCtrlBreakExe = Join-Path $BinDir 'SendCtrlBreak.exe'
    $script:SyntheticCrashExe = Join-Path $BinDir 'SyntheticCrash.exe'

    Compile-HelperExe -CscPath $cscPath -SourceText $launchTargetSource -OutputExePath $script:LaunchTargetExe
    Compile-HelperExe -CscPath $cscPath -SourceText $sendCtrlBreakSource -OutputExePath $script:SendCtrlBreakExe
    if ($SelfTest) {
        Compile-HelperExe -CscPath $cscPath -SourceText $syntheticCrashSource -OutputExePath $script:SyntheticCrashExe
    }
}

# ============================================================================
# Environment Discovery, IFEO Inspection & Tier Binary Resolution
# ============================================================================
function Get-VerifierIfeoInfo {
    $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\ctsTraffic_verifier.exe'
    $info = [ordered]@{
        RegistryPath  = $regPath
        KeyExists     = $false
        VerifierDlls  = $null
        PageHeapFlags = $null
        GlobalFlag    = $null
        VerifierFlags = $null
    }
    try {
        if (Test-Path -LiteralPath $regPath) {
            $info.KeyExists = $true
            $props = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
            foreach ($name in @('VerifierDlls', 'PageHeapFlags', 'GlobalFlag', 'VerifierFlags')) {
                if ($props.PSObject.Properties.Name -contains $name) {
                    $info[$name] = $props.$name
                }
            }
        }
    }
    catch {
        Write-Log -Level WARN -Message ("Read-only IFEO check failed: {0}" -f $_.Exception.Message)
    }
    return [pscustomobject]$info
}

function Test-HostRssEnabled {
    try {
        $rssCmd = Get-Command -Name 'Get-NetAdapterRss' -ErrorAction SilentlyContinue
        if ($null -eq $rssCmd) { return $false }
        $adapters = @(Get-NetAdapterRss -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq $true })
        return ($adapters.Count -gt 0)
    }
    catch {
        return $false
    }
}

function Resolve-TierBinaries {
    param(
        [Parameter(Mandatory)][string[]]$RequestedTiers,
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][string]$BinDir,
        [Parameter(Mandatory)][string]$AsanPath,
        [switch]$AllowSkipMissing
    )
    $releaseExe = Join-Path $Root 'x64\Release\ctsTraffic.exe'
    $releasePdb = Join-Path $Root 'x64\Release\ctsTraffic.pdb'

    $sourceMap = @{
        'Verifier'     = @{ SourceExe = $releaseExe; SourcePdb = $releasePdb; Arch = 'x64'; StageVerifier = $true }
        'Release'      = @{ SourceExe = $releaseExe; SourcePdb = $releasePdb; Arch = 'x64'; StageVerifier = $false }
        'Debug'        = @{ SourceExe = (Join-Path $Root 'x64\Debug\ctsTraffic.exe'); SourcePdb = (Join-Path $Root 'x64\Debug\ctsTraffic.pdb'); Arch = 'x64'; StageVerifier = $false }
        'Asan'         = @{ SourceExe = $AsanPath; SourcePdb = ([System.IO.Path]::ChangeExtension($AsanPath, '.pdb')); Arch = 'x64'; StageVerifier = $false }
        'Win32Debug'   = @{ SourceExe = (Join-Path $Root 'Win32\Debug\ctsTraffic.exe'); SourcePdb = (Join-Path $Root 'Win32\Debug\ctsTraffic.pdb'); Arch = 'x86'; StageVerifier = $false }
        'Win32Release' = @{ SourceExe = (Join-Path $Root 'Win32\Release\ctsTraffic.exe'); SourcePdb = (Join-Path $Root 'Win32\Release\ctsTraffic.pdb'); Arch = 'x86'; StageVerifier = $false }
    }

    $resolved = [System.Collections.Generic.List[object]]::new()
    $missing = [System.Collections.Generic.List[string]]::new()

    $uniqueTiers = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $RequestedTiers) {
        if (-not $uniqueTiers.Contains($t)) { $uniqueTiers.Add($t) }
    }

    foreach ($tierName in $uniqueTiers) {
        $entry = $sourceMap[$tierName]
        if (-not (Test-Path -LiteralPath $entry.SourceExe -PathType Leaf)) {
            $missing.Add(("{0}: expected '{1}'" -f $tierName, $entry.SourceExe))
            continue
        }

        $exePath = $entry.SourceExe
        $pdbPath = $entry.SourcePdb
        $symbolDir = Split-Path -Parent $exePath

        if ($entry.StageVerifier) {
            $stagedExe = Join-Path $BinDir 'ctsTraffic_verifier.exe'
            $stagedPdb = Join-Path $BinDir 'ctsTraffic.pdb'
            Copy-Item -LiteralPath $entry.SourceExe -Destination $stagedExe -Force
            if (Test-Path -LiteralPath $entry.SourcePdb -PathType Leaf) {
                # Preserve original embedded PDB filename (ctsTraffic.pdb) so cdb resolves symbols.
                Copy-Item -LiteralPath $entry.SourcePdb -Destination $stagedPdb -Force
                $pdbPath = $stagedPdb
            }
            else {
                Write-Log -Level WARN -Message ("Source PDB not found at '{0}'; Verifier symbols may be incomplete." -f $entry.SourcePdb)
                $pdbPath = $null
            }
            $exePath = $stagedExe
            $symbolDir = $BinDir
        }

        $resolved.Add([pscustomobject]@{
            Name      = $tierName
            ExePath   = $exePath
            PdbPath   = $pdbPath
            SymbolDir = $symbolDir
            Arch      = $entry.Arch
            Weight    = [double]$script:TierWeights[$tierName]
        })
    }

    if ($missing.Count -gt 0 -and -not $AllowSkipMissing) {
        $availNames = @($resolved | ForEach-Object { $_.Name }) -join ','
        $hint = if ([string]::IsNullOrEmpty($availNames)) {
            'Build the required configuration(s) first or pass -AsanExePath / -RepoRoot.'
        }
        else {
            "Build the missing tier(s), pass -SkipMissingTiers, or re-run with -Tiers $availNames."
        }
        throw ("Missing binary for requested tier(s): {0}. {1}" -f ($missing -join '; '), $hint)
    }

    if ($missing.Count -gt 0 -and $AllowSkipMissing) {
        foreach ($m in $missing) {
            Write-Log -Level WARN -Message ("Skipping missing tier (-SkipMissingTiers): {0}" -f $m)
        }
    }

    if ($resolved.Count -eq 0) {
        throw 'No runnable tiers remain after checking binary availability.'
    }

    return @($resolved)
}

# ============================================================================
# Loopback Port Allocation & Re-bind Verification
# ============================================================================
function Test-PortBindable {
    param(
        [Parameter(Mandatory)][int]$Port,
        [ValidateSet('TCP', 'UDP')][string]$Protocol = 'TCP'
    )
    if ($Protocol -eq 'TCP') {
        $listener = $null
        try {
            $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
            $listener.ExclusiveAddressUse = $true
            $listener.Start()
            return $true
        }
        catch {
            return $false
        }
        finally {
            if ($null -ne $listener) {
                try { $listener.Stop() } catch { }
            }
        }
    }
    else {
        $udp = $null
        try {
            $ep = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, $Port)
            $udp = [System.Net.Sockets.UdpClient]::new()
            $udp.ExclusiveAddressUse = $true
            $udp.Client.Bind($ep)
            return $true
        }
        catch {
            return $false
        }
        finally {
            if ($null -ne $udp) {
                try { $udp.Close() } catch { }
                try { $udp.Dispose() } catch { }
            }
        }
    }
}

function Get-NextFreePort {
    param(
        [Parameter(Mandatory)][System.Random]$Rng,
        [ValidateSet('TCP', 'UDP')][string]$Protocol = 'TCP'
    )
    $span = $script:PortRangeMax - $script:PortRangeMin + 1
    for ($attempt = 0; $attempt -lt 200; $attempt++) {
        $candidate = $script:PortCursor
        $script:PortCursor = $script:PortRangeMin + (($script:PortCursor - $script:PortRangeMin + $Rng.Next(1, 17)) % $span)
        if (Test-PortBindable -Port $candidate -Protocol $Protocol) {
            return $candidate
        }
    }
    throw ("Could not find a free loopback {0} port in {1}..{2}." -f $Protocol, $script:PortRangeMin, $script:PortRangeMax)
}

function Wait-PortRebindable {
    param(
        [Parameter(Mandatory)][int]$Port,
        [ValidateSet('TCP', 'UDP')][string]$Protocol = 'TCP',
        [int]$TimeoutMs = 3000
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        if (Test-PortBindable -Port $Port -Protocol $Protocol) {
            $sw.Stop()
            return [pscustomobject]@{ Success = $true; ElapsedMs = [int]$sw.ElapsedMilliseconds }
        }
        Start-Sleep -Milliseconds 50
    }
    $sw.Stop()
    return [pscustomobject]@{ Success = $false; ElapsedMs = [int]$sw.ElapsedMilliseconds }
}

# ============================================================================
# Peer Lifecycle under cdb.exe + LaunchTarget.exe + Isolated CTRL_BREAK_EVENT
# ============================================================================
function Start-ManagedPeer {
    param(
        [Parameter(Mandatory)][ValidateSet('server', 'client', 'selftest')][string]$Role,
        [Parameter(Mandatory)][string]$TierName,
        [Parameter(Mandatory)][string]$ExePath,
        [Parameter(Mandatory)][string]$SymbolDir,
        [AllowEmptyCollection()][string[]]$TargetArgs = @(),
        [Parameter(Mandatory)][string]$WorkDir,
        [switch]$UseDebugger
    )

    $pidFile = Join-Path $WorkDir ("{0}_target.pid" -f $Role)
    $exitCodeFile = Join-Path $WorkDir ("{0}_exitcode.txt" -f $Role)
    $stdoutLog = Join-Path $WorkDir ("{0}_stdout.log" -f $Role)
    $stderrLog = Join-Path $WorkDir ("{0}_stderr.log" -f $Role)
    $cdbLog = Join-Path $WorkDir ("{0}_cdb.log" -f $Role)
    $dumpFileName = "{0}.dmp" -f $Role
    $dumpPath = Join-Path $WorkDir $dumpFileName

    $launchArgs = @($pidFile, $exitCodeFile, $stdoutLog, $stderrLog, $ExePath) + @($TargetArgs)

    if ($UseDebugger) {
        # WorkingDirectory is $WorkDir so $dumpFileName has no spaces or nested quotes.
        # -g skips initial loader breaks (including child processes under -o);
        # -G skips final exit breaks so normal exit never executes -c;
        # -xi 0x40010008 / -xi 0x40010005 ignores Control-Break / Control-C debug events, and
        # -xd cc sets their continue status to 'not handled' (DBG_EXCEPTION_NOT_HANDLED) so
        # KERNELBASE!CtrlRoutine enters its __except handler and invokes ctsTraffic's CtrlBreakHandlerRoutine;
        # -xd eh / -xd av allows C++ try/catch and ASan SEH handlers to run before 2nd-chance break;
        # -xe bpe / asrt / sbo / vs / fastfail / heap-corruption breaks immediately and writes full .dmp.
        $cdbCmd = ".echo === CDB_CRASH_DUMP_START ===; .lastevent; .dump /ma $dumpFileName; .echo === CDB_CRASH_DUMP_END ===; .ecxr; ~*kp; !analyze -v; q"
        $cdbArgs = [System.Collections.Generic.List[string]]::new()
        $cdbArgs.Add('-g')
        $cdbArgs.Add('-G')
        $cdbArgs.Add('-o')
        if ($TierName -ne 'Verifier') {
            $cdbArgs.Add('-hd')
        }
        foreach ($flag in @(
            '-snul', '-sins', '-failinc', '-noshell', '-nosqm', '-netsyms:no',
            '-y', $SymbolDir,
            '-logo', $cdbLog,
            '-xi', '0x40010008', '-xi', '0x40010005', '-xd', 'cc',
            '-xd', 'eh', '-xd', 'av',
            '-xe', 'bpe', '-xe', 'asrt', '-xe', 'sbo', '-xe', 'vs',
            '-xe', '0xc0000409', '-xe', '0xc0000374', '-xe', '0xc0000602',
            '-c', $cdbCmd,
            $script:LaunchTargetExe
        )) {
            $cdbArgs.Add($flag)
        }
        foreach ($la in $launchArgs) {
            $cdbArgs.Add($la)
        }
        $fileName = $CdbPath
        $argString = ConvertTo-Win32ArgString -Arguments ($cdbArgs.ToArray())
    }
    else {
        $fileName = $script:LaunchTargetExe
        $argString = ConvertTo-Win32ArgString -Arguments $launchArgs
    }

    $psi = [System.Diagnostics.ProcessStartInfo]::new($fileName)
    $psi.Arguments = $argString
    $psi.WorkingDirectory = $WorkDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    # Prepend binary dir to PATH so side-by-side ASan runtime DLLs resolve cleanly.
    $exeDir = Split-Path -Parent $ExePath
    $currentPath = $psi.EnvironmentVariables['PATH']
    if ([string]::IsNullOrEmpty($currentPath)) {
        $psi.EnvironmentVariables['PATH'] = $exeDir
    }
    else {
        $psi.EnvironmentVariables['PATH'] = "$exeDir;$currentPath"
    }

    # Strictly scope ASAN_OPTIONS to the Asan tier only.
    if ($TierName -eq 'Asan') {
        $psi.EnvironmentVariables['ASAN_OPTIONS'] = 'abort_on_error=1:handle_segv=1:detect_leaks=0:symbolize=1'
    }
    else {
        if ($psi.EnvironmentVariables.ContainsKey('ASAN_OPTIONS')) {
            $psi.EnvironmentVariables.Remove('ASAN_OPTIONS')
        }
    }

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    if (-not $proc.Start()) {
        $proc.Dispose()
        throw ("Failed to start {0} peer wrapper '{1}'." -f $Role, $fileName)
    }

    $wrapperExpectedName = [System.IO.Path]::GetFileNameWithoutExtension($fileName)
    Register-TrackedPid -ProcessId $proc.Id -ExpectedName $wrapperExpectedName -Process $proc

    # Close stdin and drain wrapper stdout/stderr asynchronously to prevent pipe deadlocks.
    try { $proc.StandardInput.Close() } catch { }
    $wrapperOutTask = $proc.StandardOutput.ReadToEndAsync()
    $wrapperErrTask = $proc.StandardError.ReadToEndAsync()

    return [pscustomobject]@{
        Role                = $Role
        TierName            = $TierName
        ExePath             = $ExePath
        SymbolDir           = $SymbolDir
        TargetArgs          = @($TargetArgs)
        WorkDir             = $WorkDir
        UseDebugger         = [bool]$UseDebugger
        WrapperProcess      = $proc
        WrapperPid          = $proc.Id
        WrapperOutTask      = $wrapperOutTask
        WrapperErrTask      = $wrapperErrTask
        LauncherPid         = 0
        TargetPid           = 0
        PidFile             = $pidFile
        ExitCodeFile        = $exitCodeFile
        StdoutLog           = $stdoutLog
        StderrLog           = $stderrLog
        CdbLog              = $cdbLog
        HangCdbLog          = (Join-Path $WorkDir ("{0}_hang_cdb.log" -f $Role))
        DumpPath            = $dumpPath
        HangDumpPath        = (Join-Path $WorkDir ("{0}_hang.dmp" -f $Role))
        StartedAt           = [System.Diagnostics.Stopwatch]::StartNew()
        IntentionallyKilled = $false
        CtrlBreakSent       = $false
        CtrlBreakAtMs       = -1
        Hung                = $false
        Completed           = $false
        TargetExitCode      = $null
    }
}

function Update-PeerTargetPid {
    param([Parameter(Mandatory)][pscustomobject]$Peer)
    if ($Peer.TargetPid -gt 0) {
        return $Peer.TargetPid
    }
    $targetExpectedName = [System.IO.Path]::GetFileNameWithoutExtension($Peer.ExePath)
    if (Test-Path -LiteralPath $Peer.PidFile -PathType Leaf) {
        $raw = (Read-TextFileSafe -Path $Peer.PidFile).Trim()
        $parsed = 0
        if ([int]::TryParse($raw, [ref]$parsed) -and $parsed -gt 0) {
            $Peer.TargetPid = $parsed
            Register-TrackedPid -ProcessId $parsed -ExpectedName $targetExpectedName
            return $parsed
        }
    }
    # Fallback via CIM child discovery if PID file has not flushed yet.
    if (-not $Peer.WrapperProcess.HasExited) {
        try {
            $children = @(Get-CimInstance -ClassName Win32_Process -Filter ("ParentProcessId = {0}" -f $Peer.WrapperPid) -ErrorAction SilentlyContinue)
            foreach ($c in $children) {
                if ($c.Name -like 'ctsTraffic*' -or $c.Name -like 'SyntheticCrash*') {
                    $Peer.TargetPid = [int]$c.ProcessId
                    Register-TrackedPid -ProcessId $Peer.TargetPid -ExpectedName $c.Name
                    return $Peer.TargetPid
                }
                if ($c.Name -like 'LaunchTarget*') {
                    $Peer.LauncherPid = [int]$c.ProcessId
                    Register-TrackedPid -ProcessId $Peer.LauncherPid -ExpectedName $c.Name
                }
                # cdb -> LaunchTarget -> ctsTraffic
                $grandChildren = @(Get-CimInstance -ClassName Win32_Process -Filter ("ParentProcessId = {0}" -f $c.ProcessId) -ErrorAction SilentlyContinue)
                foreach ($gc in $grandChildren) {
                    if ($Peer.LauncherPid -le 0) {
                        $Peer.LauncherPid = [int]$c.ProcessId
                    }
                    Register-TrackedPid -ProcessId ([int]$c.ProcessId) -ExpectedName $c.Name
                    if ($gc.Name -like 'ctsTraffic*' -or $gc.Name -like 'SyntheticCrash*') {
                        $Peer.TargetPid = [int]$gc.ProcessId
                        Register-TrackedPid -ProcessId $Peer.TargetPid -ExpectedName $gc.Name
                        return $Peer.TargetPid
                    }
                }
            }
        }
        catch {
            # Ignore transient CIM query failures during startup.
        }
    }
    return 0
}

function Wait-PeerStarted {
    param(
        [Parameter(Mandatory)][pscustomobject]$Peer,
        [int]$TimeoutMs = 5000,
        [switch]$WaitForStdout
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        [void](Update-PeerTargetPid -Peer $Peer)
        if ($Peer.WrapperProcess.HasExited) {
            return $false
        }
        if ($Peer.TargetPid -gt 0) {
            if (-not $WaitForStdout) {
                return $true
            }
            if (Test-Path -LiteralPath $Peer.StdoutLog -PathType Leaf) {
                $fi = Get-Item -LiteralPath $Peer.StdoutLog -ErrorAction SilentlyContinue
                if ($null -ne $fi -and $fi.Length -gt 0) {
                    return $true
                }
            }
        }
        Start-Sleep -Milliseconds 25
    }
    return ($Peer.TargetPid -gt 0)
}

function Wait-ServerListening {
    param(
        [Parameter(Mandatory)][pscustomobject]$ServerPeer,
        [Parameter(Mandatory)][int]$Port,
        [ValidateSet('TCP', 'UDP')][string]$Protocol = 'TCP',
        [int]$TimeoutMs = 6000
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        [void](Update-PeerTargetPid -Peer $ServerPeer)
        if ($ServerPeer.WrapperProcess.HasExited) {
            return $false
        }
        if ($ServerPeer.TargetPid -gt 0 -and -not (Test-PortBindable -Port $Port -Protocol $Protocol)) {
            return $true
        }
        Start-Sleep -Milliseconds 30
    }
    return $false
}

function Send-IsolatedCtrlBreak {
    param([Parameter(Mandatory)][pscustomobject]$Peer)
    [void](Update-PeerTargetPid -Peer $Peer)
    if ($Peer.TargetPid -le 0) {
        return [pscustomobject]@{ Sent = $false; ExitCode = -1; Error = 'TargetPid not resolved' }
    }
    if ($Peer.WrapperProcess.HasExited) {
        return [pscustomobject]@{ Sent = $false; ExitCode = 0; Error = 'Already exited' }
    }

    $psi = [System.Diagnostics.ProcessStartInfo]::new($script:SendCtrlBreakExe)
    $psi.Arguments = "{0} {0}" -f $Peer.TargetPid
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $helper = [System.Diagnostics.Process]::new()
    $helper.StartInfo = $psi
    $helperPid = 0
    try {
        if (-not $helper.Start()) {
            return [pscustomobject]@{ Sent = $false; ExitCode = -1; Error = 'Failed to start SendCtrlBreak.exe' }
        }
        $helperPid = $helper.Id
        Register-TrackedPid -ProcessId $helperPid -ExpectedName 'SendCtrlBreak' -Process $helper
        if (-not $helper.WaitForExit(5000)) {
            Stop-TrackedPid -ProcessId $helperPid
            return [pscustomobject]@{ Sent = $false; ExitCode = -2; Error = 'SendCtrlBreak.exe timed out' }
        }
        $code = $helper.ExitCode
        if ($code -eq 0) {
            $Peer.CtrlBreakSent = $true
            $Peer.CtrlBreakAtMs = [int]$Peer.StartedAt.ElapsedMilliseconds
            return [pscustomobject]@{ Sent = $true; ExitCode = 0; Error = '' }
        }
        return [pscustomobject]@{ Sent = $false; ExitCode = $code; Error = ("SendCtrlBreak returned {0}" -f $code) }
    }
    finally {
        if ($helperPid -gt 0) {
            Unregister-TrackedPid -ProcessId $helperPid
        }
        $helper.Dispose()
    }
}

function Test-CrashDumpInProgress {
    param([Parameter(Mandatory)][pscustomobject]$Peer)
    if (Test-Path -LiteralPath $Peer.DumpPath -PathType Leaf) {
        return $true
    }
    $cdbText = Read-TextFileSafe -Path $Peer.CdbLog
    if ($cdbText.IndexOf('=== CDB_CRASH_DUMP_START ===', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        return $true
    }
    return $false
}

function Invoke-HangDumpCapture {
    param([Parameter(Mandatory)][pscustomobject]$Peer)
    [void](Update-PeerTargetPid -Peer $Peer)
    $targetPid = $Peer.TargetPid
    if ($targetPid -le 0) {
        Write-Log -Level WARN -Message ("Hang dump skipped for {0}: target PID unavailable." -f $Peer.Role)
        return $false
    }

    $targetAlive = $null -ne (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)
    if (-not $targetAlive) {
        return ((Test-Path -LiteralPath $Peer.HangDumpPath -PathType Leaf) -and ((Get-Item -LiteralPath $Peer.HangDumpPath).Length -gt 0))
    }

    $dumpFileName = Split-Path -Leaf $Peer.HangDumpPath
    $captured = $false

    # Primary: non-invasive cdb -pv attach (works even while primary cdb.exe is invasively attached!).
    if ($script:UseCdb -and (Test-Path -LiteralPath $CdbPath -PathType Leaf)) {
        $pvCmd = ".echo === CDB_HANG_DUMP_START ===; .dump /ma $dumpFileName; .echo === CDB_HANG_DUMP_END ===; ~*kp; q"
        $pvArgs = @(
            '-pv', '-p', $targetPid.ToString(),
            '-snul', '-sins', '-noshell', '-nosqm', '-netsyms:no',
            '-y', $Peer.SymbolDir,
            '-logo', $Peer.HangCdbLog,
            '-c', $pvCmd
        )
        $psi = [System.Diagnostics.ProcessStartInfo]::new($CdbPath)
        $psi.Arguments = ConvertTo-Win32ArgString -Arguments $pvArgs
        $psi.WorkingDirectory = $Peer.WorkDir
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true

        $pvProc = [System.Diagnostics.Process]::new()
        $pvProc.StartInfo = $psi
        $pvPid = 0
        try {
            if ($pvProc.Start()) {
                $pvPid = $pvProc.Id
                Register-TrackedPid -ProcessId $pvPid -ExpectedName 'cdb' -Process $pvProc
                $outTask = $pvProc.StandardOutput.ReadToEndAsync()
                $errTask = $pvProc.StandardError.ReadToEndAsync()
                if (-not $pvProc.WaitForExit(60000)) {
                    Write-Log -Level WARN -Message ("Non-invasive cdb -pv hang dump timed out for PID {0}." -f $targetPid)
                    Stop-TrackedPid -ProcessId $pvPid
                }
                else {
                    try { [void]$outTask.Wait(2000); [void]$errTask.Wait(2000) } catch { }
                }
            }
        }
        catch {
            Write-Log -Level WARN -Message ("cdb -pv hang dump failed for PID {0}: {1}" -f $targetPid, $_.Exception.Message)
        }
        finally {
            if ($pvPid -gt 0) {
                Unregister-TrackedPid -ProcessId $pvPid
            }
            $pvProc.Dispose()
        }

        if ((Test-Path -LiteralPath $Peer.HangDumpPath -PathType Leaf) -and ((Get-Item -LiteralPath $Peer.HangDumpPath).Length -gt 0)) {
            $captured = $true
        }
    }

    # Fallback: Win32 dbghelp.dll MiniDumpWriteDump via P/Invoke.
    if (-not $captured) {
        try {
            $rc = [CtsShutdownChaos.DumpHelper]::WriteFullDump($targetPid, $Peer.HangDumpPath)
            if ($rc -eq 0 -and (Test-Path -LiteralPath $Peer.HangDumpPath -PathType Leaf) -and ((Get-Item -LiteralPath $Peer.HangDumpPath).Length -gt 0)) {
                $captured = $true
                Write-Log -Level INFO -Message ("Captured hang dump via MiniDumpWriteDump fallback: {0}" -f $Peer.HangDumpPath)
            }
            else {
                Write-Log -Level WARN -Message ("MiniDumpWriteDump fallback returned Win32 error {0} for PID {1}." -f $rc, $targetPid)
            }
        }
        catch {
            Write-Log -Level WARN -Message ("MiniDumpWriteDump fallback threw for PID {0}: {1}" -f $targetPid, $_.Exception.Message)
        }
    }

    return $captured
}

function Resolve-WatchdogExpiryForPeer {
    param(
        [Parameter(Mandatory)][pscustomobject]$Peer,
        [Parameter(Mandatory)][System.Diagnostics.Stopwatch]$TeardownStopwatch,
        [int]$CrashDumpGraceSeconds = 90
    )
    if ($Peer.WrapperProcess.HasExited) {
        return [int]$TeardownStopwatch.ElapsedMilliseconds
    }

    if (Test-CrashDumpInProgress -Peer $Peer) {
        Write-Log -Level WARN -Message ("{0} watchdog expired while primary cdb.exe is writing crash dump '{1}'; waiting up to {2}s for dump completion." -f $Peer.Role, (Split-Path -Leaf $Peer.DumpPath), $CrashDumpGraceSeconds)
        $dumpFinished = $Peer.WrapperProcess.WaitForExit($CrashDumpGraceSeconds * 1000)
        $elapsedMs = [int]$TeardownStopwatch.ElapsedMilliseconds
        if ($dumpFinished) {
            Write-Log -Level INFO -Message ("{0} primary cdb.exe completed crash dump and exited cleanly." -f $Peer.Role)
            return $elapsedMs
        }
        Write-Log -Level WARN -Message ("{0} primary cdb.exe did not exit within {1}s crash-dump grace; stopping peer tree." -f $Peer.Role, $CrashDumpGraceSeconds)
        Stop-PeerTree -Peer $Peer
        return $elapsedMs
    }

    $Peer.Hung = $true
    $elapsedMs = [int]$TeardownStopwatch.ElapsedMilliseconds
    [void](Invoke-HangDumpCapture -Peer $Peer)
    Stop-PeerTree -Peer $Peer
    return $elapsedMs
}

function Stop-PeerTree {
    param(
        [Parameter(Mandatory)][pscustomobject]$Peer,
        [switch]$MarkIntentionalKill
    )
    if ($MarkIntentionalKill) {
        $Peer.IntentionallyKilled = $true
    }
    [void](Update-PeerTargetPid -Peer $Peer)

    # Kill target process first, then intermediate LaunchTarget, then cdb wrapper.
    if ($Peer.TargetPid -gt 0) {
        Stop-TrackedPid -ProcessId $Peer.TargetPid
    }
    if ($Peer.LauncherPid -gt 0) {
        Stop-TrackedPid -ProcessId $Peer.LauncherPid
    }
    try {
        $wrapperAlive = $false
        try { $wrapperAlive = -not $Peer.WrapperProcess.HasExited } catch { }
        if ($wrapperAlive) {
            $children = @(Get-CimInstance -ClassName Win32_Process -Filter ("ParentProcessId = {0}" -f $Peer.WrapperPid) -ErrorAction SilentlyContinue)
            foreach ($c in $children) {
                if ($c.Name -like 'LaunchTarget*' -or $c.Name -like 'ctsTraffic*' -or $c.Name -like 'SyntheticCrash*') {
                    $childPid = [int]$c.ProcessId
                    if ($c.Name -like 'LaunchTarget*' -and $Peer.LauncherPid -le 0) {
                        $Peer.LauncherPid = $childPid
                    }
                    Register-TrackedPid -ProcessId $childPid -ExpectedName $c.Name
                    Stop-TrackedPid -ProcessId $childPid
                }
            }
        }
    }
    catch {
        # Best-effort child cleanup.
    }
    Stop-TrackedPid -ProcessId $Peer.WrapperPid
}

function Complete-PeerObject {
    param([Parameter(Mandatory)][pscustomobject]$Peer)
    if ($Peer.Completed) {
        return
    }
    $Peer.Completed = $true
    $Peer.StartedAt.Stop()
    try {
        [void](Update-PeerTargetPid -Peer $Peer)
        if (-not $Peer.WrapperProcess.HasExited) {
            Stop-PeerTree -Peer $Peer
        }
        try { [void]$Peer.WrapperOutTask.Wait(2000) } catch { }
        try { [void]$Peer.WrapperErrTask.Wait(2000) } catch { }

        # If cdb -logo did not flush or was absent, capture wrapper stdout into cdb log if non-empty.
        if ($Peer.UseDebugger -and (-not (Test-Path -LiteralPath $Peer.CdbLog -PathType Leaf) -or (Get-Item -LiteralPath $Peer.CdbLog).Length -eq 0)) {
            if ($Peer.WrapperOutTask.IsCompleted -and -not [string]::IsNullOrEmpty($Peer.WrapperOutTask.Result)) {
                Write-Utf8NoBom -Path $Peer.CdbLog -Content $Peer.WrapperOutTask.Result
            }
        }
    }
    finally {
        Unregister-TrackedPid -ProcessId $Peer.WrapperPid
        if ($Peer.LauncherPid -gt 0) {
            Unregister-TrackedPid -ProcessId $Peer.LauncherPid
        }
        if ($Peer.TargetPid -gt 0) {
            Unregister-TrackedPid -ProcessId $Peer.TargetPid
        }
        try { $Peer.WrapperProcess.Dispose() } catch { }
    }

    # Resolve target exit code from LaunchTarget exit-code file (preferred).
    if (Test-Path -LiteralPath $Peer.ExitCodeFile -PathType Leaf) {
        $raw = (Read-TextFileSafe -Path $Peer.ExitCodeFile).Trim()
        $parsed = [uint32]0
        if ([uint32]::TryParse($raw, [ref]$parsed)) {
            $Peer.TargetExitCode = [int64]$parsed
        }
    }
}

function Test-PeerOutcome {
    param(
        [Parameter(Mandatory)][pscustomobject]$Peer,
        [int]$WatchdogGraceSeconds = 0
    )

    $reportedGraceSeconds = if ($WatchdogGraceSeconds -gt 0) { $WatchdogGraceSeconds } else { $GraceSeconds }
    $cdbText = Read-TextFileSafe -Path $Peer.CdbLog
    $hangCdbText = Read-TextFileSafe -Path $Peer.HangCdbLog
    $stdoutText = Read-TextFileSafe -Path $Peer.StdoutLog
    $stderrText = Read-TextFileSafe -Path $Peer.StderrLog
    $combinedText = "$cdbText`n$hangCdbText`n$stdoutText`n$stderrText"

    $hasCrashDump = (Test-Path -LiteralPath $Peer.DumpPath -PathType Leaf) -and ((Get-Item -LiteralPath $Peer.DumpPath).Length -gt 0)
    $hasHangDump = (Test-Path -LiteralPath $Peer.HangDumpPath -PathType Leaf) -and ((Get-Item -LiteralPath $Peer.HangDumpPath).Length -gt 0)
    $hasWs5Netname = ($stdoutText -match 'ERROR_NETNAME_DELETED|error\s*[\[\(]?64[\]\)]?') -or ($stderrText -match 'ERROR_NETNAME_DELETED')

    $crashKind = 'Crash'
    if ($combinedText.IndexOf('VERIFIER STOP', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $crashKind = 'VerifierStop'
    }
    elseif ($combinedText.IndexOf('AddressSanitizer', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $crashKind = 'AsanError'
    }

    # Check invalid CLI flags first (even on intentionally-killed peers if startup failed).
    foreach ($pat in $script:InvalidArgPatterns) {
        if ($stdoutText.IndexOf($pat, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $stderrText.IndexOf($pat, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return [pscustomobject]@{
                Passed        = $false
                FailureKind   = 'InvalidArgs'
                Reason        = ("{0} rejected command line arguments (matched '{1}')." -f $Peer.Role, $pat)
                HasDump       = ($hasCrashDump -or $hasHangDump)
                HasWs5Netname = $hasWs5Netname
                StdoutText    = $stdoutText
            }
        }
    }

    # Crash dump written by cdb is ALWAYS classified as its true crash kind (never overwritten as Hang).
    if ($hasCrashDump) {
        return [pscustomobject]@{
            Passed        = $false
            FailureKind   = $crashKind
            Reason        = ("{0} triggered cdb crash dump '{1}'." -f $Peer.Role, (Split-Path -Leaf $Peer.DumpPath))
            HasDump       = $true
            HasWs5Netname = $hasWs5Netname
            StdoutText    = $stdoutText
        }
    }

    # Scan logs for crash / verifier stop / ASan / assert signatures BEFORE hang classification.
    foreach ($sig in $script:CrashSignaturePatterns) {
        if ($combinedText.IndexOf($sig, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            return [pscustomobject]@{
                Passed        = $false
                FailureKind   = $crashKind
                Reason        = ("{0} log matched crash signature '{1}'." -f $Peer.Role, $sig)
                HasDump       = ($hasCrashDump -or $hasHangDump)
                HasWs5Netname = $hasWs5Netname
                StdoutText    = $stdoutText
            }
        }
    }

    if ($Peer.Hung) {
        return [pscustomobject]@{
            Passed        = $false
            FailureKind   = 'Hang'
            Reason        = ("{0} exceeded watchdog grace ({1}s); full hang dump captured={2}." -f $Peer.Role, $reportedGraceSeconds, $hasHangDump)
            HasDump       = $hasHangDump
            HasWs5Netname = $hasWs5Netname
            StdoutText    = $stdoutText
        }
    }

    # If this peer was intentionally hard-killed (Mode C), non-zero termination code is expected.
    if ($Peer.IntentionallyKilled) {
        return [pscustomobject]@{
            Passed        = $true
            FailureKind   = ''
            Reason        = ''
            HasDump       = $false
            HasWs5Netname = $hasWs5Netname
            StdoutText    = $stdoutText
        }
    }

    # Guard against silent launch failures (e.g., cdb/LaunchTarget failed before spawning target).
    if ($Peer.TargetPid -le 0 -and -not (Test-Path -LiteralPath $Peer.PidFile -PathType Leaf)) {
        return [pscustomobject]@{
            Passed        = $false
            FailureKind   = 'LaunchFailure'
            Reason        = ("{0} target process PID was never recorded (wrapper failed before spawning target)." -f $Peer.Role)
            HasDump       = ($hasCrashDump -or $hasHangDump)
            HasWs5Netname = $hasWs5Netname
            StdoutText    = $stdoutText
        }
    }

    # Check target exit code for fatal NTSTATUS codes (0x80000000..0xFFFFFFFF).
    if ($null -ne $Peer.TargetExitCode) {
        $uCode = [uint32]($Peer.TargetExitCode -band 0xFFFFFFFFL)
        if ($uCode -ge 0x80000000L) {
            # STATUS_CONTROL_C_EXIT (0xC000013A) with Ctrl-Break sent and no crash dump/signatures
            # is an expected early-startup Ctrl-Break exit before SetConsoleCtrlHandler installs.
            if ($Peer.CtrlBreakSent -and ($uCode -eq [uint32]0xC000013AL)) {
                return [pscustomobject]@{
                    Passed        = $true
                    FailureKind   = ''
                    Reason        = ''
                    HasDump       = $false
                    HasWs5Netname = $hasWs5Netname
                    StdoutText    = $stdoutText
                }
            }
            return [pscustomobject]@{
                Passed        = $false
                FailureKind   = 'Crash'
                Reason        = ("{0} exited with fatal NTSTATUS 0x{1:X8}." -f $Peer.Role, $uCode)
                HasDump       = ($hasCrashDump -or $hasHangDump)
                HasWs5Netname = $hasWs5Netname
                StdoutText    = $stdoutText
            }
        }
        if ($uCode -eq 13 -and $stdoutText.IndexOf('Historic Connection Statistics', [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
            return [pscustomobject]@{
                Passed        = $false
                FailureKind   = 'InvalidArgs'
                Reason        = ("{0} exited with ERROR_INVALID_DATA (13) without connection summary." -f $Peer.Role)
                HasDump       = ($hasCrashDump -or $hasHangDump)
                HasWs5Netname = $hasWs5Netname
                StdoutText    = $stdoutText
            }
        }
    }

    return [pscustomobject]@{
        Passed        = $true
        FailureKind   = ''
        Reason        = ''
        HasDump       = $false
        HasWs5Netname = $hasWs5Netname
        StdoutText    = $stdoutText
    }
}

# ============================================================================
# Scenario Matrix T1-T6 Builder (Exact Valid ctsConfig.cpp Flags)
# ============================================================================
function Select-RandomItem {
    param(
        [Parameter(Mandatory)][System.Random]$Rng,
        [Parameter(Mandatory)][object[]]$Items
    )
    return $Items[$Rng.Next(0, $Items.Length)]
}

function New-ScenarioSpec {
    param(
        [Parameter(Mandatory)][string]$Scenario,
        [Parameter(Mandatory)][pscustomobject]$Tier,
        [Parameter(Mandatory)][int]$Port,
        [Parameter(Mandatory)][System.Random]$Rng
    )

    $isHeavyTier = ($Tier.Name -eq 'Verifier' -or $Tier.Name -eq 'Asan')
    $isWin32Tier = ($Tier.Arch -eq 'x86')

    # ~80% template engine, ~20% legacy baseline.
    $patternEngine = if ($Rng.Next(0, 100) -lt 80) { 'template' } else { 'legacy' }

    $protocol = 'TCP'
    $ioFunction = 'iocp'
    $accFunction = 'AcceptEx'
    $connFunction = 'ConnectEx'
    $pattern = 'Duplex'
    $connections = 128
    $hasClient = $true
    $serverArgs = [System.Collections.Generic.List[string]]::new()
    $clientArgs = [System.Collections.Generic.List[string]]::new()

    if ($Scenario -eq 'T6') {
        $protocol = 'UDP'
        $ioFunction = 'MediaStream'
        $connFunction = ''
        $connections = if ($isHeavyTier) { $Rng.Next(32, 129) } else { $Rng.Next(64, 257) }
        $bps = Select-RandomItem -Rng $Rng -Items @(524288, 1048576, 2097152)
        $fps = Select-RandomItem -Rng $Rng -Items @(30, 60)

        foreach ($a in @(
            "-Listen:127.0.0.1:$Port",
            '-Protocol:udp',
            "-PatternEngine:$patternEngine",
            "-BitsPerSecond:$bps",
            "-FrameRate:$fps",
            '-BufferDepth:1',
            '-StreamLength:30',
            '-StatusUpdate:50'
        )) { $serverArgs.Add($a) }

        if ($script:HostHasRss -and ($Rng.Next(0, 2) -eq 1)) {
            $serverArgs.Add('-EnableRecvSharding:on')
        }

        foreach ($a in @(
            '-Target:127.0.0.1',
            "-Port:$Port",
            '-Protocol:udp',
            "-PatternEngine:$patternEngine",
            "-Connections:$connections",
            '-Iterations:1',
            "-BitsPerSecond:$bps",
            "-FrameRate:$fps",
            '-BufferDepth:1',
            '-StreamLength:30',
            '-StatusUpdate:50'
        )) { $clientArgs.Add($a) }
    }
    else {
        # TCP scenarios T1-T5
        $pattern = Select-RandomItem -Rng $Rng -Items @('Duplex', 'Push', 'Pull')
        $prePostRecvs = Select-RandomItem -Rng $Rng -Items @(1, 2, 4)
        $prePostSends = Select-RandomItem -Rng $Rng -Items @(1, 2, 4)
        $bufferSize = Select-RandomItem -Rng $Rng -Items @(16384, 65536)
        $transferBytes = Select-RandomItem -Rng $Rng -Items @(268435456, 536870912, 1073741824)
        $iterations = Select-RandomItem -Rng $Rng -Items @(2, 5, 10)
        $shutdownMode = Select-RandomItem -Rng $Rng -Items @('graceful', 'rude', 'random')

        switch ($Scenario) {
            'T1' {
                $ioFunction = 'iocp'
                $accFunction = 'AcceptEx'
                $connFunction = 'ConnectEx'
                if ($isHeavyTier) {
                    $connections = $Rng.Next(64, 193)
                }
                elseif ($isWin32Tier) {
                    $connections = $Rng.Next(128, 513)
                }
                else {
                    $connections = $Rng.Next(256, 1001)
                }
            }
            'T2' {
                $ioFunction = 'ReadWriteFile'
                $accFunction = Select-RandomItem -Rng $Rng -Items @('AcceptEx', 'accept')
                $connFunction = Select-RandomItem -Rng $Rng -Items @('ConnectEx', 'connect')
                $connections = if ($connFunction -eq 'connect') {
                    $Rng.Next(1, 9)
                }
                elseif ($isHeavyTier) {
                    $Rng.Next(32, 129)
                }
                else {
                    $Rng.Next(128, 513)
                }
            }
            'T3' {
                $ioFunction = 'RioIocp'
                $accFunction = 'AcceptEx'
                $connFunction = 'ConnectEx'
                # Always 65536 for RioIocp to avoid deferred WS5 small-buffer automatic-backlog WSAEFAULT.
                $bufferSize = 65536
                $connections = if ($isHeavyTier) { $Rng.Next(32, 129) } else { $Rng.Next(128, 513) }
            }
            'T4' {
                $accFunction = 'accept'
                $connFunction = 'connect'
                $ioFunction = Select-RandomItem -Rng $Rng -Items @('iocp', 'ReadWriteFile')
                # ~50% idle listener (0 clients) vs active blocking accept/connect.
                if ($Rng.Next(0, 2) -eq 0) {
                    $hasClient = $false
                    $connections = 0
                }
                else {
                    $hasClient = $true
                    $connections = $Rng.Next(1, 9)
                }
            }
            'T5' {
                $ioFunction = Select-RandomItem -Rng $Rng -Items @('iocp', 'RioIocp', 'ReadWriteFile')
                $accFunction = 'AcceptEx'
                $connFunction = 'ConnectEx'
                if ($ioFunction -eq 'RioIocp') { $bufferSize = 65536 }
                $connections = if ($isHeavyTier) { $Rng.Next(32, 129) } else { $Rng.Next(128, 513) }
            }
        }

        # Enforce ctsConfig rules:
        # 1) Legacy engine rejects -Verify:data when -PrePostRecvs > 1.
        # 2) Template engine with -IO:ReadWriteFile ALWAYS requires -MsgWaitAll:off.
        $verifyMode = if ($patternEngine -eq 'legacy' -and $prePostRecvs -gt 1) {
            'connection'
        }
        else {
            Select-RandomItem -Rng $Rng -Items @('data', 'data', 'connection')
        }

        $msgWaitAll = if ($ioFunction -eq 'ReadWriteFile') {
            'off'
        }
        else {
            Select-RandomItem -Rng $Rng -Items @('on', 'off')
        }

        # Common TCP args shared by server & client
        $commonTcp = [System.Collections.Generic.List[string]]::new()
        foreach ($a in @(
            "-Pattern:$pattern",
            "-PatternEngine:$patternEngine",
            "-IO:$ioFunction",
            "-MsgWaitAll:$msgWaitAll",
            "-Verify:$verifyMode",
            "-Buffer:$bufferSize",
            "-Transfer:$transferBytes",
            "-PrePostRecvs:$prePostRecvs",
            "-PrePostSends:$prePostSends",
            '-StatusUpdate:50'
        )) { $commonTcp.Add($a) }

        # T5 pacing / burst timers (never combine -RateLimit and -BurstDelay).
        if ($Scenario -eq 'T5') {
            if ($Rng.Next(0, 2) -eq 0) {
                $rateLimit = Select-RandomItem -Rng $Rng -Items @(65536, 131072, 262144, 524288)
                $commonTcp.Add("-RateLimit:$rateLimit")
            }
            else {
                $burstCount = Select-RandomItem -Rng $Rng -Items @(1, 2, 4)
                $burstDelay = Select-RandomItem -Rng $Rng -Items @(25, 50, 100, 250)
                $commonTcp.Add("-BurstCount:$burstCount")
                $commonTcp.Add("-BurstDelay:$burstDelay")
            }
        }

        $serverArgs.Add("-Listen:127.0.0.1:$Port")
        $serverArgs.Add("-Acc:$accFunction")
        foreach ($a in $commonTcp) { $serverArgs.Add($a) }

        if ($hasClient) {
            $clientArgs.Add('-Target:127.0.0.1')
            $clientArgs.Add("-Port:$Port")
            $clientArgs.Add("-Conn:$connFunction")
            $clientArgs.Add("-Connections:$connections")
            $clientArgs.Add("-Iterations:$iterations")
            $clientArgs.Add("-Shutdown:$shutdownMode")
            foreach ($a in $commonTcp) { $clientArgs.Add($a) }
        }
    }

    # Select randomized interrupt mode (Mode A: TimeLimit, Mode B: CtrlBreak, Mode C: PeerHardKill).
    $interruptModes = if ($hasClient) {
        @(
            'TimeLimit_Both', 'TimeLimit_Server', 'TimeLimit_Client',
            'CtrlBreak_Server', 'CtrlBreak_Client', 'CtrlBreak_Both',
            'PeerHardKill_Server', 'PeerHardKill_Client'
        )
    }
    else {
        @('TimeLimit_Server', 'CtrlBreak_Server')
    }
    $interruptMode = Select-RandomItem -Rng $Rng -Items $interruptModes

    $delayMs = if ($interruptMode -like 'PeerHardKill_*') {
        $Rng.Next(50, 1501)
    }
    else {
        $Rng.Next(50, 2501)
    }
    $secondaryJitterMs = $Rng.Next(100, 750)
    $survivorUseCtrlBreak = ($Rng.Next(0, 2) -eq 1)

    # Apply -TimeLimit flags for TimeLimit modes or TimeLimit-based survivor teardown.
    switch ($interruptMode) {
        'TimeLimit_Both' {
            $serverArgs.Add("-TimeLimit:$delayMs")
            $clientDelay = [Math]::Max(50, [Math]::Min(2500, $delayMs + $Rng.Next(-250, 251)))
            if ($hasClient) { $clientArgs.Add("-TimeLimit:$clientDelay") }
        }
        'TimeLimit_Server' {
            $serverArgs.Add("-TimeLimit:$delayMs")
            if ($hasClient) { $clientArgs.Add("-TimeLimit:$($delayMs + 1500)") }
        }
        'TimeLimit_Client' {
            if ($hasClient) { $clientArgs.Add("-TimeLimit:$delayMs") }
            $serverArgs.Add("-TimeLimit:$($delayMs + 1500)")
        }
        'PeerHardKill_Server' {
            if (-not $survivorUseCtrlBreak -and $hasClient) {
                $clientArgs.Add("-TimeLimit:$($delayMs + $secondaryJitterMs + 400)")
            }
        }
        'PeerHardKill_Client' {
            if (-not $survivorUseCtrlBreak) {
                $serverArgs.Add("-TimeLimit:$($delayMs + $secondaryJitterMs + 400)")
            }
        }
    }

    return [pscustomobject]@{
        Scenario             = $Scenario
        Protocol             = $protocol
        Port                 = $Port
        PatternEngine        = $patternEngine
        IoFunction           = $ioFunction
        ConnFunction         = $connFunction
        Connections          = $connections
        HasClient            = $hasClient
        ServerArgs           = $serverArgs.ToArray()
        ClientArgs           = $clientArgs.ToArray()
        InterruptMode        = $interruptMode
        InterruptDelayMs     = $delayMs
        SecondaryJitterMs    = $secondaryJitterMs
        SurvivorUseCtrlBreak = $survivorUseCtrlBreak
    }
}

# ============================================================================
# Failure Artifact Bundle Preservation & Reporting
# ============================================================================
function Save-FailureBundle {
    param(
        [Parameter(Mandatory)][int]$FailureIndex,
        [Parameter(Mandatory)][int]$RoundId,
        [Parameter(Mandatory)][pscustomobject]$Tier,
        [Parameter(Mandatory)][pscustomobject]$Spec,
        [Parameter(Mandatory)][string]$FailureKind,
        [Parameter(Mandatory)][string]$Reason,
        [Parameter(Mandatory)][string]$RoundDir,
        [pscustomobject]$ServerPeer,
        [pscustomobject]$ClientPeer,
        [int]$ServerTeardownMs,
        [int]$ClientTeardownMs,
        [bool]$KnownWs5
    )

    $failuresRoot = Join-Path $OutputRoot 'failures'
    [void][System.IO.Directory]::CreateDirectory($failuresRoot)
    $safeKind = ($FailureKind -replace '[^A-Za-z0-9_-]', '_')
    $folderName = 'fail_{0:D3}_{1}_{2}_{3}' -f $FailureIndex, $Tier.Name, $Spec.Scenario, $safeKind
    $failDir = Join-Path $failuresRoot $folderName
    [void][System.IO.Directory]::CreateDirectory($failDir)

    $dumpPaths = [System.Collections.Generic.List[string]]::new()
    $filesToCopy = @(
        'server.dmp', 'client.dmp',
        'server_hang.dmp', 'client_hang.dmp',
        'server_cdb.log', 'client_cdb.log',
        'server_hang_cdb.log', 'client_hang_cdb.log',
        'server_stdout.log', 'server_stderr.log',
        'client_stdout.log', 'client_stderr.log'
    )
    foreach ($fileName in $filesToCopy) {
        $src = Join-Path $RoundDir $fileName
        if (Test-Path -LiteralPath $src -PathType Leaf) {
            $dst = Join-Path $failDir $fileName
            Copy-Item -LiteralPath $src -Destination $dst -Force
            if ($fileName -like '*.dmp' -and ((Get-Item -LiteralPath $dst).Length -gt 0)) {
                $dumpPaths.Add($dst)
            }
        }
    }

    $serverArgLine = ConvertTo-Win32ArgString -Arguments $Spec.ServerArgs
    $clientArgLine = if ($Spec.HasClient) { ConvertTo-Win32ArgString -Arguments $Spec.ClientArgs } else { '' }

    $reproLines = @(
        '# Auto-generated standalone replay script for ctsTraffic Shutdown Chaos failure'
        ('# Captured UTC : {0}' -f [DateTime]::UtcNow.ToString('o'))
        ('# Failure      : {0} ({1})' -f $folderName, $Reason)
        ('# Seed         : {0} | Round: {1}' -f $script:EffectiveSeed, $RoundId)
        ('# Tier         : {0} | Exe: {1}' -f $Tier.Name, $Tier.ExePath)
        ('# Scenario     : {0} | InterruptMode: {1} | DelayMs: {2}' -f $Spec.Scenario, $Spec.InterruptMode, $Spec.InterruptDelayMs)
        ''
        '$ErrorActionPreference = ''Stop'''
        ('$exe = ''{0}''' -f ($Tier.ExePath -replace '''', ''''''))
        ('$serverArgs = ''{0}''' -f ($serverArgLine -replace '''', ''''''))
        ('$clientArgs = ''{0}''' -f ($clientArgLine -replace '''', ''''''))
        ''
        '# To replay full deterministic sequence with harness:'
        ('# & ''{0}'' -RepoRoot ''{1}'' -Seed {2} -Tiers {3} -Scenarios {4}' -f $PSCommandPath, $RepoRoot, $script:EffectiveSeed, $Tier.Name, $Spec.Scenario)
        ''
        'if ($env:ASAN_OPTIONS) { Remove-Item Env:ASAN_OPTIONS -ErrorAction SilentlyContinue }'
        $(if ($Tier.Name -eq 'Asan') { '$env:ASAN_OPTIONS = ''abort_on_error=1:handle_segv=1:detect_leaks=0:symbolize=1''' } else { '# Non-ASan tier' })
        'Write-Host "Starting server: $exe $serverArgs"'
        '$srv = Start-Process -FilePath $exe -ArgumentList $serverArgs -PassThru'
        'Start-Sleep -Milliseconds 300'
        $(if ($Spec.HasClient) {
            @(
                'Write-Host "Starting client: $exe $clientArgs"'
                '$cli = Start-Process -FilePath $exe -ArgumentList $clientArgs -PassThru'
                'Wait-Process -Id $cli.Id -ErrorAction SilentlyContinue'
            ) -join "`r`n"
        } else {
            '# Idle-listener scenario (no client)'
        })
        'Wait-Process -Id $srv.Id -ErrorAction SilentlyContinue'
    )
    Write-Utf8NoBom -Path (Join-Path $failDir 'repro.ps1') -Content ($reproLines -join "`r`n")

    $metadata = [ordered]@{
        FailureIndex     = $FailureIndex
        RoundId          = $RoundId
        TimestampUtc     = [DateTime]::UtcNow.ToString('o')
        Seed             = $script:EffectiveSeed
        Tier             = $Tier.Name
        ExePath          = $Tier.ExePath
        Scenario         = $Spec.Scenario
        Protocol         = $Spec.Protocol
        PatternEngine    = $Spec.PatternEngine
        IoFunction       = $Spec.IoFunction
        Connections      = $Spec.Connections
        InterruptMode    = $Spec.InterruptMode
        InterruptDelayMs = $Spec.InterruptDelayMs
        FailureKind      = $FailureKind
        Reason           = $Reason
        ServerArgs       = $Spec.ServerArgs
        ClientArgs       = $Spec.ClientArgs
        ServerExitCode   = if ($null -ne $ServerPeer) { $ServerPeer.TargetExitCode } else { $null }
        ClientExitCode   = if ($null -ne $ClientPeer) { $ClientPeer.TargetExitCode } else { $null }
        ServerTeardownMs = $ServerTeardownMs
        ClientTeardownMs = $ClientTeardownMs
        DumpPaths        = $dumpPaths.ToArray()
        KnownWs5         = $KnownWs5
        FailureDir       = $failDir
    }
    Write-Utf8NoBom -Path (Join-Path $failDir 'failure.json') -Content ($metadata | ConvertTo-Json -Depth 6)

    $record = [pscustomobject]$metadata
    $script:Failures.Add($record)
    Write-Log -Level FAIL -Message ("FAILURE #{0}/{1} [{2}/{3}/{4}]: {5} -> {6}" -f $FailureIndex, $MaxFailures, $Tier.Name, $Spec.Scenario, $FailureKind, $Reason, $failDir)
    return $record
}

function Write-FinalReports {
    param([Parameter(Mandatory)][double]$ElapsedMinutes)

    $runsCsvPath = Join-Path $OutputRoot 'runs.csv'
    if ($script:RunRecords.Count -gt 0) {
        $script:RunRecords | Export-Csv -LiteralPath $runsCsvPath -NoTypeInformation -Encoding UTF8
    }
    else {
        Write-Utf8NoBom -Path $runsCsvPath -Content "RoundId,TimestampUtc,Tier,Scenario,PatternEngine,IoFunction,Connections,InterruptMode,InterruptDelayMs,Result,FailureKind,KnownWs5,ServerExitCode,ClientExitCode,ServerTeardownMs,ClientTeardownMs,PortRebindMs,DurationMs,FailureDir`r`n"
    }

    $tierSummary = [ordered]@{}
    foreach ($grp in @($script:RunRecords | Group-Object -Property Tier)) {
        $rows = @($grp.Group)
        $tierSummary[$grp.Name] = [ordered]@{
            Total    = $rows.Count
            Passed   = @($rows | Where-Object { $_.Result -eq 'PASS' }).Count
            Failed   = @($rows | Where-Object { $_.Result -eq 'FAIL' }).Count
            KnownWs5 = @($rows | Where-Object { $_.KnownWs5 -eq $true }).Count
        }
    }

    $scenarioSummary = [ordered]@{}
    foreach ($grp in @($script:RunRecords | Group-Object -Property Scenario)) {
        $rows = @($grp.Group)
        $scenarioSummary[$grp.Name] = [ordered]@{
            Total    = $rows.Count
            Passed   = @($rows | Where-Object { $_.Result -eq 'PASS' }).Count
            Failed   = @($rows | Where-Object { $_.Result -eq 'FAIL' }).Count
            KnownWs5 = @($rows | Where-Object { $_.KnownWs5 -eq $true }).Count
        }
    }

    $summary = [ordered]@{
        CompletedUtc              = [DateTime]::UtcNow.ToString('o')
        Seed                      = $script:EffectiveSeed
        SelfTest                  = [bool]$SelfTest
        DurationMinutesBudget     = $DurationMinutes
        ElapsedMinutes            = [Math]::Round($ElapsedMinutes, 3)
        TotalRounds               = $script:RunRecords.Count
        PassedRounds              = @($script:RunRecords | Where-Object { $_.Result -eq 'PASS' }).Count
        FailedRounds              = $script:Failures.Count
        MaxFailures               = $MaxFailures
        StoppedEarlyByMaxFailures = $script:StoppedEarlyByMaxFailures
        KnownWs5Count             = $script:KnownWs5Count
        UseCdb                    = $script:UseCdb
        CdbPath                   = $CdbPath
        HostHasRss                = $script:HostHasRss
        VerifierIfeo              = $script:IfeoInfo
        ByTier                    = $tierSummary
        ByScenario                = $scenarioSummary
        Failures                  = $script:Failures.ToArray()
    }
    Write-Utf8NoBom -Path (Join-Path $OutputRoot 'summary.json') -Content ($summary | ConvertTo-Json -Depth 6)

    $txt = [System.Collections.Generic.List[string]]::new()
    $txt.Add('======================================================================')
    $txt.Add('ctsTraffic Shutdown Chaos Stress Summary')
    $txt.Add('======================================================================')
    $txt.Add(('Completed UTC      : {0}' -f $summary.CompletedUtc))
    $txt.Add(('Output Root        : {0}' -f $OutputRoot))
    $txt.Add(('Seed               : {0}' -f $summary.Seed))
    $txt.Add(('Elapsed / Budget   : {0:F2} min / {1:F2} min' -f $summary.ElapsedMinutes, $DurationMinutes))
    $txt.Add(('Rounds             : {0} total ({1} PASS, {2} FAIL)' -f $summary.TotalRounds, $summary.PassedRounds, $summary.FailedRounds))
    $txt.Add(('Stopped Early      : {0} (MaxFailures={1})' -f $summary.StoppedEarlyByMaxFailures, $MaxFailures))
    $txt.Add(('Known WS5 Netname  : {0}' -f $summary.KnownWs5Count))
    $txt.Add(('Debugger (cdb.exe) : {0} ({1})' -f $summary.UseCdb, $CdbPath))
    $txt.Add('')
    $txt.Add('Per-Tier Breakdown:')
    foreach ($k in $tierSummary.Keys) {
        $v = $tierSummary[$k]
        $txt.Add(('  {0,-14} Total={1,4}  Pass={2,4}  Fail={3,3}  KnownWs5={4,3}' -f $k, $v.Total, $v.Passed, $v.Failed, $v.KnownWs5))
    }
    $txt.Add('')
    $txt.Add('Per-Scenario Breakdown:')
    foreach ($k in $scenarioSummary.Keys) {
        $v = $scenarioSummary[$k]
        $txt.Add(('  {0,-14} Total={1,4}  Pass={2,4}  Fail={3,3}  KnownWs5={4,3}' -f $k, $v.Total, $v.Passed, $v.Failed, $v.KnownWs5))
    }
    if ($script:Failures.Count -gt 0) {
        $txt.Add('')
        $txt.Add('Captured Failures:')
        foreach ($f in $script:Failures) {
            $txt.Add(('  #{0:D3} [{1}/{2}/{3}] {4}' -f $f.FailureIndex, $f.Tier, $f.Scenario, $f.FailureKind, $f.Reason))
            $txt.Add(('       Dir: {0}' -f $f.FailureDir))
        }
    }
    $summaryText = ($txt -join "`r`n")
    Write-Utf8NoBom -Path (Join-Path $OutputRoot 'summary.txt') -Content $summaryText
    Write-Host ''
    Write-Host $summaryText
}

# ============================================================================
# Single Chaos Round Execution
# ============================================================================
function Invoke-ChaosRound {
    param(
        [Parameter(Mandatory)][int]$RoundId,
        [Parameter(Mandatory)][pscustomobject]$Tier,
        [Parameter(Mandatory)][string]$Scenario,
        [Parameter(Mandatory)][System.Random]$Rng
    )

    $roundSw = [System.Diagnostics.Stopwatch]::StartNew()
    $roundDir = Join-Path (Join-Path $OutputRoot 'scratch') ('round_{0:D5}' -f $RoundId)
    [void][System.IO.Directory]::CreateDirectory($roundDir)

    $protocolForPort = if ($Scenario -eq 'T6') { 'UDP' } else { 'TCP' }
    $port = Get-NextFreePort -Rng $Rng -Protocol $protocolForPort
    $spec = New-ScenarioSpec -Scenario $Scenario -Tier $Tier -Port $port -Rng $Rng

    $serverPeer = $null
    $clientPeer = $null
    $serverTeardownMs = -1
    $clientTeardownMs = -1
    $portRebindMs = -1
    $roundFailed = $false
    $failureKind = ''
    $failureReason = ''
    $failureDir = ''
    $knownWs5 = $false

    try {
        # 1. Start server under cdb.exe + LaunchTarget.exe
        $serverPeer = Start-ManagedPeer -Role 'server' -TierName $Tier.Name -ExePath $Tier.ExePath `
            -SymbolDir $Tier.SymbolDir -TargetArgs $spec.ServerArgs -WorkDir $roundDir -UseDebugger:$script:UseCdb

        $serverListening = Wait-ServerListening -ServerPeer $serverPeer -Port $port -Protocol $spec.Protocol -TimeoutMs 6000
        if (-not $serverListening) {
            # Also allow brief wait for stdout (in case very short TimeLimit already fired).
            [void](Wait-PeerStarted -Peer $serverPeer -TimeoutMs 1000)
        }

        # 2. Start client (except T4-Idle); Wait-ServerListening already proves server
        #    completed SetConsoleCtrlHandler and broker->Start(), so no stdout wait is needed.
        if ($spec.HasClient -and -not $serverPeer.WrapperProcess.HasExited) {
            $clientPeer = Start-ManagedPeer -Role 'client' -TierName $Tier.Name -ExePath $Tier.ExePath `
                -SymbolDir $Tier.SymbolDir -TargetArgs $spec.ClientArgs -WorkDir $roundDir -UseDebugger:$script:UseCdb
            # Wait only for target PID discovery (redirected CRT stdout is 4 KB block-buffered).
            [void](Wait-PeerStarted -Peer $clientPeer -TimeoutMs 1500)
            if (-not $clientPeer.WrapperProcess.HasExited) {
                $settleMs = if ($Tier.Name -eq 'Verifier' -or $Tier.Name -eq 'Asan') { 250 } else { 100 }
                Start-Sleep -Milliseconds $settleMs
            }
        }

        # 3. Execute scheduled chaos interrupt
        $teardownStart = $null
        switch ($spec.InterruptMode) {
            'TimeLimit_Both' {
                $teardownStart = [System.Diagnostics.Stopwatch]::StartNew()
                $expectedDelayMs = $spec.InterruptDelayMs + 2000
            }
            'TimeLimit_Server' {
                $teardownStart = [System.Diagnostics.Stopwatch]::StartNew()
                $expectedDelayMs = $spec.InterruptDelayMs + 3000
            }
            'TimeLimit_Client' {
                $teardownStart = [System.Diagnostics.Stopwatch]::StartNew()
                $expectedDelayMs = $spec.InterruptDelayMs + 3000
            }
            'CtrlBreak_Server' {
                Start-Sleep -Milliseconds $spec.InterruptDelayMs
                $teardownStart = [System.Diagnostics.Stopwatch]::StartNew()
                [void](Send-IsolatedCtrlBreak -Peer $serverPeer)
                if ($null -ne $clientPeer -and -not $clientPeer.WrapperProcess.HasExited) {
                    Start-Sleep -Milliseconds $spec.SecondaryJitterMs
                    if (-not $clientPeer.WrapperProcess.HasExited) {
                        [void](Send-IsolatedCtrlBreak -Peer $clientPeer)
                    }
                }
                $expectedDelayMs = 0
            }
            'CtrlBreak_Client' {
                Start-Sleep -Milliseconds $spec.InterruptDelayMs
                $teardownStart = [System.Diagnostics.Stopwatch]::StartNew()
                if ($null -ne $clientPeer) {
                    [void](Send-IsolatedCtrlBreak -Peer $clientPeer)
                }
                Start-Sleep -Milliseconds $spec.SecondaryJitterMs
                if (-not $serverPeer.WrapperProcess.HasExited) {
                    [void](Send-IsolatedCtrlBreak -Peer $serverPeer)
                }
                $expectedDelayMs = 0
            }
            'CtrlBreak_Both' {
                Start-Sleep -Milliseconds $spec.InterruptDelayMs
                $teardownStart = [System.Diagnostics.Stopwatch]::StartNew()
                [void](Send-IsolatedCtrlBreak -Peer $serverPeer)
                if ($null -ne $clientPeer) {
                    $smallJitter = $Rng.Next(0, 151)
                    if ($smallJitter -gt 0) { Start-Sleep -Milliseconds $smallJitter }
                    [void](Send-IsolatedCtrlBreak -Peer $clientPeer)
                }
                $expectedDelayMs = 0
            }
            'PeerHardKill_Server' {
                Start-Sleep -Milliseconds $spec.InterruptDelayMs
                Stop-PeerTree -Peer $serverPeer -MarkIntentionalKill
                $teardownStart = [System.Diagnostics.Stopwatch]::StartNew()
                if ($null -ne $clientPeer -and $spec.SurvivorUseCtrlBreak) {
                    Start-Sleep -Milliseconds $spec.SecondaryJitterMs
                    if (-not $clientPeer.WrapperProcess.HasExited) {
                        [void](Send-IsolatedCtrlBreak -Peer $clientPeer)
                    }
                    $expectedDelayMs = 0
                }
                else {
                    $expectedDelayMs = $spec.SecondaryJitterMs + 1500
                }
            }
            'PeerHardKill_Client' {
                Start-Sleep -Milliseconds $spec.InterruptDelayMs
                if ($null -ne $clientPeer) {
                    Stop-PeerTree -Peer $clientPeer -MarkIntentionalKill
                }
                $teardownStart = [System.Diagnostics.Stopwatch]::StartNew()
                if ($spec.SurvivorUseCtrlBreak) {
                    Start-Sleep -Milliseconds $spec.SecondaryJitterMs
                    if (-not $serverPeer.WrapperProcess.HasExited) {
                        [void](Send-IsolatedCtrlBreak -Peer $serverPeer)
                    }
                    $expectedDelayMs = 0
                }
                else {
                    $expectedDelayMs = $spec.SecondaryJitterMs + 1500
                }
            }
        }

        # 4. Watchdog wait for clean exit (InterruptDelay + effective grace)
        #    Blocking TCP -Conn:connect rounds (T2 and active-client T4) need a higher real-world
        #    deadlock-detection floor to allow blocking connect() retries and teardown to complete.
        $effectiveGraceSeconds = if ($spec.Protocol -eq 'TCP' -and $spec.HasClient -and $spec.ConnFunction -eq 'connect') {
            [Math]::Max($GraceSeconds, 90)
        }
        else {
            $GraceSeconds
        }
        $deadlineMs = $expectedDelayMs + ($effectiveGraceSeconds * 1000)
        $serverDone = $serverPeer.WrapperProcess.HasExited
        $clientDone = ($null -eq $clientPeer) -or $clientPeer.WrapperProcess.HasExited

        while ((-not $serverDone -or -not $clientDone) -and ($teardownStart.ElapsedMilliseconds -lt $deadlineMs)) {
            if (-not $serverDone -and $serverPeer.WrapperProcess.HasExited) {
                $serverDone = $true
                $serverTeardownMs = [int]$teardownStart.ElapsedMilliseconds
            }
            if (-not $clientDone -and $clientPeer.WrapperProcess.HasExited) {
                $clientDone = $true
                $clientTeardownMs = [int]$teardownStart.ElapsedMilliseconds
            }
            if (-not $serverDone -or -not $clientDone) {
                Start-Sleep -Milliseconds 50
            }
        }

        if ($serverDone -and $serverTeardownMs -lt 0) { $serverTeardownMs = [int]$teardownStart.ElapsedMilliseconds }
        if ($clientDone -and $null -ne $clientPeer -and $clientTeardownMs -lt 0) { $clientTeardownMs = [int]$teardownStart.ElapsedMilliseconds }

        # 5. On watchdog expiry, check if primary cdb.exe is already writing a crash dump
        #    before classifying as Hang or capturing a distinct {role}_hang.dmp.
        if (-not $serverPeer.WrapperProcess.HasExited) {
            $serverTeardownMs = Resolve-WatchdogExpiryForPeer -Peer $serverPeer -TeardownStopwatch $teardownStart
        }
        if ($null -ne $clientPeer -and -not $clientPeer.WrapperProcess.HasExited) {
            $clientTeardownMs = Resolve-WatchdogExpiryForPeer -Peer $clientPeer -TeardownStopwatch $teardownStart
        }

        Complete-PeerObject -Peer $serverPeer
        if ($null -ne $clientPeer) {
            Complete-PeerObject -Peer $clientPeer
        }

        # 6. Evaluate crash/hang/assert/verifier/invalid-args outcomes
        $srvEval = Test-PeerOutcome -Peer $serverPeer -WatchdogGraceSeconds $effectiveGraceSeconds
        $cliEval = if ($null -ne $clientPeer) { Test-PeerOutcome -Peer $clientPeer -WatchdogGraceSeconds $effectiveGraceSeconds } else { $null }

        if (-not $srvEval.Passed) {
            $roundFailed = $true
            $failureKind = $srvEval.FailureKind
            $failureReason = $srvEval.Reason
        }
        if ($null -ne $cliEval -and -not $cliEval.Passed) {
            $roundFailed = $true
            if ([string]::IsNullOrEmpty($failureKind)) {
                $failureKind = $cliEval.FailureKind
                $failureReason = $cliEval.Reason
            }
            else {
                $failureKind = "{0}+{1}" -f $failureKind, $cliEval.FailureKind
                $failureReason = "{0} | {1}" -f $failureReason, $cliEval.Reason
            }
        }

        # 7. Verify port is immediately re-bindable after server exit
        $rebind = Wait-PortRebindable -Port $port -Protocol $spec.Protocol -TimeoutMs 3000
        $portRebindMs = $rebind.ElapsedMs
        if (-not $rebind.Success -and -not $roundFailed) {
            $roundFailed = $true
            $failureKind = 'PortLeak'
            $failureReason = ("Loopback {0} port {1} remained unbindable for {2}ms after server exit." -f $spec.Protocol, $port, $rebind.ElapsedMs)
        }

        # 8. Track known deferred Workstream 5 ReadWriteFile server ERROR_NETNAME_DELETED (never masks real failures!)
        if (-not $roundFailed -and $spec.IoFunction -eq 'ReadWriteFile' -and $srvEval.HasWs5Netname) {
            $knownWs5 = $true
            $script:KnownWs5Count++
        }

        if ($roundFailed) {
            $nextIdx = $script:Failures.Count + 1
            $saved = Save-FailureBundle -FailureIndex $nextIdx -RoundId $RoundId -Tier $Tier -Spec $spec `
                -FailureKind $failureKind -Reason $failureReason -RoundDir $roundDir `
                -ServerPeer $serverPeer -ClientPeer $clientPeer `
                -ServerTeardownMs $serverTeardownMs -ClientTeardownMs $clientTeardownMs -KnownWs5 $knownWs5
            $failureDir = $saved.FailureDir
        }
    }
    finally {
        if ($null -ne $clientPeer) { Complete-PeerObject -Peer $clientPeer }
        if ($null -ne $serverPeer) { Complete-PeerObject -Peer $serverPeer }
        $roundSw.Stop()
        # Clean scratch dir to keep overnight runs bounded on disk (failures are already copied).
        Remove-Item -LiteralPath $roundDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    $row = [pscustomobject]@{
        RoundId          = $RoundId
        TimestampUtc     = [DateTime]::UtcNow.ToString('o')
        Tier             = $Tier.Name
        Scenario         = $Scenario
        PatternEngine    = $spec.PatternEngine
        IoFunction       = $spec.IoFunction
        Connections      = $spec.Connections
        InterruptMode    = $spec.InterruptMode
        InterruptDelayMs = $spec.InterruptDelayMs
        Result           = if ($roundFailed) { 'FAIL' } else { 'PASS' }
        FailureKind      = $failureKind
        KnownWs5         = $knownWs5
        ServerExitCode   = if ($null -ne $serverPeer) { $serverPeer.TargetExitCode } else { $null }
        ClientExitCode   = if ($null -ne $clientPeer) { $clientPeer.TargetExitCode } else { $null }
        ServerTeardownMs = $serverTeardownMs
        ClientTeardownMs = $clientTeardownMs
        PortRebindMs     = $portRebindMs
        DurationMs       = [int]$roundSw.ElapsedMilliseconds
        FailureDir       = $failureDir
    }
    $script:RunRecords.Add($row)
    return $row
}

# ============================================================================
# Fast Preflight Mode (-SelfTest)
# ============================================================================
function Invoke-SelfTest {
    param(
        [Parameter(Mandatory)][object[]]$ResolvedTiers,
        [Parameter(Mandatory)][System.Random]$Rng
    )

    if (-not $script:UseCdb) {
        throw ("-SelfTest requires cdb.exe at '{0}'." -f $CdbPath)
    }

    $selfDir = Join-Path $OutputRoot 'selftest'
    [void][System.IO.Directory]::CreateDirectory($selfDir)
    $checks = [System.Collections.Generic.List[object]]::new()

    $verifierTier = @($ResolvedTiers | Where-Object { $_.Name -eq 'Verifier' }) | Select-Object -First 1
    $primaryTier = @($ResolvedTiers | Where-Object { $_.Name -eq 'Release' }) | Select-Object -First 1
    if ($null -eq $primaryTier) { $primaryTier = $ResolvedTiers[0] }
    # Keep -SelfTest fail-fast on a hang even with the 60s chaos default.
    $selfTestGraceSeconds = [Math]::Min($GraceSeconds, 10)

    # --- Check 1: Application Verifier DLL load on staged ctsTraffic_verifier.exe ---
    Write-Log -Message 'SelfTest [1/5]: Verifying Application Verifier DLLs load on staged ctsTraffic_verifier.exe...'
    if ($null -eq $verifierTier) {
        $checks.Add([pscustomobject]@{ Name = 'VerifierDllLoad'; Passed = $false; Detail = 'Verifier tier not in active -Tiers.' })
    }
    else {
        $vfLog = Join-Path $selfDir 'check1_verifier_lm.log'
        $vfArgs = @(
            '-G', '-snul', '-sins', '-noshell', '-nosqm', '-netsyms:no',
            '-y', $verifierTier.SymbolDir,
            '-logo', $vfLog,
            '-c', 'lm m vf*; lm m verifier; lm m vrfcore; q',
            $verifierTier.ExePath, '-Help'
        )
        $psi = [System.Diagnostics.ProcessStartInfo]::new($CdbPath)
        $psi.Arguments = ConvertTo-Win32ArgString -Arguments $vfArgs
        $psi.WorkingDirectory = $selfDir
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $p = [System.Diagnostics.Process]::new()
        $p.StartInfo = $psi
        $pPid = 0
        try {
            if ($p.Start()) {
                $pPid = $p.Id
                Register-TrackedPid -ProcessId $pPid -ExpectedName 'cdb' -Process $p
                $tOut = $p.StandardOutput.ReadToEndAsync()
                $tErr = $p.StandardError.ReadToEndAsync()
                if (-not $p.WaitForExit(20000)) { Stop-TrackedPid -ProcessId $pPid }
                else { [void]$tOut.Wait(2000); [void]$tErr.Wait(2000) }
            }
        }
        finally {
            if ($pPid -gt 0) { Unregister-TrackedPid -ProcessId $pPid }
            $p.Dispose()
        }

        $lmText = Read-TextFileSafe -Path $vfLog
        # Match actual cdb 'lm' module-table rows only (never echoed -c command text).
        $vfLoaded = ($lmText -match '(?m)^[0-9a-fA-F`]+\s+[0-9a-fA-F`]+\s+(verifier|vrfcore|vfbasics)\b')
        $detail = if ($vfLoaded) {
            "Verifier DLLs loaded (IFEO VerifierDlls=$($script:IfeoInfo.VerifierDlls), PageHeapFlags=$($script:IfeoInfo.PageHeapFlags))."
        }
        else {
            "No verifier/vrfcore/vfbasics module detected in staged ctsTraffic_verifier.exe. Verify IFEO/appverif configuration."
        }
        $checks.Add([pscustomobject]@{ Name = 'VerifierDllLoad'; Passed = $vfLoaded; Detail = $detail })
    }

    # --- Check 2: Isolated CTRL_BREAK_EVENT reaches child ctsTraffic.exe under cdb.exe ---
    Write-Log -Message 'SelfTest [2/5]: Verifying isolated CTRL_BREAK_EVENT under cdb.exe...'
    $c2Dir = Join-Path $selfDir 'check2_ctrlbreak'
    [void][System.IO.Directory]::CreateDirectory($c2Dir)
    $port2 = Get-NextFreePort -Rng $Rng -Protocol 'TCP'
    $c2Srv = $null
    $c2Cli = $null
    try {
        $srvArgs = @("-Listen:127.0.0.1:$port2", '-Acc:AcceptEx', '-IO:iocp', '-Pattern:Duplex', '-PatternEngine:template', '-MsgWaitAll:off', '-Verify:data', '-Buffer:65536', '-Transfer:1073741824', '-StatusUpdate:50')
        $cliArgs = @('-Target:127.0.0.1', "-Port:$port2", '-Conn:ConnectEx', '-IO:iocp', '-Pattern:Duplex', '-PatternEngine:template', '-MsgWaitAll:off', '-Verify:data', '-Buffer:65536', '-Transfer:1073741824', '-Connections:16', '-Iterations:10', '-StatusUpdate:50')
        $c2Srv = Start-ManagedPeer -Role 'server' -TierName $primaryTier.Name -ExePath $primaryTier.ExePath -SymbolDir $primaryTier.SymbolDir -TargetArgs $srvArgs -WorkDir $c2Dir -UseDebugger
        [void](Wait-ServerListening -ServerPeer $c2Srv -Port $port2 -Protocol 'TCP' -TimeoutMs 6000)
        $c2Cli = Start-ManagedPeer -Role 'client' -TierName $primaryTier.Name -ExePath $primaryTier.ExePath -SymbolDir $primaryTier.SymbolDir -TargetArgs $cliArgs -WorkDir $c2Dir -UseDebugger
        [void](Wait-PeerStarted -Peer $c2Cli -TimeoutMs 2000)

        Start-Sleep -Milliseconds 350
        $brSrv = Send-IsolatedCtrlBreak -Peer $c2Srv
        Start-Sleep -Milliseconds 200
        if (-not $c2Cli.WrapperProcess.HasExited) {
            [void](Send-IsolatedCtrlBreak -Peer $c2Cli)
        }

        $srvExited = $c2Srv.WrapperProcess.WaitForExit($selfTestGraceSeconds * 1000)
        $cliExited = $c2Cli.WrapperProcess.WaitForExit($selfTestGraceSeconds * 1000)
        Complete-PeerObject -Peer $c2Srv
        Complete-PeerObject -Peer $c2Cli

        $srvOut = Read-TextFileSafe -Path $c2Srv.StdoutLog
        $hasCtrlBreakBanner = ($srvOut.IndexOf('**** ctrl-break hit -- shutting down ****', [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        $hasSummary = ($srvOut.IndexOf('Historic Connection Statistics', [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        $noDump = -not (Test-Path -LiteralPath $c2Srv.DumpPath -PathType Leaf)
        $rebind2 = Wait-PortRebindable -Port $port2 -Protocol 'TCP' -TimeoutMs 3000

        $c2Pass = ($brSrv.Sent -and $srvExited -and $cliExited -and $hasCtrlBreakBanner -and $hasSummary -and $noDump -and $rebind2.Success)
        $c2Detail = "Sent=$($brSrv.Sent) SrvExit=$srvExited CliExit=$cliExited Banner=$hasCtrlBreakBanner Summary=$hasSummary NoCrashDump=$noDump PortRebind=$($rebind2.Success)"
        $checks.Add([pscustomobject]@{ Name = 'IsolatedCtrlBreak'; Passed = $c2Pass; Detail = $c2Detail })
    }
    finally {
        if ($null -ne $c2Cli) { Complete-PeerObject -Peer $c2Cli }
        if ($null -ne $c2Srv) { Complete-PeerObject -Peer $c2Srv }
    }

    # --- Check 3: -TimeLimit clean exit under cdb.exe ---
    Write-Log -Message 'SelfTest [3/5]: Verifying -TimeLimit clean exit under cdb.exe...'
    $c3Dir = Join-Path $selfDir 'check3_timelimit'
    [void][System.IO.Directory]::CreateDirectory($c3Dir)
    $port3 = Get-NextFreePort -Rng $Rng -Protocol 'TCP'
    $c3Srv = $null
    $c3Cli = $null
    try {
        $srvArgs = @("-Listen:127.0.0.1:$port3", '-Acc:AcceptEx', '-IO:iocp', '-Pattern:Push', '-PatternEngine:template', '-MsgWaitAll:off', '-Verify:data', '-Buffer:65536', '-Transfer:1073741824', '-StatusUpdate:50', '-TimeLimit:800')
        $cliArgs = @('-Target:127.0.0.1', "-Port:$port3", '-Conn:ConnectEx', '-IO:iocp', '-Pattern:Push', '-PatternEngine:template', '-MsgWaitAll:off', '-Verify:data', '-Buffer:65536', '-Transfer:1073741824', '-Connections:16', '-Iterations:10', '-StatusUpdate:50', '-TimeLimit:800')
        $c3Srv = Start-ManagedPeer -Role 'server' -TierName $primaryTier.Name -ExePath $primaryTier.ExePath -SymbolDir $primaryTier.SymbolDir -TargetArgs $srvArgs -WorkDir $c3Dir -UseDebugger
        [void](Wait-ServerListening -ServerPeer $c3Srv -Port $port3 -Protocol 'TCP' -TimeoutMs 6000)
        $c3Cli = Start-ManagedPeer -Role 'client' -TierName $primaryTier.Name -ExePath $primaryTier.ExePath -SymbolDir $primaryTier.SymbolDir -TargetArgs $cliArgs -WorkDir $c3Dir -UseDebugger

        $srvExited = $c3Srv.WrapperProcess.WaitForExit(($selfTestGraceSeconds + 5) * 1000)
        $cliExited = $c3Cli.WrapperProcess.WaitForExit(($selfTestGraceSeconds + 5) * 1000)
        Complete-PeerObject -Peer $c3Srv
        Complete-PeerObject -Peer $c3Cli

        $srvOut = Read-TextFileSafe -Path $c3Srv.StdoutLog
        $hasTimeLimit = ($srvOut -match 'Time-limit of 800 reached')
        $hasSummary = ($srvOut.IndexOf('Historic Connection Statistics', [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        $noDump = (-not (Test-Path -LiteralPath $c3Srv.DumpPath -PathType Leaf)) -and (-not (Test-Path -LiteralPath $c3Cli.DumpPath -PathType Leaf))
        $rebind3 = Wait-PortRebindable -Port $port3 -Protocol 'TCP' -TimeoutMs 3000

        $c3Pass = ($srvExited -and $cliExited -and $hasTimeLimit -and $hasSummary -and $noDump -and $rebind3.Success)
        $c3Detail = "SrvExit=$srvExited CliExit=$cliExited TimeLimitBanner=$hasTimeLimit Summary=$hasSummary NoCrashDump=$noDump PortRebind=$($rebind3.Success)"
        $checks.Add([pscustomobject]@{ Name = 'TimeLimitCleanExit'; Passed = $c3Pass; Detail = $c3Detail })
    }
    finally {
        if ($null -ne $c3Cli) { Complete-PeerObject -Peer $c3Cli }
        if ($null -ne $c3Srv) { Complete-PeerObject -Peer $c3Srv }
    }

    # --- Check 4: Non-invasive (-pv) hang dump capture while primary cdb.exe is attached ---
    Write-Log -Message 'SelfTest [4/5]: Verifying non-invasive cdb -pv full hang-dump capture...'
    $c4Dir = Join-Path $selfDir 'check4_hangdump'
    [void][System.IO.Directory]::CreateDirectory($c4Dir)
    $port4 = Get-NextFreePort -Rng $Rng -Protocol 'TCP'
    $c4Srv = $null
    try {
        $srvArgs = @("-Listen:127.0.0.1:$port4", '-Acc:accept', '-IO:iocp', '-Pattern:Duplex', '-PatternEngine:template', '-MsgWaitAll:off', '-StatusUpdate:200')
        $c4Srv = Start-ManagedPeer -Role 'server' -TierName $primaryTier.Name -ExePath $primaryTier.ExePath -SymbolDir $primaryTier.SymbolDir -TargetArgs $srvArgs -WorkDir $c4Dir -UseDebugger
        [void](Wait-ServerListening -ServerPeer $c4Srv -Port $port4 -Protocol 'TCP' -TimeoutMs 6000)
        Start-Sleep -Milliseconds 1000
        $c4Srv.Hung = $true
        $dumped = Invoke-HangDumpCapture -Peer $c4Srv
        Stop-PeerTree -Peer $c4Srv
        Complete-PeerObject -Peer $c4Srv

        $dumpLen = if (Test-Path -LiteralPath $c4Srv.HangDumpPath -PathType Leaf) { (Get-Item -LiteralPath $c4Srv.HangDumpPath).Length } else { 0 }
        $c4Pass = ($dumped -and $dumpLen -gt 1024)
        $c4Detail = "HangDumpCaptured=$dumped Bytes=$dumpLen Path=$($c4Srv.HangDumpPath)"
        $checks.Add([pscustomobject]@{ Name = 'HangDumpCapture'; Passed = $c4Pass; Detail = $c4Detail })
    }
    finally {
        if ($null -ne $c4Srv) { Complete-PeerObject -Peer $c4Srv }
    }

    # --- Check 5: Invasive cdb crash full-dump capture via SyntheticCrash.exe (DebugBreak) ---
    Write-Log -Message 'SelfTest [5/5]: Verifying invasive cdb.exe crash .dump /ma capture on synthetic target...'
    $c5Dir = Join-Path $selfDir 'check5_crashdump'
    [void][System.IO.Directory]::CreateDirectory($c5Dir)
    $c5Peer = $null
    try {
        $c5Peer = Start-ManagedPeer -Role 'selftest' -TierName 'Release' -ExePath $script:SyntheticCrashExe `
            -SymbolDir (Split-Path -Parent $script:SyntheticCrashExe) -TargetArgs @() -WorkDir $c5Dir -UseDebugger
        $exited = $c5Peer.WrapperProcess.WaitForExit(30000)
        Complete-PeerObject -Peer $c5Peer
        $eval5 = Test-PeerOutcome -Peer $c5Peer
        $dumpLen = if (Test-Path -LiteralPath $c5Peer.DumpPath -PathType Leaf) { (Get-Item -LiteralPath $c5Peer.DumpPath).Length } else { 0 }
        $c5Pass = ($exited -and (-not $eval5.Passed) -and ($eval5.FailureKind -eq 'Crash') -and $eval5.HasDump -and ($dumpLen -gt 1024))
        $c5Detail = "Exited=$exited DetectedKind=$($eval5.FailureKind) HasDump=$($eval5.HasDump) Bytes=$dumpLen"
        $checks.Add([pscustomobject]@{ Name = 'CrashDumpCapture'; Passed = $c5Pass; Detail = $c5Detail })
    }
    finally {
        if ($null -ne $c5Peer) { Complete-PeerObject -Peer $c5Peer }
    }

    Write-Utf8NoBom -Path (Join-Path $selfDir 'selftest_results.json') -Content ($checks.ToArray() | ConvertTo-Json -Depth 4)

    $allPassed = $true
    Write-Host ''
    Write-Host '================ SelfTest Scorecard ================'
    foreach ($chk in $checks) {
        $lvl = if ($chk.Passed) { 'PASS' } else { 'FAIL' }
        Write-Log -Level $lvl -Message ("{0,-20} : {1}" -f $chk.Name, $chk.Detail)
        if (-not $chk.Passed) { $allPassed = $false }
    }
    Write-Host '===================================================='
    return $allPassed
}

# ============================================================================
# Main Entrypoint
# ============================================================================
$overallSw = [System.Diagnostics.Stopwatch]::StartNew()
$exitCode = 0

try {
    $script:EffectiveSeed = if ($Seed -ne 0) { $Seed } else { [System.Environment]::TickCount -band 0x7FFFFFFF }
    if ($script:EffectiveSeed -eq 0) { $script:EffectiveSeed = 133742 }
    $rng = [System.Random]::new($script:EffectiveSeed)

    [void][System.IO.Directory]::CreateDirectory($OutputRoot)
    $binDir = Join-Path $OutputRoot 'bin'
    [void][System.IO.Directory]::CreateDirectory($binDir)

    Write-Log -Message ("ctsTraffic Shutdown Chaos Stress Harness starting (Seed={0}, OutputRoot='{1}')" -f $script:EffectiveSeed, $OutputRoot)

    Initialize-DumpHelperType
    Initialize-HelperExecutables -BinDir $binDir

    if (-not [string]::IsNullOrWhiteSpace($CdbPath) -and (Test-Path -LiteralPath $CdbPath -PathType Leaf)) {
        $script:UseCdb = $true
        Write-Log -Message ("Debugger enabled: {0}" -f $CdbPath)
    }
    else {
        $script:UseCdb = $false
        Write-Log -Level WARN -Message ("cdb.exe not found at '{0}'; crash dump capture disabled (MiniDumpWriteDump hang fallback active)." -f $CdbPath)
    }

    $script:IfeoInfo = Get-VerifierIfeoInfo
    if ($script:IfeoInfo.KeyExists) {
        Write-Log -Message ("IFEO ctsTraffic_verifier.exe: VerifierDlls='{0}', PageHeapFlags='{1}', GlobalFlag='{2}'" -f `
            $script:IfeoInfo.VerifierDlls, $script:IfeoInfo.PageHeapFlags, $script:IfeoInfo.GlobalFlag)
    }
    else {
        Write-Log -Level WARN -Message 'IFEO key for ctsTraffic_verifier.exe not found (Verifier tier will run without AppVerifier unless configured).'
    }

    $script:HostHasRss = Test-HostRssEnabled
    Write-Log -Message ("Host RSS detected: {0} (governs T6 UDP -EnableRecvSharding:on)" -f $script:HostHasRss)

    $resolvedTiers = Resolve-TierBinaries -RequestedTiers $Tiers -Root $RepoRoot -BinDir $binDir `
        -AsanPath $AsanExePath -AllowSkipMissing:$SkipMissingTiers

    # Compute proportional tier time budgets summing to $DurationMinutes.
    $weightSum = 0.0
    foreach ($t in $resolvedTiers) { $weightSum += [double]$t.Weight }
    $tierPlan = [System.Collections.Generic.List[object]]::new()
    foreach ($t in $resolvedTiers) {
        $budgetMin = $DurationMinutes * ([double]$t.Weight / $weightSum)
        $tierPlan.Add([pscustomobject]@{
            Name          = $t.Name
            ExePath       = $t.ExePath
            PdbPath       = $t.PdbPath
            SymbolDir     = $t.SymbolDir
            Arch          = $t.Arch
            Weight        = $t.Weight
            BudgetMinutes = [Math]::Round($budgetMin, 3)
        })
    }

    $configSnapshot = [ordered]@{
        StartedUtc      = [DateTime]::UtcNow.ToString('o')
        RepoRoot        = $RepoRoot
        OutputRoot      = $OutputRoot
        Seed            = $script:EffectiveSeed
        DurationMinutes = $DurationMinutes
        MaxFailures     = $MaxFailures
        GraceSeconds    = $GraceSeconds
        SelfTest        = [bool]$SelfTest
        UseCdb          = $script:UseCdb
        CdbPath         = $CdbPath
        HostHasRss      = $script:HostHasRss
        VerifierIfeo    = $script:IfeoInfo
        Scenarios       = $Scenarios
        Tiers           = $tierPlan.ToArray()
    }
    Write-Utf8NoBom -Path (Join-Path $OutputRoot 'config.json') -Content ($configSnapshot | ConvertTo-Json -Depth 6)

    if ($SelfTest) {
        $ok = Invoke-SelfTest -ResolvedTiers $tierPlan.ToArray() -Rng $rng
        $exitCode = if ($ok) { 0 } else { 1 }
    }
    else {
        Write-Log -Message ("Tier allocation across {0:F1} min: {1}" -f $DurationMinutes, (
            ($tierPlan | ForEach-Object { "{0}={1:F1}m" -f $_.Name, $_.BudgetMinutes }) -join ', '
        ))

        $roundId = 0
        $uniqueScenarios = [System.Collections.Generic.List[string]]::new()
        foreach ($sc in $Scenarios) {
            if (-not $uniqueScenarios.Contains($sc)) { $uniqueScenarios.Add($sc) }
        }
        $scenarioList = $uniqueScenarios.ToArray()

        foreach ($tier in $tierPlan) {
            if ($script:Failures.Count -ge $MaxFailures) {
                $script:StoppedEarlyByMaxFailures = $true
                break
            }
            if ($overallSw.Elapsed.TotalMinutes -ge $DurationMinutes) {
                break
            }

            $tierSw = [System.Diagnostics.Stopwatch]::StartNew()
            Write-Log -Message ("=== Starting tier '{0}' (budget {1:F1} min, exe='{2}') ===" -f $tier.Name, $tier.BudgetMinutes, $tier.ExePath)

            while (($tierSw.Elapsed.TotalMinutes -lt $tier.BudgetMinutes) -and ($overallSw.Elapsed.TotalMinutes -lt $DurationMinutes) -and ($script:Failures.Count -lt $MaxFailures)) {
                # Shuffled deck guarantees balanced scenario coverage across the budget.
                $deck = [string[]]$scenarioList.Clone()
                for ($i = $deck.Length - 1; $i -gt 0; $i--) {
                    $j = $rng.Next(0, $i + 1)
                    $tmp = $deck[$i]
                    $deck[$i] = $deck[$j]
                    $deck[$j] = $tmp
                }

                foreach ($sc in $deck) {
                    if ($script:Failures.Count -ge $MaxFailures) {
                        $script:StoppedEarlyByMaxFailures = $true
                        break
                    }
                    if (($tierSw.Elapsed.TotalMinutes -ge $tier.BudgetMinutes) -or ($overallSw.Elapsed.TotalMinutes -ge $DurationMinutes)) {
                        break
                    }

                    $roundId++
                    $res = Invoke-ChaosRound -RoundId $roundId -Tier $tier -Scenario $sc -Rng $rng
                    if ($res.Result -eq 'PASS') {
                        $ws5Tag = if ($res.KnownWs5) { ' [KnownWS5]' } else { '' }
                        Write-Log -Level PASS -Message ("Round #{0:D4} [{1}/{2}] {3} ({4}ms) conns={5} eng={6} io={7} teardown=({8}ms/{9}ms) {10}ms{11}" -f `
                            $res.RoundId, $res.Tier, $res.Scenario, $res.InterruptMode, $res.InterruptDelayMs, `
                            $res.Connections, $res.PatternEngine, $res.IoFunction, $res.ServerTeardownMs, $res.ClientTeardownMs, $res.DurationMs, $ws5Tag)
                    }
                    if ($script:Failures.Count -ge $MaxFailures) {
                        $script:StoppedEarlyByMaxFailures = $true
                        Write-Log -Level WARN -Message ("MaxFailures ({0}) reached; stopping immediately." -f $MaxFailures)
                        break
                    }
                }
            }
            $tierSw.Stop()
            if ($script:Failures.Count -ge $MaxFailures) {
                $script:StoppedEarlyByMaxFailures = $true
                break
            }
        }

        $exitCode = if ($script:Failures.Count -gt 0) { 1 } else { 0 }
    }
}
catch {
    Write-Log -Level ERROR -Message ("Unhandled harness error: {0}" -f $_.Exception.Message)
    if ($_.ScriptStackTrace) {
        Write-Log -Level ERROR -Message $_.ScriptStackTrace
    }
    $exitCode = 2
}
finally {
    Stop-AllTrackedProcesses
    $overallSw.Stop()
    if (-not $SelfTest -and (Test-Path -LiteralPath $OutputRoot -PathType Container)) {
        try {
            Write-FinalReports -ElapsedMinutes $overallSw.Elapsed.TotalMinutes
        }
        catch {
            Write-Log -Level WARN -Message ("Failed to write final reports: {0}" -f $_.Exception.Message)
        }
    }
}

exit $exitCode
