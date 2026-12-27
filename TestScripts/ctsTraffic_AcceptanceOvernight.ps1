<#
.SYNOPSIS
    Runs template-engine TCP loopback acceptance suites (supplemental, ack, compat) under AMD64 CDB.

.DESCRIPTION
    Purpose:
      Standalone TCP loopback (127.0.0.1) acceptance runner under AMD64 CDB (typically
      invoked via TestScripts\ctsTraffic_acceptance_test.cmd overnight).
      Runs the template pattern engine across up to six flavors (x64-release, x64-debug,
      x86-release, x86-debug, x64-verifier, x86-verifier) and three selectable suites
      (-Suite all|supplemental|ack|compat, default all):
      - supplemental (21 cases/flavor, 126 total): ACK-mode (-Listen:127.0.0.1,
        -PatternEngine:template on both peers) Push/Pull/Duplex (rioiocp, readwritefile,
        4 connections), RateLimit/Burst pacing (iocp, rioiocp, readwritefile, plus
        rioiocp default posts), 4-prepost-receive partial-buffer Duplex (1048578 bytes)
        with -MsgWaitAll on/off/auto, and client-only expected exit-13 rejection of
        ReadWriteFile with -MsgWaitAll:on.
      - ack (60 cases/flavor, 360 total): ACK-mode (-Listen:127.0.0.1,
        -PatternEngine:template on both peers) baseline TCP acceptance suite mirroring
        TestScripts\ctsTraffic_acceptance_test.cmd (6 Push/Pull/PushPull/Duplex x iocp x
        ConnectEx/Connect/ConnectByName combos x 10 variants: presends1, isb,
        verifyconn-prerecvs3, randbuf, ratelimit-v6, rude, burst, 10gb-waitall-on,
        10gb-verifyconn-waitall-off, mismatch).
      - compat (60 cases/flavor, 360 total): Compat-mode (-ListenCompat:127.0.0.1 +
        -PatternEngine:template on the current-flavor server; checked-in x64 2.0.4.0
        client at -CompatClient without -PatternEngine, WOW64, or AppVerifier) running
        the same 60 baseline TCP acceptance cases.
      Full default matrix: 846 planned cases.
      Supports -List (dry plan), -Smoke (7 planned cases on x64-release by default when
      -Suite all: 3 supplemental + 2 ack + 2 compat), -Suite, -Flavor, -TimeoutSeconds
      (1..3600, default 120; ratelimit-v6 enforces a 600-second minimum),
      -LargeTimeoutSeconds (1..7200, default 1800, applied to 10 GB transfer cases),
      -CompatClient (default Releases\2.0.4.0\x64\ctsTraffic.exe), and -Debugger.
      Rate/burst cases check transfer correctness only; pacing timing is NOT VERIFIED under
      CDB (use a separate non-CDB run for pacing evidence).

    Preconditions:
      - Windows PowerShell 5.1 or PowerShell 7+ (with CIM access to root/StandardCimv2
        MSFT_NetTCPConnection and Win32_Process); the CMD launcher honors local execution
        policy.
      - Sibling helper TestScripts\ctsTraffic_AcceptancePeer.ps1 present (dot-sourced for
        live runs).
      - Built ctsTraffic.exe binaries from the same source revision at repo-relative paths
        for every selected flavor (x64\Release, x64\Debug, Release, Debug) matching
        expected PE machine (x64 = 0x8664, x86 = 0x014c), plus optional .pdb for verifier
        staging.
      - When compat is planned: x64 (0x8664) compatibility client binary present at
        -CompatClient (default Releases\2.0.4.0\x64\ctsTraffic.exe).
      - AMD64 (0x8664) cdb.exe at -Debugger (default C:\debuggers\cdb.exe).
      - For x64-verifier/x86-verifier flavors: existing Application Verifier configuration
        for ctstraffic_verifier.exe (no verifier settings are changed by this script; in
        compat mode AppVerifier applies only to the current-flavor server).
      - LocalApplicationData (%LOCALAPPDATA%) on a fixed local drive with an existing,
        non-reparse ancestor chain owned by and writable only by the current user, SYSTEM,
        Administrators, or TrustedInstaller; ephemeral 127.0.0.1 TCP ports available.

    Post-conditions:
      - With -List: prints the planned Suite, Flavor, Engine, Id table and case count,
        exiting 0 without starting binaries or creating directories.
      - Live run: creates a persistent private directory under %LOCALAPPDATA%
        (ctsTraffic-overnight-<UTC>-<guid>) with inheritance disabled and FullControl
        restricted to the current user.
      - Retains debugger.txt (x64, also used for the x64 compat client) and
        debugger-x86.txt (WOW64 x86 one-shot initial wob resume), artifacts.csv (SHA-256
        manifest including compat-client-2.0.4.0 when compat is planned), environment.txt,
        summary.csv (Suite, Flavor, Engine, Case, Result, Timing, Reason, Directory),
        staged ctstraffic_verifier.exe (+ .pdb if present) for verifier flavors, and
        per-case <suite>\<flavor>\<caseId> logs (command, CDB stdout/stderr, product
        errors, connection settings/totals, and sampled status CSV).
      - Kills/drains/disposes all CDB/debuggee peers in finally; makes no registry,
        verifier, or system policy changes.
      - Exit code 0 if all cases pass (PASS or PASS_TRANSFER_ONLY), 1 if any case fails,
        or 2 on top-level harness/setup error.

.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -Smoke
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -Suite ack -Flavor x86-verifier
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -Suite compat -Flavor x64-release
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -List
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('overnight')]
    [string] $Mode = 'overnight',
    [ValidateSet('all', 'supplemental', 'ack', 'compat')]
    [string] $Suite = 'all',
    [ValidateSet('x64-release', 'x64-debug', 'x86-release', 'x86-debug', 'x64-verifier', 'x86-verifier')]
    [string] $Flavor,
    [switch] $Smoke,
    [switch] $List,
    [ValidateRange(1, 3600)]
    [int] $TimeoutSeconds = 120,
    [ValidateRange(1, 7200)]
    [int] $LargeTimeoutSeconds = 1800,
    [string] $CompatClient = '',
    [string] $Debugger = 'C:\debuggers\cdb.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$resumeMarker = 'CTS_ACCEPTANCE_INITIAL_BREAK_RESUME'
$wow64ResumeMarker = "CTSTRAFFIC_WOW64_RESUME_$([guid]::NewGuid().ToString('N'))"

$flavors = [ordered]@{
    'x64-release'  = @{ Path = 'x64\Release\ctsTraffic.exe'; Machine = 0x8664; Verifier = $false }
    'x64-debug'    = @{ Path = 'x64\Debug\ctsTraffic.exe'; Machine = 0x8664; Verifier = $false }
    'x86-release'  = @{ Path = 'Release\ctsTraffic.exe'; Machine = 0x014c; Verifier = $false }
    'x86-debug'    = @{ Path = 'Debug\ctsTraffic.exe'; Machine = 0x014c; Verifier = $false }
    'x64-verifier' = @{ Path = 'x64\Release\ctsTraffic.exe'; Machine = 0x8664; Verifier = $true }
    'x86-verifier' = @{ Path = 'Release\ctsTraffic.exe'; Machine = 0x014c; Verifier = $true }
}
$selectedSuites = if ($Suite -eq 'all') { @('supplemental', 'ack', 'compat') } else { @($Suite.ToLowerInvariant()) }
$selectedFlavors = if ($Flavor) { @($Flavor.ToLowerInvariant()) } elseif ($Smoke) { @('x64-release') } else { @($flavors.Keys) }

function New-Case {
    param(
        [string] $Id,
        [string] $Io,
        [string] $Pattern = 'Duplex',
        [int64] $Transfer = 1048576,
        [string] $Buffer = '4096',
        [int] $Connections = 1,
        [string] $Verify = 'data',
        [string] $Connect = 'ConnectEx',
        [string[]] $Options = @(),
        [string[]] $ServerArgs = @(),
        [string[]] $ClientArgs = @(),
        [string] $Policy = $null,
        [int] $ExpectedExit = 0,
        [object] $ServerExpectedExit = $null,
        [object] $ClientExpectedExit = $null,
        [ValidateSet('Exact', 'AtLeastOne')]
        [string] $ServerExitMode = 'Exact',
        [ValidateSet('Exact', 'AtLeastOne')]
        [string] $ClientExitMode = 'Exact',
        [switch] $ClientOnly,
        [switch] $Pacing,
        [int] $MinTimeoutSeconds = 0,
        [switch] $UseLargeTimeout,
        [switch] $OmitTransferArg
    )
    $sharedArgs = [System.Collections.Generic.List[string]]::new()
    $sharedArgs.Add("-IO:$Io")
    $sharedArgs.Add("-Pattern:$Pattern")
    if (-not [string]::IsNullOrEmpty($Buffer)) {
        $sharedArgs.Add("-Buffer:$Buffer")
    }
    if (-not $OmitTransferArg) {
        $sharedArgs.Add("-Transfer:$Transfer")
    }
    $sharedArgs.Add("-Verify:$Verify")
    foreach ($opt in $Options) {
        $sharedArgs.Add($opt)
    }
    @{
        Id                 = $Id
        Io                 = $Io
        Pattern            = $Pattern
        Connections        = $Connections
        Transfer           = $Transfer
        Buffer             = $Buffer
        Verify             = $Verify
        Connect            = $Connect
        Pacing             = $Pacing.IsPresent
        ClientOnly         = $ClientOnly.IsPresent
        MinTimeoutSeconds  = $MinTimeoutSeconds
        UseLargeTimeout    = $UseLargeTimeout.IsPresent
        Args               = @($sharedArgs)
        ServerArgs         = @($ServerArgs)
        ClientArgs         = @($ClientArgs)
        Policy             = $Policy
        ExpectedExit       = $ExpectedExit
        ServerExpectedExit = $ServerExpectedExit
        ClientExpectedExit = $ClientExpectedExit
        ServerExitMode     = $ServerExitMode
        ClientExitMode     = $ClientExitMode
    }
}

$common = @(
    foreach ($io in 'rioiocp', 'readwritefile') {
        foreach ($pattern in 'Push', 'Pull', 'Duplex') {
            New-Case "normal-$io-$($pattern.ToLowerInvariant())" $io $pattern -Connections 4
        }
    }
    $rate = @('-RateLimit:100000', '-RateLimitPeriod:100')
    foreach ($io in 'iocp', 'rioiocp', 'readwritefile') {
        New-Case "rate-$io" $io -Transfer 204800 -Options ($rate + '-PrePostSends:2') -Pacing
        New-Case "burst-$io" $io -Transfer 20000 -Buffer '1000' -Options @('-BurstCount:2', '-BurstDelay:500') -Pacing
    }
    New-Case 'rate-rioiocp-defaultposts' 'rioiocp' -Transfer 204800 -Options $rate -Pacing
)
$templateOnly = @(
    # Each Duplex direction ends with a partial 4096-byte buffer.
    $transfer = 1048578
    $multiRecvOptions = @('-PrePostRecvs:4', '-PrePostSends:2')
    $queuedPolicy = 'queued verification (out-of-order receives held until verified)'
    foreach ($io in 'iocp', 'rioiocp') {
        foreach ($waitAll in 'on', 'off', 'auto') {
            $options = $multiRecvOptions
            if ($waitAll -ne 'auto') { $options += "-MsgWaitAll:$waitAll" }
            $policy = if ($waitAll -eq 'off') { $queuedPolicy } else { 'MsgWaitAll verification (each receive verified at completion)' }
            New-Case "multirecv-$io-$waitAll" $io -Transfer $transfer -Options $options -Policy $policy
        }
    }
    New-Case 'multirecv-readwritefile-auto' 'readwritefile' -Transfer $transfer -Options $multiRecvOptions `
        -Policy "$queuedPolicy (MsgWaitAll defaulted off: ReadFile cannot pass MSG_WAITALL)"
    New-Case 'reject-readwritefile-waitall' 'readwritefile' -Transfer $transfer `
        -Options ($multiRecvOptions + '-MsgWaitAll:on') -ExpectedExit 13 -ClientOnly
)
$baselineCombos = @(
    @{ Pattern = 'Push';     Io = 'iocp'; Connect = 'ConnectEx' }
    @{ Pattern = 'Pull';     Io = 'iocp'; Connect = 'ConnectEx' }
    @{ Pattern = 'PushPull'; Io = 'iocp'; Connect = 'ConnectEx' }
    @{ Pattern = 'Duplex';   Io = 'iocp'; Connect = 'ConnectEx' }
    @{ Pattern = 'Duplex';   Io = 'iocp'; Connect = 'Connect' }
    @{ Pattern = 'Duplex';   Io = 'iocp'; Connect = 'ConnectByName' }
)
$baselineCases = @(
    foreach ($combo in $baselineCombos) {
        $prefix = "$($combo.Pattern.ToLowerInvariant())-$($combo.Io.ToLowerInvariant())-$($combo.Connect.ToLowerInvariant())"
        New-Case "$prefix-presends1" $combo.Io $combo.Pattern -Connections 100 -Transfer 1000000 -Buffer '' `
            -Verify 'data' -Connect $combo.Connect -Options @('-PrePostSends:1') `
            -ServerArgs @('-Buffer:101') -ClientArgs @('-Buffer:100')
        New-Case "$prefix-isb" $combo.Io $combo.Pattern -Connections 100 -Transfer 1000000 -Buffer '' `
            -Verify 'data' -Connect $combo.Connect -Options @('-PrePostSends:0') `
            -ServerArgs @('-Buffer:101') -ClientArgs @('-Buffer:100')
        New-Case "$prefix-verifyconn-prerecvs3" $combo.Io $combo.Pattern -Connections 100 -Transfer 1000000 -Buffer '' `
            -Verify 'connection' -Connect $combo.Connect -Options @('-PrePostRecvs:3') `
            -ServerArgs @('-Buffer:101') -ClientArgs @('-Buffer:100')
        New-Case "$prefix-randbuf" $combo.Io $combo.Pattern -Connections 100 -Transfer 1000000 -Buffer '[32768,98304]' `
            -Verify 'data' -Connect $combo.Connect
        New-Case "$prefix-ratelimit-v6" $combo.Io $combo.Pattern -Connections 100 -Transfer 1000000 -Buffer '' `
            -Verify 'data' -Connect $combo.Connect -Options @('-RateLimit:10000', '-ConsoleVerbosity:6') `
            -ServerArgs @('-Buffer:101') -ClientArgs @('-Buffer:100') -Pacing -MinTimeoutSeconds 600
        New-Case "$prefix-rude" $combo.Io $combo.Pattern -Connections 100 -Transfer 1000000 -Buffer '' `
            -Verify 'data' -Connect $combo.Connect -Options @('-ConsoleVerbosity:1') `
            -ServerArgs @('-Buffer:101') -ClientArgs @('-Buffer:100', '-Shutdown:rude')
        New-Case "$prefix-burst" $combo.Io $combo.Pattern -Connections 100 -Transfer 9999 -Buffer '' `
            -Verify 'data' -Connect $combo.Connect -Options @('-BurstCount:2', '-BurstDelay:150', '-ConsoleVerbosity:1') `
            -ServerArgs @('-Buffer:101') -ClientArgs @('-Buffer:100') -Pacing
        New-Case "$prefix-10gb-waitall-on" $combo.Io $combo.Pattern -Connections 1 -Transfer 10000000000 -Buffer '' `
            -Verify 'data' -Connect $combo.Connect -Options @('-MsgWaitAll:on') -UseLargeTimeout
        New-Case "$prefix-10gb-verifyconn-waitall-off" $combo.Io $combo.Pattern -Connections 1 -Transfer 10000000000 -Buffer '' `
            -Verify 'connection' -Connect $combo.Connect -Options @('-MsgWaitAll:off', '-PrePostRecvs:3') -UseLargeTimeout

        $mismatchServerTransfer = if ($combo.Pattern -eq 'Pull') { 1000000 } else { 9999 }
        $mismatchClientTransfer = if ($combo.Pattern -eq 'Pull') { 9999 } else { 1000000 }
        $mismatchServerExit     = if ($combo.Pattern -eq 'Push') { 100 } else { 1 }
        $mismatchServerExitMode = if ($combo.Pattern -eq 'Push') { 'Exact' } else { 'AtLeastOne' }
        New-Case "$prefix-mismatch" $combo.Io $combo.Pattern -Connections 100 -Buffer '' `
            -Verify 'data' -Connect $combo.Connect -OmitTransferArg `
            -ServerArgs @('-Buffer:101', "-Transfer:$mismatchServerTransfer") `
            -ClientArgs @('-Buffer:100', "-Transfer:$mismatchClientTransfer") `
            -ServerExpectedExit $mismatchServerExit -ServerExitMode $mismatchServerExitMode `
            -ClientExpectedExit 100 -ClientExitMode 'Exact'
    }
)
$suiteCases = @{
    'supplemental' = $common + $templateOnly
    'ack'          = $baselineCases
    'compat'       = $baselineCases
}
$smokeCasesBySuite = @{
    'supplemental' = @('rate-rioiocp-defaultposts', 'multirecv-readwritefile-auto', 'reject-readwritefile-waitall')
    'ack'          = @('push-iocp-connectex-presends1', 'duplex-iocp-connectbyname-mismatch')
    'compat'       = @('push-iocp-connectex-presends1', 'duplex-iocp-connectbyname-mismatch')
}
$matrix = @(
    foreach ($suiteName in $selectedSuites) {
        $cases = $suiteCases[$suiteName]
        $suiteSmoke = $smokeCasesBySuite[$suiteName]
        foreach ($name in $selectedFlavors) {
            foreach ($case in $cases) {
                if (-not $Smoke -or $case.Id -in $suiteSmoke) {
                    [pscustomobject]@{
                        Suite = $suiteName; Flavor = $name; Engine = 'template'; Id = $case.Id; Case = $case
                    }
                }
            }
        }
    }
)
if ($List) {
    $matrix | Select-Object Suite, Flavor, Engine, Id | Format-Table -AutoSize
    Write-Host "$($matrix.Count) planned cases (no binaries started)"
    exit 0
}

. (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1')

function Test-Peer {
    param(
        $Peer,
        $Case,
        [string] $Engine,
        [bool] $Verifier,
        [int] $DebuggerExit,
        [bool] $IsWow64 = $false,
        [bool] $IsCompatClient = $false
    )
    $prefix = Join-Path $Peer.Directory $Peer.Role
    $stdout = [string](Get-Content -Raw -LiteralPath "$prefix-stdout.log")
    $stderr = [string](Get-Content -Raw -LiteralPath "$prefix-stderr.log")
    $markers = [regex]::Matches($stdout, "(?m)^[ \t]*${resumeMarker}[ \t]*\r?$")
    $initial = [regex]::Matches($stdout, '(?im)^[ \t]*\(([0-9a-f]+)\.[0-9a-f]+\): Break instruction exception - code (?:0x)?80000003 \(first chance\)[ \t]*\r?$')
    if ($markers.Count -ne 1 -or $initial.Count -eq 0 -or $initial[0].Index -ge $markers[0].Index) {
        return 'Debugger: normal initial breakpoint and resume marker not confirmed'
    }
    $exemptedStdout = $stdout
    $lastResumeIndex = $markers[0].Index
    if ($IsWow64) {
        $wow64Markers = [regex]::Matches($stdout, "(?m)^[ \t]*${wow64ResumeMarker}[ \t]*\r?$")
        $wow64Initial = [regex]::Matches($stdout, '(?im)^[ \t]*\(([0-9a-f]+)\.[0-9a-f]+\): WOW64 breakpoint - code (?:0x)?4000001f \(first chance\)[ \t]*\r?$')
        if ($wow64Markers.Count -ne 1 -or $wow64Initial.Count -lt 1 -or
            $wow64Initial[0].Groups[1].Value -ne $initial[0].Groups[1].Value -or
            $wow64Initial[0].Index -le $markers[0].Index -or
            $wow64Initial[0].Index -ge $wow64Markers[0].Index) {
            return 'Debugger: WOW64 initial breakpoint and resume marker not confirmed'
        }
        # Remove the higher-index WOW64 initial-break record first so $initial[0].Index stays valid.
        $exemptedStdout = $exemptedStdout.Remove($wow64Initial[0].Index, $wow64Initial[0].Length)
        $lastResumeIndex = $wow64Markers[0].Index
    }
    # Exempt only the first documented initial-break record (plus the single initial WOW64 break on x86),
    # before the command file resumes execution.
    $debugLog = $exemptedStdout.Remove($initial[0].Index, $initial[0].Length) + "`n$stderr"
    if ($debugLog -match 'VERIFIER STOP|Assertion (?:failed|failure)|code\s+(?:0x)?(?:80000003|4000001f|c0000409|c0000420)\b|\(second chance\)|Break instruction exception|Breakpoint\s+\d+\s+hit') {
        return 'Diagnostics: unexpected break, assertion, verifier stop or exception'
    }
    if ($Verifier -and $debugLog -notmatch '(?im)^\s*ModLoad:\s+[^\r\n]*[\\ ]verifier\.dll[ \t]*\r?$') {
        return 'Setup: verifier.dll module load not confirmed'
    }
    $exitEvents = [regex]::Matches($stdout, '(?im)^[ \t]*Last event:[ \t]*([0-9a-f]+)\.[0-9a-f]+:[ \t]*(?:Exit process|Process exited)\b[^\r\n]*?\bcode\s+(?:0x)?([0-9a-f]+)\b')
    if ($exitEvents.Count -ne 1 -or $exitEvents[0].Index -le $lastResumeIndex -or
        $exitEvents[0].Groups[1].Value -ne $initial[0].Groups[1].Value -or
        ($Peer.DebuggeeId -and [Convert]::ToUInt32($exitEvents[0].Groups[1].Value, 16) -ne $Peer.DebuggeeId)) {
        return 'Debugger: unconfirmed debuggee process-exit event'
    }
    $targetExit = [Convert]::ToUInt32($exitEvents[0].Groups[2].Value, 16)
    $expectedExit = [int]$Case.ExpectedExit
    $exitMode = 'Exact'
    if ($Peer.Role -eq 'server') {
        if ($Case.ContainsKey('ServerExpectedExit') -and $null -ne $Case.ServerExpectedExit) {
            $expectedExit = [int]$Case.ServerExpectedExit
        }
        if ($Case.ContainsKey('ServerExitMode') -and $Case.ServerExitMode) {
            $exitMode = [string]$Case.ServerExitMode
        }
    } elseif ($Peer.Role -eq 'client') {
        if ($Case.ContainsKey('ClientExpectedExit') -and $null -ne $Case.ClientExpectedExit) {
            $expectedExit = [int]$Case.ClientExpectedExit
        }
        if ($Case.ContainsKey('ClientExitMode') -and $Case.ClientExitMode) {
            $exitMode = [string]$Case.ClientExitMode
        }
    }
    if ($exitMode -eq 'AtLeastOne') {
        if ($targetExit -lt 1 -or $targetExit -gt $Case.Connections) {
            return "Product: exit $targetExit (expected 1..$($Case.Connections))"
        }
    } elseif ($targetExit -ne $expectedExit) {
        return "Product: exit $targetExit (expected $expectedExit)"
    }
    if ($DebuggerExit -ne 0 -and $DebuggerExit -ne $targetExit) { return "Debugger: CDB exit $DebuggerExit" }
    if (-not (Test-Path -LiteralPath "$prefix-errors.log" -PathType Leaf)) { return 'Setup: product error log missing' }
    $errors = Get-Content -Raw -LiteralPath "$prefix-errors.log"
    if ($null -eq $errors) { $errors = '' }

    if ($exitMode -eq 'Exact' -and $expectedExit -eq 13) {
        $expected = 'Invalid argument specified: -MsgWaitAll:on cannot be used with -io:ReadWriteFile and -PatternEngine:template: ReadFile cannot pass MSG_WAITALL; use -io:iocp or -io:rioiocp, remove -MsgWaitAll, or use -PatternEngine:legacy'
        if ($errors.Trim() -notmatch "^\[\d+[.,]\d{3}\][ \t]+$([regex]::Escape($expected))$") {
            return 'Product: missing exact configuration rejection or additional product errors'
        }
        if ($stderr.Trim() -and $stderr.Trim() -ne $expected) { return 'Diagnostics: unexpected stderr during configuration rejection' }
        return
    }
    $isExpectedFailure = ($exitMode -eq 'AtLeastOne' -or $expectedExit -gt 0)
    if (-not $isExpectedFailure) {
        if ($errors.Trim()) { return 'Product: error log is not empty' }
        if ($stderr -and $stderr.Trim()) { return 'Diagnostics: unexpected stderr' }
    }
    foreach ($file in "$prefix-connections.log", "$prefix-status.csv") {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return "Setup: missing $file" }
    }
    $connectionLog = [string](Get-Content -Raw -LiteralPath "$prefix-connections.log")
    $verify = if ($Case.ContainsKey('Verify') -and $Case.Verify) { [string]$Case.Verify } else { 'data' }
    $expectedVerifyText = if ($verify -eq 'connection') { 'Connections' } else { 'Connections & Data' }
    $enginePatternOk = $IsCompatClient -or ($connectionLog -match "(?m)^\s*PatternEngine: $Engine\s*$")
    if (-not $enginePatternOk -or
        $connectionLog -notmatch "(?m)^\s*IO function: $($Case.Io) \(" -or
        $connectionLog -notmatch "(?m)^\s*IoPattern: $($Case.Pattern) " -or
        $connectionLog -notmatch "(?m)^[ \t]*Level of verification: $([regex]::Escape($expectedVerifyText))[ \t]*\r?$") {
        return 'Product: wrong engine, IO executor, pattern or verification level in settings'
    }
    $rows = [regex]::Matches($connectionLog, '(?im)^\[\d+[.,]\d{3}\][ \t]+TCP connection (?:succeeded|failed)\b[^\r\n]*')
    if ($isExpectedFailure) {
        $summaryMatch = [regex]::Match(
            $connectionLog,
            '(?m)^[ \t]*SuccessfulConnections \[(\d+)\][ \t]+NetworkErrors \[(\d+)\][ \t]+ProtocolErrors \[(\d+)\][ \t]*\r?$'
        )
        if (-not $summaryMatch.Success) {
            return 'Product: missing connection error summary in mismatch case'
        }
        $succ = [int]$summaryMatch.Groups[1].Value
        $netErr = [int]$summaryMatch.Groups[2].Value
        $protoErr = [int]$summaryMatch.Groups[3].Value
        $totalErrors = $netErr + $protoErr
        if (($succ + $totalErrors) -ne $Case.Connections -or $totalErrors -ne $targetExit) {
            return "Product: mismatch summary counts ($succ succeeded, $netErr network, $protoErr protocol) inconsistent with exit $targetExit and $($Case.Connections) connections"
        }
        if ($exitMode -eq 'Exact' -and $expectedExit -eq $Case.Connections -and $succ -ne 0) {
            return "Product: expected 0 successful connections in mismatch case (got $succ)"
        }
        if ($rows.Count -ne $Case.Connections) {
            return "Product: expected $($Case.Connections) TCP connection records"
        }
        $ids = @{}
        $failedRows = 0
        $succeededRows = 0
        $failedWithPayload = 0
        foreach ($row in $rows) {
            if ($row.Value -match '(?i)\bTCP connection failed with (?:the )?(?:protocol )?error .+?:\s*\[.+\] \[([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\][ \t]*:[ \t]*SendBytes\[(\d+)\][ \t]+SendBps\[\d+\][ \t]+RecvBytes\[(\d+)\][ \t]+RecvBps\[\d+\][ \t]+Time\[\d+ ms\][ \t]*$') {
                if ($ids.ContainsKey($Matches[1])) {
                    return 'Product: duplicate connection record in mismatch case'
                }
                $ids[$Matches[1]] = $true
                $failedRows++
                if (([int64]$Matches[2] + [int64]$Matches[3]) -gt 0) {
                    $failedWithPayload++
                }
            } elseif ($row.Value -match '(?i)\bTCP connection succeeded : \[.+\] \[([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\]: SendBytes\[(\d+)\][ \t]+SendBps\[\d+\][ \t]+RecvBytes\[(\d+)\][ \t]+RecvBps\[\d+\][ \t]+Time\[\d+ ms\][ \t]*$') {
                if ($ids.ContainsKey($Matches[1])) {
                    return 'Product: duplicate connection record in mismatch case'
                }
                $ids[$Matches[1]] = $true
                $succeededRows++
            } else {
                return 'Product: malformed TCP connection record in mismatch case'
            }
        }
        if ($failedRows -ne $totalErrors -or $succeededRows -ne $succ) {
            return "Product: connection record breakdown ($succeededRows succeeded, $failedRows failed) does not match summary ($succ succeeded, $totalErrors failed)"
        }
        if ($failedWithPayload -lt 1) {
            return 'Product: no failed connection transferred payload bytes before failing'
        }
        return
    }
    if ($connectionLog -notmatch "(?m)^[ \t]*SuccessfulConnections \[$($Case.Connections)\][ \t]+NetworkErrors \[0\][ \t]+ProtocolErrors \[0\][ \t]*\r?$") {
        return "Product: expected $($Case.Connections) completed connections and zero errors"
    }
    $sent = [regex]::Match($connectionLog, 'Total Bytes Sent : (\d+)')
    $received = [regex]::Match($connectionLog, 'Total Bytes Recv : (\d+)')
    $transfer64 = [int64]$Case.Transfer
    if ($Case.Pattern -eq 'Duplex') {
        $duplexTotal = if (($transfer64 % 2) -ne 0) { $transfer64 + 1 } else { $transfer64 }
        $expectedSent = [int64]($duplexTotal / 2)
        $expectedReceived = $expectedSent
    } elseif ($Case.Pattern -eq 'PushPull') {
        $pushSeg = [int64]0x100000
        $pullSeg = [int64]0x100000
        $cycle = $pushSeg + $pullSeg
        $fullCycles = [int64][Math]::Floor($transfer64 / $cycle)
        $rem = $transfer64 % $cycle
        $clientSent = ($fullCycles * $pushSeg) + [int64][Math]::Min($rem, $pushSeg)
        $expectedSent = if ($Peer.Role -eq 'client') { $clientSent } else { $transfer64 - $clientSent }
        $expectedReceived = $transfer64 - $expectedSent
    } else {
        $sendsPayload = ($Case.Pattern -eq 'Push' -and $Peer.Role -eq 'client') -or
            ($Case.Pattern -eq 'Pull' -and $Peer.Role -eq 'server')
        $expectedSent = if ($sendsPayload) { $transfer64 } else { [int64]0 }
        $expectedReceived = $transfer64 - $expectedSent
    }
    # Per-connection counters are payload-only in both engines; process totals also include control traffic.
    if ($rows.Count -ne $Case.Connections) { return "Product: expected $($Case.Connections) TCP connection records" }
    $ids = @{}
    foreach ($row in $rows) {
        if ($row.Value -notmatch '(?i)\bTCP connection succeeded : \[.+\] \[([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\]: SendBytes\[(\d+)\][ \t]+SendBps\[\d+\][ \t]+RecvBytes\[(\d+)\][ \t]+RecvBps\[\d+\][ \t]+Time\[\d+ ms\][ \t]*$') {
            return 'Product: failed or malformed TCP connection record'
        }
        if ($ids.ContainsKey($Matches[1]) -or [int64]$Matches[2] -ne $expectedSent -or
            [int64]$Matches[3] -ne $expectedReceived) {
            return 'Product: duplicate connection record or incorrect per-connection byte counts'
        }
        $ids[$Matches[1]] = $true
    }
    if (-not $sent.Success -or -not $received.Success -or
        [int64]$sent.Groups[1].Value -lt ([int64]$expectedSent * [int64]$Case.Connections) -or
        [int64]$received.Groups[1].Value -lt ([int64]$expectedReceived * [int64]$Case.Connections)) {
        return 'Product: transfer totals below expected payload'
    }
    $policy = if ($Case.ContainsKey('Policy')) { $Case.Policy } else { $null }
    if ($policy -and ($Case.Pattern -ne 'Duplex' -or ($transfer64 % 2) -ne 0 -or
            ([int64]($transfer64 / 2) % [int64]$Case.Buffer) -eq 0)) {
        return 'Harness: multi-receive case must exercise a partial buffer in both directions'
    }
    if ($policy -and ($connectionLog -notmatch '(?m)^[ \t]*PrePostRecvs: 4[ \t]*\r?$' -or
            $connectionLog -notmatch "(?m)^[ \t]*Buffer used for each IO request: $($Case.Buffer) \[0x[0-9a-f]+\] bytes\r?$" -or
            $connectionLog -notmatch "(?m)^[ \t]*Total transfer per connection: $($Case.Transfer) bytes\r?$" -or
            $connectionLog -notmatch "(?m)^[ \t]*verification policy: template engine, $([regex]::Escape($policy))[ \t]*\r?$")) {
        return "Product: expected four preposted receives, configured sizes and $policy"
    }
}

function Invoke-Case {
    param($Entry, [string] $Directory)
    $case = $Entry.Case
    $peers = @()
    $peerMeta = @{}
    $exits = @{}
    $failures = [System.Collections.Generic.List[string]]::new()
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $caseTimeout = $TimeoutSeconds
    if ($case.UseLargeTimeout) {
        $caseTimeout = [Math]::Max($caseTimeout, $LargeTimeoutSeconds)
    } elseif ($case.MinTimeoutSeconds -gt 0) {
        $caseTimeout = [Math]::Max($caseTimeout, $case.MinTimeoutSeconds)
    }
    try {
        $port = Get-FreePort
        foreach ($role in 'server', 'client') {
            if ($role -eq 'server' -and $case.ClientOnly) { continue }
            $isCompatClient = ($Entry.Suite -eq 'compat' -and $role -eq 'client')
            $exe = if ($isCompatClient) { $compatExe } else { $artifacts[$Entry.Flavor] }
            $peerIsWow64 = if ($isCompatClient) { $false } else { ($flavors[$Entry.Flavor].Machine -eq 0x014c) }
            $peerVerifier = if ($isCompatClient) { $false } else { $flavors[$Entry.Flavor].Verifier }
            $peerDebugCommands = if ($peerIsWow64) { $debugCommandsX86 } else { $debugCommands }
            $peerMeta[$role] = @{
                Verifier       = $peerVerifier
                IsWow64        = $peerIsWow64
                IsCompatClient = $isCompatClient
            }
            $endpoint = if ($role -eq 'server') {
                $listenArg = if ($Entry.Suite -eq 'compat') { '-ListenCompat:127.0.0.1' } else { '-Listen:127.0.0.1' }
                @($listenArg, "-ServerExitLimit:$($case.Connections)")
            } else {
                @('-Target:127.0.0.1', "-Connections:$($case.Connections)", '-Iterations:1', "-Conn:$($case.Connect)")
            }
            $roleArgs = if ($role -eq 'server') { $case.ServerArgs } else { $case.ClientArgs }
            $commonArgs = @("-Port:$port")
            if (-not $isCompatClient) {
                $commonArgs += "-PatternEngine:$($Entry.Engine)"
            }
            $commonArgs += @(
                "-ErrorFilename:$role-errors.log",
                "-ConnectionFilename:$role-connections.log",
                "-StatusFilename:$role-status.csv",
                '-StatusUpdate:100'
            )
            $arguments = $endpoint + $commonArgs + $case.Args + $roleArgs
            $peer = Start-Peer $role $Directory $exe $arguments -DebugCommandFile $peerDebugCommands
            $peers += $peer
            if ($role -eq 'server') {
                # Do not consume a ServerExitLimit slot by opening a probe connection.
                while (-not $peer.Process.HasExited -and $timer.Elapsed.TotalSeconds -lt $caseTimeout) {
                    $peer.DebuggeeId = Get-ServerListenerOwner $peer.Process $port $exe
                    if ($peer.DebuggeeId) { break }
                    Start-Sleep -Milliseconds 50
                }
                if (-not $peer.DebuggeeId -or $peer.Process.HasExited -or $timer.Elapsed.TotalSeconds -ge $caseTimeout) {
                    $failures.Add('Startup: server exited or watchdog expired before its loopback listener was confirmed')
                    break
                }
            }
        }
        foreach ($peer in $peers) {
            $remaining = if ($failures.Count) { 0 } else { [int][Math]::Max(0L, ([int64]$caseTimeout * 1000L) - $timer.ElapsedMilliseconds) }
            if ($peer.Process.WaitForExit($remaining)) {
                $exits[$peer.Role] = $peer.Process.ExitCode
            } elseif (-not $failures.Count) {
                $failures.Add("Watchdog: $($peer.Role) did not exit within $caseTimeout seconds")
            }
        }
    }
    catch {
        $failures.Add("Harness: $($_.Exception.Message)")
    }
    finally {
        foreach ($peer in $peers) {
            try { Close-Peer $peer } catch { $failures.Add("Cleanup: $($_.Exception.Message)") }
        }
    }
    foreach ($peer in $peers) {
        if ($exits.ContainsKey($peer.Role)) {
            try {
                $meta = $peerMeta[$peer.Role]
                $failure = Test-Peer $peer $case $Entry.Engine $meta.Verifier $exits[$peer.Role] $meta.IsWow64 $meta.IsCompatClient
                if ($failure) { $failures.Add("$($peer.Role) $failure") }
            }
            catch { $failures.Add("$($peer.Role) Harness: $($_.Exception.Message)") }
        }
    }
    return $failures -join '; '
}

try {
    $Debugger = [System.IO.Path]::GetFullPath($Debugger)
    Assert-PeMachine $Debugger 0x8664
    $debuggerBin = Split-Path -Parent $Debugger
    foreach ($name in $selectedFlavors) {
        Assert-PeMachine (Join-Path $repoRoot $flavors[$name].Path) $flavors[$name].Machine
    }
    $needsCompat = @($matrix | Where-Object { $_.Suite -eq 'compat' }).Count -gt 0
    $compatExe = $null
    if ($needsCompat) {
        $compatPath = if ([string]::IsNullOrWhiteSpace($CompatClient)) {
            Join-Path $repoRoot 'Releases\2.0.4.0\x64\ctsTraffic.exe'
        } else {
            $CompatClient
        }
        $compatExe = [System.IO.Path]::GetFullPath($compatPath)
        Assert-PeMachine $compatExe 0x8664
    }

    $run = New-PrivateRunDirectory
    $debugCommands = Join-Path $run 'debugger.txt'
    # Resume only the initial breakpoint. Obtain the target's exit separately from CDB's exit.
    Set-Content -Encoding Ascii -LiteralPath $debugCommands -Value (
        'sxe -c ".lastevent; q" epr; sxe -c ".lastevent; k; q" bpe; .echo {0}; g' -f $resumeMarker)
    $debugCommandsX86 = Join-Path $run 'debugger-x86.txt'
    # Under AMD64 CDB, WOW64 (x86) processes hit one initial WOW64 loader breakpoint (4000001f)
    # after the 64-bit initial breakpoint. Re-arm wob as fatal before resuming it so any later
    # 4000001f still terminates and fails the case.
    Set-Content -Encoding Ascii -LiteralPath $debugCommandsX86 -Value (
        'sxe -c ".lastevent; q" epr; sxe -c ".lastevent; k; q" bpe; sxe -c "sxe -c \".lastevent; k; q\" wob; .echo {0}; g" wob; .echo {1}; g' -f $wow64ResumeMarker, $resumeMarker)

    $artifacts = @{}
    $manifest = @(
        foreach ($name in $selectedFlavors) {
            $source = Join-Path $repoRoot $flavors[$name].Path
            $exe = $source
            if ($flavors[$name].Verifier) {
                $stage = Join-Path $run $name
                New-Item -ItemType Directory -Path $stage | Out-Null
                $exe = Join-Path $stage 'ctstraffic_verifier.exe'
                Copy-Item -LiteralPath $source -Destination $exe
                $pdb = [System.IO.Path]::ChangeExtension($source, '.pdb')
                if (Test-Path -LiteralPath $pdb -PathType Leaf) {
                    Copy-Item -LiteralPath $pdb -Destination ([System.IO.Path]::ChangeExtension($exe, '.pdb'))
                }
            }
            $artifacts[$name] = $exe
            [pscustomobject]@{ Flavor = $name; Source = $source; Image = $exe; SHA256 = (Get-FileHash -LiteralPath $exe).Hash }
        }
        if ($needsCompat) {
            [pscustomobject]@{ Flavor = 'compat-client-2.0.4.0'; Source = $compatExe; Image = $compatExe; SHA256 = (Get-FileHash -LiteralPath $compatExe).Hash }
        }
    )
    $manifest | Export-Csv -NoTypeInformation -LiteralPath (Join-Path $run 'artifacts.csv')
    $envLines = @(
        "Debugger: $Debugger"
        "Debugger version: $((Get-Item -LiteralPath $Debugger).VersionInfo.FileVersion)"
        "Suites: $($selectedSuites -join ', ')"
        "Timeout per case: $TimeoutSeconds seconds"
        "Large transfer timeout: $LargeTimeoutSeconds seconds"
        "Planned cases: $($matrix.Count)"
    )
    if ($needsCompat) {
        $envLines += "Compat client: $compatExe"
    }
    Set-Content -LiteralPath (Join-Path $run 'environment.txt') -Value $envLines
    Write-Host "Running $($matrix.Count) overnight acceptance cases (suites: $($selectedSuites -join ', ')). Logs: $run"
    $summary = Join-Path $run 'summary.csv'
    $failed = 0
    $transferOnly = 0
    foreach ($entry in $matrix) {
        $directory = Join-Path $run "$($entry.Suite)\$($entry.Flavor)\$($entry.Id)"
        New-Item -ItemType Directory -Path $directory | Out-Null
        $reason = Invoke-Case $entry $directory
        $timing = if ($entry.Case.Pacing) { 'NOT VERIFIED (separate non-CDB run required)' } else { 'N/A' }
        $result = if ($reason) { $failed++; 'FAIL' } elseif ($entry.Case.Pacing) {
            $transferOnly++
            'PASS_TRANSFER_ONLY'
        } else { 'PASS' }
        $timingNote = if ($entry.Case.Pacing) { " Timing: $timing" } else { '' }
        Write-Host "$result $($entry.Suite) $($entry.Flavor) $($entry.Engine) $($entry.Id) $reason$timingNote"
        [pscustomobject]@{
            Suite = $entry.Suite; Flavor = $entry.Flavor; Engine = $entry.Engine
            Case = $entry.Id; Result = $result; Timing = $timing; Reason = $reason; Directory = $directory
        } | Export-Csv -Append -NoTypeInformation -LiteralPath $summary
    }
    Write-Host "$($matrix.Count - $failed - $transferOnly) passed, $transferOnly transfer-only passes, $failed failed. Summary: $summary"
    if (@($matrix | Where-Object { $_.Case.Pacing }).Count) {
        Write-Host 'Pacing timing: NOT VERIFIED; a separate non-CDB run is required.'
    }
    if ($failed) { exit 1 }
    exit 0
}
catch {
    [Console]::Error.WriteLine("Overnight harness failed: $($_.Exception.Message)")
    exit 2
}
