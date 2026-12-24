<#
.SYNOPSIS
    Supplemental TCP loopback acceptance; does not repeat the baseline cmd suite.

.DESCRIPTION
    Purpose:
      Standalone supplemental TCP loopback (127.0.0.1) acceptance runner under AMD64 CDB
      (typically invoked via TestScripts\ctsTraffic_acceptance_test.cmd overnight).
      Runs legacy then template pattern engines (same engine on both peers) across up to
      six flavors: x64-release, x64-debug, x86-release, x86-debug, x64-verifier, and
      x86-verifier.
      Common cases cover Push/Pull/Duplex (rioiocp, readwritefile, 4 connections) and
      RateLimit/Burst pacing (iocp, rioiocp, readwritefile, plus rioiocp default posts).
      Template-only cases cover 4-prepost-receive partial-buffer Duplex (1048578 bytes)
      with -MsgWaitAll on/off/auto and expected exit-13 rejection of ReadWriteFile with
      -MsgWaitAll:on. Supports -List (dry plan), -Smoke (4 planned cases across 3 smoke
      case IDs on x64-release by default: 1 legacy, 3 template), -Flavor,
      -TimeoutSeconds (1..3600, default 120), and -Debugger.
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
      - AMD64 (0x8664) cdb.exe at -Debugger (default C:\debuggers\cdb.exe).
      - For x64-verifier/x86-verifier flavors: existing Application Verifier configuration
        for ctstraffic_verifier.exe (no verifier settings are changed by this script).
      - LocalApplicationData (%LOCALAPPDATA%) on a fixed local drive with an existing,
        non-reparse ancestor chain owned by and writable only by the current user, SYSTEM,
        Administrators, or TrustedInstaller; ephemeral 127.0.0.1 TCP ports available.

    Post-conditions:
      - With -List: prints the planned case table and exits 0 without starting binaries or
        creating directories.
      - Live run: creates a persistent private directory under %LOCALAPPDATA%
        (ctsTraffic-overnight-<UTC>-<guid>) with inheritance disabled and FullControl
        restricted to the current user.
      - Retains debugger.txt (x64) and debugger-x86.txt (WOW64 x86 one-shot initial wob
        resume), artifacts.csv (SHA-256 manifest), environment.txt,
        summary.csv, staged ctstraffic_verifier.exe (+ .pdb if present) for verifier
        flavors, and per-case <engine>\<flavor>\<caseId> logs (command, CDB stdout/stderr,
        product errors, connection settings/totals, and sampled status CSV).
      - Kills/drains/disposes all CDB/debuggee peers in finally; makes no registry,
        verifier, or system policy changes.
      - Exit code 0 if all cases pass (PASS or PASS_TRANSFER_ONLY), 1 if any case fails,
        or 2 on top-level harness/setup error.

.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -Smoke
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -Flavor x86-verifier
.EXAMPLE
    TestScripts\ctsTraffic_acceptance_test.cmd overnight -List
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('overnight')]
    [string] $Mode = 'overnight',
    [ValidateSet('x64-release', 'x64-debug', 'x86-release', 'x86-debug', 'x64-verifier', 'x86-verifier')]
    [string] $Flavor,
    [switch] $Smoke,
    [switch] $List,
    [ValidateRange(1, 3600)]
    [int] $TimeoutSeconds = 120,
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
$selectedFlavors = if ($Flavor) { $Flavor.ToLowerInvariant() } elseif ($Smoke) { 'x64-release' } else { $flavors.Keys }

function New-Case {
    param(
        [string] $Id, [string] $Io, [string] $Pattern = 'Duplex',
        [int] $Transfer = 1048576, [int] $Buffer = 4096, [int] $Connections = 1,
        [string[]] $Options = @(), [string] $Policy, [int] $ExpectedExit = 0,
        [switch] $Pacing
    )
    @{
        Id = $Id; Io = $Io; Pattern = $Pattern; Connections = $Connections; Transfer = $Transfer
        Buffer = $Buffer; Pacing = $Pacing.IsPresent
        Args = @("-IO:$Io", "-Pattern:$Pattern", "-Buffer:$Buffer", "-Transfer:$Transfer", '-Verify:data') + $Options
        Policy = $Policy; ExpectedExit = $ExpectedExit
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
        New-Case "burst-$io" $io -Transfer 20000 -Buffer 1000 -Options @('-BurstCount:2', '-BurstDelay:500') -Pacing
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
        -Options ($multiRecvOptions + '-MsgWaitAll:on') -ExpectedExit 13
)
$smokeCases = @('rate-rioiocp-defaultposts', 'multirecv-readwritefile-auto', 'reject-readwritefile-waitall')
$matrix = @(
    foreach ($engine in 'legacy', 'template') {
        $cases = if ($engine -eq 'legacy') { $common } else { $common + $templateOnly }
        foreach ($name in $selectedFlavors) {
            foreach ($case in $cases) {
                if (-not $Smoke -or $case.Id -in $smokeCases) {
                    [pscustomobject]@{
                        Flavor = $name; Engine = $engine; Id = $case.Id; Case = $case
                    }
                }
            }
        }
    }
)
if ($List) {
    $matrix | Select-Object Flavor, Engine, Id | Format-Table -AutoSize
    Write-Host "$($matrix.Count) planned cases (no binaries started)"
    exit 0
}

. (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1')

function Test-Peer {
    param($Peer, $Case, [string] $Engine, [bool] $Verifier, [int] $DebuggerExit, [bool] $IsWow64 = $false)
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
    if ($targetExit -ne $Case.ExpectedExit) { return "Product: exit $targetExit (expected $($Case.ExpectedExit))" }
    if ($DebuggerExit -ne 0 -and $DebuggerExit -ne $targetExit) { return "Debugger: CDB exit $DebuggerExit" }
    if (-not (Test-Path -LiteralPath "$prefix-errors.log" -PathType Leaf)) { return 'Setup: product error log missing' }
    $errors = Get-Content -Raw -LiteralPath "$prefix-errors.log"
    if ($null -eq $errors) { $errors = '' }

    if ($Case.ExpectedExit -eq 13) {
        $expected = 'Invalid argument specified: -MsgWaitAll:on cannot be used with -io:ReadWriteFile and -PatternEngine:template: ReadFile cannot pass MSG_WAITALL; use -io:iocp or -io:rioiocp, remove -MsgWaitAll, or use -PatternEngine:legacy'
        if ($errors.Trim() -notmatch "^\[\d+[.,]\d{3}\][ \t]+$([regex]::Escape($expected))$") {
            return 'Product: missing exact configuration rejection or additional product errors'
        }
        if ($stderr.Trim() -and $stderr.Trim() -ne $expected) { return 'Diagnostics: unexpected stderr during configuration rejection' }
        return
    }
    if ($errors.Trim()) { return 'Product: error log is not empty' }
    if ($stderr -and $stderr.Trim()) { return 'Diagnostics: unexpected stderr' }
    foreach ($file in "$prefix-connections.log", "$prefix-status.csv") {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return "Setup: missing $file" }
    }
    $connectionLog = [string](Get-Content -Raw -LiteralPath "$prefix-connections.log")
    if ($connectionLog -notmatch "(?m)^\s*PatternEngine: $Engine\s*$" -or
        $connectionLog -notmatch "(?m)^\s*IO function: $($Case.Io) \(" -or
        $connectionLog -notmatch "(?m)^\s*IoPattern: $($Case.Pattern) " -or
        $connectionLog -notmatch '(?m)^[ \t]*Level of verification: Connections & Data[ \t]*\r?$') {
        return 'Product: wrong engine, IO executor, pattern or verification level in settings'
    }
    if ($connectionLog -notmatch "(?m)^[ \t]*SuccessfulConnections \[$($Case.Connections)\][ \t]+NetworkErrors \[0\][ \t]+ProtocolErrors \[0\][ \t]*\r?$") {
        return "Product: expected $($Case.Connections) completed connections and zero errors"
    }
    $sent = [regex]::Match($connectionLog, 'Total Bytes Sent : (\d+)')
    $received = [regex]::Match($connectionLog, 'Total Bytes Recv : (\d+)')
    $sendsPayload = ($Case.Pattern -eq 'Push' -and $Peer.Role -eq 'client') -or
        ($Case.Pattern -eq 'Pull' -and $Peer.Role -eq 'server')
    $expectedSent = if ($Case.Pattern -eq 'Duplex') { $Case.Transfer / 2 } elseif ($sendsPayload) { $Case.Transfer } else { 0 }
    $expectedReceived = $Case.Transfer - $expectedSent
    # Per-connection counters are payload-only in both engines; process totals also include control traffic.
    $rows = [regex]::Matches($connectionLog, '(?im)^\[\d+[.,]\d{3}\][ \t]+TCP connection (?:succeeded|failed)\b[^\r\n]*')
    if ($rows.Count -ne $Case.Connections) { return "Product: expected $($Case.Connections) TCP connection records" }
    $ids = @{}
    foreach ($row in $rows) {
        if ($row.Value -notmatch '(?i)\bTCP connection succeeded : \[.+\] \[([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\]: SendBytes\[(\d+)\][ \t]+SendBps\[\d+\][ \t]+RecvBytes\[(\d+)\][ \t]+RecvBps\[\d+\][ \t]+Time\[\d+ ms\][ \t]*$') {
            return 'Product: failed or malformed TCP connection record'
        }
        if ($ids.ContainsKey($Matches[1]) -or [long]$Matches[2] -ne $expectedSent -or
            [long]$Matches[3] -ne $expectedReceived) {
            return 'Product: duplicate connection record or incorrect per-connection byte counts'
        }
        $ids[$Matches[1]] = $true
    }
    if (-not $sent.Success -or -not $received.Success -or
        [long]$sent.Groups[1].Value -lt ($expectedSent * $Case.Connections) -or
        [long]$received.Groups[1].Value -lt ($expectedReceived * $Case.Connections)) {
        return 'Product: transfer totals below expected payload'
    }
    if ($Case.Policy -and ($Case.Pattern -ne 'Duplex' -or $Case.Transfer % 2 -ne 0 -or
            ($Case.Transfer / 2) % $Case.Buffer -eq 0)) {
        return 'Harness: multi-receive case must exercise a partial buffer in both directions'
    }
    if ($Case.Policy -and ($connectionLog -notmatch '(?m)^[ \t]*PrePostRecvs: 4[ \t]*\r?$' -or
            $connectionLog -notmatch "(?m)^[ \t]*Buffer used for each IO request: $($Case.Buffer) \[0x[0-9a-f]+\] bytes\r?$" -or
            $connectionLog -notmatch "(?m)^[ \t]*Total transfer per connection: $($Case.Transfer) bytes\r?$" -or
            $connectionLog -notmatch "(?m)^[ \t]*verification policy: template engine, $([regex]::Escape($Case.Policy))[ \t]*\r?$")) {
        return "Product: expected four preposted receives, configured sizes and $($Case.Policy)"
    }
}

function Invoke-Case {
    param($Entry, [string] $Directory)
    $case = $Entry.Case
    $peers = @()
    $exits = @{}
    $failures = [System.Collections.Generic.List[string]]::new()
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $exe = $artifacts[$Entry.Flavor]
    $isWow64 = ($flavors[$Entry.Flavor].Machine -eq 0x014c)
    $peerDebugCommands = if ($isWow64) { $debugCommandsX86 } else { $debugCommands }
    try {
        $port = Get-FreePort
        foreach ($role in 'server', 'client') {
            if ($role -eq 'server' -and $case.ExpectedExit -ne 0) { continue }
            $endpoint = if ($role -eq 'server') { @('-Listen:127.0.0.1', "-ServerExitLimit:$($case.Connections)") } else {
                @('-Target:127.0.0.1', "-Connections:$($case.Connections)", '-Iterations:1', '-Conn:ConnectEx')
            }
            $arguments = $endpoint + @(
                "-Port:$port", "-PatternEngine:$($Entry.Engine)", "-ErrorFilename:$role-errors.log",
                "-ConnectionFilename:$role-connections.log", "-StatusFilename:$role-status.csv", '-StatusUpdate:100'
            ) + $case.Args
            $peer = Start-Peer $role $Directory $exe $arguments -DebugCommandFile $peerDebugCommands
            $peers += $peer
            if ($role -eq 'server') {
                # Do not consume a ServerExitLimit slot by opening a probe connection.
                while (-not $peer.Process.HasExited -and $timer.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
                    $peer.DebuggeeId = Get-ServerListenerOwner $peer.Process $port $exe
                    if ($peer.DebuggeeId) { break }
                    Start-Sleep -Milliseconds 50
                }
                if (-not $peer.DebuggeeId -or $peer.Process.HasExited -or $timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                    $failures.Add('Startup: server exited or watchdog expired before its loopback listener was confirmed')
                    break
                }
            }
        }
        foreach ($peer in $peers) {
            $remaining = if ($failures.Count) { 0 } else { [Math]::Max(0, $TimeoutSeconds * 1000 - [int]$timer.ElapsedMilliseconds) }
            if ($peer.Process.WaitForExit($remaining)) {
                $exits[$peer.Role] = $peer.Process.ExitCode
            } elseif (-not $failures.Count) {
                $failures.Add("Watchdog: $($peer.Role) did not exit within $TimeoutSeconds seconds")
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
                $failure = Test-Peer $peer $case $Entry.Engine $flavors[$Entry.Flavor].Verifier $exits[$peer.Role] $isWow64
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
    $manifest = foreach ($name in $selectedFlavors) {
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
    $manifest | Export-Csv -NoTypeInformation -LiteralPath (Join-Path $run 'artifacts.csv')
    Set-Content -LiteralPath (Join-Path $run 'environment.txt') -Value @(
        "Debugger: $Debugger", "Debugger version: $((Get-Item -LiteralPath $Debugger).VersionInfo.FileVersion)",
        "Timeout per case: $TimeoutSeconds seconds", "Planned cases: $($matrix.Count)"
    )
    Write-Host "Running $($matrix.Count) supplemental cases. Logs: $run"
    $summary = Join-Path $run 'summary.csv'
    $failed = 0
    $transferOnly = 0
    foreach ($entry in $matrix) {
        $directory = Join-Path $run "$($entry.Engine)\$($entry.Flavor)\$($entry.Id)"
        New-Item -ItemType Directory -Path $directory | Out-Null
        $reason = Invoke-Case $entry $directory
        $timing = if ($entry.Case.Pacing) { 'NOT VERIFIED (separate non-CDB run required)' } else { 'N/A' }
        $result = if ($reason) { $failed++; 'FAIL' } elseif ($entry.Case.Pacing) {
            $transferOnly++
            'PASS_TRANSFER_ONLY'
        } else { 'PASS' }
        $timingNote = if ($entry.Case.Pacing) { " Timing: $timing" } else { '' }
        Write-Host "$result $($entry.Flavor) $($entry.Engine) $($entry.Id) $reason$timingNote"
        [pscustomobject]@{
            Flavor = $entry.Flavor; Engine = $entry.Engine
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
