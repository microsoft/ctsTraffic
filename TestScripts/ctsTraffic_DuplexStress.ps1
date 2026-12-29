<#
.SYNOPSIS
    Template Duplex RIO stress under AMD64 CDB; local Release or opt-in two-VM three-flavor execution.

.DESCRIPTION
    Purpose:
      Dual-purpose standalone stress orchestrator and dot-sourced worker library
      (-WorkerLibrary; normally launched via TestScripts\ctsTraffic_duplex_stress.cmd).
      Drives a 6-row Template-engine Duplex RIO stress matrix (-PatternEngine:template
      -IO:rioiocp -Verify:data -PrePostSends:8) across mismatch, broker (rolling client
      TimeLimit cohorts), and combined faults, receive depths 1/5, graceful/rude shutdown,
      and off/ranged pacing under AMD64 CDB.
      - -ExecutionTarget Local (default): loopback 127.0.0.1 execution of staged x64
        Release ctstraffic_verifier.exe under existing Application Verifier.
      - -ExecutionTarget TwoVm: delegates to Invoke-DuplexTwoVm in ctsTraffic_DuplexVm.ps1
        for two-VM three-flavor (Release, Debug, ReleaseVerifier) execution.
      - -List prints a dry plan without starting binaries; -Preflight verifies pins, ACLs,
        signatures, and staging without starting binaries; -Mode Baseline runs controls
        only; -Mode All requires rows 1-6 and gates all fault rows on all 6 controls
        passing; -Mode Failure is -List-only.

    Preconditions:
      - Local live/Preflight requires native 64-bit Windows PowerShell (PSEdition Desktop,
        64-bit process). -List and -WorkerLibrary also work on PowerShell 7+.
      - Sibling ctsTraffic_AcceptancePeer.ps1 (and ctsTraffic_DuplexVm.ps1 for TwoVm).
      - Local live/Preflight: built x64\Release\ctsTraffic.exe + .pdb, Microsoft-signed
        64-bit cdb.exe in a dedicated protected directory (<= 4096 files), independently
        supplied -ExpectedDebuggerSha256, -ExpectedExeSha256, and -ExpectedPdbSha256,
        existing Application Verifier configured for ctstraffic_verifier.exe, protected
        non-reparse fixed-drive paths, >= -MinFreeGiB (default 10 GiB) free on
        %LOCALAPPDATA%'s drive, and a dedicated isolated test host.
      - TwoVm live/Preflight additionally requires -BuildManifest,
        -ExpectedBuildManifestSha256, -LabDefinitionPath, -ExpectedLabDefinitionSha256,
        -ExpectedLocalConfigSha256, -LabHelpersRoot, -EvidenceRoot, distinct non-empty
        -ServerVMId and -ClientVMId, and -ExpectedVerifierFlags (for ReleaseVerifier).
      - Broker rows require Connections >= ClientInstances, MaxLifetimeSeconds >
        MinLifetimeSeconds, and DurationSeconds >= MaxLifetimeSeconds + 4.

    Post-conditions:
      - -WorkerLibrary: defines shared matrix/parser/ACL/debugger functions in caller scope
        with no disk or process side effects.
      - -List: outputs planned configuration/commands and exits 0 without creating files.
      - Local -Preflight: verifies artifacts/ACLs/staging, deletes the temporary run
        directory, and exits 0 (or exits 2 on preflight failure).
      - Local live run: creates a persistent private %LOCALAPPDATA%\ctsTraffic-overnight-*
        directory with configuration.json, debugger.txt, artifacts.csv, summary.csv,
        staged x64-verifier\ctstraffic_verifier.exe + .pdb, and per-row logs/peers.csv/
        schedule.json plus full-memory crash.dmp on unexpected stops. Stops/drains/disposes
        CDB peers in finally, restores PSModulePath, and never modifies registry, verifier,
        or host settings. Exits 0 if all rows are OK/OK_WORKLOAD_ONLY, 1 on any FAIL/
        UNVERIFIED/BLOCKED row, or 2 on unhandled harness failure.
      - TwoVm mode: prints JSON result to stdout and exits with $result.ExitCode (0 PASS,
        1 FAIL/dump failure, 2 BLOCKED, 3 UNKNOWN/cleanup uncertain).

.EXAMPLE
    TestScripts\ctsTraffic_duplex_stress.cmd -List
.EXAMPLE
    TestScripts\ctsTraffic_duplex_stress.cmd -ExecutionTarget TwoVm -Flavor All -List
.NOTES
    TwoVm consumes the independent normal-solution Release/Debug BuildManifest receipt,
    its SHA256, pinned lab/local configuration and explicit VM IDs. It checks (never
    changes) guest Allow/Allow notifications-off firewall and per-image verifier policy.
    Release/Debug require verifier absent; ReleaseVerifier requires configured and loaded.
    TwoVm Preflight is read-only in guests. A live invocation stages fresh private
    flavor directories, rehearses guest-local heartbeat-loss cleanup, then smoke,
    six controls and six fault rows per flavor. Durable admission blocks uncertain runs.
    The supervisor polls its local heartbeat every five seconds and reports progress
    every five minutes. Guest workers wait on process handles and file changes;
    the controller waits for completion receipts before replacing client cohorts.
    Normal guest leases renew every five minutes, or every 150 seconds for clients
    with a configured lifetime up to 120 seconds. Hard deadlines still apply.
    TwoVm evidence stays below the explicit private EvidenceRoot; it is not full Stage T.
    The notes below describe the unchanged Local backend unless stated otherwise.
    All live invocations require -ExpectedDebuggerSha256, -ExpectedExeSha256 and
    -ExpectedPdbSha256 from independently trusted debugger/build evidence.
    Use a dedicated debugger install and local non-reparse source/staging paths
    whose owners and write permissions are limited to the operator and OS administrators.
    -Preflight inspects and stages only; it is not a receipt or review approval.
    Live All requires rows 1-6, same-process preflight and all six controls.
    -Mode Baseline -Row 5 runs a control pilot; -Mode Failure is List-only.
    Review and permission to launch remain operator/coordinator decisions.
    Raw logs and full-memory dumps may be large and sensitive. They remain in a private
    LocalApplicationData directory. A dedicated, isolated test host with adequate disk
    space is required; loopback ownership checks are not assurance on a shared host.
    No registry, verifier, or host settings are changed. Pacing/timer overlap is not proven.
    Dump filters run after CDB's loader stop. Events before filter installation, stops
    with no debugger exception, and out-of-band termination may not yield dumps.
    Absolute planned cutoffs are row-relative Stopwatch targets, not product
    timer start times. Product markers are bracketed separately. Anonymous errors,
    missing paired IDs and indeterminate timing cannot satisfy the fault oracle.
    A timeout marker and a nearby active-client status sample are workload evidence.
    GUID and reversed endpoints validate ownership, not causation. A paired
    short/reset near timeout is time-correlated only; pool destruction can also
    leave no client completion. These logs cannot prove per-socket broker causation
    or whether timeout teardown sent FIN or RST.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[1-6](?:,[1-6])*$')] [string] $Row = '1,2,3,4,5,6',
    [ValidateSet('All', 'Baseline', 'Failure')] [string] $Mode = 'All',
    [switch] $List,
    [switch] $Preflight,
    [int] $Seed = 19643,
    [ValidateRange(1, 1024)] [int] $Connections = 100,
    [ValidateRange(1, 1024)] [int] $BaselineConnections = 100,
    [ValidateRange(1, 10)] [int] $BaselineIterations = 1,
    [ValidateSet(5, 10)] [int] $ClientInstances = 5,
    [ValidateRange(10, 3600)] [int] $DurationSeconds = 3600,
    [ValidateRange(5, 3595)] [int] $MinLifetimeSeconds = 30,
    [ValidateRange(6, 3596)] [int] $MaxLifetimeSeconds = 120,
    [ValidateRange(2, 120)] [int] $StartupSeconds = 30,
    [ValidateRange(2, 120)] [int] $DrainSeconds = 15,
    [ValidateRange(1, 600)] [int] $WatchdogSeconds = 30,
    [ValidateRange(1, 1200)] [int] $BaselineTimeoutSeconds = 120,
    [ValidateRange(5, 600)] [int] $DumpGraceSeconds = 120,
    [ValidateRange(1, 1024)] [int] $MinFreeGiB = 10,
    [string] $Debugger = 'C:\debuggers\cdb.exe',
    [ValidatePattern('^[a-fA-F0-9]{64}$')] [string] $ExpectedDebuggerSha256,
    [ValidatePattern('^[a-fA-F0-9]{64}$')] [string] $ExpectedExeSha256,
    [ValidatePattern('^[a-fA-F0-9]{64}$')] [string] $ExpectedPdbSha256,
    [ValidateSet('Local', 'TwoVm')] [string] $ExecutionTarget = 'Local',
    [ValidateSet('All', 'Release', 'Debug', 'ReleaseVerifier')] [string] $Flavor = 'All',
    [string] $BuildManifest,
    [string] $ExpectedBuildManifestSha256,
    [string] $LabDefinitionPath,
    [string] $ExpectedLabDefinitionSha256,
    [string] $ExpectedLocalConfigSha256,
    [string] $LabHelpersRoot,
    [string] $EvidenceRoot,
    [guid] $ServerVMId,
    [guid] $ClientVMId,
    [uint32] $ExpectedVerifierFlags,
    [switch] $WorkerLibrary
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$resumeMarker = 'CTS_DUPLEX_INITIAL_BREAK_RESUME'
$resumeMarkerPattern = '^\s*(?:[0-9a-f]+:[0-9a-f]+>\s*)?' + [regex]::Escape($resumeMarker) + '\s*$'
$dumpStart = 'CTS_DUPLEX_DUMP_BEGIN'
$dumpEnd = 'CTS_DUPLEX_DUMP_COMMAND_RETURNED'
$fixedTransfer = 100000000
$bufferRange = '[32768,65536]'
$rateRange = '[50000000,100000000]'
$statusMilliseconds = 100
$startupAllowanceMs = 2000
$teardownWindowMs = 1000
$baselineCount = $BaselineConnections * $BaselineIterations
$shortError = 'Protocol Error: (?:Not All|No) Data Transferred'
$boundaryError = 'Protocol Error: (?:Not All|Too Much) Data Transferred'
$abortCode = '(?:995|10053|10054|10060)'
$guidPattern = '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
$tcpStatusRecord = '^\s*(?<elapsed>\d+(?:\.\d+)?),\s*-?\d+,\s*-?\d+,\s*(?<active>\d+),\s*\d+,\s*\d+,\s*\d+\s*$'
$maxConnectionRecords = 100000

$matrix = @(
    [pscustomobject]@{ Row = 1; Fault = 'mismatch'; Depth = 1; Shutdown = 'graceful'; Pacing = 'ranged' }
    [pscustomobject]@{ Row = 2; Fault = 'mismatch'; Depth = 5; Shutdown = 'rude';     Pacing = 'off' }
    [pscustomobject]@{ Row = 3; Fault = 'broker';   Depth = 1; Shutdown = 'rude';     Pacing = 'off' }
    [pscustomobject]@{ Row = 4; Fault = 'broker';   Depth = 5; Shutdown = 'graceful'; Pacing = 'ranged' }
    [pscustomobject]@{ Row = 5; Fault = 'both';     Depth = 1; Shutdown = 'graceful'; Pacing = 'off' }
    [pscustomobject]@{ Row = 6; Fault = 'both';     Depth = 5; Shutdown = 'rude';     Pacing = 'ranged' }
)

function Get-ConnectionBudget {
    param([int] $Total, [int] $Instances)
    $remainder = $Total % $Instances
    $share = ($Total - $remainder) / $Instances
    for ($i = 0; $i -lt $Instances; $i++) {
        [int]($share + [int]($i -lt $remainder))
    }
}

function Get-EpochLimit {
    param([long] $NowMs, [long] $RowDeadlineMs, [Random] $Random,
        [Collections.Generic.HashSet[long]] $UsedDeadlines, [switch] $TerminalOnly)
    $cap = $RowDeadlineMs - $startupAllowanceMs
    $desired = if ($TerminalOnly) { $cap } else {
        $NowMs + $Random.Next(1000 * $MinLifetimeSeconds, 1000 * $MaxLifetimeSeconds + 1)
    }
    $terminal = $TerminalOnly -or $desired -ge $cap
    $cutoff = [long][Math]::Min($cap, $desired)
    while ($UsedDeadlines.Contains($cutoff)) { $cutoff -= $statusMilliseconds }
    if ($cutoff - $NowMs -ge 1000L * $MinLifetimeSeconds - $statusMilliseconds) {
        [void]$UsedDeadlines.Add($cutoff)
        [pscustomobject]@{ DeadlineMs = $cutoff; Terminal = $terminal }
    }
}

function Assert-ProtectedPath {
    param([string] $Path, [switch] $SearchDirectory)
    $root = [IO.Path]::GetPathRoot($Path)
    if ($root -notmatch '^[a-zA-Z]:\\$' -or [IO.DriveInfo]::new($root).DriveType -ne 'Fixed' -or
        $Path.Substring($root.Length) -match '[:;"~]|(?:[ .]\\|[ .]$)') { throw "Noncanonical or nonlocal path: $Path" }
    $item = Get-Item -LiteralPath $Path -Force
    $sidType = [Security.Principal.SecurityIdentifier]
    $trusted = @($operatorSid, 'S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $restricted = [int][Security.AccessControl.FileSystemRights]'Delete, DeleteSubdirectoriesAndFiles, WriteAttributes, WriteExtendedAttributes, ChangePermissions, TakeOwnership'
    for ($entry = $item; $entry; $entry = $(if ($entry -is [IO.FileInfo]) { $entry.Directory } else { $entry.Parent })) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse path is not trusted: $($entry.FullName)" }
        $mask = $restricted
        if ($entry -is [IO.FileInfo] -or ($entry -eq $item -and $SearchDirectory)) {
            $mask = $mask -bor 6 -bor 0x50000000 # WriteData/AddFile, AppendData/AddSubdirectory, GENERIC_WRITE/ALL
        } else {
            $mask = $mask -bor 0x50000000
        }
        $aclSections = [Security.AccessControl.AccessControlSections]'Owner, Access'
        $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
        $acl = if ($aclExt) { $aclExt::GetAccessControl($entry, $aclSections) } else { $entry.GetAccessControl($aclSections) }
        if ($acl.GetOwner($sidType).Value -notin $trusted -or @($acl.GetAccessRules($true, $true, $sidType) |
            Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted -and
                -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ($_.FileSystemRights -band $mask) }).Count) {
            throw "Path not protected from untrusted modification: $($entry.FullName)"
        }
    }
}

function Assert-PinnedArtifacts {
    foreach ($artifact in $pinnedArtifacts) {
        Assert-ProtectedPath $artifact.Path
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $artifact.Path).Hash -ne $artifact.Hash) {
            throw "Artifact does not match the independently supplied SHA-256: $($artifact.Path)"
        }
    }
}

function Read-StressTail {
    param([string] $Path, $Tail, [Text.Encoding] $Encoding, [int] $Width)
    $Tail.AtEnd = $true
    if (-not [IO.File]::Exists($Path)) { return }
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
    try {
        $bytes = $null
        $totalRead = 0L
        while ($totalRead -lt 4194304L) {
            $remaining = $stream.Length - $Tail.Offset
            if ($remaining -lt 0) { throw "Evidence stream truncated: $Path" }
            $maxChunk = [Math]::Min($remaining, [Math]::Min(65536L, 4194304L - $totalRead))
            $length = [int]($maxChunk - ($maxChunk % $Width))
            if ($length -lt $Width) { break }
            if ($null -eq $bytes) { $bytes = [byte[]]::new(65536) }
            $stream.Position = $Tail.Offset
            $read = $stream.Read($bytes, 0, $length)
            $read -= $read % $Width
            if ($read -le 0) { break }
            $Tail.Offset += $read
            $totalRead += $read
            $lines = ($Tail.Fragment + $Encoding.GetString($bytes, 0, $read)).Split("`n")
            $Tail.Fragment = $lines[-1]
            if ($Tail.Fragment.Length -gt 8192) { throw "Evidence line exceeded the polling cap: $Path" }
            for ($i = 0; $i -lt $lines.Count - 1; $i++) { $lines[$i].Trim() }
        }
        $Tail.AtEnd = $stream.Length -eq $Tail.Offset
    }
    finally { $stream.Dispose() }
}

function ConvertTo-ElapsedMs {
    param([string] $Seconds)
    1000 * [double]::Parse($Seconds.Replace(',', '.'), [Globalization.CultureInfo]::InvariantCulture)
}

function Update-StressPeer {
    param($Peer, [Diagnostics.Stopwatch] $Clock, [string] $Exe, [switch] $Cleanup)
    $prefix = Join-Path $Peer.Directory $Peer.Role
    foreach ($line in (Read-StressTail "$prefix-stdout.log" $Peer.DebugTail ([Text.Encoding]::ASCII) 1)) {
        if ($Peer -is [Collections.IDictionary] -and $Peer.Contains('VmResumed')) {
            if ($line -match $resumeMarkerPattern) { $Peer.VmResumed = $true }
            if ($line -match '^\s*ModLoad:\s+.*[\\ ]verifier\.dll\s*$') { $Peer.VmVerifier = $true }
        }
        if ($line -match '^\(([a-f0-9]+)\.[a-f0-9]+\): Break instruction exception - code (?:0x)?80000003 \(first chance\)$' -and
            -not $Peer.InitialId) {
            $Peer.InitialId = [Convert]::ToUInt32($Matches[1], 16)
        } elseif ($line -match "^$dumpStart$|VERIFIER STOP|Assertion (?:failed|failure)|\(second chance\)|Break instruction exception|Breakpoint\s+\d+\s+hit|code\s+(?:0x)?(?:4000001f|c0000409|c0000420|c0000602)\b") {
            $Peer.LiveCrash = $true
        } elseif (-not $Cleanup -and $line -match '^(?:Syntax error|Unknown (?:event|exception)|Invalid (?:event|exception)|Could not open .*debugger\.txt)\b') {
            throw "Debugger filter or command-file setup failed: $prefix-stdout.log"
        }
    }
    if (-not $Cleanup) {
        foreach ($line in (Read-StressTail "$prefix-stderr.log" $Peer.ErrorTail ([Text.Encoding]::ASCII) 1)) {
            if ($line) { throw "Debugger stderr: $prefix-stderr.log" }
        }
    }
    if ($Peer.InitialId -and -not $Peer.Debuggee -and -not $Peer.Process.HasExited) {
        $child = $null
        try {
            $child = [Diagnostics.Process]::GetProcessById([int]$Peer.InitialId)
            [void]$child.Handle
            if (-not $child.HasExited -and $child.MainModule.FileName -eq $Exe -and $child.StartTime -ge $Peer.Process.StartTime) {
                $Peer.DebuggeeId = $child.Id
                $Peer.DebuggeeStart = $child.StartTime.ToUniversalTime().ToString('o')
                $Peer.Debuggee = $child
                $child = $null
            }
        }
        catch [ArgumentException] {}
        catch [InvalidOperationException] { if ($child -and -not $child.HasExited) { throw } }
        finally { if ($child) { $child.Dispose() } }
    }
    if ($Cleanup) { return }
    if ($Peer.LiveCrash -or [IO.File]::Exists((Join-Path $Peer.Directory 'crash.dmp'))) {
        $Peer.LiveCrash = $true
        throw "Unexpected debugger stop or dump: $($Peer.Directory)"
    }
    if ($Peer.LimitMs -and $null -eq $Peer.StartUpperMs -and [IO.File]::Exists("$prefix-status.csv")) {
        $status = [IO.File]::Open("$prefix-status.csv", 'Open', 'Read', 'ReadWrite')
        $reader = [IO.StreamReader]::new($status)
        try {
            for ($i = 0; $i -lt 32 -and $null -ne ($line = $reader.ReadLine()); $i++) {
                if ($line -match $tcpStatusRecord) {
                    # The time slice is product QPC elapsed, not launch elapsed (ctsConfig.cpp:4071-4072).
                    $Peer.StartUpperMs = $Clock.ElapsedMilliseconds - (ConvertTo-ElapsedMs $Matches.elapsed) + 2
                    break
                }
            }
        } finally { $reader.Dispose() }
    }
    if ($Peer.Role -eq 'client' -and $Peer.LimitMs -and $null -eq $Peer.CutoffUpperMs) {
        $observedAfter = $Clock.ElapsedMilliseconds
        foreach ($line in (Read-StressTail "$prefix-connections.log" $Peer.ProductTail ([Text.Encoding]::Unicode) 2)) {
            if ($line -match "^\*{4} Time-limit of $($Peer.LimitMs) reached \*{4}$") {
                $Peer.CutoffLowerMs = [Math]::Max($Peer.StartedAtMs + $Peer.LimitMs - 2, $Peer.LastNoCutoffMs)
                $Peer.CutoffUpperMs = $Clock.ElapsedMilliseconds
            }
        }
        if ($null -eq $Peer.CutoffUpperMs -and $Peer.ProductTail.AtEnd -and -not $Peer.ProductTail.Fragment) {
            $Peer.LastNoCutoffMs = $observedAfter
        }
    }
}

function Get-Transfer {
    param($Case, [string] $Role, [bool] $Baseline)
    if ($Baseline -or $Case.Fault -eq 'broker') { return "$fixedTransfer" }
    # ctsTraffic independently samples each connection. Non-overlapping ranges guarantee unequal budgets.
    if ($Role -eq 'server') { return '[56000000,64000000]' }
    return '[40000000,48000000]'
}

function Get-TrafficArguments {
    param($Case, [string] $Role, [int] $Port, [int] $Budget, [int] $LimitMs, [bool] $Baseline,
        [string] $ServerAddress = '127.0.0.1', [string] $ClientAddress = '')
    if ($Role -eq 'server') {
        "-Listen:$ServerAddress"
        if ($Baseline) { "-ServerExitLimit:$baselineCount" }
    } else {
        "-Target:$ServerAddress"
        if ($ClientAddress) { "-Bind:$ClientAddress" }
        '-Conn:ConnectEx'
        "-Connections:$Budget"
        "-Shutdown:$($Case.Shutdown)"
        if ($Baseline) { "-Iterations:$BaselineIterations" }
    }
    if ($LimitMs) { "-TimeLimit:$LimitMs" }
    "-Port:$Port"
    '-Protocol:TCP'
    '-Pattern:Duplex'
    '-PatternEngine:template'
    '-IO:rioiocp'
    '-Verify:data'
    '-PrePostSends:8'
    "-PrePostRecvs:$($Case.Depth)"
    "-Buffer:$bufferRange"
    "-Transfer:$(Get-Transfer $Case $Role $Baseline)"
    if ($Case.Pacing -eq 'ranged') {
        "-RateLimit:$rateRange"
        '-RateLimitPeriod:100'
    }
    '-ConsoleVerbosity:0'
    "-ErrorFilename:$Role-errors.log"
    "-ConnectionFilename:$Role-connections.log"
    "-StatusFilename:$Role-status.csv"
    "-StatusUpdate:$statusMilliseconds"
}

function Get-DebugCommands {
    # -c2 also needs explicit named filters: the wildcard only applies to unnamed exceptions.
    # Install at CDB's initial breakpoint (not -g); it is not itself a crash.
    $dump = ".echo $dumpStart; .lastevent; .dump /ma crash.dmp; .echo $dumpEnd; k; q"
    $commands = @('sxe -c ".lastevent; q" epr')
    foreach ($event in '*', 'av', 'ch', 'sov', 'dm', 'dz', '0xc000008e', 'eh', 'gp', 'ii', 'iov', 'ip',
            'isc', 'lsq', 'sbo', 'wkd', 'aph', '3c', 'dbce', 'vcpp', 'clr', 'clrn') {
        $commands += 'sxd -c2 "{0}" {1}' -f $dump, $event
    }
    foreach ($event in 'bpe', 'asrt', 'sse', '0x4000001f', '0xc0000409', '0xc0000602') {
        $commands += 'sxe -c "{0}" -c2 "{0}" {1}' -f $dump, $event
    }
    $commands += ".echo $resumeMarker"
    $commands += 'g'
    return $commands
}

function Get-ErrorKind {
    param([string] $Line, $Case, [bool] $Baseline)
    if ([string]::IsNullOrWhiteSpace($Line)) { return 'Empty' }
    if (-not $Baseline -and ($Line -match "^\[\d+[.,]\d{3}\]\s+Connection aborted due to the protocol error (?:$shortError|$boundaryError)\s*$" -or
        $Line -match "^\[\d+[.,]\d{3}\]\s+(?:RIO(?:Receive|Send)|AcceptEx|ConnectEx)\s+failed \($abortCode\)(?:\s|$)")) {
        return 'Anonymous'
    }
    return 'Unexpected'
}

function Test-FullDumpHeader {
    param([string] $Path)
    $reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead($Path))
    try {
        if ($reader.BaseStream.Length -lt 32 -or $reader.ReadUInt32() -ne 0x504d444d) { return $false }
        $reader.BaseStream.Position = 24
        return ($reader.ReadUInt64() -band 2) -eq 2  # MiniDumpWithFullMemory
    }
    finally { $reader.Dispose() }
}

function Read-DebuggerEvidence {
    param($Peer)
    $prefix = Join-Path $Peer.Directory $Peer.Role
    $events = @{ Initial = 0; Resume = 0; Exit = 0; Begins = 0; Ends = 0; Written = 0; Verifier = $false
        Crash = $false; ExitPid = [uint32]0; CrashPid = [uint32]0; InitialPid = [uint32]0; TargetExit = $null
        DumpPath = ''; DumpBytes = [long]0; Dump = 'Not requested'; Diagnostic = '' }
    foreach ($capture in 'stdout', 'stderr') {
        if (-not [System.IO.File]::Exists("$prefix-$capture.log")) { continue }
        foreach ($line in [System.IO.File]::ReadLines("$prefix-$capture.log")) {
            if ($capture -eq 'stdout' -and $line -match $resumeMarkerPattern) {
                if ($events.Initial -ne 1) { $events.Diagnostic = 'Resume did not follow one initial break' }
                $events.Resume++
            } elseif ($capture -eq 'stdout' -and $events.Initial -eq 0 -and $events.Resume -eq 0 -and
                $line -match '^\s*\(([0-9a-f]+)\.[0-9a-f]+\): Break instruction exception - code (?:0x)?80000003 \(first chance\)\s*$') {
                $events.Initial++
                $events.InitialPid = [Convert]::ToUInt32($Matches[1], 16)
            } elseif ($line -match "^\s*$dumpStart\s*$") {
                $events.Begins++
                $events.Crash = $true
            } elseif ($line -match "^\s*$dumpEnd\s*$") {
                if ($events.Begins -eq 1) { $events.Ends++ }
            } elseif ($line -match '^\s*Dump successfully written\s*$' -and $events.Begins -eq 1 -and $events.Ends -eq 0) {
                $events.Written++
            } elseif ($events.Begins -eq 1 -and $events.Ends -eq 0 -and
                $line -match '^\s*Last event:\s*([0-9a-f]+)\.[0-9a-f]+:') {
                $events.CrashPid = [Convert]::ToUInt32($Matches[1], 16)
            } elseif ($line -match 'VERIFIER STOP|Assertion (?:failed|failure)|code\s+(?:0x)?(?:80000003|4000001f|c0000409|c0000420|c0000602)\b|\(second chance\)|Break instruction exception|Breakpoint\s+\d+\s+hit') {
                $events.Crash = $true
            } elseif ($capture -eq 'stdout' -and $line -match '^\s*Last event:\s*([0-9a-f]+)\.[0-9a-f]+:\s*(?:Exit process|Process exited)\b.*?\bcode\s+(?:0x)?([0-9a-f]+)\b') {
                if ($events.Resume -ne 1) { $events.Diagnostic = 'Exit did not follow one resume' }
                $events.Exit++
                $events.ExitPid = [Convert]::ToUInt32($Matches[1], 16)
                $events.TargetExit = [Convert]::ToUInt32($Matches[2], 16)
                if ($events.TargetExit -ge 0xc0000000L -and $events.TargetExit -lt 0xd0000000L) { $events.Crash = $true }
            } elseif ($capture -eq 'stdout' -and $line -match '^\s*ModLoad:\s+.*[\\ ]verifier\.dll\s*$') {
                $events.Verifier = $true
            } elseif ($line -match '^\s*(?:Syntax error|Unknown (?:event|exception)|Invalid (?:event|exception)|Could not open .*debugger\.txt)\b') {
                $events.Diagnostic = 'Debugger filter or command-file setup failed'
            } elseif ($capture -eq 'stderr' -and -not [string]::IsNullOrWhiteSpace($line)) {
                $events.Diagnostic = 'Unexpected stderr (see peer capture)'
            }
        }
    }
    $path = Join-Path $Peer.Directory 'crash.dmp'
    if ([System.IO.File]::Exists($path)) {
        $events.DumpPath = $path
        $events.DumpBytes = [System.IO.FileInfo]::new($path).Length
        $events.Crash = $true
    }
    if ($events.Crash) {
        $events.Dump = 'Collection failed'
        if ($events.Begins -eq 1 -and $events.Written -eq 1 -and $events.Ends -eq 1 -and
            $events.CrashPid -ne 0 -and $events.CrashPid -eq $events.InitialPid -and
            (-not $Peer.DebuggeeId -or $events.CrashPid -eq $Peer.DebuggeeId) -and $events.DumpBytes -gt 0) {
            try {
                if (Test-FullDumpHeader $path) { $events.Dump = 'Collected' }
            }
            catch { $events.Diagnostic = "Could not read dump header: $($_.Exception.Message)" }
        }
    } elseif ($Peer.Forced) {
        $events.Dump = 'Not available for watchdog termination'
    }
    return $events
}

function Get-PeerEvidence {
    param($Peer, $Case, [bool] $Baseline, [switch] $DebuggerOnly)
    $debug = Read-DebuggerEvidence $Peer
    $result = [ordered]@{
        Peer = Split-Path -Leaf $Peer.Directory; Role = $Peer.Role; Directory = $Peer.Directory; DebuggeePid = $debug.InitialPid
        CdbPid = $Peer.CdbId; OwnedDebuggeePid = $Peer.DebuggeeId; DebuggeeCreationUtc = $Peer.DebuggeeStart
        CdbExit = $Peer.ExitCode; TargetExit = $debug.TargetExit; Verifier = $debug.Verifier
        Forced = $Peer.Forced; Terminal = $Peer.Terminal; TimeLimitMs = $Peer.LimitMs; Cutoff = $false
        PlannedCutoffMs = $Peer.PlannedCutoffMs; ObservedCutoffLowerMs = $Peer.CutoffLowerMs; ObservedCutoffUpperMs = $Peer.CutoffUpperMs
        Successes = 0; NetworkErrors = 0; ProtocolErrors = 0
        BoundaryBeforeCutoff = 0; MatchedCutoffEpochs = 0; MatchedCombinedEpochs = 0; Crash = $debug.Crash; Dump = $debug.Dump
        DumpPath = $debug.DumpPath; DumpBytes = $debug.DumpBytes; Result = 'FAIL'; Reason = ''; Fatal = $true
    }
    if ($debug.Crash) { $result.Reason = "Crash or unexpected debugger stop; dump: $($debug.Dump)" }
    elseif ($Peer.Forced) { $result.Reason = 'Watchdog: scoped debugger termination' }
    elseif ($Peer.CleanupError) { $result.Reason = "Capture: $($Peer.CleanupError)" }
    elseif ($debug.Diagnostic) { $result.Reason = $debug.Diagnostic }
    elseif (-not $debug.Verifier) { $result.Reason = 'Setup: verifier.dll load not confirmed' }
    elseif ($debug.Initial -ne 1 -or $debug.Resume -ne 1 -or $debug.Exit -ne 1 -or
        $debug.ExitPid -ne $debug.InitialPid -or ($Peer.DebuggeeId -and $Peer.DebuggeeId -ne $debug.ExitPid) -or
        ($Peer.ExitCode -ne 0 -and $Peer.ExitCode -ne $debug.TargetExit)) {
        $result.Reason = 'Debugger: unconfirmed debugger/target exit identity or code'
    }
    if ($result.Reason -or $DebuggerOnly) { return [pscustomobject]$result }

    $prefix = Join-Path $Peer.Directory $Peer.Role
    foreach ($file in "$prefix-connections.log", "$prefix-errors.log", "$prefix-status.csv") {
        if (-not [System.IO.File]::Exists($file)) {
            $result.Reason = "Setup: missing $file"
            return [pscustomobject]$result
        }
    }
    Read-ProductEvidence $Peer $Case $Baseline $prefix $result $debug.TargetExit
}

function Invoke-Stress {
    $modulePath = $env:PSModulePath
    try {
        # Windows PowerShell may add a Program Files module directory during startup.
        $env:PSModulePath = [System.IO.Path]::Combine([Environment]::GetFolderPath('System'), 'WindowsPowerShell\v1.0\Modules')
        function Start-RowPeer {
            param($Case, [string] $Role, [string] $Directory, [int] $Port, [int] $Budget,
                [int] $LimitMs, [bool] $Baseline, [bool] $Terminal, [Diagnostics.Stopwatch] $Clock, [long] $PlannedCutoffMs)
            if (-not $preflightPassed -or (-not $Baseline -and ($Mode -ne 'All' -or $passedControls -ne 6))) {
                throw 'Launch blocked: same-process preflight and (for faults) six passing controls required'
            }
            Assert-PinnedArtifacts
            if ($drive.AvailableFreeSpace -lt $MinFreeGiB * 1GB) { throw "Disk reserve below $MinFreeGiB GiB; not launching" }
            $startedAtMs = $Clock.ElapsedMilliseconds
            $launchByMs = if ($Role -eq 'server') { $readyMs - 1000 } else { $deadlineMs }
            if ($startedAtMs -ge $launchByMs) {
                if ($PlannedCutoffMs) { return }
                throw "No time left to start $Role for $Directory"
            }
            if ($PlannedCutoffMs) {
                $LimitMs = [int]($PlannedCutoffMs - $startedAtMs)
                if ($LimitMs -lt 1000L * $MinLifetimeSeconds - 250) { return }
            }
            [void][IO.Directory]::CreateDirectory($Directory)
            $argsForPeer = @(Get-TrafficArguments $Case $Role $Port $Budget $LimitMs $Baseline)
            $peer = @{
                Role = $Role; Directory = $Directory; Process = $null; CdbId = 0; Streams = @(); Pumps = @()
                Debuggee = $null; DebuggeeId = 0; InitialId = 0; DebuggeeStart = ''; LiveCrash = $false; CleanupMonitorFailed = $false
                LimitMs = $LimitMs; PlannedCutoffMs = $PlannedCutoffMs; Terminal = $Terminal; StartedAtMs = $startedAtMs
                LaunchByMs = $launchByMs
                StartUpperMs = $null; CutoffLowerMs = $null; CutoffUpperMs = $null; LastNoCutoffMs = $startedAtMs
                Forced = $false; CleanupError = ''; ExitCode = $null; Observation = $null; ListenerHelper = $null
                DebugTail = @{ Offset = 0L; Fragment = '' }; ErrorTail = @{ Offset = 0L; Fragment = '' }
                ProductTail = @{ Offset = 0L; Fragment = '' }
            }
            [pscustomobject]@{
                Role = $Role; PreparationUtc = [DateTime]::UtcNow.ToString('o'); LaunchReservationMs = $startedAtMs
                PlannedCutoffMs = $PlannedCutoffMs; RowLaunchDeadlineMs = $deadlineMs
                LimitMs = $LimitMs; Terminal = $Terminal; Connections = $Budget
            } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Directory 'launch.json')
            $peers.Add($peer)
            $launch = Start-Peer $Role $Directory $exe $argsForPeer $peer {
                $pendingExit = $false
                foreach ($active in $peers) {
                    if (Sync-RowPeer $active) { $pendingExit = $true }
                }
                if ($Role -eq 'client' -and $null -eq $server.Process) {
                    throw 'Launch blocked: owned server exited before client startup'
                }
                # An event immediately after the last observation can still race Process.Start.
                return -not $pendingExit
            }
            if (-not $launch) { [void]$peers.Remove($peer) }
            return $launch
        }

        function Complete-RowPeer {
            param($Peer, [long] $CleanupDeadlineMs, [switch] $Force)
            if ($null -eq $Peer.Process) { return }
            try {
                if (-not $Peer.Process.HasExited) {
                    if (-not $Force) { return }
                    $Peer.Forced = $true
                    try { $Peer.Process.Kill() } catch [InvalidOperationException] { if (-not $Peer.Process.HasExited) { throw } }
                    if (-not $Peer.Process.WaitForExit([int][Math]::Max(0, $CleanupDeadlineMs - $clock.ElapsedMilliseconds))) {
                        throw 'Debugger exit not confirmed; live process handle retained'
                    }
                }
                $Peer.ExitCode = $Peer.Process.ExitCode
                if ($Peer.Debuggee) {
                    if (-not $Peer.Debuggee.WaitForExit([int][Math]::Max(0, $CleanupDeadlineMs - $clock.ElapsedMilliseconds))) {
                        throw 'Owned debuggee exit not confirmed; process handles retained'
                    }
                } elseif ($Peer.Forced) {
                    throw 'Forced cleanup without a creation-identified debuggee; debuggee death unconfirmed'
                }
                if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$Peer.Pumps,
                    [int][Math]::Max(0, $CleanupDeadlineMs - $clock.ElapsedMilliseconds))) {
                    throw 'Debugger output did not drain before deadline'
                }
                foreach ($stream in $Peer.Streams) { $stream.Dispose() }
                if ($Peer.Debuggee) { $Peer.Debuggee.Dispose(); $Peer.Debuggee = $null }
                $Peer.Process.Dispose()
                $Peer.Process = $null
                $Peer.Streams = @()
                $Peer.Pumps = @()
            }
            catch {
                $Peer.CleanupError = "CDB PID $($Peer.CdbId), debuggee PID $($Peer.DebuggeeId) (loader PID $($Peer.InitialId)), " +
                    "creation $($Peer.DebuggeeStart), $($Peer.Directory): $($_.Exception.Message)"
            }
        }

        function Sync-RowPeer {
            param($Peer)
            if ($null -eq $Peer -or $null -eq $Peer.Process) { return $false }
            Update-StressPeer $Peer $clock $exe
            if ($Peer.Process.HasExited) {
                Complete-RowPeer $Peer ($clock.ElapsedMilliseconds + 1000)
                # Validate the server exit without reading its product records before the clients.
                $observation = Get-PeerEvidence $Peer $Case $Baseline -DebuggerOnly:($Peer.Role -eq 'server')
                if ($Peer.Role -eq 'client') { $Peer.Observation = $observation }
                if ($Peer.CleanupError -or $observation.Reason -and ($Peer.Role -eq 'server' -or $observation.Fatal)) {
                    throw "Early stop: $($Peer.Directory): $($observation.Reason) $($Peer.CleanupError)"
                }
                if (-not $Baseline -and ($Peer.Role -eq 'client' -and $observation.Result -eq 'FAIL' -or
                    $clock.ElapsedMilliseconds -lt $Peer.StartedAtMs + $Peer.LimitMs - 100)) {
                    throw "Early stop: peer did not complete its scheduled TimeLimit ($($Peer.Directory)): $($observation.Reason)"
                }
                if ($Peer.Role -eq 'server' -and -not $Baseline -and $clock.ElapsedMilliseconds -lt $deadlineMs) {
                    throw 'Product: server exited before the stress deadline'
                }
            } elseif (-not $Baseline -and $Peer.Role -eq 'client' -and
                (($null -eq $Peer.StartUpperMs -and $clock.ElapsedMilliseconds -ge $Peer.StartedAtMs + $startupAllowanceMs) -or
                $clock.ElapsedMilliseconds -ge $Peer.PlannedCutoffMs + 1000 * $WatchdogSeconds)) {
                throw "Watchdog: client exceeded its lifetime plus startup/exit allowance ($($Peer.Directory))"
            } elseif ($Peer.Debuggee -and $Peer.Debuggee.HasExited) {
                $exitCode = $Peer.Debuggee.ExitCode -band 0xffffffffL
                if ($exitCode -ge 0xc0000000L -and $exitCode -lt 0xd0000000L) {
                    throw "Unexpected owned debuggee exit (code 0x$('{0:x8}' -f $exitCode)): $($Peer.Directory)"
                }
                if (-not $Baseline -and $clock.ElapsedMilliseconds -lt $Peer.StartedAtMs + $Peer.LimitMs - 100) {
                    throw "Early stop: owned debuggee exited before its configured TimeLimit ($($Peer.Directory))"
                }
                # Do not launch while waiting for the debugger's exit evidence.
                return $true
            }
            return $false
        }

        function Invoke-Row {
            param($Case, [bool] $Baseline, [string] $Directory)
            $phase = if ($Baseline) { 'Baseline' } else { 'Failure' }
            $broker = -not $Baseline -and $Case.Fault -ne 'mismatch'
            $budget = if ($Baseline) { $BaselineConnections } else { $Connections }
            $budgetBySlot = @(Get-ConnectionBudget $budget $(if ($broker) { $ClientInstances } else { 1 }))
            $random = [Random]::new($Seed -bxor $Case.Row)
            $slots = @($null) * $budgetBySlot.Count
            $epochs = [int[]]::new($slots.Count)
            $peers = [System.Collections.Generic.List[hashtable]]::new()
            $usedDeadlines = [Collections.Generic.HashSet[long]]::new()
            $ownedRecords = @{}
            $ownedEstablished = @{}
            $serverIds = [Collections.Generic.HashSet[string]]::new()
            $matchedIds = [Collections.Generic.HashSet[string]]::new()
            $activeTimeoutEpochs = [Collections.Generic.HashSet[string]]::new()
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $rowUtc = [DateTime]::UtcNow
            $serverLimitMs = if ($Baseline) { 0 } else { 1000 * ($StartupSeconds + $DurationSeconds + $DrainSeconds) }
            $hardMs = if ($Baseline) { 1000 * $BaselineTimeoutSeconds } else { $serverLimitMs + 1000 * ($StartupSeconds + $WatchdogSeconds) }
            $readyMs = [Math]::Min($hardMs, 1000 * $StartupSeconds)
            $deadlineMs = 0L
            $failure = ''
            $fatal = $false
            $enteredStress = $false
            $port = 0
            $checkedDiskAt = 0L
            try {
                $port = Get-FreePort
                $server = Start-RowPeer $Case server (Join-Path $Directory 'server') $port 0 $serverLimitMs $Baseline $true $clock 0
                $listenerId = Get-BoundedStressListener $server $port $exe $clock $readyMs
                Update-StressPeer $server $clock $exe
                if ($listenerId -ne $server.DebuggeeId -or -not $server.Debuggee -or
                    $server.Debuggee.HasExited -or $server.Process.HasExited -or $clock.ElapsedMilliseconds -ge $readyMs) {
                    throw 'Startup: did not confirm an owned loopback listener before deadline'
                }
                $deadlineMs = if ($Baseline) { $hardMs } else { $clock.ElapsedMilliseconds + 1000 * $DurationSeconds }
                [pscustomobject]@{
                    Mode = $phase; Row = $Case.Row; Port = $port; Seed = $Seed; RowSeed = $Seed -bxor $Case.Row
                    ServerDebuggeeId = $server.DebuggeeId; LaunchBudget = $budgetBySlot
                    RowStartUtc = $rowUtc.ToString('o'); StopLaunchingUtc = $rowUtc.AddMilliseconds($deadlineMs).ToString('o')
                    WatchdogUtc = $rowUtc.AddMilliseconds($hardMs).ToString('o'); ServerTimeLimitMs = $serverLimitMs
                } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Directory 'schedule.json')
                while ($clock.ElapsedMilliseconds -lt $hardMs) {
                    if ($clock.ElapsedMilliseconds - $checkedDiskAt -ge 1000) {
                        if ($drive.AvailableFreeSpace -lt $MinFreeGiB * 1GB) { throw "Disk reserve below $MinFreeGiB GiB" }
                        $checkedDiskAt = $clock.ElapsedMilliseconds
                    }
                    $pendingExit = $false
                    foreach ($peer in (@($server) + $slots)) {
                        if (Sync-RowPeer $peer) { $pendingExit = $true }
                    }
                    for ($slot = 0; -not $pendingExit -and $slot -lt $slots.Count; $slot++) {
                        if ($null -eq $server.Process -or $clock.ElapsedMilliseconds -ge $deadlineMs) { break }
                        if ($null -ne $slots[$slot] -and $null -ne $slots[$slot].Process) { continue }
                        if (-not $broker -and $epochs[$slot] -gt 0) { continue }
                        $epoch = if ($Baseline) { [pscustomobject]@{ DeadlineMs = 0; Terminal = $true } } else {
                            Get-EpochLimit $clock.ElapsedMilliseconds $deadlineMs $random $usedDeadlines -TerminalOnly:(-not $broker)
                        }
                        if (!$epoch) { continue }
                        $peerDir = Join-Path $Directory ('client-{0:D2}-{1:D5}' -f ($slot + 1), ($epochs[$slot] + 1))
                        $client = Start-RowPeer $Case client $peerDir $port $budgetBySlot[$slot] 0 $Baseline $epoch.Terminal $clock $epoch.DeadlineMs
                        if (!$client) { continue }
                        $epochs[$slot]++
                        $slots[$slot] = $client
                        $enteredStress = $true
                    }
                    if ($null -eq $server.Process -and -not @($slots | Where-Object { $null -ne $_ -and $null -ne $_.Process }).Count) { break }
                    Start-Sleep -Milliseconds 100
                }
                if (-not $enteredStress) { throw 'Startup: no client launched' }
                if (@($peers | Where-Object { $null -ne $_.Process -and -not $_.Process.HasExited }).Count) {
                    throw 'Watchdog: row exceeded its bounded exit window'
                }
            }
            catch { $failure = $_.Exception.Message; $fatal = $true }
            finally {
                $cleanupDeadline = $clock.ElapsedMilliseconds + 1000 * $DrainSeconds
                $dumpDeadline = $clock.ElapsedMilliseconds + 1000 * $DumpGraceSeconds
                do {
                    $pending = $false
                    foreach ($peer in $peers) {
                        if ($null -eq $peer.Process) { continue }
                        if (-not $peer.CleanupMonitorFailed) {
                            try { Update-StressPeer $peer $clock $exe -Cleanup }
                            catch {
                                $peer.CleanupMonitorFailed = $true
                                $fatal = $true
                                $failure += " Cleanup observation failed for CDB PID $($peer.CdbId), $($peer.Directory): $($_.Exception.Message)"
                            }
                        }
                        if ($peer.LiveCrash -or [IO.File]::Exists((Join-Path $peer.Directory 'crash.dmp'))) {
                            $cleanupDeadline = [Math]::Max($cleanupDeadline, $dumpDeadline)
                        }
                        if ($peer.Process.HasExited) { Complete-RowPeer $peer $cleanupDeadline } else { $pending = $true }
                    }
                    if ($pending) { Start-Sleep -Milliseconds 100 }
                } while ($pending -and $clock.ElapsedMilliseconds -lt $cleanupDeadline)
                # Signal all live debuggers first; no individual wait consumes another peer's grace.
                foreach ($peer in $peers) {
                    if ($peer.Process -and -not $peer.Process.HasExited) {
                        $peer.Forced = $true
                        try { $peer.Process.Kill() } catch { $peer.CleanupError = $_.Exception.Message }
                    }
                }
                $forceDeadline = $clock.ElapsedMilliseconds + 5000
                foreach ($peer in $peers) { Complete-RowPeer $peer $forceDeadline -Force }
            }

            $peerSummary = Join-Path $Directory 'peers.csv'
            $badPeers = $unverifiedPeers = $serverSuccess = $protocol = $boundary = $network = $correlated = $combined = $dumps = $dumpFailures = $forced = 0
            # Keep live handles reachable until process exit, or until this non-launching coordinator exits.
            foreach ($peer in $peers) { if ($peer.Process -or $peer.ListenerHelper) { $unconfirmed.Add($peer) } }
            foreach ($peer in @($peers | Sort-Object { $_.Role -eq 'server' })) {
                try {
                    $observation = if ($peer.Observation) { $peer.Observation } else { Get-PeerEvidence $peer $Case $Baseline }
                    $observation | Export-Csv -NoTypeInformation -Append -LiteralPath $peerSummary
                    if ($observation.Fatal -or $observation.Crash -or $observation.Forced -or $peer.CleanupError) {
                        $fatal = $true
                        $failure += " $($peer.Role) CDB PID $($peer.CdbId), debuggee PID $($peer.DebuggeeId) ($($peer.Directory)): $($observation.Reason)"
                    }
                    if ($observation.Role -eq 'server' -and $observation.Result -eq 'OK') { $serverSuccess = $observation.Successes }
                    $protocol += $observation.ProtocolErrors
                    $network += $observation.NetworkErrors
                    if ($observation.Dump -eq 'Collected') { $dumps++ }
                    if ($observation.Dump -eq 'Collection failed') { $dumpFailures++ }
                    if ($observation.Forced) { $forced++ }
                    if ($observation.Result -eq 'UNVERIFIED') { $unverifiedPeers++ }
                    if ($observation.Result -ne 'OK') { $badPeers++ }
                    if ($observation.Result -in 'OK', 'UNVERIFIED') {
                        $boundary += $observation.BoundaryBeforeCutoff
                        $correlated += $observation.MatchedCutoffEpochs
                        $combined += $observation.MatchedCombinedEpochs
                    }
                }
                catch {
                    $badPeers++
                    $fatal = $true
                    Write-Warning "Evidence could not be collected for $($peer.Directory): $($_.Exception.Message)"
                }
            }
            if (-not $Baseline -and $ownedRecords.Count -ne $matchedIds.Count) {
                $badPeers++
                $unverifiedPeers++
                $failure += " Unverified ownership: $($ownedRecords.Count - $matchedIds.Count) client completion(s) lacked a paired server record."
            }
            $mismatchCoverage = 'N/A'
            $brokerCoverage = 'N/A'
            $combinedCoverage = 'N/A'
            if (-not $Baseline -and $Case.Fault -ne 'broker') {
                $mismatchCoverage = if ($boundary -gt 0) { 'Owned matched transfer-boundary protocol errors before cutoff' } else { 'Not verified' }
            }
            if ($broker) {
                $brokerCoverage = "Not verified: $($activeTimeoutEpochs.Count) client timeout epoch(s) with a nearby pre-timeout active sample; " +
                    "$($matchedIds.Count) GUID/endpoint-paired completion(s) in the row; $correlated epoch(s) with owned short/reset time-correlated with cutoff. " +
                    'Per-socket broker causation and FIN vs RST are not observable in these logs.'
            }
            if (-not $Baseline -and $Case.Fault -eq 'both') {
                $combinedCoverage = "Not verified: $combined epoch(s) with matched mismatch and time-correlated teardown; broker attribution unverified"
            }
            if ($forced -or $badPeers) { $failure = "$failure Peer failures: $badPeers; watchdog terminations: $forced; see peers.csv." }
            if (-not $failure -and -not $Baseline -and $Case.Fault -eq 'broker' -and $serverSuccess -eq 0) {
                $failure = 'Product: broker-only row did not complete any Data-verified connections'
            }
            $coverageMissing = $broker -or $mismatchCoverage -eq 'Not verified'
            if (-not $failure -and $coverageMissing) {
                $failure = 'Required fault evidence was not verified'
            }
            $rowResult = if ($fatal -or $Baseline -and $failure -or $badPeers -gt $unverifiedPeers) { 'FAIL' }
                elseif ($unverifiedPeers -or $coverageMissing) { 'UNVERIFIED' }
                elseif ($failure) { 'FAIL' }
                elseif ($Case.Pacing -eq 'ranged') { 'OK_WORKLOAD_ONLY' } else { 'OK' }
            [pscustomobject]@{
                Row = $Case.Row; Mode = $phase; Fault = $Case.Fault
                Workload = if ($rowResult -eq 'UNVERIFIED') { 'UNVERIFIED' } elseif ($failure) { 'FAIL' } else { 'OK' }
                Result = $rowResult
                MismatchEvidence = $mismatchCoverage; BrokerEvidence = $brokerCoverage; CombinedEvidence = $combinedCoverage; Fatal = $fatal
                PacingTiming = if ($Case.Pacing -eq 'ranged') { 'Not verified (timer pending state/overlap not observable)' } else { 'N/A' }
                ProtocolErrors = $protocol; NetworkErrors = $network; ObservedInjectionEpochs = 0; WatchdogKills = $forced
                Dumps = $dumps; DumpCollectionFailures = $dumpFailures; PeerSummary = $peerSummary; Reason = $failure
            }
        }

            $selectedRows = $Row.Split(',')
            $selected = @($matrix | Where-Object { [string]$_.Row -in $selectedRows })
            if ($List -and $Preflight) { throw 'Choose either List or Preflight.' }
            if (-not $List -and ($Mode -eq 'Failure' -or ($Mode -eq 'All' -and
                ($selected.Count -ne 6 -or $selectedRows.Count -ne 6)))) {
                throw 'Live faults require -Mode All with each of rows 1-6 exactly once. Use -List for fault subsets or -Mode Baseline for a control pilot.'
            }
            $hasBroker = $Mode -ne 'Baseline' -and @($selected | Where-Object { $_.Fault -ne 'mismatch' }).Count
            if ($hasBroker -and ($Connections -lt $ClientInstances -or $MaxLifetimeSeconds -le $MinLifetimeSeconds -or
                $DurationSeconds -lt $MaxLifetimeSeconds + 4)) {
                throw 'Broker rows need at least one connection per client and DurationSeconds >= MaxLifetimeSeconds + 4, with MaxLifetimeSeconds > MinLifetimeSeconds.'
            }
            $configuration = [pscustomobject]@{
                Mode = $Mode; Rows = @($selected | ForEach-Object { $_.Row }); Seed = $Seed; Connections = $Connections
                BaselineConnections = $BaselineConnections; BaselineIterations = $BaselineIterations; BaselineCount = $baselineCount
                ClientInstances = $ClientInstances; DurationSeconds = $DurationSeconds
                MinLifetimeSeconds = $MinLifetimeSeconds; MaxLifetimeSeconds = $MaxLifetimeSeconds
                StartupSeconds = $StartupSeconds; DrainSeconds = $DrainSeconds; WatchdogSeconds = $WatchdogSeconds
                BaselineTimeoutSeconds = $BaselineTimeoutSeconds; DumpGraceSeconds = $DumpGraceSeconds; MinFreeGiB = $MinFreeGiB
                Debugger = $Debugger; Engine = 'template'; Configuration = 'x64 Release + existing AppVerifier'
                Transport = 'TCP loopback (dedicated, isolated test host required; not shared-host assurance)'
            }
            if ($List) {
                $configuration | ConvertTo-Json -Compress
                foreach ($phase in 'Baseline', 'Failure') {
                    if ($Mode -ne 'All' -and $Mode -ne $phase) { continue }
                    $baseline = $phase -eq 'Baseline'
                    foreach ($case in $selected) {
                        Write-Output "Row $($case.Row) $phase $($case.Fault) recvs=$($case.Depth) shutdown=$($case.Shutdown) pacing=$($case.Pacing)"
                        $serverMs = if ($baseline) { 0 } else { 1000 * ($StartupSeconds + $DurationSeconds + $DrainSeconds) }
                        Write-Output ('  server  ' + (((Get-TrafficArguments $case server 0 0 $serverMs $baseline) -replace '^-Port:0$', '-Port:<owned-port>') -join ' '))
                        $random = [Random]::new($Seed -bxor $case.Row)
                        $used = [Collections.Generic.HashSet[long]]::new()
                        $multi = -not $baseline -and $case.Fault -ne 'mismatch'
                        $budget = if ($baseline) { $BaselineConnections } else { $Connections }
                        foreach ($share in (Get-ConnectionBudget $budget $(if ($multi) { $ClientInstances } else { 1 }))) {
                            $epochMs = 0
                            if (-not $baseline) {
                                $epoch = Get-EpochLimit 0 (1000 * $DurationSeconds) $random $used -TerminalOnly:(-not $multi)
                                if (-not $epoch) { continue }
                                $epochMs = $epoch.DeadlineMs
                            }
                            Write-Output ('  client  ' + (((Get-TrafficArguments $case client 0 $share $epochMs $baseline) -replace '^-Port:0$', '-Port:<owned-port>') -join ' '))
                        }
                    }
                }
                Write-Output 'Dry plan: initial client cohort only; live lifetimes are clipped to remaining budget. No binaries started.'
                exit 0
            }

            $helperPath = Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'
            $source = Join-Path (Split-Path -Parent $PSScriptRoot) 'x64\Release\ctsTraffic.exe'
            $pdb = [System.IO.Path]::ChangeExtension($source, '.pdb')
            $run = $null
            $summary = $null
            $fatalReason = ''
            $preflightPassed = $false
            try {
                if ($PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
                    throw 'Use the CMD launcher under native 64-bit Windows PowerShell.'
                }
                if (-not ($ExpectedDebuggerSha256 -and $ExpectedExeSha256 -and $ExpectedPdbSha256)) {
                    throw 'Missing independently trusted pins: -ExpectedDebuggerSha256, -ExpectedExeSha256 and -ExpectedPdbSha256.'
                }
                if ($Debugger -notmatch '^[a-zA-Z]:\\') { throw 'Supply an absolute local CDB path.' }
                $Debugger = [IO.Path]::GetFullPath($Debugger)
                $debuggerBin = Split-Path -Parent $Debugger
                $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                try { $operatorSid = $identity.User.Value } finally { $identity.Dispose() }
                $pinnedArtifacts = @(
                    @{ Path = $Debugger; Hash = $ExpectedDebuggerSha256 },
                    @{ Path = $source; Hash = $ExpectedExeSha256 },
                    @{ Path = $pdb; Hash = $ExpectedPdbSha256 }
                )
                Assert-ProtectedPath $PSCommandPath
                Assert-ProtectedPath $helperPath
                . $helperPath
                $run = New-PrivateRunDirectory
                $summary = Join-Path $run 'summary.csv'
                $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($run))
                if ($drive.AvailableFreeSpace -lt $MinFreeGiB * 1GB) { throw "Disk reserve below $MinFreeGiB GiB" }
                Assert-PinnedArtifacts
                $debuggerDirs = [Collections.Generic.Queue[string]]::new()
                $debuggerDirs.Enqueue($debuggerBin)
                $debugFiles = 0
                while ($debuggerDirs.Count) {
                    $dir = $debuggerDirs.Dequeue()
                    Assert-ProtectedPath $dir -SearchDirectory
                    foreach ($entry in (Get-ChildItem -LiteralPath $dir -Force)) {
                        if (++$debugFiles -gt 4096) { throw 'Use a dedicated protected Debugging Tools directory.' }
                        if ($entry.PSIsContainer) { $debuggerDirs.Enqueue($entry.FullName) }
                        else { Assert-ProtectedPath $entry.FullName }
                    }
                }
                $signature = Get-AuthenticodeSignature -LiteralPath $Debugger
                if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
                    throw "Expected a valid Microsoft Authenticode signature on $Debugger"
                }
                Assert-PeMachine $Debugger 0x8664
                Assert-PeMachine $source 0x8664
                $stage = Join-Path $run 'x64-verifier'
                [void][IO.Directory]::CreateDirectory($stage)
                $exe = Join-Path $stage 'ctstraffic_verifier.exe'
                $stagedPdb = [IO.Path]::ChangeExtension($exe, '.pdb')
                Copy-Item -LiteralPath $source -Destination $exe
                Copy-Item -LiteralPath $pdb -Destination $stagedPdb
                $pinnedArtifacts += @{ Path = $exe; Hash = $ExpectedExeSha256 }, @{ Path = $stagedPdb; Hash = $ExpectedPdbSha256 }
                Assert-PinnedArtifacts
                Assert-PeMachine $exe 0x8664
                $configuration.Debugger = $Debugger
                $configuration | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $run 'configuration.json')
                $debugCommands = Join-Path $run 'debugger.txt'
                Set-Content -Encoding Ascii -LiteralPath $debugCommands -Value (Get-DebugCommands)
                Get-FileHash -LiteralPath ($pinnedArtifacts.Path + @($PSCommandPath, $helperPath, $debugCommands,
                    (Join-Path $run 'configuration.json'))) | Export-Csv -NoTypeInformation -LiteralPath (Join-Path $run 'artifacts.csv')
                $configurationPath = Join-Path $run 'configuration.json'
                $pinnedArtifacts += @{ Path = $configurationPath; Hash = (Get-FileHash -LiteralPath $configurationPath).Hash },
                    @{ Path = $debugCommands; Hash = (Get-FileHash -LiteralPath $debugCommands).Hash }
                $preflightPassed = $true
                Write-Host 'Preflight passed for this invocation: pinned AMD64 artifacts, private staging and protected search paths.'
                if ($Preflight) { Write-Host 'No binaries started. Verifier load, symbol compatibility and crash collection remain unverified.' }
            }
            catch { $fatalReason = "Preflight blocked: $($_.Exception.Message)" }
            if ($Preflight) {
                if ($run) { [IO.Directory]::Delete($run, $true) }
                if ($fatalReason) { throw $fatalReason }
                exit 0
            }
            if ($run) { Write-Host "Private Duplex stress logs: $run" }
            if (-not $fatalReason) { Write-Warning 'Full-memory dumps are sensitive; keep them private and local.' }
            $unconfirmed = [Collections.Generic.List[hashtable]]::new()
            $passedControls = 0
            $failed = 0
            foreach ($phase in 'Baseline', 'Failure') {
                if ($Mode -ne 'All' -and $Mode -ne $phase) { continue }
                foreach ($case in $selected) {
                    $block = $fatalReason
                    if (-not $block -and $phase -eq 'Failure' -and $passedControls -ne 6) {
                        $block = 'Not all six controls passed; all fault rows blocked'
                    }
                    if ($block) {
                        $outcome = [pscustomobject][ordered]@{
                            Row = $case.Row; Mode = $phase; Fault = $case.Fault; Workload = 'Not run'; Result = 'BLOCKED'
                            MismatchEvidence = 'Not run'; BrokerEvidence = 'Not run'; CombinedEvidence = 'Not run'; Fatal = $true; PacingTiming = 'Not run'
                            ProtocolErrors = 0; NetworkErrors = 0; ObservedInjectionEpochs = 0; WatchdogKills = 0
                            Dumps = 0; DumpCollectionFailures = 0; PeerSummary = ''; Reason = $block
                        }
                    } else {
                        try {
                            $directory = Join-Path $run ('row-{0:D2}-{1}' -f $case.Row, $phase.ToLowerInvariant())
                            [void][IO.Directory]::CreateDirectory($directory)
                            $outcome = Invoke-Row $case ($phase -eq 'Baseline') $directory
                        } catch {
                            $fatalReason = "Setup/evidence blocker in row $($case.Row) ${phase}: $($_.Exception.Message)"
                            $outcome = [pscustomobject][ordered]@{
                                Row = $case.Row; Mode = $phase; Fault = $case.Fault; Workload = 'FAIL'; Result = 'FAIL'
                                MismatchEvidence = 'Not run'; BrokerEvidence = 'Not run'; CombinedEvidence = 'Not run'; Fatal = $true; PacingTiming = 'Not run'
                                ProtocolErrors = 0; NetworkErrors = 0; ObservedInjectionEpochs = 0; WatchdogKills = 0
                                Dumps = 0; DumpCollectionFailures = 0; PeerSummary = ''; Reason = $fatalReason
                            }
                        }
                        if ($outcome.Fatal) { $fatalReason = "Global stop after row $($case.Row) ${phase}: $($outcome.Reason)" }
                    }
                    $ok = $outcome.Result -in 'OK', 'OK_WORKLOAD_ONLY'
                    if ($phase -eq 'Baseline' -and $ok) { $passedControls++ }
                    if (-not $ok) { $failed++ }
                    if ($summary) {
                        try { $outcome | Export-Csv -NoTypeInformation -Append -LiteralPath $summary }
                        catch { $fatalReason = "Cannot record summary at ${summary}: $($_.Exception.Message)"; $summary = $null; $failed++ }
                    }
                    Write-Host "$($outcome.Result) row $($case.Row) $phase $($outcome.Reason) Pacing timing: $($outcome.PacingTiming)"
                }
            }
            Write-Host "Summary: $summary"
            if ($failed) { exit 1 }
            exit 0
        }
        catch {
            [Console]::Error.WriteLine("Duplex stress harness failed: $($_.Exception.Message)")
            exit 2
        }
        finally { $env:PSModulePath = $modulePath }
    }

function Test-ActiveNearTimeout {
    param([string] $Path, [int] $LimitMs, [long] $LatestSampleMs)
    $sampleMs = -1
    $active = 0
    foreach ($line in [IO.File]::ReadLines($Path)) {
        if ($line -notmatch $tcpStatusRecord) { continue }
        $elapsedMs = ConvertTo-ElapsedMs $Matches.elapsed
        if ($elapsedMs -ge $LimitMs) { break }
        if ($elapsedMs -ge $sampleMs -and $elapsedMs -le $LatestSampleMs) {
            $sampleMs = $elapsedMs
            $active = [long]$Matches.active
        }
    }
    return $active -gt 0 -and $sampleMs -ge $LimitMs - 3 * $statusMilliseconds
}

function Read-ProductEvidence {
    param($Peer, $Case, [bool] $Baseline, [string] $Prefix, $Result, [uint32] $TargetExit)
    $result.Fatal = $false
    $anonymous = 0
    $reader = [System.IO.File]::OpenText("$prefix-errors.log")
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            $kind = Get-ErrorKind $line $Case $Baseline
            if ($kind -eq 'Unexpected') {
                # Unknown messages can include a late setup/permission failure. Stop globally.
                $result.Fatal = $true
                $result.Reason = "Unexpected error log entry (see $prefix-errors.log)"
                return [pscustomobject]$result
            }
            if ($kind -eq 'Anonymous') { $anonymous++ }
        }
    }
    finally { $reader.Dispose() }

    $settings = @('PatternEngine: template', 'IO function: rioiocp \(', 'IoPattern: Duplex ',
        'Level of verification: Connections & Data\s*$', "PrePostRecvs: $($Case.Depth)\s*$", 'PrePostSends: 8\s*$')
    $transfer = Get-Transfer $Case $Peer.Role $Baseline
    $settings += 'Total transfer per connection: ' + [regex]::Escape($transfer.Replace(',', ', ')) + ' bytes\s*$'
    $settings += 'Buffer used for each IO request: ' + [regex]::Escape($bufferRange.Replace(',', ', ')) + ' bytes\s*$'
    if ($Case.Pacing -eq 'ranged') {
        $settings += 'Sending throughput rate limited down to a range of ' + [regex]::Escape($rateRange.Replace(',', ', ')) + ' bytes/second\s*$'
    }
    $seen = @{}
    $established = @{}
    $epochMismatch = [Collections.Generic.HashSet[string]]::new()
    $epochTeardown = [Collections.Generic.HashSet[string]]::new()
    $counts = $null
    $cutoffs = 0
    $sent = $received = -1L
    $unverified = 0
    $endpoint = '127\.0\.0\.1:\d{1,5}'
    $record = "^\[(?<elapsed>\d+[.,]\d{3})\]\s+TCP connection (?<kind>succeeded|failed with the (?:protocol error|error) .+?) : \[(?<local>$endpoint) - (?<remote>$endpoint)\] \[(?<id>$guidPattern)\]\s*:\s*SendBytes\[(?<sent>\d+)\]\s+SendBps\[\d+\]\s+RecvBytes\[(?<received>\d+)\]\s+RecvBps\[\d+\]\s+Time\[\d+ ms\]\s*$"
    $reader = [System.IO.File]::OpenText("$prefix-connections.log")
    try {
    while ($null -ne ($line = $reader.ReadLine())) {
        if ($line -match $record) {
            $id = $Matches.id
            $local = $Matches.local
            $remote = $Matches.remote
            $details = $Matches.kind
            $tx = [long]$Matches.sent
            $rx = [long]$Matches.received
            $elapsedMs = ConvertTo-ElapsedMs $Matches.elapsed
            $pair = "$local/$remote"
            $kind = if ($details -eq 'succeeded') { 'Success' }
                elseif ($details -match "^failed with the error ${abortCode}:\s") { 'Abort' }
                elseif ($details -match "^failed with the protocol error $shortError$") { 'Short' }
                elseif ($details -eq 'failed with the protocol error Protocol Error: Too Much Data Transferred') { 'Long' }
                else { 'Unexpected' }
            if ($kind -eq 'Success') {
                $result.Successes++
                if ((-not $Baseline -and $Case.Fault -ne 'broker') -or
                    $tx -ne $fixedTransfer / 2 -or $rx -ne $fixedTransfer / 2) {
                    $result.Reason = 'Product: unexpected success for unequal transfers or incorrect directional payload'
                    return [pscustomobject]$result
                }
            } elseif (-not $Baseline -and $kind -eq 'Abort') { $result.NetworkErrors++ }
            elseif (-not $Baseline -and $kind -in 'Short', 'Long') { $result.ProtocolErrors++ }
            else {
                $result.Reason = "Product: unexpected connection result (see $Prefix-connections.log)"
                return [pscustomobject]$result
            }
            $opened = $established[$pair]
            $established.Remove($pair)
            $pre = -not $Baseline -and $cutoffs -eq 0 -and $elapsedMs -lt $Peer.LimitMs - $statusMilliseconds
            $earliest = $Peer.StartedAtMs + $elapsedMs - 2
            $latest = if ($null -ne $Peer.StartUpperMs) { $Peer.StartUpperMs + $elapsedMs + 2 } else { $null }
            if ($Peer.Role -eq 'client') {
                if ($ownedRecords.Count -ge $maxConnectionRecords) { throw 'Per-row connection identity cap reached; ownership cannot be verified' }
                if ($ownedRecords.ContainsKey($id) -or $remote -ne "127.0.0.1:$port") { $unverified++; continue }
                $inCutoff = -not $Baseline -and $cutoffs -eq 1 -and $null -ne $opened -and $opened -ge 0 -and
                    $opened -lt $Peer.LimitMs - $statusMilliseconds -and $elapsedMs -ge $Peer.LimitMs - 2 -and
                    $null -ne $Peer.CutoffUpperMs -and $Peer.CutoffUpperMs -ge $Peer.CutoffLowerMs -and
                    $Peer.CutoffUpperMs - $Peer.CutoffLowerMs -le 3 * $statusMilliseconds -and
                    $Peer.CutoffUpperMs -le $deadlineMs -and $null -ne $latest -and
                    $earliest -ge $Peer.CutoffLowerMs - 2 -and $latest -le $Peer.CutoffUpperMs + $teardownWindowMs
                $ownedRecords[$id] = [pscustomobject]@{
                    ReversePair = "$remote/$local"; Kind = $kind; BeforeCutoff = $pre; AtCutoff = $inCutoff
                    Earliest = $earliest; Latest = $latest; Payload = $tx + $rx; Epoch = $Peer.Directory
                    CutoffLower = $Peer.CutoffLowerMs; CutoffUpper = $Peer.CutoffUpperMs
                }
            } else {
                if ($serverIds.Count -ge $maxConnectionRecords) { throw 'Per-row server connection identity cap reached' }
                $client = $ownedRecords[$id]
                if (-not $serverIds.Add($id) -or -not $client -or $client.ReversePair -ne $pair -or
                    $local -ne "127.0.0.1:$port") { $unverified++; continue }
                [void]$matchedIds.Add($id)
                if ($kind -eq 'Success' -and $client.Kind -eq 'Success') { continue }
                # Client and server elapsed values have separate QPC origins. Require bounded overlap,
                # same connection, and either the mismatch neighborhood or the marked client cutoff.
                $near = $null -ne $latest -and $null -ne $client.Latest -and
                    $latest -ge $earliest -and $client.Latest -ge $client.Earliest -and
                    $latest - $earliest -le $startupAllowanceMs -and
                    $client.Latest - $client.Earliest -le $startupAllowanceMs -and
                    $earliest -le $client.Latest + $statusMilliseconds -and $latest -ge $client.Earliest - $statusMilliseconds
                if (-not $Baseline -and $near -and $Case.Fault -ne 'broker' -and $pre -and $client.BeforeCutoff -and
                    (($kind -in 'Short', 'Long' -and $tx + $rx -ge 40000000 - 131072) -or
                     ($client.Kind -in 'Short', 'Long' -and $client.Payload -ge 40000000 - 131072)) -and
                    $kind -in 'Short', 'Long', 'Abort' -and $client.Kind -in 'Short', 'Long', 'Abort') {
                    $result.BoundaryBeforeCutoff++
                    [void]$epochMismatch.Add($client.Epoch)
                } elseif (-not $Baseline -and $near -and $Case.Fault -ne 'mismatch' -and $client.AtCutoff -and
                    $kind -in 'Short', 'Abort' -and $client.Kind -in 'Short', 'Abort' -and
                    $earliest -ge $client.CutoffLower - 2 -and
                    $latest -le $client.CutoffUpper + $teardownWindowMs) {
                    [void]$epochTeardown.Add($client.Epoch)
                } else { $unverified++ }
            }
        } elseif ($line -match "^\[(\d+[.,]\d{3})\]\s+TCP connection established \[($endpoint) - ($endpoint)\]\s*$") {
            $local = $Matches[2]
            $remote = $Matches[3]
            if ($Peer.Role -eq 'client') {
                if ($remote -ne "127.0.0.1:$port") { $unverified++; continue }
                $reverse = "$remote/$local"
                if ($ownedEstablished.Count -ge $maxConnectionRecords) { throw 'Per-row establishment identity cap reached' }
                $ownedEstablished[$reverse] = 1 + [int]$ownedEstablished[$reverse]
                if (-not $Baseline) {
                    if ($established.Count -ge $maxConnectionRecords) { throw 'Per-epoch establishment cap reached' }
                    $pair = "$local/$remote"
                    $opened = ConvertTo-ElapsedMs $Matches[1]
                    $established[$pair] = if ($established.ContainsKey($pair) -or $cutoffs) { -1 } else { $opened }
                }
            } else {
                $pair = "$local/$remote"
                if ($local -ne "127.0.0.1:$port" -or $ownedEstablished[$pair] -le 0) { $unverified++ }
                else { $ownedEstablished[$pair]-- }
            }
        } elseif ($line -match '^\[\d+[.,]\d{3}\]\s+TCP connection (?:succeeded|failed|established)\b') {
            # A pre-pattern failure may have an empty ID/addresses. Do not infer ownership by code alone.
            $unverified++
        } elseif ($line -match '^\s*SuccessfulConnections \[(\d+)\]\s+NetworkErrors \[(\d+)\]\s+ProtocolErrors \[(\d+)\]\s*$') {
            if ($null -ne $counts) {
                $result.Reason = 'Product: duplicate exit summary'
                return [pscustomobject]$result
            }
            $counts = @([long]$Matches[1], [long]$Matches[2], [long]$Matches[3])
        } elseif ($line -match '^\s*\*{4} Time-limit of (\d+) reached \*{4}\s*$') {
            if ([int]$Matches[1] -eq $Peer.LimitMs) { $cutoffs++ } else { $cutoffs += 2 }
        } elseif ($line -match '^\s*Total Bytes Sent : (\d+)\s*$') {
            $sent = [long]$Matches[1]
        } elseif ($line -match '^\s*Total Bytes Recv : (\d+)\s*$') {
            $received = [long]$Matches[1]
        } elseif ($line -notmatch '^\[') {
            foreach ($setting in $settings) {
                if (-not $seen.ContainsKey($setting) -and $line -match "^\s*$setting") { $seen[$setting] = $true }
            }
        }
    }
    }
    finally { $reader.Dispose() }
    if (-not $Baseline -and $Case.Fault -ne 'mismatch' -and $Peer.Role -eq 'client' -and $cutoffs -eq 1 -and
        $null -ne $Peer.StartUpperMs -and $null -ne $Peer.CutoffLowerMs -and
        $null -ne $Peer.CutoffUpperMs -and $Peer.CutoffUpperMs -ge $Peer.CutoffLowerMs -and
        $Peer.CutoffUpperMs -le $deadlineMs -and
        (Test-ActiveNearTimeout "$prefix-status.csv" $Peer.LimitMs ($Peer.CutoffLowerMs - $Peer.StartUpperMs - 2))) {
        [void]$activeTimeoutEpochs.Add($Peer.Directory)
    }
    $result.MatchedCutoffEpochs = $epochTeardown.Count
    $result.MatchedCombinedEpochs = @($epochTeardown | Where-Object { $epochMismatch.Contains($_) }).Count
    if ($seen.Count -ne $settings.Count -or $null -eq $counts) {
        $result.Fatal = $true
        $result.Reason = 'Product: missing expected settings or exit summary'
    } elseif ($unverified -or $anonymous) {
        $result.Result = 'UNVERIFIED'
        $result.Reason = "Unverified: $unverified unowned, unmatched, untimed or malformed records; $anonymous anonymous errors lack connection identity"
    } elseif ($counts[0] -ne $result.Successes -or $counts[1] -ne $result.NetworkErrors -or
        $counts[2] -ne $result.ProtocolErrors -or $TargetExit -ne [Math]::Min([int]::MaxValue, ($counts[1] + $counts[2]))) {
        $result.Reason = 'Product: connection records, error totals and target exit disagree'
    } elseif ($Baseline -and ($cutoffs -ne 0 -or $result.Successes -ne $baselineCount -or
        $sent -lt ($fixedTransfer / 2) * $baselineCount -or $received -lt ($fixedTransfer / 2) * $baselineCount)) {
        $result.Reason = 'Product: baseline did not complete exact counts and directional payload with zero errors'
    } elseif (-not $Baseline -and $cutoffs -ne 1) {
        $result.Reason = 'Product: did not reach exactly one configured TimeLimit'
    } elseif (-not $Baseline -and $Peer.Role -eq 'client' -and
        ($null -eq $Peer.CutoffUpperMs -or $Peer.CutoffUpperMs -lt $Peer.CutoffLowerMs -or $Peer.CutoffUpperMs -gt $deadlineMs)) {
        $result.Result = 'UNVERIFIED'
        $result.Reason = 'Product cutoff was not bracketed by the live observer within the row deadline'
    } elseif ($epochTeardown.Count) {
        $result.Result = 'UNVERIFIED'
        $result.Reason = 'Owned short/reset near cutoff; broker attribution unverified'
    } else {
        $result.Result = 'OK'
        $result.Cutoff = $cutoffs -eq 1
    }

    return [pscustomobject]$result
}

if (-not $WorkerLibrary) {
    if ($ExecutionTarget -eq 'TwoVm') {
        . (Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1') -Library
        $options = [ordered]@{}
        foreach ($name in 'Row', 'Mode', 'Seed', 'Connections', 'BaselineConnections', 'BaselineIterations',
            'ClientInstances', 'DurationSeconds', 'MinLifetimeSeconds', 'MaxLifetimeSeconds', 'StartupSeconds',
            'DrainSeconds', 'WatchdogSeconds', 'BaselineTimeoutSeconds', 'DumpGraceSeconds', 'MinFreeGiB',
            'Debugger', 'ExpectedDebuggerSha256', 'Flavor', 'BuildManifest', 'ExpectedBuildManifestSha256',
            'LabDefinitionPath', 'ExpectedLabDefinitionSha256', 'ExpectedLocalConfigSha256', 'LabHelpersRoot',
            'EvidenceRoot', 'ServerVMId', 'ClientVMId', 'ExpectedVerifierFlags') {
            $options[$name] = Get-Variable -Name $name -ValueOnly
        }
        $options.List = $List.IsPresent
        $options.Preflight = $Preflight.IsPresent
        try { $result = Invoke-DuplexTwoVm $options }
        catch {
            $result = [pscustomobject]@{
                Result = $(if ($script:vmMayHaveWorkers) { 'UNKNOWN' } else { 'BLOCKED' })
                StopReason = $_.Exception.Message
                Runs = @()
                Cleanup = $(if ($script:vmMayHaveWorkers) { 'UNKNOWN' } else { 'CONFIRMED' })
                Dump = $(if ($script:vmMayHaveWorkers) { 'COLLECTION_FAILED' } else { 'NOT_REQUIRED' })
                ExitCode = $(if ($script:vmMayHaveWorkers) { 3 } else { 2 })
            }
        }
        if ($result) { $result | ConvertTo-Json -Depth 8; exit $result.ExitCode }
    } else {
        Invoke-Stress
    }
}
