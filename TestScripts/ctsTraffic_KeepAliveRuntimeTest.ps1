<#
.SYNOPSIS
    Runtime TCP keep-alive tests for ctsTraffic (stage K, R and S1 cases).

.DESCRIPTION
    Purpose:
      Standalone ETW-backed live runtime test runner executing 18 loopback cases
      (R1-R14 and S1) on 127.0.0.1 (or localhost for ConnectByName cases R3/R12).
      Each R case runs one ctsTraffic.exe endpoint (Client or Server across ConnectEx,
      connect, ConnectByName, RioIocp, ReadWriteFile, AcceptEx, and accept) against
      TestScripts\KeepAlivePeer.ps1, which disables SO_KEEPALIVE and never sends or reads
      after connect so any keep-alive probe on the connection comes from the tested
      endpoint. S1 runs a ctsTraffic client against a ctsTraffic server (smoke).
      Captures Microsoft-Windows-TCPIP ETW events via logman.exe -ets and parses the ETL
      in two passes using EventLogReader:
        1017 accept completed (TCB, local/remote)     1033 connect completed (TCB, local/remote)
        1332 TCP send event (TCB, local/remote)       1601 segment received (TCB, Seq, Ack, Flags)
        1188 "send keep-alive at SndUna = N"          1064 KeepAliveTimer scheduled (ms)
        1051 transition from EstablishedState
      A probe from endpoint T (event 1188) is wire-corroborated when the partner TCB
      receives (1601) a segment with Seq = (SndUna - 1) mod 2^32 within 200 ms.
      Per-case verdicts:
        Probes   : >= MinProbes probes from tested endpoint, all corroborated, 0 from
                   peer, first probe within IdleMs +/- ToleranceMs (1000 ms for < 60 s,
                   2000 ms for >= 60 s) after the last preceding segment.
        NoProbes : 0 probes from either endpoint in the window.
        NoProbesIfSystemLonger : as NoProbes, or N/A when HKLM KeepAliveTime <= window.
        Smoke    : >= 1 keep-alive probe from either endpoint and both processes exit 0.
      A ctsTraffic exit code of 13 fails the case as "configuration rejected (exit 13)".
      Every process is bounded: ctsTraffic receives -TimeLimit:(window + 5000); each
      process is waited up to window + 30 s (110 s for S1) before Stop-Process by PID.

    Preconditions:
      - Windows PowerShell 5.1 or PowerShell 7+ (spawns KeepAlivePeer.ps1 using the
        current host executable).
      - Caller must be authorized to start/stop real-time ETW trace sessions with
        logman.exe on Microsoft-Windows-TCPIP (Administrators or Performance Log Users).
      - Built ctsTraffic.exe at -ExePath (default <repoRoot>\x64\Release\ctsTraffic.exe)
        and sibling TestScripts\KeepAlivePeer.ps1.
      - Loopback ports BasePort..(BasePort + 17) (default 44460-44477) available on
        127.0.0.1, and localhost resolvable for R3/R12.
      - Read access to HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\KeepAliveTime
        (defaults to 7200000 ms if the value is absent).

    Post-conditions:
      - Prints binary SHA-256, system KeepAliveTime, per-case progress, formatted results
        table, and failure summary to stdout.
      - Creates -OutputDirectory (default <repoRoot>\x64\KeepAliveRuntimeTest) and
        persistently writes results.json plus per-case <CaseId>\ folders containing
        tcpip.etl, logman_{start,query,stop}.txt, commands.txt, peer/ctsTraffic stdout
        and stderr logs, and result.json.
      - Stops the ctsKeepAlive_<CaseId>_<PID> ETW session and force-terminates any still
        running child processes in finally blocks; makes no persistent system changes.
      - Exit code 0 if 0 cases have Result='FAIL' (PASS and N/A are non-failing), 1 if
        one or more cases fail; throws if -ExePath is missing or logman start fails.

.PARAMETER ExePath
    ctsTraffic.exe to test. Defaults to x64\Release under the repository root.

.PARAMETER OutputDirectory
    Folder for per-case process output, ETL captures and analysis. Defaults to x64\KeepAliveRuntimeTest.

.PARAMETER CaseId
    Optional case IDs (for example R1, R8b, S1) to run instead of every case.

.PARAMETER ShortWindowMs
    Idle window for the -KeepAliveValue:2000 cases.

.PARAMETER LongWindowMs
    Idle window for the default (60000 ms), off/0 and -Options:keepalive cases.

.PARAMETER BasePort
    First port; each case uses BasePort + its index.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File TestScripts\ctsTraffic_KeepAliveRuntimeTest.ps1 -CaseId R1,R6
#>
[CmdletBinding()]
param(
    [string] $ExePath,
    [string] $OutputDirectory,
    [string[]] $CaseId,
    [int] $ShortWindowMs = 12000,
    [int] $LongWindowMs = 75000,
    [int] $BasePort = 44460
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $ExePath) { $ExePath = Join-Path $repoRoot 'x64\Release\ctsTraffic.exe' }
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $repoRoot 'x64\KeepAliveRuntimeTest' }
$ExePath = (Resolve-Path -LiteralPath $ExePath).Path
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
$peerScript = Join-Path $PSScriptRoot 'KeepAlivePeer.ps1'
$powershellExe = (Get-Process -Id $PID).Path

$ErrorInvalidData = 13
$commonArgs = @('-Pattern:Push', '-Transfer:2048', '-Buffer:1024')

$cases = @(
    @{ Id = 'R1'; Role = 'Client'; Args = @('-conn:ConnectEx', '-KeepAliveValue:2000'); Window = 'Short'; Verdict = 'Probes'; IdleMs = 2000; MinProbes = 3 }
    @{ Id = 'R2'; Role = 'Client'; Args = @('-conn:connect', '-KeepAliveValue:2000'); Window = 'Short'; Verdict = 'Probes'; IdleMs = 2000; MinProbes = 3 }
    @{ Id = 'R3'; Role = 'Client'; Target = 'localhost'; Args = @('-conn:ConnectByName', '-KeepAliveValue:2000'); Window = 'Short'; Verdict = 'Probes'; IdleMs = 2000; MinProbes = 3 }
    @{ Id = 'R4'; Role = 'Client'; Args = @('-IO:RioIocp', '-KeepAliveValue:2000'); Window = 'Short'; Verdict = 'Probes'; IdleMs = 2000; MinProbes = 3 }
    @{ Id = 'R5'; Role = 'Client'; Args = @('-IO:ReadWriteFile', '-KeepAliveValue:2000'); Window = 'Short'; Verdict = 'Probes'; IdleMs = 2000; MinProbes = 3 }
    @{ Id = 'R6'; Role = 'Server'; Args = @('-acc:AcceptEx', '-KeepAliveValue:2000'); Window = 'Short'; Verdict = 'Probes'; IdleMs = 2000; MinProbes = 3 }
    @{ Id = 'R7'; Role = 'Server'; Args = @('-acc:accept', '-KeepAliveValue:2000'); Window = 'Short'; Verdict = 'Probes'; IdleMs = 2000; MinProbes = 3 }
    @{ Id = 'R8a'; Role = 'Client'; Args = @('-KeepAliveValue:off'); Window = 'Long'; Verdict = 'NoProbes' }
    @{ Id = 'R8b'; Role = 'Server'; Args = @('-KeepAliveValue:off'); Window = 'Long'; Verdict = 'NoProbes' }
    @{ Id = 'R9a'; Role = 'Client'; Args = @('-KeepAliveValue:0'); Window = 'Long'; Verdict = 'NoProbes' }
    @{ Id = 'R9b'; Role = 'Server'; Args = @('-KeepAliveValue:0'); Window = 'Long'; Verdict = 'NoProbes' }
    @{ Id = 'R10a'; Role = 'Client'; Args = @('-Options:keepalive'); Window = 'Long'; Verdict = 'NoProbesIfSystemLonger' }
    @{ Id = 'R10b'; Role = 'Server'; Args = @('-Options:keepalive'); Window = 'Long'; Verdict = 'NoProbesIfSystemLonger' }
    @{ Id = 'R11'; Role = 'Client'; Args = @('-conn:ConnectEx'); Window = 'Long'; Verdict = 'Probes'; IdleMs = 60000; MinProbes = 1 }
    @{ Id = 'R12'; Role = 'Client'; Target = 'localhost'; Args = @('-conn:ConnectByName'); Window = 'Long'; Verdict = 'Probes'; IdleMs = 60000; MinProbes = 1 }
    @{ Id = 'R13'; Role = 'Server'; Args = @('-acc:AcceptEx'); Window = 'Long'; Verdict = 'Probes'; IdleMs = 60000; MinProbes = 1 }
    @{ Id = 'R14'; Role = 'Server'; Args = @('-acc:accept'); Window = 'Long'; Verdict = 'Probes'; IdleMs = 60000; MinProbes = 1 }
    @{ Id = 'S1'; Role = 'Both'; Args = @('-BurstCount:1', '-BurstDelay:70000'); Window = 'Long'; Verdict = 'Smoke'; TimeLimitMs = 80000; ProcessTimeoutSeconds = 110 }
)
for ($i = 0; $i -lt $cases.Count; ++$i) { $cases[$i].Port = $BasePort + $i }
if ($CaseId) {
    # powershell.exe -File passes "R1,R2" as one string
    $CaseId = @($CaseId | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $cases = @($cases | Where-Object { $CaseId -contains $_.Id })
}

function Get-SystemKeepAliveTimeMs {
    $value = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name KeepAliveTime -ErrorAction SilentlyContinue
    if ($value) { return [uint64]$value.KeepAliveTime }
    # documented default when the value is absent: 2 hours
    return [uint64]7200000
}

function Start-LoggedProcess {
    param([string] $File, [string[]] $Arguments, [string] $LogBase)
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru -NoNewWindow `
        -RedirectStandardOutput "$LogBase.stdout.txt" -RedirectStandardError "$LogBase.stderr.txt"
    # Windows PowerShell reports no ExitCode unless the handle is opened while the process runs
    $null = $p.Handle
    Add-Content -LiteralPath (Join-Path (Split-Path -Parent $LogBase) 'commands.txt') -Value ("[{0:HH:mm:ss.fff}] pid {1}: {2} {3}" -f [DateTime]::Now, $p.Id, $File, ($Arguments -join ' '))
    return $p
}

function Wait-Bounded {
    param([System.Diagnostics.Process] $Process, [int] $TimeoutSeconds)
    if ($Process.WaitForExit($TimeoutSeconds * 1000)) {
        $Process.WaitForExit()
        return [pscustomobject]@{ ExitCode = $Process.ExitCode; TimedOut = $false }
    }
    Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
    [void]$Process.WaitForExit(5000)
    return [pscustomobject]@{ ExitCode = $null; TimedOut = $true }
}

function Wait-PeerListening {
    param([string] $StdoutPath, [System.Diagnostics.Process] $Process)
    $until = [DateTime]::UtcNow.AddSeconds(15)
    while ([DateTime]::UtcNow -lt $until -and -not $Process.HasExited) {
        if ((Test-Path -LiteralPath $StdoutPath) -and (Select-String -LiteralPath $StdoutPath -Pattern 'listening' -Quiet)) { return $true }
        Start-Sleep -Milliseconds 100
    }
    return $false
}

function Read-EtlEvents {
    param([string] $EtlPath, [string] $XPath, [scriptblock] $Select)
    $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($EtlPath, [System.Diagnostics.Eventing.Reader.PathType]::FilePath, $XPath)
    $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        while ($null -ne ($record = $reader.ReadEvent())) {
            try {
                if (& $Select $record) {
                    [pscustomobject]@{ Time = $record.TimeCreated; Id = $record.Id; Msg = ($record.FormatDescription() -replace '\s+', ' ') }
                }
            }
            finally { $record.Dispose() }
        }
    }
    finally { $reader.Dispose() }
}

# Formatting every event of a busy machine is too slow, so read in two passes: the establishment
# events (1017, 1033) for this port name the TCBs, then only events on those TCBs are formatted.
function Get-TcpipEvents {
    param([string] $EtlPath, [int] $Port)
    $portPattern = ":$Port\b"
    $establish = @(Read-EtlEvents $EtlPath '*[System[(EventID=1017 or EventID=1033)]]' { $true } |
        Where-Object { $_.Msg -match $portPattern })
    $tcbs = [System.Collections.Generic.HashSet[uint64]]::new()
    foreach ($e in $establish) {
        if ($e.Msg -match '(?:TCB = |connection )0x([0-9a-f]+)') { [void]$tcbs.Add([Convert]::ToUInt64($Matches[1], 16)) }
    }
    # 1051 carries the TCB in property 3; the others in property 0
    $others = @(Read-EtlEvents $EtlPath '*[System[(EventID=1051 or EventID=1064 or EventID=1188 or EventID=1332 or EventID=1601)]]' {
        param($r)
        $index = if ($r.Id -eq 1051) { 3 } else { 0 }
        $value = $r.Properties[$index].Value
        ($value -is [uint64]) -and $tcbs.Contains($value)
    }.GetNewClosure())
    @($establish + $others) | Sort-Object Time
}

function Get-KeepAliveAnalysis {
    param([object[]] $Events, [int] $Port, [string] $Role)

    # only the establishment events (1017, 1033) for this case's port map TCBs: TCB addresses are reused
    $endpoints = @{}
    $established = [System.Collections.Generic.List[string]]::new()
    foreach ($e in $Events) {
        if ($e.Id -eq 1017 -and $e.Msg -match 'local=(\S+):(\d+) remote=(\S+):(\d+)\) accept completed\. TCB = (0x[0-9a-f]+)') {
            if ([int]$Matches[2] -eq $Port) {
                $endpoints[$Matches[5]] = @{ LocalPort = [int]$Matches[2]; RemotePort = [int]$Matches[4]; First = $e.Time }
                $established.Add($Matches[5])
            }
        }
        elseif ($e.Id -eq 1033 -and $e.Msg -match 'connection (0x[0-9a-f]+) \(local=(\S+):(\d+) remote=(\S+):(\d+)\) connect completed') {
            if ([int]$Matches[5] -eq $Port) {
                $endpoints[$Matches[1]] = @{ LocalPort = [int]$Matches[3]; RemotePort = [int]$Matches[5]; First = $e.Time }
                $established.Add($Matches[1])
            }
        }
    }
    $client = @($established | Where-Object { $endpoints[$_].RemotePort -eq $Port -and $endpoints[$_].LocalPort -ne $Port } | Select-Object -Unique)
    $server = @($established | Where-Object { $endpoints[$_].LocalPort -eq $Port } | Select-Object -Unique)
    # the other end of a connection is the TCB with the ports swapped
    $partner = {
        param($tcb)
        $ep = $endpoints[$tcb]
        @($endpoints.Keys | Where-Object { $endpoints[$_].LocalPort -eq $ep.RemotePort -and $endpoints[$_].RemotePort -eq $ep.LocalPort }) | Select-Object -First 1
    }
    if ($Role -eq 'Server') { $tested = $server } else { $tested = $client }
    $notes = [System.Collections.Generic.List[string]]::new()
    if ($tested.Count -ne 1) {
        $notes.Add("expected one tested connection, found $($tested.Count) (client TCBs: $($client -join ','); server TCBs: $($server -join ','))")
        if ($tested.Count -eq 0) {
            return [pscustomobject]@{ Found = $false; Notes = $notes; TestedTcb = $null; PeerTcb = $null; TestedProbes = 0; PeerProbes = 0; Corroborated = 0; FirstProbeDelayMs = $null; ProbeTimes = @(); TestedTimers = @(); PeerTimers = @() }
        }
    }
    $testedTcb = $tested[0]
    $peerTcb = & $partner $testedTcb
    if (-not $peerTcb) { $notes.Add('partner TCB not found') }
    $since = $endpoints[$testedTcb].First
    if ($peerTcb -and $endpoints[$peerTcb].First -lt $since) { $since = $endpoints[$peerTcb].First }
    # the connection ends when either TCB leaves EstablishedState; later events on these addresses may be a new connection
    $until = [DateTime]::MaxValue
    foreach ($e in $Events) {
        if ($e.Id -eq 1051 -and $e.Time -ge $since -and $e.Msg -match 'connection (0x[0-9a-f]+) transition from EstablishedState') {
            if ($Matches[1] -eq $testedTcb -or $Matches[1] -eq $peerTcb) { $until = $e.Time; break }
        }
    }

    $probes = @{}
    $timers = @{}
    $segments = [System.Collections.Generic.List[object]]::new()
    $received = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $Events) {
        if ($e.Time -lt $since -or $e.Time -gt $until) { continue }
        if ($e.Id -eq 1188 -and $e.Msg -match 'connection (0x[0-9a-f]+) send keep-alive at SndUna = (\d+)') {
            if (-not $probes.ContainsKey($Matches[1])) { $probes[$Matches[1]] = [System.Collections.Generic.List[object]]::new() }
            $probes[$Matches[1]].Add([pscustomobject]@{ Time = $e.Time; SndUna = [uint64]$Matches[2] })
        }
        elseif ($e.Id -eq 1064 -and $e.Msg -match 'Connection (0x[0-9a-f]+) KeepAliveTimer timer started\. Scheduled to expire in (\d+) ms') {
            if (-not $timers.ContainsKey($Matches[1])) { $timers[$Matches[1]] = [System.Collections.Generic.HashSet[string]]::new() }
            [void]$timers[$Matches[1]].Add($Matches[2])
        }
        elseif ($e.Id -eq 1601 -and $e.Msg -match 'connection (0x[0-9a-f]+) in \w+ received NBL \S+ in FastPath = \w+ Seq = (\d+) Ack = (\d+) Flags = (0x[0-9a-f]+)') {
            $r = [pscustomobject]@{ Time = $e.Time; Tcb = $Matches[1]; Seq = [uint64]$Matches[2]; Flags = $Matches[4] }
            $received.Add($r)
            if ($r.Tcb -eq $testedTcb -or $r.Tcb -eq $peerTcb) { $segments.Add($r) }
        }
        elseif ($e.Id -eq 1332 -and $e.Msg -match 'connection (0x[0-9a-f]+) \(local=') {
            if ($Matches[1] -eq $testedTcb -or $Matches[1] -eq $peerTcb) { $segments.Add([pscustomobject]@{ Time = $e.Time; Tcb = $Matches[1] }) }
        }
    }
    $testedList = @(if ($probes.ContainsKey($testedTcb)) { $probes[$testedTcb] })
    $peerList = @(if ($peerTcb -and $probes.ContainsKey($peerTcb)) { $probes[$peerTcb] })

    $corroborated = 0
    foreach ($p in $testedList) {
        $expectedSeq = ($p.SndUna + 4294967295) % 4294967296
        $hit = @($received | Where-Object { $_.Tcb -eq $peerTcb -and $_.Seq -eq $expectedSeq -and [math]::Abs(($_.Time - $p.Time).TotalMilliseconds) -le 200 })
        if ($hit.Count -gt 0) { ++$corroborated }
    }
    $firstDelay = $null
    if ($testedList.Count -gt 0) {
        $first = $testedList[0].Time
        $before = @($segments | Where-Object { $_.Time -lt $first.AddMilliseconds(-1) } | Sort-Object Time)
        if ($before.Count -gt 0) { $firstDelay = [int]($first - $before[-1].Time).TotalMilliseconds }
    }
    return [pscustomobject]@{
        Found             = $true
        Notes             = $notes
        TestedTcb         = $testedTcb
        PeerTcb           = $peerTcb
        TestedProbes      = $testedList.Count
        PeerProbes        = $peerList.Count
        Corroborated      = $corroborated
        FirstProbeDelayMs = $firstDelay
        ProbeTimes        = @($testedList | ForEach-Object { '{0:HH:mm:ss.fff}' -f $_.Time }) + @($peerList | ForEach-Object { 'peer {0:HH:mm:ss.fff}' -f $_.Time })
        TestedTimers      = @(if ($timers.ContainsKey($testedTcb)) { $timers[$testedTcb] })
        PeerTimers        = @(if ($peerTcb -and $timers.ContainsKey($peerTcb)) { $timers[$peerTcb] })
    }
}

function Invoke-Case {
    param($Case)

    $windowMs = if ($Case.Window -eq 'Short') { $ShortWindowMs } else { $LongWindowMs }
    $timeLimitMs = if ($Case.ContainsKey('TimeLimitMs')) { $Case.TimeLimitMs } else { $windowMs + 5000 }
    $processTimeout = if ($Case.ContainsKey('ProcessTimeoutSeconds')) { $Case.ProcessTimeoutSeconds } else { [int]($windowMs / 1000) + 30 }
    $holdSeconds = [int]($windowMs / 1000) + 5
    $port = $Case.Port
    $caseDir = Join-Path $OutputDirectory $Case.Id
    New-Item -ItemType Directory -Force -Path $caseDir | Out-Null
    $etl = Join-Path $caseDir 'tcpip.etl'
    $session = "ctsKeepAlive_$($Case.Id)_$PID"
    $target = if ($Case.ContainsKey('Target')) { $Case.Target } else { '127.0.0.1' }

    $serverArgs = @('-Listen:127.0.0.1', "-Port:$port") + $commonArgs + @('-ServerExitLimit:1', "-TimeLimit:$timeLimitMs")
    $clientArgs = @("-Target:$target", "-Port:$port") + $commonArgs + @('-Connections:1', '-Iterations:1', "-TimeLimit:$timeLimitMs")
    $peerBase = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $peerScript)

    & logman.exe start $session -p Microsoft-Windows-TCPIP 0xffffffffffffffff 0xff -bs 1024 -nb 128 512 -o $etl -ets *> (Join-Path $caseDir 'logman_start.txt')
    if ($LASTEXITCODE -ne 0) { throw "logman start failed ($LASTEXITCODE); see $caseDir\logman_start.txt" }
    $procs = @{}
    try {
        switch ($Case.Role) {
            'Client' {
                $procs.Peer = Start-LoggedProcess $powershellExe ($peerBase + @('-Listen', '-Port', $port, '-HoldSeconds', $holdSeconds)) (Join-Path $caseDir 'peer')
                if (-not (Wait-PeerListening (Join-Path $caseDir 'peer.stdout.txt') $procs.Peer)) { throw 'peer did not start listening' }
                $procs.Cts = Start-LoggedProcess $ExePath ($clientArgs + $Case.Args) (Join-Path $caseDir 'ctsTraffic')
            }
            'Server' {
                $procs.Cts = Start-LoggedProcess $ExePath ($serverArgs + $Case.Args) (Join-Path $caseDir 'ctsTraffic')
                Start-Sleep -Milliseconds 1000
                $procs.Peer = Start-LoggedProcess $powershellExe ($peerBase + @('-Connect', '-Target', '127.0.0.1', '-Port', $port, '-HoldSeconds', $holdSeconds)) (Join-Path $caseDir 'peer')
            }
            'Both' {
                $procs.Cts = Start-LoggedProcess $ExePath ($serverArgs + $Case.Args) (Join-Path $caseDir 'ctsTraffic_server')
                Start-Sleep -Milliseconds 1000
                $procs.Peer = Start-LoggedProcess $ExePath ($clientArgs + $Case.Args) (Join-Path $caseDir 'ctsTraffic_client')
            }
        }
        $ctsResult = Wait-Bounded $procs.Cts $processTimeout
        # a rejected configuration exits at once; do not hold the peer for the whole window
        if ($ctsResult.ExitCode -eq $ErrorInvalidData -and $Case.Role -ne 'Both') {
            Stop-Process -Id $procs.Peer.Id -Force -ErrorAction SilentlyContinue
        }
        $peerResult = Wait-Bounded $procs.Peer $processTimeout
    }
    finally {
        foreach ($p in $procs.Values) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
        & logman.exe query $session -ets *> (Join-Path $caseDir 'logman_query.txt')
        & logman.exe stop $session -ets *> (Join-Path $caseDir 'logman_stop.txt')
    }

    $failures = [System.Collections.Generic.List[string]]::new()
    $analysis = $null
    $status = $null
    if ($ctsResult.TimedOut) { $failures.Add("ctsTraffic timed out after $processTimeout s") }
    if ($peerResult.TimedOut) { $failures.Add("peer timed out after $processTimeout s") }
    if ($ctsResult.ExitCode -eq $ErrorInvalidData -or ($Case.Role -eq 'Both' -and $peerResult.ExitCode -eq $ErrorInvalidData)) {
        $failures.Add('configuration rejected (exit 13)')
    }
    else {
        $events = @(Get-TcpipEvents -EtlPath $etl -Port $port)
        $analysis = Get-KeepAliveAnalysis -Events $events -Port $port -Role $(if ($Case.Role -eq 'Server') { 'Server' } else { 'Client' })
        foreach ($n in $analysis.Notes) { $failures.Add($n) }
        if ($analysis.Found) {
            switch ($Case.Verdict) {
                'Probes' {
                    if ($analysis.TestedProbes -lt $Case.MinProbes) { $failures.Add("tested endpoint sent $($analysis.TestedProbes) probes, expected >= $($Case.MinProbes)") }
                    if ($analysis.Corroborated -ne $analysis.TestedProbes) { $failures.Add("only $($analysis.Corroborated) of $($analysis.TestedProbes) probes seen on the wire with seq = SND.NXT-1") }
                    if ($analysis.PeerProbes -ne 0) { $failures.Add("peer sent $($analysis.PeerProbes) probes, expected 0") }
                    $tolerance = if ($Case.IdleMs -ge 60000) { 2000 } else { 1000 }
                    if ($null -ne $analysis.FirstProbeDelayMs -and [math]::Abs($analysis.FirstProbeDelayMs - $Case.IdleMs) -gt $tolerance) {
                        $failures.Add("first probe $($analysis.FirstProbeDelayMs) ms after the last segment, expected $($Case.IdleMs) +/- $tolerance ms")
                    }
                }
                'NoProbes' {
                    if ($analysis.TestedProbes + $analysis.PeerProbes -ne 0) { $failures.Add("probes seen: tested $($analysis.TestedProbes), peer $($analysis.PeerProbes); expected 0") }
                }
                'NoProbesIfSystemLonger' {
                    if ($systemKeepAliveMs -le [uint64]$windowMs) { $status = 'N/A' }
                    elseif ($analysis.TestedProbes + $analysis.PeerProbes -ne 0) { $failures.Add("probes seen: tested $($analysis.TestedProbes), peer $($analysis.PeerProbes); expected 0") }
                }
                'Smoke' {
                    if ($analysis.TestedProbes + $analysis.PeerProbes -eq 0) { $failures.Add('no keep-alive probe from either endpoint') }
                    if ($ctsResult.ExitCode -ne 0) { $failures.Add("server exit $($ctsResult.ExitCode), expected 0") }
                    if ($peerResult.ExitCode -ne 0) { $failures.Add("client exit $($peerResult.ExitCode), expected 0") }
                }
            }
        }
    }
    if (-not $status) { $status = if ($failures.Count -eq 0) { 'PASS' } else { 'FAIL' } }
    $record = [pscustomobject]@{
        Case          = $Case.Id
        Result        = $status
        Role          = $Case.Role
        Args          = $Case.Args -join ' '
        Port          = $port
        WindowMs      = $windowMs
        CtsExit       = $ctsResult.ExitCode
        PeerExit      = $peerResult.ExitCode
        TestedProbes  = if ($analysis) { $analysis.TestedProbes } else { $null }
        PeerProbes    = if ($analysis) { $analysis.PeerProbes } else { $null }
        Corroborated  = if ($analysis) { $analysis.Corroborated } else { $null }
        FirstDelayMs  = if ($analysis) { $analysis.FirstProbeDelayMs } else { $null }
        TestedTimers  = if ($analysis) { $analysis.TestedTimers -join ',' } else { $null }
        PeerTimers    = if ($analysis) { $analysis.PeerTimers -join ',' } else { $null }
        ProbeTimes    = if ($analysis) { $analysis.ProbeTimes -join ' ' } else { $null }
        Detail        = $failures -join '; '
    }
    $record | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $caseDir 'result.json')
    return $record
}

$systemKeepAliveMs = Get-SystemKeepAliveTimeMs
Write-Host "ctsTraffic: $ExePath (SHA256 $((Get-FileHash -LiteralPath $ExePath).Hash))"
Write-Host "System KeepAliveTime: $systemKeepAliveMs ms"
$results = @(foreach ($case in $cases) {
    Write-Host ("[{0:HH:mm:ss}] running {1}" -f [DateTime]::Now, $case.Id)
    Invoke-Case $case
})
$results | Format-Table Case, Result, Role, Args, CtsExit, PeerExit, TestedProbes, PeerProbes, Corroborated, FirstDelayMs, TestedTimers, Detail -AutoSize -Wrap | Out-String -Width 400 | Write-Host
$results | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'results.json')
$failed = @($results | Where-Object Result -eq 'FAIL').Count
Write-Host ("{0} of {1} cases failed; output in {2}" -f $failed, $results.Count, $OutputDirectory)
exit [int]($failed -ne 0)
