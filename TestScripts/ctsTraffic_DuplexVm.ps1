<#
.SYNOPSIS
    Opt-in two-VM backend for ctsTraffic_DuplexStress.ps1; no provisioning or policy mutation.

.DESCRIPTION
    Purpose:
      Multi-mode Two-VM execution backend for ctsTraffic_DuplexStress.ps1:
      - -Library: dot-sourced helper library exposing Invoke-DuplexTwoVm, Invoke-VmController,
        Invoke-VmGuest, evidence grouping, and dump validation (also dot-sourced by
        ctsTraffic_DuplexVmControllerTest.ps1).
      - -Internal Controller: host-side controller launched inside a supervisor-owned
        kill-on-close CtsDuplex.OwnedJob; validates VM identity/boot, guest execution policy,
        Allow/Allow notifications-off firewall, per-image IFEO AppVerifier state, guest CDB
        signature/hash, disk reserve, and <= 1000 ms clock skew; stages fresh private flavor
        directories; runs heartbeat-loss cleanup rehearsal, Smoke (row 5), and Baseline/
        Failure rows across Release, Debug, and ReleaseVerifier on ctsRel-A (192.168.1.1:4444)
        and ctsRel-B (192.168.1.2); collects SHA-256-verified artifacts and detects guest
        reboots/bugchecks (System Event IDs 41/1001).
      - -Internal Guest: disconnected guest worker launched via Win32_Process Create;
        verifies boot/run marker and read-locked artifact pins, runs AMD64 CDB inside a
        guest-owned kill-on-close OwnedJob with independent hard deadline and heartbeat
        lease timers, streams running.json, validates full-memory crash.dmp on crash, and
        writes result.json.

    Preconditions:
      - Dot-sourced with -Library (from ctsTraffic_DuplexStress.ps1 -ExecutionTarget TwoVm
        or offline tests) or invoked internally with -Internal Controller|Guest,
        -RequestPath, and -RequestSha256.
      - Live Two-VM runs require Windows PowerShell 5.1 (powershell.exe is explicitly
        spawned for Controller and Guest processes), Hyper-V Get-VM / PowerShell Direct
        access, running ctsRel-A and ctsRel-B guests matching pinned -ServerVMId/-ClientVMId,
        and prior guest preparation via ctsTraffic_DuplexGuestSetup.ps1 (RemoteSigned
        execution policy and ACL-protected <guest.rootPath>\runs).
      - Requires valid independent ctsTraffic-build-receipt/v1 BuildManifest matching the
        working tree, pinned LabDefinitionPath + lab.local.json (ctsRel 2-VM TCP 4444),
        protected lab helper scripts (src\Lab.ps1, Credential.ps1, Transport.ps1),
        Microsoft-signed pinned AMD64 cdb.exe on guests, explicit -ExpectedVerifierFlags
        when ReleaseVerifier is selected, >= MinFreeGiB free on host and guests, and
        protected non-reparse fixed-drive paths.
      - Durable admission file <labRoot>\duplex-stress-admission.json must be absent or
        State='Completed' with Cleanup='CONFIRMED' (blocked runs require manual
        reconciliation).

    Post-conditions:
      - -Library: defines functions in caller scope with no side effects.
      - -List (via Invoke-DuplexTwoVm): prints planned lanes/rows and returns PASS
        (ExitCode 0) without creating files or touching guests.
      - Live/Preflight runs: creates private ACL-protected <EvidenceRoot>\duplex-<guid>\
        on the host containing controller-request.json, controller stdout/stderr,
        controller-heartbeat.json, controller-result.json, completed-runs.json, per-lane
        admission/rehearsal/row JSON files, per-worker *-request.json and collected logs/
        dumps, and supervisor-result.json (with grouped Workloads and FieldDescriptions).
      - Updates <labRoot>\duplex-stress-admission.json to Completed (when Cleanup=CONFIRMED,
        Result in PASS/FAIL, and no StoppedAt) or Blocked; leaves staged guest directories
        <guest.rootPath>\runs\<RunId>\<Flavor>\ on non-Preflight runs without changing
        guest firewall, verifier/IFEO, or VM power state.
      - Restores host TEMP/TMP, closes PowerShell Direct sessions, and disposes OwnedJob
        handles (terminating all assigned descendants). Exit codes: 0 PASS, 1 FAIL or
        Dump=COLLECTION_FAILED, 2 BLOCKED, 3 UNKNOWN or Cleanup!=CONFIRMED.

.NOTES
    Supervisor owns a kill-on-close job containing the controller. Each disconnected
    guest worker owns another job containing CDB and all descendants. A native timer
    enforces an immutable lifetime and a host-heartbeat lease independently of the
    PowerShell monitor. Unknown starts are never retried. An interrupted suite
    leaves the lab-root admission blocked; reconciliation is manual.
    Local operator/guest administrators are trusted. Evidence and full-memory dumps
    must remain private. Do not copy this backend into an untrusted writable directory.
#>
[CmdletBinding()]
param(
    [switch] $Library,
    [ValidateSet('Controller', 'Guest')] [string] $Internal,
    [string] $RequestPath,
    [string] $RequestSha256
)

function Write-VmJson {
    param([string] $Path, $Value)
    $pending = "$Path.pending"
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 20))
    $file = [IO.File]::Open($pending, 'CreateNew', 'Write', 'None')
    try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($pending, $Path, [NullString]::Value) }
    else { [IO.File]::Move($pending, $Path) }
}

function Read-VmJson {
    param([string] $Path, [switch] $Poll)
    try { $stream = [IO.File]::Open($Path, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete') }
    catch [IO.IOException] {
        $code = $_.Exception.GetBaseException().HResult -band 0xffff
        if ($Poll -and $code -in 2, 32, 33) { return }
        throw
    }
    $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
    try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
    return $text | ConvertFrom-Json
}

function Get-VmConnectionTotals {
    param([string] $Path)
    if (-not $Path) { return }
    $totals = $null
    foreach ($line in [IO.File]::ReadLines($Path)) {
        if ($line -notmatch '^\s*SuccessfulConnections \[(\d+)\]\s+NetworkErrors \[(\d+)\]\s+ProtocolErrors \[(\d+)\]\s*$') { continue }
        if ($totals) { return }
        $successes = [long]$Matches[1]
        $network = [long]$Matches[2]
        $protocol = [long]$Matches[3]
        $totals = [ordered]@{ Successes = $successes; Failures = $network + $protocol
            NetworkErrors = $network; ProtocolErrors = $protocol }
    }
    return $totals
}

function Get-VmProcessOutcome {
    param($Receipt, [switch] $Bugcheck)
    if (-not $Receipt) {
        if ($Bugcheck) { return 'BUGCHECK' }
        return 'UNKNOWN'
    }
    if ($Receipt.Crash) { return 'CRASH_OR_DEBUGGER_STOP' }
    if ($Receipt.ExpiredReason -eq 1 -or $Receipt.Reason -eq 'Post-TimeLimit watchdog expired' -or
        ($Receipt.PSObject.Properties['TimedOut'] -and $Receipt.TimedOut)) { return 'TIMED_OUT' }
    if ($Receipt.ExpiredReason -eq 2) { return 'HEARTBEAT_EXPIRED' }
    if ($Receipt.Reason -eq 'Host requested scoped stop' -or
        ($Receipt.PSObject.Properties['Forced'] -and $Receipt.Forced)) { return 'FORCED_STOP' }
    if ($null -ne $Receipt.ExitCode -and $Receipt.ProcessIdentity) { return 'EXITED' }
    return 'UNKNOWN'
}

function Get-VmPeerEvidence {
    param([string] $RunRoot, [string] $RunId, [object[]] $GuestIncidents)
    $interrupted = @{}
    foreach ($incident in $GuestIncidents) {
        if ($incident.Kind -ne 'BUGCHECK' -or -not $incident.PSObject.Properties['InterruptedWorkerIds']) { continue }
        foreach ($id in $incident.InterruptedWorkerIds) { $interrupted[$id] = $incident }
    }
    foreach ($file in Get-ChildItem -LiteralPath $RunRoot -File -Filter '*-request.json') {
        if ($file.Name -notmatch '^(?<id>[a-f0-9]{32})-request\.json$') { continue }
        $id = $Matches.id
        $spec = Read-VmJson $file.FullName
        if ($spec.RunId -ne $RunId -or $spec.WorkerId -ne $id -or $spec.Role -notin 'client', 'server') {
            throw "Peer evidence request identity mismatch: $($file.Name)"
        }
        $dir = Join-Path $RunRoot $id
        $receiptPath = Join-Path $dir 'result.json'
        $receipt = if (Test-Path -LiteralPath $receiptPath -PathType Leaf) { Read-VmJson $receiptPath }
        if ($receipt -and ($receipt.RunId -ne $RunId -or $receipt.WorkerId -ne $id -or $receipt.VmId -ne $spec.VmId)) {
            throw "Peer evidence receipt identity mismatch: $id"
        }
        $incident = $interrupted[$id]
        $bugcheck = $incident -and $incident.VmId -eq $spec.VmId -and $incident.OriginalBoot -eq $spec.Boot
        $arguments = @($spec.Arguments)
        $logs = [ordered]@{}
        $names = [ordered]@{
            Connections = "$($spec.Role)-connections.log"; Errors = "$($spec.Role)-errors.log"
            Status = "$($spec.Role)-status.csv"; Stdout = "$($spec.Role)-stdout.log"; Stderr = "$($spec.Role)-stderr.log"
            DebuggerCommands = 'debugger.txt'; Launch = 'launch.json'; Dump = 'crash.dmp'
        }
        foreach ($entry in $names.GetEnumerator()) {
            $path = Join-Path $dir $entry.Value
            if (Test-Path -LiteralPath $path -PathType Leaf) { $logs[$entry.Key] = $path }
        }
        $peer = [ordered]@{
            WorkerId = $id; Flavor = $spec.Flavor; Row = $spec.Row; Role = $spec.Role; VmId = $spec.VmId
            Baseline = $spec.Baseline; Rehearsal = $spec.Rehearsal
            Executable = $spec.Lane.Exe; Arguments = $arguments
            State = $(if ($receipt) { $receipt.State })
            ProcessOutcome = Get-VmProcessOutcome $receipt -Bugcheck:$bugcheck
            ExitCode = $(if ($receipt) { $receipt.ExitCode })
            ConnectionTotals = (Get-VmConnectionTotals $logs['Connections'])
            Cleanup = $(if ($receipt) { $receipt.Cleanup } else { 'UNKNOWN' })
            Crash = $(if ($receipt) { $receipt.Crash })
            RequestPath = $file.FullName; ReceiptPath = $(if ($receipt) { $receiptPath })
            Logs = $logs
        }
        if ($spec.PSObject.Properties['Phase'] -and $spec.Phase) { $peer.Phase = $spec.Phase }
        if ($spec.Role -eq 'client' -and $spec.PSObject.Properties['ServerWorkerId'] -and $spec.ServerWorkerId) {
            $peer.ServerWorkerId = $spec.ServerWorkerId
        }
        [pscustomobject]$peer
    }
}

function Get-VmResultFieldDescriptions {
    [ordered]@{
        Run = [ordered]@{
            Result = 'Overall runner verdict: PASS, FAIL, BLOCKED, or UNKNOWN.'
            Cleanup = 'Whether cleanup of run-owned processes was confirmed. Independent of the execution verdict.'
            Dump = 'Crash dump disposition: NOT_REQUIRED, COLLECTED, or COLLECTION_FAILED.'
            RunId = 'Unique identifier shared by the runner and its evidence.'
            StopReason = 'Why the suite stopped early, when recorded.'
            StoppedAt = 'Flavor, phase, and row where the controller stopped, if recorded.'
            Runs = 'Final results for all attempted traffic runs, including smoke and failures, in attempt order.'
            GuestIncidents = 'Guest reboot, bugcheck, or lost-contact evidence. Confirmed bugchecks list any observed worker IDs interrupted on that guest.'
            ExitCode = 'Runner exit code: 0 passed, 1 failed, 2 blocked, 3 unknown or cleanup uncertain.'
            Workloads = 'Server and client commands grouped by which server the clients targeted.'
            Rehearsals = 'Guest cleanup rehearsals, not matrix rows.'
            UnpairedClients = 'Client commands that could not be assigned to a unique server.'
            PeerEvidenceError = 'If present, explains why the peer evidence index may be incomplete.'
            FieldDescriptions = 'This field guide. Attempt and Peer describe run summaries and individual processes.'
        }
        Attempt = [ordered]@{
            Result = 'PASS means this run met the checks; FAIL means it did not. UNKNOWN means the outcome or cleanup could not be established.'
            Server = 'Observed server connection totals, process outcome, and exit code, or null if unavailable.'
            Clients = 'Observed outcomes for all launched or reserved clients, including replacement clients.'
            Cleanup = 'Whether cleanup of this run was confirmed.'
            Dump = 'Whether a crash dump was needed or collected for this run.'
            Row = 'Matrix scenario supplying the settings; Smoke is not a matrix row attempt.'
            Phase = 'Smoke, Baseline, or Failure (deliberate fault workload).'
            Baseline = 'True for a control with no deliberate fault injection; false for a fault workload.'
            Flavor = 'Build lane: Release, Debug, or ReleaseVerifier (Release with Application Verifier).'
        }
        Workload = [ordered]@{
            Flavor = 'Build lane for this workload.'
            Row = 'Matrix scenario supplying the settings; smoke checks may borrow a scenario number.'
            Baseline = 'True when no fault was deliberately injected.'
            Phase = 'Recorded runner phase, such as Smoke, Baseline, or Failure. Omitted if unavailable.'
            Result = 'Runner verdict and product-reported connection totals for the server and each client.'
            Server = 'Server command and result for this workload.'
            Clients = 'Client commands and results for this server, including replacement clients.'
        }
        Peer = [ordered]@{
            WorkerId = 'Unique identifier of this launch request.'
            Flavor = 'Build lane for this peer.'
            Row = 'Scenario supplying the settings; smoke checks and rehearsals may borrow a scenario number.'
            Role = 'Client or server.'
            VmId = 'Hyper-V identifier of the guest that was assigned this peer.'
            Phase = 'Recorded runner phase. Omitted if unavailable.'
            ServerWorkerId = 'For a client, the launch request ID of its server. Omitted if unavailable.'
            Baseline = 'Whether this peer used control settings.'
            Rehearsal = 'Whether this peer was part of a guest cleanup rehearsal.'
            Executable = 'Path to the product executable on the guest.'
            Arguments = 'Argument tokens sent to the product executable, in order.'
            State = 'Terminal worker state from its receipt, if available.'
            ProcessOutcome = 'EXITED means a product exit was observed (ExitCode may be nonzero). BUGCHECK means an observed process was interrupted by a confirmed blue-screen reboot of its guest; no product exit code was observed. Other values: TIMED_OUT (watchdog deadline, not proof of a hang), CRASH_OR_DEBUGGER_STOP, HEARTBEAT_EXPIRED, FORCED_STOP, or UNKNOWN.'
            ExitCode = 'Product process exit code, if available; not the runner exit code.'
            ConnectionTotals = 'Product-reported connection counts from the final connection-log summary. Null means no unique summary was available, not zero.'
            Cleanup = 'Whether cleanup of this worker was confirmed.'
            Crash = 'Whether this worker detected a crash, if a terminal receipt is available.'
            RequestPath = 'Host path to the saved launch request.'
            ReceiptPath = 'Host path to the collected worker receipt, if available.'
            Logs = 'Host paths to available artifacts: connection outcomes, error log, status samples, stdout, stderr, debugger commands, launch metadata, or crash dump.'
        }
        ConnectionTotals = [ordered]@{
            Successes = 'Connections the product reported as successful for this peer.'
            Failures = 'NetworkErrors plus ProtocolErrors for this peer.'
            NetworkErrors = 'Connections the product counted as network failures.'
            ProtocolErrors = 'Connections the product counted as protocol failures.'
        }
        WorkloadResult = [ordered]@{
            Result = 'Runner verdict for this workload, including a failed or incomplete attempt.'
            Server = 'Server worker ID and its connection totals.'
            Clients = 'Each client worker ID and its own connection totals.'
            ProcessOutcome = 'How each product process stopped; see the Peer field descriptions.'
            ExitCode = 'Observed product exit code for each peer, if available.'
            Cleanup = 'Whether cleanup of the workload peers was confirmed.'
            Dump = 'Crash dump disposition for the workload.'
        }
    }
}

function Group-VmPeerEvidence {
    param([object[]] $Peers)
    $servers = @($Peers | Where-Object { $_.Role -eq 'server' -and -not $_.Rehearsal })
    $clientsByServer = @{}
    $unpaired = [Collections.Generic.List[object]]::new()
    foreach ($client in $Peers | Where-Object Role -eq 'client') {
        $candidates = if ($client.PSObject.Properties['ServerWorkerId']) {
            $servers | Where-Object WorkerId -eq $client.ServerWorkerId
        } else {
            # Older receipts lack the server ID. Pair only an unambiguous row.
            $phase = if ($client.PSObject.Properties['Phase']) { $client.Phase }
            $servers | Where-Object {
                $serverPhase = if ($_.PSObject.Properties['Phase']) { $_.Phase }
                $_.Flavor -eq $client.Flavor -and $_.Row -eq $client.Row -and
                    $_.Baseline -eq $client.Baseline -and $serverPhase -eq $phase
            }
        }
        $candidates = @($candidates | Where-Object { $_ })
        if ($candidates.Count -ne 1) { $unpaired.Add($client); continue }
        $id = $candidates[0].WorkerId
        if (-not $clientsByServer.ContainsKey($id)) { $clientsByServer[$id] = [Collections.Generic.List[object]]::new() }
        $clientsByServer[$id].Add($client)
    }
    $workloads = foreach ($server in $servers) {
        $workload = [ordered]@{
            Flavor = $server.Flavor; Row = $server.Row; Baseline = $server.Baseline
            Server = $server
            Clients = @(if ($clientsByServer.ContainsKey($server.WorkerId)) { $clientsByServer[$server.WorkerId] })
        }
        if ($server.PSObject.Properties['Phase']) { $workload.Phase = $server.Phase }
        [pscustomobject]$workload
    }
    [pscustomobject]@{
        Workloads = @($workloads | Where-Object { $_ } | Sort-Object Flavor, Phase, Row)
        Rehearsals = @($Peers | Where-Object Rehearsal)
        UnpairedClients = $unpaired.ToArray()
    }
}

function Get-VmWorkloadResults {
    param([object[]] $Workloads, [string] $RunRoot, $RunResult)
    foreach ($workload in $Workloads) {
        $phase = if ($workload.PSObject.Properties['Phase']) { $workload.Phase }
        $name = switch ($phase) {
            'Smoke' { "$($workload.Flavor)-smoke.json" }
            { $_ -in 'Baseline', 'Failure' } { "$($workload.Flavor)-$phase-$($workload.Row).json" }
        }
        $result = if ($name) {
            $path = Join-Path $RunRoot $name
            if (Test-Path -LiteralPath $path -PathType Leaf) { Read-VmJson $path }
        }
        if (-not $result) {
            $peers = @($workload.Server) + @($workload.Clients)
            $failed = @($peers | Where-Object State -eq 'Failed')
            $cleanup = if (@($peers | Where-Object Cleanup -ne 'CONFIRMED').Count) { 'UNKNOWN' } else { 'CONFIRMED' }
            $stoppedHere = $RunResult.PSObject.Properties['StoppedAt'] -and $phase -and
                $RunResult.StoppedAt.Flavor -eq $workload.Flavor -and $RunResult.StoppedAt.Phase -eq $phase -and
                ($phase -eq 'Smoke' -or $RunResult.StoppedAt.Row -eq $workload.Row)
            $result = [pscustomobject][ordered]@{
                Result = $(if ($cleanup -ne 'CONFIRMED') { 'UNKNOWN' }
                    elseif ($stoppedHere) { $RunResult.Result }
                    elseif ($failed.Count) { 'FAIL' } else { 'UNKNOWN' })
                Cleanup = $cleanup
                Dump = $(if ($stoppedHere) { $RunResult.Dump }
                    elseif (@($peers | Where-Object Crash).Count -eq 0 -and $cleanup -eq 'CONFIRMED') { 'NOT_REQUIRED' }
                    else { 'UNKNOWN' })
            }
        }
        $outcome = [ordered]@{
            Result = $(if ($result.PSObject.Properties['Result']) { $result.Result } else { $result.Execution })
            Server = $workload.Server | Select-Object WorkerId, ConnectionTotals, ProcessOutcome, ExitCode
            Clients = @($workload.Clients | Select-Object WorkerId, ConnectionTotals, ProcessOutcome, ExitCode)
            Cleanup = $result.Cleanup
            Dump = $result.Dump
        }
        $entry = [ordered]@{ Result = $outcome }
        foreach ($property in $workload.PSObject.Properties) { $entry[$property.Name] = $property.Value }
        [pscustomobject]$entry
    }
}

function Get-VmRunSummaries {
    param([object[]] $Attempts, [object[]] $Workloads)
    foreach ($attempt in $Attempts) {
        $match = @($Workloads | Where-Object {
            $_.Flavor -eq $attempt.Flavor -and $_.Row -eq $attempt.Row -and
                $_.PSObject.Properties['Phase'] -and $_.Phase -eq $attempt.Phase
        })
        $outcome = if ($match.Count -eq 1 -and $match[0].PSObject.Properties['Result']) { $match[0].Result }
        $entry = [ordered]@{
            Result = $attempt.Result
            Flavor = $attempt.Flavor; Phase = $attempt.Phase; Row = $attempt.Row; Baseline = $attempt.Baseline
            Server = $(if ($outcome) { $outcome.Server })
            Clients = @(if ($outcome) { $outcome.Clients })
            Cleanup = $attempt.Cleanup; Dump = $attempt.Dump
        }
        [pscustomobject]$entry
    }
}

function Get-VmRunDumpStatus {
    param([object[]] $Attempts)
    if (@($Attempts | Where-Object Dump -eq 'COLLECTION_FAILED').Count) { return 'COLLECTION_FAILED' }
    if (@($Attempts | Where-Object Dump -eq 'COLLECTED').Count) { return 'COLLECTED' }
    return 'NOT_REQUIRED'
}

function Test-VmFullDump {
    param([string] $Path)
    $reader = $null
    try {
        $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
        $length = $reader.BaseStream.Length
        if ($length -lt 32 -or $reader.ReadUInt32() -ne 0x504d444d) { return $false }
        $null = $reader.ReadUInt32()
        $count = $reader.ReadUInt32(); $directory = $reader.ReadUInt32()
        $reader.BaseStream.Position = 24
        if (($reader.ReadUInt64() -band 2) -ne 2 -or $count -eq 0 -or $count -gt 65536 -or
            $directory -lt 32 -or [long]$directory + 12L * $count -gt $length) { return $false }
        $memory = $false
        for ($i = 0; $i -lt $count; $i++) {
            $reader.BaseStream.Position = [long]$directory + 12L * $i
            $kind = $reader.ReadUInt32(); $size = $reader.ReadUInt32(); $rva = $reader.ReadUInt32()
            if ([long]$rva + $size -gt $length) { return $false }
            if ($kind -eq 9) {
                if ($memory -or $size -lt 16) { return $false }
                $reader.BaseStream.Position = $rva
                $ranges = $reader.ReadUInt64(); $data = $reader.ReadUInt64()
                if ($ranges -eq 0 -or $ranges -gt [Math]::Floor(($size - 16) / 16) -or
                    $data -lt 32 -or $data -gt $length) { return $false }
                for ($n = 0L; $n -lt $ranges; $n++) {
                    $null = $reader.ReadUInt64()
                    $bytes = $reader.ReadUInt64()
                    if ($bytes -gt $length - $data) { return $false }
                    $data += $bytes
                }
                $memory = $true
            }
        }
        return $memory
    } catch { return $false }
    finally { if ($reader) { $reader.Dispose() } }
}

function Assert-VmHash {
    param([string] $Path, [string] $Hash)
    if ($Hash -notmatch '^[a-fA-F0-9]{64}$' -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash -ne $Hash) {
        throw "Artifact pin mismatch: $Path"
    }
}

function ConvertTo-VmArguments {
    param([string[]] $Values)
    (($Values | ForEach-Object {
        if ($_ -match '["\x00-\x1f]' -or $_.EndsWith('\')) { throw 'Noncanonical generated argument' }
        '"' + $_ + '"'
    }) -join ' ')
}

function Get-VmExitCode {
    param($Result)
    if ($Result.Cleanup -ne 'CONFIRMED' -or $Result.Result -eq 'UNKNOWN' -or
        $Result.Dump -notin 'NOT_REQUIRED', 'COLLECTED', 'COLLECTION_FAILED') { return 3 }
    if ($Result.Dump -eq 'COLLECTION_FAILED' -or $Result.Result -eq 'FAIL') { return 1 }
    if ($Result.Result -eq 'BLOCKED') { return 2 }
    if ($Result.Result -eq 'PASS') { return 0 }
    return 3
}

function Get-VmBuildInputs {
    param($Options)
    Assert-VmHash $Options.BuildManifest $Options.ExpectedBuildManifestSha256
    $receipt = Read-VmJson $Options.BuildManifest
    if ($receipt.schema -ne 'ctsTraffic-build-receipt/v1' -or
        -not $receipt.source_and_pinned_dependencies_unchanged -or -not $receipt.product_clean_vs_HEAD -or
        -not $receipt.release_appverifier_uses_same_release_bytes) { throw 'Build receipt is not an eligible independent rebuild' }
    $repo = Split-Path -Parent $PSScriptRoot
    if ([IO.Path]::GetFullPath($receipt.repository).TrimEnd('\') -ne $repo) { throw 'Build receipt repository mismatch' }
    $before = Read-VmJson $receipt.source_before
    $after = Read-VmJson $receipt.source_after
    foreach ($snapshot in $before, $after) {
        $canonical = @($snapshot.files | ForEach-Object {
            [ordered]@{ path = [string]$_.path; sha256 = [string]$_.sha256; size = [long]$_.size }
        }) | ConvertTo-Json -Compress -Depth 3
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $digest = [BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))).Replace('-', '') }
        finally { $hasher.Dispose() }
        if ($digest -ne $receipt.source_manifest_sha256) { throw 'Source snapshot contents do not match independently pinned manifest digest' }
    }
    if ($before.source_manifest_sha256 -ne $receipt.source_manifest_sha256 -or
        $after.source_manifest_sha256 -ne $receipt.source_manifest_sha256 -or
        $before.revision -ne $receipt.revision -or $after.revision -ne $receipt.revision -or
        $before.files.Count -ne $after.files.Count) { throw 'Build source snapshots disagree' }
    $root = $repo.TrimEnd('\') + '\'
    foreach ($entry in $before.files) {
        $path = [IO.Path]::GetFullPath((Join-Path $repo $entry.path.Replace('/', '\')))
        if (-not $path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw 'Build source path escaped repository' }
        $paired = @($after.files | Where-Object path -eq $entry.path)
        if ($paired.Count -ne 1 -or $paired[0].sha256 -ne $entry.sha256) { throw 'Build source changed during rebuild' }
        Assert-VmHash $path $entry.sha256
    }
    $builds = @{}
    foreach ($configuration in 'Release', 'Debug') {
        $item = @($receipt.builds | Where-Object { $_.configuration -eq $configuration -and $_.platform -eq 'x64' })
        if ($item.Count -ne 1) { throw "Missing unique $configuration x64 rebuild" }
        $item = $item[0]
        if ($item.execution.exit_code -ne 0 -or $item.errors -ne 0 -or
            '/t:ctsTraffic:Rebuild' -notin $item.execution.arguments -or
            -not $item.pdb_pairing_verified -or $item.exe.machine -ne 'AMD64' -or
            $item.exe.codeview.guid -ne $item.pdb.identity.guid -or
            $item.exe.codeview.age -ne $item.pdb.identity.age) { throw "Ineligible $configuration build receipt" }
        foreach ($artifact in $item.exe, $item.pdb, $item.log) { Assert-VmHash $artifact.path $artifact.sha256 }
        $builds[$configuration] = $item
    }
    return $builds
}

function Import-VmLabHelpers {
    param($Options)
    foreach ($name in 'Lab.ps1', 'Credential.ps1', 'Transport.ps1') {
        . (Join-Path $Options.LabHelpersRoot "src\$name")
    }
    # Dot-source only inspected helpers, not the module's unrelated src wildcard.
    Get-Command Get-CtsStoredCredential, New-CtsGuestSession, Invoke-CtsGuestCommand, Copy-CtsToGuest, Copy-CtsFromGuest |
        ForEach-Object { Set-Item -Path ("function:script:" + $_.Name) -Value $_.ScriptBlock }
    foreach ($name in 'Get-CtsLabDefinition', 'Merge-CtsObject', 'ConvertTo-CtsGuestRootPath', 'ConvertTo-CtsIPv4Network',
        'Test-CtsIPv4InSubnet', 'Write-CtsLogEntry', 'Invoke-CtsLogged') {
        $command = Get-Command $name -CommandType Function
        Set-Item -Path ("function:script:" + $name) -Value $command.ScriptBlock
    }
    $script:CtsGuestRootPathReserved = @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users',
        'Documents and Settings', 'System Volume Information', 'Recovery', 'Boot', 'EFI', 'PerfLogs', 'Config.Msi')
}

function Get-VmGuestObservation {
    param($Session, $Lane, [string] $Marker, [string] $ExpectedBoot = '')
    $start = [DateTime]::UtcNow
    $observation = Invoke-CtsGuestCommand -GuestSession $Session -Operation StressAdmission -ArgumentList @($Lane, $Marker, $ExpectedBoot) -ScriptBlock {
        param($lane, $marker, $expectedBoot)
        $ErrorActionPreference = 'Stop'
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
        if ($expectedBoot -and $boot -ne $expectedBoot) { throw 'Guest boot identity changed' }
        if ($marker) {
            $m = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
            if ($m.RunId -ne $lane.RunId -or $m.Boot -ne $boot) { throw 'Guest run marker mismatch' }
        }
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        $badProfiles = @($profiles | Where-Object {
            [string]$_.Enabled -ne 'True' -or [string]$_.DefaultInboundAction -ne 'Allow' -or
            [string]$_.DefaultOutboundAction -ne 'Allow' -or [string]$_.NotifyOnListen -ne 'False'
        })
        if ($profiles.Count -ne 3 -or $badProfiles.Count) { throw 'Guest-only Allow/Allow and notifications-off policy is not effective' }
        $address = @(Get-NetIPAddress -IPAddress $lane.Address -ErrorAction Stop)
        if ($address.Count -ne 1 -or [string]$address[0].AddressState -ne 'Preferred') { throw 'Private test address unavailable' }
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\' + $lane.Image
        $global = $flags = 0L
        $dlls = ''
        if (Test-Path -LiteralPath $key) {
            $p = Get-ItemProperty -LiteralPath $key
            foreach ($value in 'GlobalFlag', 'VerifierFlags') {
                $n = 0L
                if ($p.PSObject.Properties[$value]) {
                    $v = $p.$value
                    $n = if ($v -is [string]) { [Convert]::ToInt64($v.Replace('0x', ''), 16) } else { [long]$v }
                }
                if ($value -eq 'GlobalFlag') { $global = $n } else { $flags = $n }
            }
            if ($p.PSObject.Properties['VerifierDlls']) { $dlls = [string]$p.VerifierDlls }
            if (($p.PSObject.Properties['Debugger'] -and $p.Debugger) -or
                ($p.PSObject.Properties['UseFilter'] -and $p.UseFilter)) { throw 'Unsupported IFEO debugger/filter override' }
        }
        if ($lane.Verifier) {
            if (-not ($global -band 0x100) -or $flags -ne $lane.VerifierFlags -or -not $flags) {
                throw 'ReleaseVerifier IFEO profile mismatch'
            }
        } elseif (($global -band 0x100) -or $flags -or $dlls) { throw 'AppVerifier must be OFF for this image/flavor' }
        if ((Get-FileHash -LiteralPath $lane.Debugger).Hash -ne $lane.DebuggerHash) { throw 'Guest CDB pin mismatch' }
        $signature = Get-AuthenticodeSignature -LiteralPath $lane.Debugger
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            throw 'Guest CDB is not Microsoft-signed'
        }
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($lane.Root))
        if ($drive.AvailableFreeSpace -lt $lane.MinFreeGiB * 1GB) { throw 'Guest disk reserve insufficient' }
        [pscustomobject]@{ Boot = $boot; ComputerName = $env:COMPUTERNAME; GuestUtc = [DateTime]::UtcNow.ToString('o')
            Qpc = [Diagnostics.Stopwatch]::GetTimestamp(); Frequency = [Diagnostics.Stopwatch]::Frequency
            GlobalFlag = $global; VerifierFlags = $flags; Address = $lane.Address; FreeBytes = $drive.AvailableFreeSpace }
    }
    $end = [DateTime]::UtcNow
    $midpoint = $start.AddTicks([long](($end - $start).Ticks / 2))
    $offset = ([DateTime]::Parse($observation.GuestUtc).ToUniversalTime() - $midpoint).TotalMilliseconds
    if ([Math]::Abs($offset) -gt 1000) { throw 'Reported guest/host clock offset exceeds the 1000ms baseline' }
    $observation | Add-Member -NotePropertyName ReportedOffsetMilliseconds -NotePropertyValue $offset
    return $observation
}

function Update-VmController {
    if (Test-Path -LiteralPath $request.BlockFile) { throw 'Supervisor inhibited launches' }
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($request.RunRoot)).AvailableFreeSpace -lt
        $request.Options.MinFreeGiB * 1GB) { throw 'Host evidence disk reserve insufficient' }
    $script:controllerSequence++
    Write-VmJson (Join-Path $request.RunRoot 'controller-heartbeat.json') @{
        RunId = $request.RunId; Sequence = $script:controllerSequence
        Flavor = $script:controllerFlavor; Phase = $script:controllerPhase
        Row = $script:controllerRow; CompletedRows = $script:controllerCompletedRows
    }
}

function Assert-VmIdentity {
    param($Endpoint)
    $vm = @(Get-VM -Name $Endpoint.Name -ErrorAction Stop)
    if ($vm.Count -ne 1 -or [string]$vm[0].Id -ne $Endpoint.VmId -or [string]$vm[0].State -ne 'Running') {
        throw "VM identity/state mismatch: $($Endpoint.Name)"
    }
}

function Assert-VmBoot {
    param($Endpoint)
    Assert-VmIdentity $Endpoint
    $boot = Invoke-CtsGuestCommand -GuestSession $Endpoint.Session -Operation VerifyStressBoot -ScriptBlock {
        (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().Ticks.ToString()
    }
    if ($boot -ne $Endpoint.Boot) { throw "Guest boot identity changed: $($Endpoint.Name)" }
}

function Get-VmGuestIncidents {
    param($Credential)
    foreach ($endpoint in $script:endpoints) {
        if (-not $endpoint.Boot) { continue }
        $probe = $null
        try {
            Assert-VmIdentity $endpoint
            try { Assert-VmBoot $endpoint; continue } catch {}
            Update-VmController
            # Read-only inspection of the pinned guest; never start, reset or restore it.
            $probe = New-PSSession -VMId ([guid]$endpoint.VmId) -Credential $Credential -ErrorAction Stop
            $report = Invoke-Command -Session $probe -ErrorAction Stop -ArgumentList $endpoint.AdmittedUtc -ScriptBlock {
                param($since)
                $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().Ticks.ToString()
                $events = @()
                $logError = $null
                try { $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41, 1001
                    StartTime = ([DateTime]$since).ToLocalTime() } -ErrorAction Stop) }
                catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { $logError = $_.Exception.Message } }
                $bugchecks = @(foreach ($event in $events) {
                    if (($event.Id -eq 1001 -and $event.ProviderName -eq 'Microsoft-Windows-WER-SystemErrorReporting') -or
                        ($event.Id -eq 41 -and $event.ProviderName -eq 'Microsoft-Windows-Kernel-Power' -and
                            $event.Properties.Count -gt 0 -and [long]$event.Properties[0].Value -ne 0)) {
                        [pscustomobject]@{ Id = $event.Id; Provider = $event.ProviderName; RecordId = $event.RecordId
                            TimeUtc = $event.TimeCreated.ToUniversalTime().ToString('o'); Xml = $event.ToXml() }
                    }
                })
                [pscustomobject]@{ Boot = $boot; Bugchecks = $bugchecks; EventLogError = $logError }
            }
            if ($report.Boot -ne $endpoint.Boot) {
                [pscustomobject]@{ VM = $endpoint.Name; VmId = $endpoint.VmId; OriginalBoot = $endpoint.Boot
                    ObservedBoot = $report.Boot; Bugchecks = @($report.Bugchecks); EventLogError = $report.EventLogError
                    Kind = $(if (@($report.Bugchecks).Count) { 'BUGCHECK' } else { 'REBOOT_UNCLASSIFIED' }) }
            }
        } catch {
            [pscustomobject]@{ VM = $endpoint.Name; VmId = $endpoint.VmId; OriginalBoot = $endpoint.Boot
                Kind = 'UNREACHABLE'; ProbeError = $_.Exception.Message }
        } finally {
            if ($probe) { Remove-PSSession -Session $probe -ErrorAction SilentlyContinue }
        }
    }
}

function Invoke-VmHeartbeat {
    param($Worker, [switch] $Stop, [switch] $Withhold, [switch] $TimedOut)
    Update-VmController
    # Status reads still gate launches and short fault epochs; renew steady-state leases separately.
    $renew = -not $Withhold -and ($Stop -or -not $Worker.HeartbeatClock.IsRunning -or
        $Worker.HeartbeatClock.ElapsedMilliseconds -ge $Worker.RenewalIntervalMs)
    if ($renew) { $Worker.Sequence++ }
    $packet = [pscustomobject]@{ RunId = $request.RunId; WorkerId = $Worker.Id; Sequence = $Worker.Sequence
        Stop = $Stop.IsPresent; TimedOut = $TimedOut.IsPresent }
    $status = Invoke-CtsGuestCommand -GuestSession $Worker.Endpoint.Session -Operation StressHeartbeat `
        -ArgumentList @($Worker.Directory, $packet, $renew) -ScriptBlock {
        param($directory, $packet, $renew)
        $ErrorActionPreference = 'Stop'
        $resultPath = Join-Path $directory 'result.json'
        if ($renew -and -not (Test-Path -LiteralPath $resultPath)) {
            $next = Join-Path $directory 'heartbeat.pending'
            [IO.File]::WriteAllText($next, ($packet | ConvertTo-Json -Compress))
            $path = Join-Path $directory 'heartbeat.json'
            if ([IO.File]::Exists($path)) { [IO.File]::Replace($next, $path, [NullString]::Value) } else { [IO.File]::Move($next, $path) }
        }
        $path = if (Test-Path -LiteralPath $resultPath) { $resultPath } else { Join-Path $directory 'running.json' }
        $stream = $null
        try { $stream = [IO.File]::Open($path, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete') }
        catch [IO.IOException] {
            if (($_.Exception.GetBaseException().HResult -band 0xffff) -notin 2, 32, 33) { throw }
        }
        if ($stream) {
            $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
            try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
            $text | ConvertFrom-Json
        } else { [pscustomobject]@{ State = 'Starting'; WorkerId = $packet.WorkerId; RunId = $packet.RunId
            Crash = $false; Cleanup = 'UNKNOWN'; ProcessIdentity = $null; Reason = ''; Ready = $false } }
    }
    Update-VmController
    if ($status.RunId -ne $request.RunId -or $status.WorkerId -ne $Worker.Id) { throw 'Remote receipt identity mismatch' }
    if ($status.ProcessIdentity) { $Worker.ProductObserved = $true }
    if ($renew) { $Worker.HeartbeatClock.Restart() }
    $Worker.Last = $status
    return $status
}

function Stop-VmWorkload {
    param([string] $Reason, [switch] $TimedOut)
    $failure = [InvalidOperationException]::new($Reason)
    $failure.Data['TimedOut'] = $TimedOut.IsPresent
    throw $failure
}

function Start-VmWorker {
    param($Endpoint, $Lane, $Case, [string] $Role, [int] $Budget, [int] $LimitMs,
        [bool] $Baseline, [int] $HardMs, [switch] $Rehearsal, [string] $ServerWorkerId)
    # Observe all admitted peers immediately before each possible new process.
    foreach ($active in $script:rowWorkers) {
        if ($active.Last.State -eq 'Failed' -or $active.Last.Crash -or $active.Last.Reason) {
            Stop-VmWorkload "Previously failed peer inhibits launches: $($active.Last.Reason)"
        }
        if ($active.Last.State -eq 'Exited') {
            if ($active.Last.Cleanup -ne 'CONFIRMED') { throw 'Unconfirmed exit inhibits launches' }
            continue
        }
        $state = Invoke-VmHeartbeat $active
        if ($state.State -eq 'Failed' -or $state.Crash -or $state.Reason) {
            Stop-VmWorkload "Peer failure fenced a subsequent launch: $($state.Reason)"
        }
    }
    Assert-VmIdentity $Endpoint
    $admission = Get-VmGuestObservation $Endpoint.Session $Endpoint.Lane $Endpoint.Marker $Endpoint.Boot
    Update-VmController
    $id = [guid]::NewGuid().ToString('N')
    $dir = Join-Path $Endpoint.Stage ("row-{0}-{1}-{2}" -f $Case.Row, $Role, $id)
    $arguments = @(Get-TrafficArguments $Case $Role 4444 $Budget $LimitMs $Baseline $Endpoint.Lane.ServerAddress $Endpoint.Lane.ClientAddress)
    if ($Rehearsal) {
        $arguments = @($arguments | Where-Object { $_ -notmatch '^-ServerExitLimit:|^-TimeLimit:' })
    }
    $renewalIntervalMs = if ($Rehearsal) { 0 }
        elseif ($Role -eq 'client' -and $LimitMs -gt 0 -and $LimitMs -le 120000) { 150000 }
        else { 300000 }
    $heartbeatMs = if ($Rehearsal) { 15000 } else { $renewalIntervalMs + 30000 }
    $spec = [ordered]@{
        RunId = $request.RunId; WorkerId = $id; Flavor = $Lane; Row = $Case.Row; Role = $Role
        Phase = $script:controllerPhase; ServerWorkerId = $ServerWorkerId
        VmId = $Endpoint.VmId; Boot = $Endpoint.Boot; Marker = $Endpoint.Marker; Directory = $dir
        Harness = Join-Path $Endpoint.Stage 'ctsTraffic_DuplexStress.ps1'
        PeerHelper = Join-Path $Endpoint.Stage 'ctsTraffic_AcceptancePeer.ps1'
        HarnessOptions = $request.HarnessOptions; Pins = $Endpoint.Pins; Lane = $Endpoint.Lane
        Arguments = $arguments; LimitMs = $LimitMs; HardMs = $HardMs
        HeartbeatMs = $heartbeatMs; Baseline = $Baseline
        LatestStartQpc = [long]($admission.Qpc + 15L * $admission.Frequency)
        LatestStartUtc = [DateTime]::UtcNow.AddSeconds(15).ToString('o'); Rehearsal = $Rehearsal.IsPresent
    }
    $local = Join-Path $request.RunRoot "$id-request.json"
    Write-VmJson $local $spec
    $worker = @{ Id = $id; Directory = $dir; Endpoint = $Endpoint; Role = $Role; Sequence = 0; LimitMs = $LimitMs
        HeartbeatClock = [Diagnostics.Stopwatch]::new(); RenewalIntervalMs = $renewalIntervalMs
        ProductObserved = $false; Collected = $null
        LocalDirectory = Join-Path $request.RunRoot $id
        Last = [pscustomobject]@{ State = 'Starting'; Crash = $false; Cleanup = 'UNKNOWN'; Reason = ''; Ready = $false } }
    # Register possible custody BEFORE submitting the uncertain remote launch.
    $script:rowWorkers.Add($worker)
    $script:allWorkers.Add($worker)
    $null = Invoke-CtsGuestCommand -GuestSession $Endpoint.Session -Operation ReserveWorker -ArgumentList @($dir) -ScriptBlock {
        param($dir)
        if (Test-Path -LiteralPath $dir) { throw 'Worker directory is not fresh' }
        $null = New-Item -ItemType Directory -Path $dir
    }
    Copy-CtsToGuest -GuestSession $Endpoint.Session -Path $local -Destination $dir
    $remoteRequest = Join-Path $dir (Split-Path -Leaf $local)
    $hash = (Get-FileHash -LiteralPath $local).Hash
    $null = Invoke-CtsGuestCommand -GuestSession $Endpoint.Session -Operation LaunchDisconnectedWorker `
        -ArgumentList @($remoteRequest, $hash, (Join-Path $Endpoint.Stage 'ctsTraffic_DuplexVm.ps1')) -ScriptBlock {
        param($spec, $hash, $helper)
        $ErrorActionPreference = 'Stop'
        if ((Get-FileHash -LiteralPath $spec).Hash -ne $hash) { throw 'Worker request pin mismatch' }
        $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $args = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Internal Guest -RequestPath "{1}" -RequestSha256 {2}' -f $helper, $spec, $hash
        $started = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ('"{0}" {1}' -f $exe, $args) }
        if ($started.ReturnValue -ne 0) { throw "Disconnected worker creation failed: $($started.ReturnValue)" }
        # A PID is diagnostic only; cleanup is performed by the worker's owned job.
        [pscustomobject]@{ SubmissionPid = $started.ProcessId }
    }
    Update-VmController
    return $worker
}

function Wait-VmListener {
    param($Worker, [Diagnostics.Stopwatch] $Clock, [long] $Deadline)
    while ($Clock.ElapsedMilliseconds -lt $Deadline) {
        $s = Invoke-VmHeartbeat $Worker
        if ($s.State -in 'Exited', 'Failed' -or $s.Crash -or $s.Reason) {
            Stop-VmWorkload "Server exited or failed before listener admission: $($s.Reason)"
        }
        if ($s.State -eq 'Running' -and $s.ProcessIdentity -and $s.Ready) {
            $owner = Invoke-CtsGuestCommand -GuestSession $Worker.Endpoint.Session -Operation ListenerOwnership `
                -ArgumentList @($s.ProcessIdentity, $Worker.Endpoint.Lane.Address) -ScriptBlock {
                param($identity, $address)
                $ErrorActionPreference = 'Stop'
                $p = [Diagnostics.Process]::GetProcessById([int]$identity.Pid)
                try {
                    $null = $p.Handle
                    if ($p.StartTime.ToUniversalTime().ToString('o') -ne $identity.CreationUtc -or
                        $p.MainModule.FileName -ne $identity.ImagePath) { throw 'Listener process identity changed' }
                    $listeners = @(Get-NetTCPConnection -LocalAddress $address -LocalPort 4444 -State Listen -ErrorAction SilentlyContinue)
                    return $listeners.Count -eq 1 -and $listeners[0].OwningProcess -eq $p.Id -and -not $p.HasExited
                } finally { $p.Dispose() }
            }
            if ($owner) { return }
        }
        Start-Sleep -Milliseconds 100
    }
    Stop-VmWorkload 'Owned private listener was not confirmed before startup deadline' -TimedOut
}

function Receive-VmWorker {
    param($Worker)
    if ($Worker.Last.State -notin 'Exited', 'Failed' -or $Worker.Last.Cleanup -ne 'CONFIRMED') {
        throw 'Artifact collection blocked: worker exit/custody unconfirmed'
    }
    Update-VmController
    Copy-CtsFromGuest -GuestSession $Worker.Endpoint.Session -Path (Join-Path $Worker.Directory '*') -Destination $Worker.LocalDirectory
    $remote = $Worker.Last
    $local = Read-VmJson (Join-Path $Worker.LocalDirectory 'result.json')
    if ($local.RunId -ne $request.RunId -or $local.WorkerId -ne $Worker.Id -or $local.VmId -ne $Worker.Endpoint.VmId -or
        $local.Boot -ne $Worker.Endpoint.Boot -or $local.Cleanup -ne 'CONFIRMED') { throw 'Collected worker receipt mismatch' }
    foreach ($file in $remote.Artifacts) {
        if ($file.Name -ne [IO.Path]::GetFileName($file.Name)) { throw 'Non-leaf artifact name' }
        Assert-VmHash (Join-Path $Worker.LocalDirectory $file.Name) $file.SHA256
    }
    Update-VmController
    return $local
}

function Stop-VmRow {
    param([switch] $Withhold, [switch] $TimedOut)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $settled = $false
    do {
        $settled = $true
        foreach ($worker in $script:rowWorkers) {
            if ($worker.Last.State -in 'Exited', 'Failed') { continue }
            try {
                $dumping = $worker.Last.Crash -and $clock.Elapsed.TotalSeconds -lt $DumpGraceSeconds
                $null = Invoke-VmHeartbeat $worker -Stop:(-not $dumping) -Withhold:$Withhold -TimedOut:$TimedOut
            } catch {
                $worker.Last = [pscustomobject]@{ State = 'Unknown'; Cleanup = 'UNKNOWN'; Crash = $worker.Last.Crash
                    Reason = 'Guest status unreachable' }
            }
            if ($worker.Last.State -notin 'Exited', 'Failed') { $settled = $false }
        }
        if (-not $settled) { Start-Sleep -Milliseconds 100 }
    } while (-not $settled -and $clock.Elapsed.TotalSeconds -lt $DumpGraceSeconds + 25)
    return $settled -and -not @($script:rowWorkers | Where-Object { $_.Last.Cleanup -ne 'CONFIRMED' }).Count
}

function Wait-VmRowActivity {
    param([int] $Milliseconds)
    if ($Milliseconds -le 0) { return $false }
    $pending = @($script:rowWorkers | Where-Object { $_.Last.State -notin 'Exited', 'Failed' })
    $worker = $pending | Where-Object { $_.Role -eq 'client' } | Select-Object -First 1
    if (-not $worker) { $worker = $pending | Select-Object -First 1 }
    if (-not $worker) { return $false }
    $directories = @($pending | Where-Object { $_.Endpoint.Name -eq $worker.Endpoint.Name } |
        ForEach-Object { $_.Directory })
    Invoke-CtsGuestCommand -GuestSession $worker.Endpoint.Session -Operation WaitForWorkerReceipt `
        -ArgumentList @($worker.Endpoint.Stage, $directories, $Milliseconds) -ScriptBlock {
        param($stage, $directories, $milliseconds)
        $watcher = [IO.FileSystemWatcher]::new($stage)
        try {
            $watcher.IncludeSubdirectories = $true
            $watcher.NotifyFilter = [IO.NotifyFilters]::FileName
            $clock = [Diagnostics.Stopwatch]::StartNew()
            do {
                foreach ($directory in $directories) {
                    if ([IO.File]::Exists((Join-Path $directory 'result.json'))) { return $true }
                }
                $remaining = $milliseconds - $clock.ElapsedMilliseconds
                if ($remaining -le 0) { return $false }
                $null = $watcher.WaitForChanged([IO.WatcherChangeTypes]'Created, Renamed', [int]$remaining)
            } while ($true)
        } finally { $watcher.Dispose() }
    }
}

function Test-VmRowEvidence {
    param($Case, [bool] $Baseline, [int] $Count, [object[]] $Workers)
    $ids = @{}; $paired = [Collections.Generic.HashSet[string]]::new()
    $serverSuccess = 0
    $endpoint = '(?:192\.168\.1\.[12]):\d{1,5}'
    foreach ($worker in @($Workers | Sort-Object { $_.Role -eq 'server' })) {
        $receipt = $worker.Collected
        if ($receipt.State -ne 'Exited' -or $receipt.Crash -or $receipt.Dump -eq 'COLLECTION_FAILED' -or $receipt.Reason) {
            throw "Worker failed: $($receipt.Reason)"
        }
        $peer = @{ Role = $worker.Role; Directory = $worker.LocalDirectory; DebuggeeId = $receipt.ProcessIdentity.Pid; Forced = $false }
        $debug = Read-DebuggerEvidence $peer
        if ($debug.Crash -or $debug.Diagnostic -or $debug.Initial -ne 1 -or $debug.Resume -ne 1 -or $debug.Exit -ne 1 -or
            $debug.InitialPid -ne $debug.ExitPid -or $debug.InitialPid -ne $receipt.ProcessIdentity.Pid -or
            $debug.Verifier -ne $worker.Endpoint.Lane.Verifier -or
            ($receipt.CdbExit -ne 0 -and $receipt.CdbExit -ne $debug.TargetExit)) { throw 'Debugger/target/verifier evidence invalid' }
        $prefix = Join-Path $worker.LocalDirectory $worker.Role
        $stdout = [IO.File]::ReadAllText("$prefix-stdout.log")
        if ($stdout -notmatch 'private pdb symbols' -or
            $stdout -notmatch [regex]::Escape($worker.Endpoint.Lane.Pdb)) { throw 'Matching private PDB load not confirmed' }
        foreach ($line in [IO.File]::ReadLines("$prefix-errors.log")) {
            if ((Get-ErrorKind $line $Case $Baseline) -eq 'Unexpected') { throw 'Unexpected product error log entry' }
            if ($Baseline -and $line.Trim()) { throw 'Control error log is not empty' }
        }
        $success = $network = $protocol = $cutoffs = $records = 0
        $summary = $null; $sent = $received = -1L
        $settings = @('PatternEngine: template', 'CompletionMode: ack\s*$', 'IO function: rioiocp \(', 'IoPattern: Duplex ',
            'Level of verification: Connections & Data\s*$', "PrePostRecvs: $($Case.Depth)\s*$", 'PrePostSends: 8\s*$')
        $transfer = Get-Transfer $Case $worker.Role $Baseline
        $settings += 'Total transfer per connection: ' + [regex]::Escape($transfer.Replace(',', ', ')) + ' bytes\s*$'
        $settings += 'Buffer used for each IO request: ' + [regex]::Escape($bufferRange.Replace(',', ', ')) + ' bytes\s*$'
        if ($Case.Pacing -eq 'ranged') {
            $settings += 'Sending throughput rate limited down to a range of ' + [regex]::Escape($rateRange.Replace(',', ', ')) + ' bytes/second\s*$'
        }
        $seen = @{}
        $readLines = 0
        foreach ($line in [IO.File]::ReadLines("$prefix-connections.log")) {
            if (($readLines++ % 512) -eq 0) { Update-VmController }
            $pattern = "^\[(?<elapsed>\d+[.,]\d{3})\]\s+TCP connection (?<kind>succeeded|failed with the (?:protocol error|error) .+?) : \[(?<local>$endpoint) - (?<remote>$endpoint)\] \[(?<id>$guidPattern)\]\s*:\s*SendBytes\[(?<sent>\d+)\]\s+SendBps\[\d+\]\s+RecvBytes\[(?<received>\d+)\]\s+RecvBps\[\d+\]\s+Time\[\d+ ms\]\s*$"
            if ($line -match $pattern) {
                $m = @{} + $Matches
                $records++
                if ($records -gt $maxConnectionRecords) { throw 'Connection evidence cap exceeded' }
                $tx = [long]$m.sent; $rx = [long]$m.received
                if ($m.kind -eq 'succeeded') {
                    $success++
                    if ((-not $Baseline -and $Case.Fault -ne 'broker') -or $tx -ne 50000000 -or $rx -ne 50000000) {
                        throw 'Unexpected success or incorrect directional payload'
                    }
                } elseif (-not $Baseline -and $m.kind -match "^failed with the error ${abortCode}:\s") { $network++ }
                elseif (-not $Baseline -and $m.kind -match "^failed with the protocol error (?:$shortError|$boundaryError)$") { $protocol++ }
                else { throw 'Unexpected connection error class' }
                if ($worker.Role -eq 'client') {
                    if ($ids.Count -ge $maxConnectionRecords -or $ids.ContainsKey($m.id) -or
                        $m.remote -ne '192.168.1.1:4444' -or $m.local -notmatch '^192\.168\.1\.2:') {
                        throw 'Client completion identity invalid'
                    }
                    $ids[$m.id] = "$($m.remote)/$($m.local)"
                } else {
                    if ($paired.Count -ge $maxConnectionRecords -or -not $paired.Add($m.id) -or
                        $m.local -ne '192.168.1.1:4444' -or $m.remote -notmatch '^192\.168\.1\.2:' -or
                        ($ids.ContainsKey($m.id) -and $ids[$m.id] -ne "$($m.local)/$($m.remote)")) {
                        throw 'Server completion identity invalid'
                    }
                }
            } elseif ($line -match '^\s*SuccessfulConnections \[(\d+)\]\s+NetworkErrors \[(\d+)\]\s+ProtocolErrors \[(\d+)\]\s*$') {
                if ($summary) { throw 'Duplicate exit summary' }
                $summary = @([long]$Matches[1], [long]$Matches[2], [long]$Matches[3])
            } elseif ($line -match '^\s*\*{4} Time-limit of (\d+) reached \*{4}\s*$') {
                if ([int]$Matches[1] -ne $worker.LimitMs) { throw 'Wrong product TimeLimit marker' }
                $cutoffs++
            } elseif ($line -match '^\s*Total Bytes Sent : (\d+)\s*$') { $sent = [long]$Matches[1] }
            elseif ($line -match '^\s*Total Bytes Recv : (\d+)\s*$') { $received = [long]$Matches[1] }
            elseif ($line -match '^\[\d+[.,]\d{3}\]\s+TCP connection (?:succeeded|failed)\b') {
                throw 'Malformed/unowned completion record'
            } else {
                foreach ($setting in $settings) { if ($line -match "^\s*$setting") { $seen[$setting] = $true } }
            }
        }
        if ($seen.Count -ne $settings.Count -or -not $summary -or $summary[0] -ne $success -or $summary[1] -ne $network -or
            $summary[2] -ne $protocol -or $debug.TargetExit -ne [Math]::Min([int]::MaxValue, ($network + $protocol))) {
            throw 'Settings, completion records, summary and target exit disagree'
        }
        if ($Baseline) {
            if ($cutoffs -or $success -ne $Count -or $network -or $protocol -or
                $sent -lt 50000000L * $Count -or $received -lt 50000000L * $Count) { throw 'Control counts/bytes/errors invalid' }
        } elseif ($cutoffs -ne 1) { throw 'Fault peer did not reach exactly one configured TimeLimit' }
        if (-not [IO.File]::Exists("$prefix-status.csv")) { throw 'Status evidence missing' }
        if ($worker.Role -eq 'server') { $serverSuccess = $success }
    }
    if ($Baseline -and ($ids.Count -ne $Count -or $paired.Count -ne $Count -or
        @($ids.Keys | Where-Object { -not $paired.Contains($_) }).Count)) { throw 'Control paired ownership incomplete' }
    if (-not $Baseline -and $Case.Fault -eq 'broker' -and $serverSuccess -eq 0) {
        throw 'Broker-only row did not complete any Data-verified connections'
    }
    [pscustomobject]@{ Result = 'PASS'; Cleanup = 'CONFIRMED'; Dump = 'NOT_REQUIRED'
        Row = $Case.Row; Baseline = $Baseline; ClientRecords = $ids.Count; ServerRecords = $paired.Count }
}

function Invoke-VmRow {
    param($Case, [string] $Lane, [bool] $Baseline, [switch] $Smoke)
    $script:rowWorkers = [Collections.Generic.List[hashtable]]::new()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $baselineCount = if ($Smoke) { 1 } else { $BaselineConnections * $BaselineIterations }
    $baselineIterationsSaved = $BaselineIterations
    if ($Smoke) { $BaselineIterations = 1 }
    $result = $null; $failure = ''; $timedOut = $false
    try {
        foreach ($e in $script:endpoints) {
            Assert-VmIdentity $e
            $null = Get-VmGuestObservation $e.Session $e.Lane $e.Marker $e.Boot
        }
        $serverMs = if ($Baseline) { 0 } else { 1000 * ($StartupSeconds + $DurationSeconds + $DrainSeconds) }
        $hard = if ($Baseline) { 1000 * ($BaselineTimeoutSeconds + $DumpGraceSeconds + 10) }
            else { $serverMs + 1000 * ($WatchdogSeconds + $DumpGraceSeconds + 10) }
        $server = Start-VmWorker $script:endpoints[0] $Lane $Case server 0 $serverMs $Baseline $hard
        Wait-VmListener $server $clock (1000L * $StartupSeconds)
        $deadline = $clock.ElapsedMilliseconds + 1000L * $(if ($Baseline) { $BaselineTimeoutSeconds } else { $DurationSeconds })
        $budget = if ($Baseline) { $(if ($Smoke) { 1 } else { $BaselineConnections }) } else { $Connections }
        $broker = -not $Baseline -and $Case.Fault -ne 'mismatch'
        $shares = @(Get-ConnectionBudget $budget $(if ($broker) { $ClientInstances } else { 1 }))
        $slots = @($null) * $shares.Count
        $epochs = [int[]]::new($shares.Count)
        $random = [Random]::new($Seed -bxor $Case.Row)
        $used = [Collections.Generic.HashSet[long]]::new()
        $usedLimits = [Collections.Generic.HashSet[int]]::new()
        $receiptWake = $false
        do {
            Update-VmController
            $pending = $false
            # Mismatch-only fault rows have no replacement cohorts to schedule mid-row.
            $quiet = -not $Baseline -and -not $broker -and $epochs[0] -gt 0 -and
                $clock.ElapsedMilliseconds + 5000 -lt $deadline
            foreach ($w in $script:rowWorkers) {
                if ($w.Last.State -notin 'Exited', 'Failed' -and (-not $quiet -or $receiptWake -or
                    -not $w.HeartbeatClock.IsRunning -or $w.HeartbeatClock.ElapsedMilliseconds -ge $w.RenewalIntervalMs)) {
                    $null = Invoke-VmHeartbeat $w
                }
                if ($w.Last.State -eq 'Failed' -or $w.Last.Crash -or $w.Last.Reason) {
                    Stop-VmWorkload "Peer failure: $($w.Last.Reason)"
                }
                if ($w.Last.State -notin 'Exited', 'Failed') { $pending = $true }
            }
            for ($slot = 0; $slot -lt $slots.Count -and $clock.ElapsedMilliseconds -lt $deadline; $slot++) {
                if ($slots[$slot] -and $slots[$slot].Last.State -notin 'Exited', 'Failed') { continue }
                if (-not $broker -and $epochs[$slot] -gt 0) { continue }
                if ($server.Last.State -in 'Exited', 'Failed') {
                    if (-not $Baseline) { Stop-VmWorkload 'Server exited before row deadline' }
                    continue
                }
                $epoch = if ($Baseline) { [pscustomobject]@{ DeadlineMs = 0 } }
                    else { Get-EpochLimit $clock.ElapsedMilliseconds $deadline $random $used -TerminalOnly:(-not $broker) }
                if (-not $epoch) { continue }
                $limit = if ($Baseline) { 0 } else { [int]($epoch.DeadlineMs - $clock.ElapsedMilliseconds) }
                if ($broker) {
                    while ($usedLimits.Contains($limit)) { $limit -= $statusMilliseconds }
                    if ($limit -lt 1000L * $MinLifetimeSeconds - $statusMilliseconds) { continue }
                }
                $workerHard = if ($Baseline) { $hard } else { $limit + 1000 * ($WatchdogSeconds + $DumpGraceSeconds + 10) }
                $slots[$slot] = Start-VmWorker $script:endpoints[1] $Lane $Case client $shares[$slot] $limit $Baseline $workerHard -ServerWorkerId $server.Id
                if ($broker) { $null = $usedLimits.Add($limit) }
                $epochs[$slot]++
                $pending = $true
            }
            if ($pending -and $clock.ElapsedMilliseconds -gt $hard) { Stop-VmWorkload 'Run hard deadline exceeded' -TimedOut }
            if ($pending) {
                $waitMs = if ($clock.ElapsedMilliseconds -lt $deadline) {
                    [Math]::Min(5000, $deadline - $clock.ElapsedMilliseconds)
                } else { 5000 }
                $receiptWake = Wait-VmRowActivity $waitMs
            } elseif ($broker -and $clock.ElapsedMilliseconds -lt $deadline) {
                Start-Sleep -Milliseconds ([Math]::Max(1, [Math]::Min(5000, $deadline - $clock.ElapsedMilliseconds)))
            }
        } while ($pending -or ($broker -and $clock.ElapsedMilliseconds -lt $deadline))
        if (@($epochs | Where-Object { $_ -eq 0 }).Count) { Stop-VmWorkload 'Client cohort did not launch' }
    } catch {
        $failure = $_.Exception.Message
        $timedOut = [bool]$_.Exception.Data['TimedOut']
    } finally {
        $BaselineIterations = $baselineIterationsSaved
        $clean = Stop-VmRow -TimedOut:$timedOut
        foreach ($w in $script:rowWorkers) {
            if ($w.Last.State -in 'Exited', 'Failed' -and $w.Last.Cleanup -eq 'CONFIRMED') {
                try { $w.Collected = Receive-VmWorker $w }
                catch {
                    $detail = "Collection incomplete for $($w.Id): $($_.Exception.Message)"
                    $failure = "$failure $detail".Trim()
                }
            }
        }
        if (-not $clean) { throw 'UNKNOWN: guest cleanup was not confirmed; durable launch block required' }
    }
    foreach ($e in $script:endpoints) { Assert-VmBoot $e }
    if (-not $failure) {
        try { $result = Test-VmRowEvidence $Case $Baseline $baselineCount @($script:rowWorkers) }
        catch { $failure = $_.Exception.Message }
    }
    if ($failure) {
        Write-Warning "${Lane} $script:controllerPhase row $($Case.Row): $failure"
        $crashed = @($script:rowWorkers | Where-Object { $_.Last.Crash })
        $dump = if (@($script:rowWorkers | Where-Object {
            ($_.Last.Crash -and (-not $_.Collected -or $_.Last.Dump -ne 'COLLECTED')) -or
                ($_.Last.PSObject.Properties['Dump'] -and $_.Last.Dump -eq 'COLLECTION_FAILED')
        }).Count) { 'COLLECTION_FAILED' } elseif ($crashed.Count) { 'COLLECTED' } else { 'NOT_REQUIRED' }
        $result = [pscustomobject]@{ Result = 'FAIL'; Cleanup = 'CONFIRMED'; Dump = $dump
            Row = $Case.Row; Baseline = $Baseline }
    }
    return $result
}

function Invoke-VmRecordedRun {
    param($Case, [string] $Lane, [string] $Phase, $Result)
    $script:controllerPhase = $Phase; $script:controllerRow = $Case.Row
    $attempt = Invoke-VmRow $Case $Lane ($Phase -ne 'Failure') -Smoke:($Phase -eq 'Smoke')
    $attempt | Add-Member -NotePropertyName Flavor -NotePropertyValue $Lane
    $attempt | Add-Member -NotePropertyName Phase -NotePropertyValue $Phase
    $Result.Runs += $attempt
    $name = if ($Phase -eq 'Smoke') { "$Lane-smoke.json" } else { "$Lane-$Phase-$($Case.Row).json" }
    Write-VmJson (Join-Path $request.RunRoot $name) $attempt
    Write-VmJson (Join-Path $request.RunRoot 'completed-runs.json') ([pscustomobject]@{ Runs = $Result.Runs })
    $script:controllerCompletedRows++
}

function Invoke-VmLeaseRehearsal {
    param([string] $Lane)
    $script:rowWorkers = [Collections.Generic.List[hashtable]]::new()
    try {
        foreach ($e in $script:endpoints) {
            # Each guest runs a listener with no client. No heartbeat renewal follows
            # its Running receipt: the guest-local native lease must terminate it.
            $saved = $e.Lane.ServerAddress
            $e.Lane.ServerAddress = $e.Lane.Address
            try { $w = Start-VmWorker $e $Lane $matrix[4] server 0 0 $true 45000 -Rehearsal }
            finally { $e.Lane.ServerAddress = $saved }
            $wait = [Diagnostics.Stopwatch]::StartNew()
            do {
                foreach ($active in $script:rowWorkers) {
                    if ($active.Id -ne $w.Id) {
                        $other = Invoke-VmHeartbeat $active
                        if ($other.State -eq 'Failed' -or $other.Crash -or $other.Reason) { throw 'Rehearsal peer failed before heartbeat withdrawal' }
                    }
                }
                $s = Invoke-VmHeartbeat $w
                if ($s.State -eq 'Failed' -or $s.Crash -or $s.Reason) { throw 'Lease rehearsal failed before admission' }
                if ($s.State -eq 'Running' -and $s.ProcessIdentity -and $s.Ready) { break }
                Start-Sleep -Milliseconds 100
            } while ($wait.Elapsed.TotalSeconds -lt $StartupSeconds)
            if ($s.State -ne 'Running' -or -not $s.ProcessIdentity -or -not $s.Ready) { throw 'Lease rehearsal startup not confirmed' }
        }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        do {
            foreach ($w in $script:rowWorkers) { if ($w.Last.State -notin 'Exited', 'Failed') { $null = Invoke-VmHeartbeat $w -Withhold } }
            if (-not @($script:rowWorkers | Where-Object { $_.Last.State -notin 'Exited', 'Failed' }).Count) { break }
            Start-Sleep -Milliseconds 100
        } while ($watch.Elapsed.TotalSeconds -lt 25)
        foreach ($w in $script:rowWorkers) {
            if ($w.Last.State -ne 'Failed' -or $w.Last.ExpiredReason -ne 2 -or $w.Last.Cleanup -ne 'CONFIRMED' -or
                $w.Last.Crash -or $w.Last.Dump -ne 'NOT_REQUIRED' -or $w.Last.Verifier -ne $w.Endpoint.Lane.Verifier) {
                throw 'Heartbeat-loss self-stop/cleanup rehearsal did not pass'
            }
            $null = Receive-VmWorker $w
        }
        Write-VmJson (Join-Path $request.RunRoot "$Lane-monitor-loss-rehearsal.json") @{
            RunId = $request.RunId; Flavor = $Lane; Method = 'Withheld host heartbeat; did not kill worker'
            Workers = @($script:rowWorkers | ForEach-Object { $_.Last }); Result = 'PASS'
        }
    } finally {
        if (-not (Stop-VmRow -Withhold)) { throw 'UNKNOWN: lease-rehearsal cleanup unconfirmed' }
    }
}

function Invoke-VmController {
    $script:controllerSequence = 0
    $script:controllerFlavor = '-'; $script:controllerPhase = 'Admission'
    $script:controllerRow = '-'; $script:controllerCompletedRows = 0
    $script:allWorkers = [Collections.Generic.List[hashtable]]::new()
    $script:rowWorkers = [Collections.Generic.List[hashtable]]::new()
    $script:endpoints = @()
    $result = [ordered]@{ Result = 'BLOCKED'; Runs = @()
        Cleanup = 'CONFIRMED'; Dump = 'NOT_REQUIRED'; RunId = $request.RunId; ExitCode = 2 }
    $credential = $null
    try {
        Update-VmController
        Import-VmLabHelpers $request.Options
        $credential = Get-CtsStoredCredential -Target $request.Definition.guest.credentialTarget
        $builds = Get-VmBuildInputs $request.Options
        $names = @("$($request.Definition.namePrefix)-A", "$($request.Definition.namePrefix)-B")
        $vmIds = @($request.Options.ServerVMId, $request.Options.ClientVMId)
        for ($i = 0; $i -lt 2; $i++) {
            $e = @{ Name = $names[$i]; VmId = [string]$vmIds[$i]; Session = $null; Boot = ''; AdmittedUtc = ''
                Marker = ''; Stage = ''; Lane = $null }
            $script:endpoints += $e
            Assert-VmIdentity $e
            $e.Session = New-CtsGuestSession -VMName $e.Name -Channel Direct -Credential $credential
            Assert-VmIdentity $e
            $policy = Invoke-CtsGuestCommand -GuestSession $e.Session -Operation WorkerPrerequisites `
                -ArgumentList @($request.Definition.guest.rootPath, $request.Options.Debugger,
                    ${function:Assert-ProtectedPath}.ToString()) -ScriptBlock {
                param($root, $debugger, $checkPath)
                $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $effective = & $exe -NoProfile -NonInteractive -Command Get-ExecutionPolicy
                if ($LASTEXITCODE -ne 0 -or -not $effective) { throw 'Could not query the worker execution policy' }
                $operatorSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                $assertPath = [scriptblock]::Create($checkPath)
                & $assertPath (Join-Path $root 'runs') -SearchDirectory
                & $assertPath $debugger
                $effective
            }
            if ($policy -in 'Restricted', 'AllSigned') {
                throw "$($e.Name): Windows PowerShell execution policy '$policy' blocks the unsigned guest worker scripts"
            }
            Update-VmController
        }
        foreach ($lane in $request.Flavors) {
            $item = $builds[$(if ($lane -eq 'Debug') { 'Debug' } else { 'Release' })]
            foreach ($e in $script:endpoints) {
                $i = [int]($e.Name -eq $names[1])
                $image = if ($lane -eq 'ReleaseVerifier') { 'ctstraffic_verifier.exe' } else { 'ctsTraffic.exe' }
                $stage = Join-Path $request.Definition.guest.rootPath "runs\$($request.RunId)\$lane"
                $e.Lane = [pscustomobject]@{ RunId = $request.RunId; Image = $image; Verifier = ($lane -eq 'ReleaseVerifier')
                    VerifierFlags = $request.Options.ExpectedVerifierFlags; Address = "192.168.1.$($i + 1)"
                    ServerAddress = '192.168.1.1'; ClientAddress = '192.168.1.2'; Root = $stage
                    Exe = Join-Path $stage $image; Pdb = Join-Path $stage 'ctsTraffic.pdb'
                    ExeHash = $item.exe.sha256; PdbHash = $item.pdb.sha256
                    Debugger = $request.Options.Debugger; DebuggerHash = $request.Options.ExpectedDebuggerSha256
                    MinFreeGiB = $request.Options.MinFreeGiB }
                $observation = Get-VmGuestObservation $e.Session $e.Lane '' $e.Boot
                if (-not $e.Boot) { $e.Boot = $observation.Boot; $e.AdmittedUtc = $observation.GuestUtc }
                Write-VmJson (Join-Path $request.RunRoot "$lane-$($e.Name)-admission.json") $observation
                Update-VmController
                if ($request.Options.Preflight) { continue }
                $e.Stage = $stage
                $e.Marker = Join-Path $stage 'run-marker.json'
                $null = Invoke-CtsGuestCommand -GuestSession $e.Session -Operation ReserveStage -ArgumentList @($stage, $request.RunId, $e.Boot) -ScriptBlock {
                    param($stage, $runId, $boot)
                    if (Test-Path -LiteralPath $stage) { throw 'Guest flavor directory already exists' }
                    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                    try { $sid = $identity.User } finally { $identity.Dispose() }
                    $acl = [Security.AccessControl.DirectorySecurity]::new()
                    $acl.SetOwner($sid); $acl.SetAccessRuleProtection($true, $false)
                    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
                    $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
                    if ($aclExt -and $aclExt.GetMethod('CreateDirectory', [type[]]@([Security.AccessControl.DirectorySecurity], [string]))) {
                        $null = $aclExt::CreateDirectory($acl, $stage)
                    } elseif ($aclExt -and $aclExt.GetMethod('Create', [type[]]@([IO.DirectoryInfo], [Security.AccessControl.DirectorySecurity]))) {
                        $aclExt::Create([IO.DirectoryInfo]::new($stage), $acl)
                    } else {
                        $null = [IO.Directory]::CreateDirectory($stage, $acl)
                    }
                    [IO.File]::WriteAllText((Join-Path $stage 'run-marker.json'), (@{ RunId = $runId; Boot = $boot } | ConvertTo-Json))
                }
                foreach ($path in @($request.Harness, $request.PeerHelper, $request.Helper, $item.exe.path, $item.pdb.path)) {
                    Copy-CtsToGuest -GuestSession $e.Session -Path $path -Destination $stage
                    Update-VmController
                }
                $e.Pins = @()
                foreach ($path in @($request.Harness, $request.PeerHelper, $request.Helper, $item.exe.path, $item.pdb.path)) {
                    $remotePath = Join-Path $stage (Split-Path -Leaf $path)
                    $e.Pins += [pscustomobject]@{ Path = $remotePath; Hash = (Get-FileHash -LiteralPath $path).Hash }
                }
                $null = Invoke-CtsGuestCommand -GuestSession $e.Session -Operation PinStagedArtifacts -ArgumentList @($e.Pins, $e.Lane) -ScriptBlock {
                    param($pins, $lane)
                    foreach ($p in $pins) { if ((Get-FileHash -LiteralPath $p.Path).Hash -ne $p.Hash) { throw 'Staged pin mismatch' } }
                    $source = Join-Path $lane.Root 'ctsTraffic.exe'
                    if ($lane.Verifier) { Copy-Item -LiteralPath $source -Destination $lane.Exe -ErrorAction Stop }
                    if ((Get-FileHash -LiteralPath $lane.Exe).Hash -ne $lane.ExeHash -or
                        (Get-FileHash -LiteralPath $lane.Pdb).Hash -ne $lane.PdbHash) { throw 'Renamed image/symbol pin mismatch' }
                }
                $e.Pins += [pscustomobject]@{ Path = $e.Lane.Exe; Hash = $item.exe.sha256 }
                Update-VmController
            }
            if ($request.Options.Preflight) { continue }
            $script:controllerFlavor = $lane; $script:controllerPhase = 'Lease rehearsal'; $script:controllerRow = '-'
            Invoke-VmLeaseRehearsal $lane
            Invoke-VmRecordedRun $matrix[4] $lane Smoke $result
            foreach ($phase in 'Baseline', 'Failure') {
                if ($Mode -eq 'Baseline' -and $phase -eq 'Failure') { continue }
                foreach ($case in @($matrix | Where-Object { [string]$_.Row -in $Row.Split(',') })) {
                    Invoke-VmRecordedRun $case $lane $phase $result
                }
            }
        }
        $failed = @($result.Runs | Where-Object Result -ne 'PASS').Count
        $result.Result = if ($failed) { 'FAIL' } else { 'PASS' }
        $result.Dump = Get-VmRunDumpStatus $result.Runs
    } catch {
        $result.Result = if ($script:allWorkers.Count) { 'FAIL' } else { 'BLOCKED' }
        $result.StopReason = $_.Exception.Message
        $result.StoppedAt = [ordered]@{
            Flavor = $script:controllerFlavor; Phase = $script:controllerPhase; Row = $script:controllerRow
        }
        $incidents = @(Get-VmGuestIncidents $credential)
        if ($incidents.Count) {
            foreach ($incident in $incidents | Where-Object Kind -eq 'BUGCHECK') {
                $ids = @($script:rowWorkers | Where-Object {
                    $_.Endpoint.VmId -eq $incident.VmId -and $_.ProductObserved -and $_.Last.State -notin 'Exited', 'Failed'
                } | ForEach-Object { $_.Id })
                $incident | Add-Member -NotePropertyName InterruptedWorkerIds -NotePropertyValue $ids
            }
            $result.GuestIncidents = $incidents
            $held = @($incidents | ForEach-Object { "$($_.VM): $($_.Kind)" }) -join ', '
            $result.StopReason = "Guest hold ($held). $($result.StopReason)"
        }
        if (-not (Stop-VmRow) -or $incidents.Count) { $result.Cleanup = 'UNKNOWN'; $result.Result = 'UNKNOWN' }
        $dumpFailed = $false; $sawCrash = $false
        foreach ($w in $script:rowWorkers) {
            if (-not $w.Collected -and $w.Last.State -in 'Exited', 'Failed' -and $w.Last.Cleanup -eq 'CONFIRMED') {
                try { $w.Collected = Receive-VmWorker $w }
                catch { Write-Warning "Collection incomplete for $($w.Id): $($_.Exception.Message)" }
            }
            if ($w.Last.Crash) {
                $sawCrash = $true
                if (-not $w.Collected -or $w.Last.Dump -ne 'COLLECTED') { $dumpFailed = $true }
            }
            if ($w.Last.PSObject.Properties['Dump'] -and $w.Last.Dump -eq 'COLLECTION_FAILED') { $dumpFailed = $true }
        }
        $interruptedDump = if ($dumpFailed) { 'COLLECTION_FAILED' } elseif ($sawCrash) { 'COLLECTED' } else { 'NOT_REQUIRED' }
        if ($script:controllerPhase -in 'Smoke', 'Baseline', 'Failure' -and -not @($result.Runs | Where-Object {
            $_.Flavor -eq $script:controllerFlavor -and $_.Phase -eq $script:controllerPhase -and $_.Row -eq $script:controllerRow
        }).Count) {
            $result.Runs += [pscustomobject]@{ Result = $result.Result; Flavor = $script:controllerFlavor
                Phase = $script:controllerPhase; Row = $script:controllerRow; Baseline = $script:controllerPhase -ne 'Failure'
                Cleanup = $result.Cleanup; Dump = $interruptedDump }
        }
        $result.Dump = Get-VmRunDumpStatus (@($result.Runs) + @{ Dump = $interruptedDump })
    } finally {
        foreach ($e in $script:endpoints) { if ($e.Session) { Remove-PSSession -Session $e.Session.Session -ErrorAction SilentlyContinue } }
        $credential = $null
        $result.ExitCode = Get-VmExitCode ([pscustomobject]$result)
        Write-VmJson (Join-Path $request.RunRoot 'controller-result.json') $result
    }
    return [pscustomobject]$result
}

function Invoke-VmGuest {
    $operator = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $script:operatorSid = $operator.User.Value } finally { $operator.Dispose() }
    $lane = $request.Lane
    $directory = $request.Directory
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $job = $null; $activity = $null; $pinHandles = @(); $reason = ''; $cleanup = 'UNKNOWN'; $dump = 'NOT_REQUIRED'
    $peer = @{ Role = $request.Role; Directory = $directory; Process = $null; Debuggee = $null; InitialId = 0
        DebuggeeId = 0; DebuggeeStart = ''; LiveCrash = $false; LimitMs = $request.LimitMs; StartedAtMs = 0L
        StartUpperMs = $null; CutoffLowerMs = $null; CutoffUpperMs = $null; LastNoCutoffMs = 0L; Forced = $false
        DebugTail = @{ Offset = 0L; Fragment = '' }; ErrorTail = @{ Offset = 0L; Fragment = '' }
        ProductTail = @{ Offset = 0L; Fragment = '' }; VmResumed = $false; VmVerifier = $false }
    $identity = $null; $lastSequence = 0L; $expired = 0
    $receipt = [ordered]@{ RunId = $request.RunId; WorkerId = $request.WorkerId; Flavor = $request.Flavor; Row = $request.Row
        VmId = $request.VmId; Boot = $request.Boot; Epoch = $request.WorkerId
        Operation = 'CdbPeer'; State = 'Failed'; ProcessIdentity = $null; Ready = $false; Verifier = $false
        ExitCode = $null; CdbExit = $null; Cleanup = 'UNKNOWN'; Dump = 'NOT_REQUIRED'; Crash = $false
        ExpiredReason = 0; TimedOut = $false; Reason = ''; Artifacts = @(); EvidencePaths = @() }
    try {
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
        $marker = Read-VmJson $request.Marker
        if ($boot -ne $request.Boot -or $marker.Boot -ne $boot -or $marker.RunId -ne $request.RunId) { throw 'Worker boot/run marker mismatch' }
        foreach ($pin in $request.Pins) {
            Assert-ProtectedPath $pin.Path
            Assert-VmHash $pin.Path $pin.Hash
            $pinHandles += [IO.File]::Open($pin.Path, 'Open', 'Read', 'Read')
        }
        Assert-ProtectedPath $lane.Debugger
        Assert-VmHash $lane.Debugger $lane.DebuggerHash
        $pinHandles += [IO.File]::Open($lane.Debugger, 'Open', 'Read', 'Read')
        Assert-PeMachine $lane.Debugger 0x8664
        Assert-PeMachine $lane.Exe 0x8664
        $debugger = $lane.Debugger
        $debuggerBin = Split-Path -Parent $debugger
        # CDB reports the original PE image name even when IFEO requires a renamed executable.
        $symbolImage = 'ctsTraffic.exe'
        $module = [IO.Path]::GetFileNameWithoutExtension($symbolImage)
        $commands = @(Get-DebugCommands)
        $resumeAt = $commands.Count - 2
        $commands = @($commands[0..($resumeAt - 1)]) + @('.symopt-0x40', ".reload /f $symbolImage", "lmv m $module")
        $commandPath = Join-Path $directory 'debugger.txt'
        Set-Content -Encoding Ascii -LiteralPath $commandPath -Value $commands
        $args = @('-snul', '-sins', '-failinc', '-noshell', '-nosqm', '-netsyms:no', '-o', '-y', $lane.Root, '-cf', $commandPath, $lane.Exe) + @($request.Arguments)
        Write-VmJson (Join-Path $directory 'launch.json') @{ Request = $request.WorkerId; Arguments = $args; Boot = $boot }
        Initialize-DuplexJobApi
        if ([DateTime]::UtcNow -gt [DateTime]::Parse($request.LatestStartUtc).ToUniversalTime() -or
            [Diagnostics.Stopwatch]::GetTimestamp() -gt $request.LatestStartQpc) { throw 'Launch reservation expired; no CDB started' }
        $remainingHard = [int]($request.HardMs - $clock.ElapsedMilliseconds)
        if ($remainingHard -le 0 -or ($request.Rehearsal -and $remainingHard -le $request.HeartbeatMs)) {
            throw 'No safe worker lifetime remains'
        }
        $prefix = Join-Path $directory $request.Role
        $statusName = "$($request.Role)-status.csv"
        $connectionsName = "$($request.Role)-connections.log"
        $names = @('heartbeat.json', 'crash.dmp', "$($request.Role)-stdout.log", "$($request.Role)-stderr.log")
        if ($request.LimitMs -gt 0) { $names += $statusName }
        $activity = [CtsDuplex.FileActivity]::new($directory, [string[]]$names)
        $peer.StartedAtMs = $clock.ElapsedMilliseconds
        $peer.LastNoCutoffMs = $peer.StartedAtMs
        $job = [CtsDuplex.OwnedJob]::new($debugger, (ConvertTo-VmArguments $args), $directory,
            "$prefix-stdout.log", "$prefix-stderr.log", $remainingHard, [int]$request.HeartbeatMs, $true)
        $dump = 'COLLECTION_FAILED'
        $peer.Process = [Diagnostics.Process]::GetProcessById([int]$job.Pid)
        $null = $peer.Process.Handle
        if ($peer.Process.StartTime.ToUniversalTime() -ne $job.CreationUtc -or
            $peer.Process.MainModule.FileName -ne $debugger -or -not $job.Contains($peer.Process.Handle)) {
            throw 'CDB wrapper does not match the retained original process/job identity'
        }
        $receipt.CdbPid = $job.Pid
        $crashDeadline = [long]$request.HardMs
        $timeLimitDeadline = $peer.StartedAtMs + $request.LimitMs + 1000L * $WatchdogSeconds
        $watchCutoffAt = $peer.StartedAtMs + $request.LimitMs - 1000
        $lastStatus = ''
        while ($true) {
            $heartbeatPath = Join-Path $directory 'heartbeat.json'
            $heartbeat = Read-VmJson $heartbeatPath -Poll
            if ($heartbeat) {
                if ($heartbeat.RunId -ne $request.RunId -or $heartbeat.WorkerId -ne $request.WorkerId) { throw 'Heartbeat identity mismatch' }
                if ([long]$heartbeat.Sequence -gt $lastSequence) {
                    $lastSequence = [long]$heartbeat.Sequence
                    $job.RenewLease()
                    if ($heartbeat.Stop) {
                        $receipt.TimedOut = $heartbeat.TimedOut
                        $reason = if ($receipt.TimedOut) { 'Host run deadline expired' } else { 'Host requested scoped stop' }
                        $peer.Forced = $true
                        $job.Stop()
                    }
                }
            }
            $empty = $job.Empty
            try { Update-StressPeer $peer $clock $lane.Exe }
            catch {
                if (-not $reason) { $reason = $_.Exception.Message }
                if (-not $empty -and -not $peer.LiveCrash) { $job.Stop(); $peer.Forced = $true }
            }
            if ($peer.Debuggee -and -not $identity) {
                if (-not $job.Contains($peer.Debuggee.Handle)) { throw 'Reported debuggee is not in this worker job' }
                $identity = [pscustomobject]@{ Pid = $peer.DebuggeeId; CreationUtc = $peer.DebuggeeStart
                    ImagePath = $lane.Exe; ImageSha256 = $lane.ExeHash }
                if (-not $empty -and -not $reason -and -not $peer.LiveCrash) { $job.ResumeDebuggee() }
            }
            if ($empty) { break }
            $now = $clock.ElapsedMilliseconds
            $wakeAt = $now + 5000
            if ($peer.LiveCrash) {
                if (-not $receipt.Crash) { $crashDeadline = [Math]::Min($crashDeadline, $now + 1000L * $DumpGraceSeconds) }
                $receipt.Crash = $true
                if ($now -ge $crashDeadline) { $job.Stop(); $peer.Forced = $true }
                else { $wakeAt = [Math]::Min($wakeAt, $crashDeadline) }
            } elseif (-not $request.Rehearsal -and $request.LimitMs -gt 0) {
                if ($now -ge $timeLimitDeadline) {
                    $receipt.TimedOut = $true
                    $reason = 'Post-TimeLimit watchdog expired'; $job.Stop(); $peer.Forced = $true
                }
                else { $wakeAt = [Math]::Min($wakeAt, $timeLimitDeadline) }
            }
            if ($peer.VmResumed -and $peer.VmVerifier -ne $lane.Verifier) {
                $reason = 'Actual verifier presence/absence did not match flavor'
                $job.Stop(); $peer.Forced = $true
            }
            $status = [ordered]@{
                RunId = $request.RunId; WorkerId = $request.WorkerId; State = 'Running'; ProcessIdentity = $identity
                Crash = $peer.LiveCrash; CdbPid = $job.Pid; Cleanup = 'UNKNOWN'; Reason = $reason; Ready = $peer.VmResumed
                Verifier = $peer.VmVerifier; VmId = $request.VmId; Boot = $request.Boot; Flavor = $request.Flavor
                Row = $request.Row; Epoch = $request.WorkerId; Operation = 'CdbPeer'; ExitCode = $null; EvidencePaths = @()
            }
            $statusKey = $status | ConvertTo-Json -Depth 6 -Compress
            if ($statusKey -cne $lastStatus) {
                Write-VmJson (Join-Path $directory 'running.json') $status
                $lastStatus = $statusKey
            }
            if ($null -ne $peer.StartUpperMs) { $activity.Ignore($statusName) }
            if ($request.Role -eq 'client' -and $request.LimitMs -gt 0) {
                if ($null -ne $peer.CutoffUpperMs) { $activity.Ignore($connectionsName) }
                elseif ($now -ge $watchCutoffAt) { $activity.Watch($connectionsName) }
                else { $wakeAt = [Math]::Min($wakeAt, $watchCutoffAt) }
            }
            $target = if ($peer.Debuggee) { $peer.Debuggee.Handle } else { [IntPtr]::Zero }
            $activity.Wait($peer.Process.Handle, $target, [int][Math]::Max(1, $wakeAt - $clock.ElapsedMilliseconds))
        }
        $cleanup = 'CONFIRMED'
        $job.Complete()
        $expired = $job.ExpiredReason
        if ($expired) { $peer.Forced = $true; $reason = "Guest-local deadline/heartbeat expired ($expired)" }
        $receipt.CdbExit = [long]$job.ExitCode
        $debug = Read-DebuggerEvidence $peer
        $receipt.Crash = $receipt.Crash -or $debug.Crash
        $dump = if ($receipt.Crash) { if ($debug.Dump -eq 'Collected') { 'COLLECTED' } else { 'COLLECTION_FAILED' } } else { 'NOT_REQUIRED' }
        if ($dump -eq 'COLLECTED' -and -not (Test-VmFullDump (Join-Path $directory 'crash.dmp'))) { $dump = 'COLLECTION_FAILED' }
        $receipt.Ready = $peer.VmResumed; $receipt.Verifier = $debug.Verifier
        if ($debug.Verifier -ne $lane.Verifier) { $reason = 'Actual verifier presence/absence did not match flavor' }
        if (-not $identity -and -not $reason) { $reason = 'Creation-bound debuggee identity was never acquired' }
        if ($debug.Crash -and -not $reason) { $reason = 'Crash or debugger stop' }
        $receipt.ExitCode = $debug.TargetExit
        if (-not $reason -and -not $request.Rehearsal) {
            if ($debug.Diagnostic -or $debug.Initial -ne 1 -or $debug.Resume -ne 1 -or $debug.Exit -ne 1 -or
                $debug.InitialPid -ne $identity.Pid -or $debug.ExitPid -ne $identity.Pid -or
                ($receipt.CdbExit -ne 0 -and $receipt.CdbExit -ne $debug.TargetExit)) {
                $reason = 'Debugger/target exit evidence invalid'
            }
        }
        if (-not $reason -and -not $peer.Forced) { $receipt.State = 'Exited' }
    } catch { $reason = $_.Exception.Message }
    finally {
        if ($activity) { $activity.Dispose() }
        if ($job) {
            try {
                if (-not $job.Empty) { $job.Stop() }
                $wait = [Diagnostics.Stopwatch]::StartNew()
                while (-not $job.Empty -and $wait.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 50 }
                if ($job.Empty) { $cleanup = 'CONFIRMED' }
                $expired = $job.ExpiredReason
            } catch { $cleanup = 'UNKNOWN' }
            $job.Dispose()
        } elseif ($reason -notmatch 'CleanupUnknown:') { $cleanup = 'CONFIRMED' }
        if ($peer.Debuggee) { $peer.Debuggee.Dispose() }
        if ($peer.Process) { $peer.Process.Dispose() }
        foreach ($handle in $pinHandles) { $handle.Dispose() }
        $receipt.ProcessIdentity = $identity
        $receipt.Cleanup = $cleanup; $receipt.Dump = $dump; $receipt.ExpiredReason = $expired; $receipt.Reason = $reason
        $receipt.Forced = $peer.Forced
        $receipt.Artifacts = @(Get-ChildItem -LiteralPath $directory -File | Where-Object { $_.Name -notin 'result.json', 'heartbeat.json' -and $_.Extension -ne '.pending' } |
            ForEach-Object { [pscustomobject]@{ Name = $_.Name; Bytes = $_.Length; SHA256 = (Get-FileHash -LiteralPath $_.FullName).Hash } })
        $receipt.EvidencePaths = @($receipt.Artifacts | ForEach-Object { Join-Path $directory $_.Name })
        Write-VmJson (Join-Path $directory 'result.json') $receipt
    }
}

function Invoke-DuplexTwoVm {
    param($Options)
    $script:vmMayHaveWorkers = $false
    if ($Options.List -and $Options.Preflight) { throw 'Choose List or Preflight' }
    $flavors = @(if ($Options.Flavor -eq 'All') { 'Release', 'Debug', 'ReleaseVerifier' } else { $Options.Flavor })
    $selected = @($matrix | Where-Object { [string]$_.Row -in $Options.Row.Split(',') })
    if ($Options.List) {
        foreach ($lane in $flavors) {
            foreach ($phase in 'Baseline', 'Failure') {
                if ($Options.Mode -ne 'All' -and $Options.Mode -ne $phase) { continue }
                foreach ($case in $selected) {
                    [Console]::WriteLine(('{0} {1} row={2} fault={3} recvs={4} shutdown={5} pacing={6}; A=192.168.1.1:4444 B=192.168.1.2; total clients={7}' -f
                        $lane, $phase, $case.Row, $case.Fault, $case.Depth, $case.Shutdown, $case.Pacing, $Options.Connections))
                }
            }
        }
        return [pscustomobject]@{ Result = 'PASS'; Runs = @()
            Cleanup = 'CONFIRMED'; Dump = 'NOT_REQUIRED'; ExitCode = 0; Flavors = $flavors }
    }
    if ($Options.Mode -eq 'Failure' -or ($Options.Mode -eq 'All' -and
        ($selected.Count -ne 6 -or $Options.Row.Split(',').Count -ne 6))) { throw 'Live faults require scheduling all six controls and fault rows exactly once' }
    if ($Options.Connections -lt $Options.ClientInstances -or $Options.MaxLifetimeSeconds -le $Options.MinLifetimeSeconds -or
        $Options.DurationSeconds -lt $Options.MaxLifetimeSeconds + 4) { throw 'Invalid cohort budget/lifetime settings' }
    foreach ($name in 'BuildManifest', 'LabDefinitionPath', 'LabHelpersRoot', 'EvidenceRoot', 'Debugger') {
        if ($Options[$name] -notmatch '^[A-Za-z]:\\' -or $Options[$name] -match '["\x00-\x1f]') { throw "Absolute local $name required" }
    }
    if ([guid]$Options.ServerVMId -eq [guid]::Empty -or [guid]$Options.ClientVMId -eq [guid]::Empty -or
        $Options.ServerVMId -eq $Options.ClientVMId) { throw 'Two distinct explicitly pinned VM IDs required' }
    $Options.ServerVMId = ([guid]$Options.ServerVMId).ToString('D')
    $Options.ClientVMId = ([guid]$Options.ClientVMId).ToString('D')
    if ('ReleaseVerifier' -in $flavors -and -not $Options.ExpectedVerifierFlags) { throw 'Explicit ReleaseVerifier IFEO flags required' }
    $operator = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $script:operatorSid = $operator.User.Value } finally { $operator.Dispose() }
    foreach ($path in $PSCommandPath, (Join-Path $PSScriptRoot 'ctsTraffic_DuplexStress.ps1'),
        (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'), $Options.BuildManifest, $Options.LabDefinitionPath, $Options.EvidenceRoot) {
        Assert-ProtectedPath $path
    }
    Assert-VmHash $Options.LabDefinitionPath $Options.ExpectedLabDefinitionSha256
    $definitionText = Read-VmJson $Options.LabDefinitionPath
    $local = Join-Path $definitionText.labRoot 'lab.local.json'
    Assert-ProtectedPath $local
    Assert-VmHash $local $Options.ExpectedLocalConfigSha256
    foreach ($name in 'Lab.ps1', 'Credential.ps1', 'Transport.ps1') {
        Assert-ProtectedPath (Join-Path $Options.LabHelpersRoot "src\$name")
    }
    . (Join-Path $Options.LabHelpersRoot 'src\Lab.ps1')
    $definition = Get-CtsLabDefinition -Path $Options.LabDefinitionPath -LocalPath $local
    if ($definition.vm.count -ne 2 -or $definition.test.ctsTrafficPort -ne 4444 -or $definition.namePrefix -ne 'ctsRel') {
        throw 'Backend supports only the declared ctsRel two-guest TCP 4444 topology'
    }
    $null = Get-VmBuildInputs $Options
    . (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1')
    $runId = 'duplex-' + [guid]::NewGuid().ToString('N')
    $runRoot = Join-Path $Options.EvidenceRoot $runId
    Assert-ProtectedPath $definition.labRoot -SearchDirectory
    $admissionPath = Join-Path $definition.labRoot 'duplex-stress-admission.json'
    $admission = [IO.File]::Open($admissionPath, 'OpenOrCreate', 'ReadWrite', 'None')
    $job = $null; $request = $null; $admitted = $false
    $savedTemp = $env:TEMP; $savedTmp = $env:TMP
    $result = [ordered]@{ Result = 'UNKNOWN'; Runs = @()
        Cleanup = 'UNKNOWN'; Dump = 'NOT_REQUIRED'; ExitCode = 3; RunId = $runId }
    try {
        if ($admission.Length) {
            $reader = [IO.StreamReader]::new($admission, [Text.Encoding]::UTF8, $true, 1024, $true)
            try { $old = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($old.State -ne 'Completed' -or $old.Cleanup -ne 'CONFIRMED') { throw 'Durable lab admission is blocked; separate reconciliation required' }
        }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User } finally { $identity.Dispose() }
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($sid); $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
        if ($aclExt -and $aclExt.GetMethod('CreateDirectory', [type[]]@([Security.AccessControl.DirectorySecurity], [string]))) {
            $null = $aclExt::CreateDirectory($acl, $runRoot)
        } elseif ($aclExt -and $aclExt.GetMethod('Create', [type[]]@([IO.DirectoryInfo], [Security.AccessControl.DirectorySecurity]))) {
            $aclExt::Create([IO.DirectoryInfo]::new($runRoot), $acl)
        } else {
            $null = [IO.Directory]::CreateDirectory($runRoot, $acl)
        }
        $env:TEMP = $runRoot; $env:TMP = $runRoot
        Initialize-DuplexJobApi
        $state = [Text.Encoding]::UTF8.GetBytes((@{ RunId = $runId; State = 'Admitted'; Cleanup = 'UNKNOWN' } | ConvertTo-Json))
        $admission.Position = 0; $admission.SetLength(0); $admission.Write($state, 0, $state.Length); $admission.Flush($true)
        $admitted = $true
        $harnessOptions = @{}
        foreach ($name in 'Row', 'Mode', 'Seed', 'Connections', 'BaselineConnections', 'BaselineIterations', 'ClientInstances',
            'DurationSeconds', 'MinLifetimeSeconds', 'MaxLifetimeSeconds', 'StartupSeconds', 'DrainSeconds',
            'WatchdogSeconds', 'BaselineTimeoutSeconds', 'DumpGraceSeconds', 'MinFreeGiB') { $harnessOptions[$name] = $Options[$name] }
        $request = [ordered]@{ RunId = $runId; RunRoot = $runRoot; Options = $Options; HarnessOptions = $harnessOptions
            Definition = $definition; Flavors = $flavors; Helper = Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1'
            Harness = Join-Path $PSScriptRoot 'ctsTraffic_DuplexStress.ps1'; PeerHelper = Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'
            BlockFile = Join-Path $runRoot 'launch-block.json'; Pins = @() }
        foreach ($path in @($request.Helper, $request.Harness, $request.PeerHelper) +
            @('Lab.ps1', 'Credential.ps1', 'Transport.ps1' | ForEach-Object { Join-Path $Options.LabHelpersRoot "src\$_" })) {
            Assert-ProtectedPath $path
            $request.Pins += @{ Path = $path; Hash = (Get-FileHash -LiteralPath $path).Hash }
        }
        $requestPath = Join-Path $runRoot 'controller-request.json'
        Write-VmJson $requestPath $request
        $requestHash = (Get-FileHash -LiteralPath $requestPath).Hash
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $args = ConvertTo-VmArguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $request.Helper,
            '-Internal', 'Controller', '-RequestPath', $requestPath, '-RequestSha256', $requestHash)
        $hardMs = [int][Math]::Min([int]::MaxValue, 1000L * (600 + $flavors.Count *
            (180 + 7 * ($Options.BaselineTimeoutSeconds + $Options.StartupSeconds + $Options.DumpGraceSeconds + 35) +
                6 * ($Options.DurationSeconds + $Options.StartupSeconds +
                $Options.DrainSeconds + $Options.WatchdogSeconds + $Options.DumpGraceSeconds + 30))))
        $script:vmMayHaveWorkers = $true
        $job = [CtsDuplex.OwnedJob]::new($ps, $args, $runRoot,
            (Join-Path $runRoot 'controller-stdout.log'), (Join-Path $runRoot 'controller-stderr.log'), $hardMs, 60000)
        $progress = [Diagnostics.Stopwatch]::StartNew(); $last = 0L; $latest = $null
        while (-not $job.Empty) {
            $beat = Join-Path $runRoot 'controller-heartbeat.json'
            $b = Read-VmJson $beat -Poll
            if ($b) {
                if ($b.RunId -ne $runId) { throw 'Controller heartbeat identity mismatch' }
                if ([long]$b.Sequence -gt $last) { $last = [long]$b.Sequence; $latest = $b; $job.RenewLease() }
            }
            if ($job.ExpiredReason) { throw 'Controller monitoring/deadline lost; guest leases must self-stop' }
            if ($latest -and $progress.Elapsed.TotalMinutes -ge 5) {
                Write-Host ("{0}: {1} {2}, row {3}; {4} rows completed. Evidence: {5}" -f
                    $runId, $latest.Flavor, $latest.Phase, $latest.Row, $latest.CompletedRows, $runRoot)
                $progress.Restart()
            }
            Start-Sleep -Seconds 5
        }
        $job.Complete()
        if ($job.ExpiredReason) { throw 'Controller lifetime/heartbeat expired before completion' }
        $result = Read-VmJson (Join-Path $runRoot 'controller-result.json')
        if ($result.RunId -ne $runId -or $job.ExitCode -ne $result.ExitCode -or
            $result.ExitCode -ne (Get-VmExitCode $result)) { throw 'Controller result/exit contract mismatch' }
    } catch {
        $unknown = $job -or -not $admitted -or $_.Exception.Message -match 'CleanupUnknown:'
        $result = [ordered]@{ Result = $(if ($unknown) { 'UNKNOWN' } else { 'BLOCKED' })
            Runs = @(); StopReason = $_.Exception.Message
            Cleanup = $(if ($unknown) { 'UNKNOWN' } else { 'CONFIRMED' })
            Dump = $(if ($job) { 'COLLECTION_FAILED' } else { 'NOT_REQUIRED' })
            ExitCode = $(if ($unknown) { 3 } else { 2 }); RunId = $runId }
        if ($request) { Write-VmJson $request.BlockFile $result }
        if ($job) {
            try {
                $completed = Read-VmJson (Join-Path $runRoot 'completed-runs.json') -Poll
                if ($completed) { $result.Runs = @($completed.Runs) }
                $beat = Read-VmJson (Join-Path $runRoot 'controller-heartbeat.json') -Poll
                if ($beat -and $beat.RunId -eq $runId) {
                    $result.StoppedAt = $beat | Select-Object Flavor, Phase, Row
                    if ($beat.Phase -in 'Smoke', 'Baseline', 'Failure' -and -not @($result.Runs | Where-Object {
                        $_.Flavor -eq $beat.Flavor -and $_.Phase -eq $beat.Phase -and $_.Row -eq $beat.Row
                    }).Count) {
                        $result.Runs += [pscustomobject]@{ Result = 'UNKNOWN'; Flavor = $beat.Flavor
                            Phase = $beat.Phase; Row = $beat.Row; Baseline = $beat.Phase -ne 'Failure'
                            Cleanup = 'UNKNOWN'; Dump = 'UNKNOWN' }
                    }
                }
            } catch { Write-Warning "Could not recover the controller's run summaries: $($_.Exception.Message)" }
        }
    } finally {
        if ($job) { $job.Dispose() }
        try {
            if ($admitted) {
                $completed = $result.Cleanup -eq 'CONFIRMED' -and $result.Result -in 'PASS', 'FAIL' -and
                    -not ([pscustomobject]$result).PSObject.Properties['StoppedAt']
                $stopReason = ([pscustomobject]$result).PSObject.Properties['StopReason']
                $state = [Text.Encoding]::UTF8.GetBytes((@{ RunId = $runId; State = $(if ($completed) { 'Completed' } else { 'Blocked' })
                    Cleanup = $result.Cleanup; EvidenceRoot = $runRoot
                    Reason = $(if ($stopReason) { $stopReason.Value }) } | ConvertTo-Json))
                $admission.Position = 0; $admission.SetLength(0); $admission.Write($state, 0, $state.Length); $admission.Flush($true)
            }
        } finally { $admission.Dispose(); $env:TEMP = $savedTemp; $env:TMP = $savedTmp }
        if (Test-Path -LiteralPath $runRoot) {
            $summary = [ordered]@{}
            foreach ($property in ([pscustomobject]$result).PSObject.Properties) { $summary[$property.Name] = $property.Value }
            $peers = [Collections.Generic.List[object]]::new()
            try { Get-VmPeerEvidence $runRoot $runId -GuestIncidents $summary['GuestIncidents'] | ForEach-Object { $peers.Add($_) } }
            catch { $summary.PeerEvidenceError = $_.Exception.Message }
            $groups = Group-VmPeerEvidence $peers.ToArray()
            try { $summary.Workloads = @(Get-VmWorkloadResults $groups.Workloads $runRoot ([pscustomobject]$result)) }
            catch {
                $summary.PeerEvidenceError = $_.Exception.Message
                $summary.Workloads = $groups.Workloads
            }
            $summary.Runs = @(Get-VmRunSummaries $result.Runs $summary.Workloads)
            $summary.Rehearsals = $groups.Rehearsals
            $summary.UnpairedClients = $groups.UnpairedClients
            $summary.FieldDescriptions = Get-VmResultFieldDescriptions
            $result = [pscustomobject]$summary
            Write-VmJson (Join-Path $runRoot 'supervisor-result.json') $result
        }
    }
    return [pscustomobject]$result
}

if (-not $Library) {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    Assert-VmHash $RequestPath $RequestSha256
    $request = Read-VmJson $RequestPath
    foreach ($pin in $request.Pins) { Assert-VmHash $pin.Path $pin.Hash }
    $harnessOptions = @{}
    foreach ($p in $request.HarnessOptions.PSObject.Properties) { $harnessOptions[$p.Name] = $p.Value }
    $env:TEMP = if ($Internal -eq 'Guest') { $request.Directory } else { $request.RunRoot }
    $env:TMP = $env:TEMP
    . $request.Harness @harnessOptions -WorkerLibrary
    . $request.PeerHelper
    if ($Internal -eq 'Guest') { Invoke-VmGuest }
    elseif ($Internal -eq 'Controller') {
        $result = Invoke-VmController
        exit $result.ExitCode
    } else { throw 'Explicit internal role required' }
}
