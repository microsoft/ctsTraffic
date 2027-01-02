#Requires -Version 5.1
<#
Purpose:
    Dot-sourced internal live-lab adapter and runner library for Roadmap Step 4
    (G1B clean-baseline live characterization over PowerShell Direct). Connects
    G1bSeriesOrchestrator.ps1 (Invoke-CtsG1bOfflineSeries -Apply) to real Hyper-V
    guests (ctsRel-A / ctsRel-B) via PilotConnectedGuardian.ps1, the singleton
    host admission store (guarding the persistent Server), and per-slot
    PilotHostAdmissionStore + PilotConnectedGuardian instances (guarding
    client-0..client-5). Provides:
    - New-CtsG1bLiveClock: Stopwatch-backed monotonic clock with bounded-slice
      WaitMs and periodic Server guardian lease renewal ticks.
    - New-CtsG1bLiveApproval / Test-CtsG1bLiveApproval: ECDSA P-256 signed
      live G1B approvals built from the checked-in schema v2 scenario
      (scenarios\g1b-clean-baseline.v3.json) through Resolve-CtsScenarioPlan,
      binding planSha256 and architecture, enforcing Channel='Direct' and the
      exact workload arguments. Live execution requires the snapshot bytes and
      run ID and re-derives the plan to check the approval.
    - Get-CtsG1bHostResourceTelemetry: Host CPU/RAM and Hyper-V Dynamic Memory
      telemetry collector at every snapshot point.
    - Get-CtsG1bLiveSnapshotBundle / Get-CtsG1bLiveClientSample /
      Test-CtsG1bLiveQuiescence / Test-CtsG1bLiveHealth: Bounded PowerShell
      Direct guest collectors failing closed on null/timed-out probes.
    - New-CtsG1bLiveAdapters / Invoke-CtsG1bLiveSeries /
      Invoke-CtsG1bLiveFailureCleanupRehearsal /
      Test-CtsG1bServerResetProvenance: Complete 11-adapter orchestrator
      integration, live provenance gate (including -TimeLimit
      ErrorNotAllDataTransferred / 10053 slot/socket provenance), verified artifact
      copy, and bounded cleanup/reconciliation rehearsal.

Preconditions:
    - Windows PowerShell 5.1 (.NET Framework 4.8) or PowerShell 7+ on Windows.
    - CtsReliability module functions and sibling Pilot libraries
      (PilotCustodyNative, PilotOriginalProcessHandle, PilotFiniteFence,
      PilotHostAdmissionStore, PilotHostAdmissionWrapper, PilotGuestReservation,
      PilotSuspendedLaunch, PilotTransportAuth, PilotConnectedLaunch) loaded.
    - Machine-scoped live runs require elevation, enrolled singleton host store
      at HKLM:\SOFTWARE\ctsReliability\HostEnrollment, Hyper-V VMs, and
      <guest.rootPath>\tools\ctsTraffic.exe matching BinarySha256.
    - User-scoped offline tests may set RequireMachineScope=$false with an
      HKCU:\Software\ctsReliability-Test\... singleton path.

Post-conditions:
    - Dot-sourcing defines internal functions only and performs no VM, registry,
      process, or filesystem I/O.
    - Never exports functions from CtsReliability.psm1.
    - Persists host-telemetry.json, copied verified traffic artifacts under
      <hostRunDir>\evidence\, and live-series-result.json on live runs.
    - Records PositiveExit / PreLaunchAborted / Loss in host admission stores
      and blocks retry on uncertain start or stop until signed reconciliation.
#>

function New-CtsG1bLiveClock {
    [CmdletBinding()]
    param(
        [AllowNull()][scriptblock]$OnWaitTick = $null,
        [ValidateRange(1000, 60000)][long]$TickIntervalMs = 15000L,
        [ValidateRange(1000, 30000)][long]$GuardTailMs = 5000L
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $state = @{
        stopwatch      = $sw
        lastTickAtMs   = 0L
        tickIntervalMs = $TickIntervalMs
        guardTailMs    = $GuardTailMs
        onWaitTick     = $OnWaitTick
    }

    $getElapsedMs = {
        return [long]$state.stopwatch.ElapsedMilliseconds
    }.GetNewClosure()

    $waitMs = {
        param([long]$DelayMs)
        if ($DelayMs -le 0L) { return }
        $startMs = [long]$state.stopwatch.ElapsedMilliseconds
        $targetMs = $startMs + $DelayMs
        while ($true) {
            $nowMs = [long]$state.stopwatch.ElapsedMilliseconds
            $remainingMs = $targetMs - $nowMs
            if ($remainingMs -le 0L) { break }
            if ($null -ne $state.onWaitTick -and
                $remainingMs -ge $state.guardTailMs -and
                ($nowMs - $state.lastTickAtMs) -ge $state.tickIntervalMs) {
                $state.lastTickAtMs = $nowMs
                & $state.onWaitTick $nowMs $remainingMs
                $nowMs = [long]$state.stopwatch.ElapsedMilliseconds
                $remainingMs = $targetMs - $nowMs
                if ($remainingMs -le 0L) { break }
            }
            $slice = [int][Math]::Min(1000L, $remainingMs)
            if ($slice -gt 0) {
                [System.Threading.Thread]::Sleep($slice)
            }
        }
    }.GetNewClosure()

    return [pscustomobject]@{
        Stopwatch    = $sw
        GetElapsedMs = $getElapsedMs
        WaitMs       = $waitMs
    }
}

function ConvertTo-CtsG1bLiveCanonicalApproval {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Approval)

    $reqStrings = @(
        'purpose', 'canonicalFormat', 'channel', 'runId', 'attemptId', 'endpointId',
        'scenarioId', 'architecture', 'planSha256', 'snapshotId', 'snapshotSha256', 'binarySha256', 'executable',
        'serverVMName', 'clientVMName', 'serverAddress', 'clientAddress',
        'hostLabRoot', 'hostRunDirectory', 'guestRunDirectory'
    )
    foreach ($k in $reqStrings) {
        $v = Get-CtsPropValue $Approval $k
        if ($v -isnot [string] -or [string]::IsNullOrWhiteSpace($v) -or $v -cmatch '[\x00-\x1f\x7f-\uffff|]') {
            throw "G1B live approval field '$k' must be non-empty printable ASCII without '|'."
        }
    }
    $rawSrvArgs = Get-CtsPropValue $Approval 'serverArguments'
    $srvArgs = if ($null -eq $rawSrvArgs) { @() } else { @($rawSrvArgs) }
    if ($srvArgs.Count -eq 0) { throw 'G1B live approval serverArguments must be non-empty.' }
    foreach ($tok in $srvArgs) {
        if ($tok -isnot [string] -or [string]::IsNullOrWhiteSpace($tok) -or $tok -cmatch '[\x00-\x1f\x7f-\uffff|\u001f]') {
            throw 'G1B live approval serverArguments contains an invalid token.'
        }
    }
    $rawCliSlots = Get-CtsPropValue $Approval 'clientSlots'
    $cliSlots = if ($null -eq $rawCliSlots) { @() } else { @($rawCliSlots) }
    if ($cliSlots.Count -ne 6) { throw 'G1B live approval clientSlots must contain exactly 6 slot argument vectors.' }
    $slotStrings = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt 6; $i++) {
        $slotArgs = @($cliSlots[$i])
        if ($slotArgs.Count -eq 0) { throw "G1B live approval clientSlots[$i] must be non-empty." }
        foreach ($tok in $slotArgs) {
            if ($tok -isnot [string] -or [string]::IsNullOrWhiteSpace($tok) -or $tok -cmatch '[\x00-\x1f\x7f-\uffff|\u001f]') {
                throw "G1B live approval clientSlots[$i] contains an invalid token."
            }
        }
        $slotStrings.Add(($slotArgs -join ([char]0x1F)))
    }

    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $approvedFlag = Get-CtsPropValue $Approval 'approved'
    $reqMachine = Get-CtsPropValue $Approval 'requireMachineScope'
    $versionVal = Get-CtsPropValue $Approval 'version'
    $epochVal = Get-CtsPropValue $Approval 'epoch'
    $scVerVal = Get-CtsPropValue $Approval 'scenarioVersion'
    $wdVal = Get-CtsPropValue $Approval 'watchdogMs'

    $parts = @(
        'CTSG1B2',
        'LiveSeriesApproval',
        ([int]$versionVal).ToString($inv),
        $(if ([bool]$approvedFlag) { 'true' } else { 'false' }),
        [string](Get-CtsPropValue $Approval 'channel'),
        $(if ([bool]$reqMachine) { 'true' } else { 'false' }),
        ([guid](Get-CtsPropValue $Approval 'runId')).ToString('N'),
        ([guid](Get-CtsPropValue $Approval 'attemptId')).ToString('N'),
        ([long]$epochVal).ToString($inv),
        [string](Get-CtsPropValue $Approval 'endpointId'),
        [string](Get-CtsPropValue $Approval 'scenarioId'),
        ([int]$scVerVal).ToString($inv),
        ([long]$wdVal).ToString($inv),
        [string](Get-CtsPropValue $Approval 'architecture'),
        [string](Get-CtsPropValue $Approval 'planSha256'),
        [string](Get-CtsPropValue $Approval 'snapshotId'),
        ([string](Get-CtsPropValue $Approval 'snapshotSha256')).ToUpperInvariant(),
        ([string](Get-CtsPropValue $Approval 'binarySha256')).ToUpperInvariant(),
        [string](Get-CtsPropValue $Approval 'executable'),
        [string](Get-CtsPropValue $Approval 'serverVMName'),
        [string](Get-CtsPropValue $Approval 'clientVMName'),
        [string](Get-CtsPropValue $Approval 'serverAddress'),
        [string](Get-CtsPropValue $Approval 'clientAddress'),
        [string](Get-CtsPropValue $Approval 'hostLabRoot'),
        [string](Get-CtsPropValue $Approval 'hostRunDirectory'),
        [string](Get-CtsPropValue $Approval 'guestRunDirectory'),
        ($srvArgs -join ([char]0x1F)),
        ($slotStrings.ToArray() -join ';')
    )
    return ($parts -join '|')
}

# The one place the G1B live argument vectors are written down: New- checks the translator output against it before
# signing and Test- checks a signed approval against it.
function Get-CtsG1bLiveExpectedArguments {
    param(
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][string]$ClientAddress,
        [Parameter(Mandatory)][int]$Port,
        [Parameter(Mandatory)][long]$WatchdogMs,
        [Parameter(Mandatory)][string]$GuestRunDirectory
    )
    return @{
        server = [string[]]@(
            "-Listen:$ServerAddress", "-Port:$Port", '-Protocol:tcp', '-IO:iocp', '-Pattern:duplex', '-Verify:data',
            '-Transfer:1073741824', "-TimeLimit:$WatchdogMs", '-StatusUpdate:5000',
            "-ConnectionFilename:$GuestRunDirectory\server-connection.csv",
            "-StatusFilename:$GuestRunDirectory\server-status.csv")
        clientSlots = @(
            for ($i = 0; $i -lt 6; $i++) {
                , [string[]]@(
                    "-Port:$Port", '-Connections:8', "-Target:$ServerAddress", "-Bind:$ClientAddress", '-Protocol:tcp',
                    '-IO:iocp', '-Pattern:duplex', '-Verify:data', '-Transfer:1073741824', '-TimeLimit:300000',
                    '-StatusUpdate:5000',
                    "-ConnectionFilename:$GuestRunDirectory\client-$i-connection.csv",
                    "-StatusFilename:$GuestRunDirectory\client-$i-status.csv")
            })
    }
}

function Assert-CtsG1bLiveArgumentVector {
    param([AllowNull()][object[]]$Actual, [string[]]$Expected, [string]$Name)
    if (@($Actual).Count -ne $Expected.Count) { throw "G1B live approval $Name does not match the G1B argument contract." }
    for ($a = 0; $a -lt $Expected.Count; $a++) {
        if ($Actual[$a] -isnot [string] -or $Actual[$a] -cne $Expected[$a]) {
            throw "G1B live approval $Name mismatch at index $a."
        }
    }
}

function Resolve-CtsG1bLivePlan {
    # Resolves the checked-in G1B scenario against the definition and snapshot and fails closed on anything the
    # G1B live series does not execute.
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][byte[]]$SnapshotBytes,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][string]$BinarySha256,
        [Parameter(Mandatory)][string]$Architecture,
        [Parameter(Mandatory)][string]$ScenarioPath
    )

    $contract = Get-CtsG1bScenarioContract -ScenarioPath $ScenarioPath
    $bytes = [byte[]]$SnapshotBytes.Clone()
    $snapshot = Read-CtsG1bSnapshot $bytes
    $errors = @(Test-CtsSnapshot -Snapshot $snapshot)
    if ($errors.Count -gt 0) { throw "Invalid snapshot: $($errors -join '; ')" }
    if (($snapshot.schemaVersion -isnot [int] -and $snapshot.schemaVersion -isnot [long]) -or $snapshot.snapshotId -isnot [string] -or
        $snapshot.complete -isnot [bool] -or -not $snapshot.complete -or
        -not (Test-CtsHasProp $snapshot 'hostOnly') -or $snapshot.hostOnly -isnot [bool] -or $snapshot.hostOnly) {
        throw 'Expected a complete, non-host-only snapshot.'
    }
    $participants = @(Get-CtsG1bParticipants $snapshot @('192.168.1.1', '192.168.1.2') $Architecture)

    # Only the lab members the planner reads; vm.count follows the snapshot topology, which is exactly VM A and B.
    $lab = [ordered]@{
        schemaVersion = Get-CtsPropValue $Definition 'schemaVersion'
        labId         = Get-CtsPropValue $Definition 'labId'
        namePrefix    = Get-CtsPropValue $Definition 'namePrefix'
        vm            = [ordered]@{ count = [long]$snapshot.topology.VmCount }
        management    = Get-CtsPropValue $Definition 'management'
        test          = Get-CtsPropValue $Definition 'test'
        guest         = [ordered]@{ rootPath = Get-CtsPropValue (Get-CtsPropValue $Definition 'guest') 'rootPath' }
    }
    $plan = Resolve-CtsScenarioPlan `
        -ScenarioBytes $contract.Bytes `
        -LabBytes (ConvertTo-CtsCanonicalJsonBytes -Value $lab) `
        -SnapshotBytes $bytes `
        -Architecture $Architecture `
        -BinarySha256 $BinarySha256 `
        -BinaryArchitecture $Architecture `
        -RunId ($RunId.ToString('D')) `
        -HostLabRoot (Get-CtsPropValue $Definition 'labRoot')

    if (@($plan.blockers).Count -ne 0) {
        throw "G1B live plan has blockers: $(@($plan.blockers | ForEach-Object { $_.id }) -join ', ')."
    }
    $instances = @($plan.run.instances)
    $slotText = @($plan.run.schedule.slots | ForEach-Object { "$($_.slot):$($_.kind)" }) -join ','
    $quiet = $plan.run.iterations.coolDown.quiescence
    $instr = $plan.run.instrumentation
    $noise = $plan.collect.leak.noiseFloor
    if ($plan.identity.scenarioId -cne 'G1B-CLEAN-BASELINE' -or
        [long]$plan.identity.scenarioVersion -ne $contract.Version -or
        [long]$plan.run.watchdog.watchdogMs -ne $contract.WatchdogMs -or
        $instances.Count -ne 2 -or
        $instances[0].id -cne 'server-a' -or $instances[0].mode -cne 'server' -or
        $instances[1].id -cne 'client-b' -or $instances[1].mode -cne 'client' -or
        $slotText -cne 'S0:warmup,S1:measured,S2:measured,S3:measured,S4:measured,S5:measured' -or
        [long]$noise.count -ne 3 -or [long]$noise.intervalMs -ne 60000 -or
        -not $quiet.clientsExited -or [long]$quiet.testPortConnectionsRemaining -ne 0 -or [long]$quiet.cpuBelowPercent -ne 5 -or
        [long]$quiet.settleSeconds -ne 60 -or [long]$quiet.timeoutSeconds -ne 300 -or
        $instr.applicationVerifier -cne 'disabled' -or $instr.driverVerifier -cne 'disabled' -or $instr.faultInjection -cne 'none') {
        throw 'G1B live plan does not match the G1B series the live adapter executes.'
    }
    return @{ plan = $plan; participants = $participants; snapshot = $snapshot }
}

function New-CtsG1bLiveApproval {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object]$Signer,
        [Parameter(Mandatory)][object]$Definition,
        [Parameter(Mandatory)][byte[]]$SnapshotBytes,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][guid]$AttemptId,
        [ValidateRange(1, [long]::MaxValue)][long]$Epoch = 1L,
        [Parameter(Mandatory)][ValidatePattern('(?-i:\A[0-9a-fA-F]{64}\z)')][string]$BinarySha256,
        [string]$ScenarioPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'scenarios\g1b-clean-baseline.v3.json'),
        [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64',
        [ValidateSet('Direct')][string]$Channel = 'Direct',
        [bool]$RequireMachineScope = $true,
        [switch]$AllowOfflineTestScope,
        [ValidatePattern('\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\z')][string]$EndpointId = 'server-A'
    )

    $Architecture = $Architecture.ToLowerInvariant()
    if (-not $RequireMachineScope -and -not $AllowOfflineTestScope) {
        throw 'PilotG1bLiveMachineScopeRequired: New-CtsG1bLiveApproval requires RequireMachineScope=$true unless -AllowOfflineTestScope is explicitly specified.'
    }

    Initialize-CtsPilotHostAdmissionAuthority
    $signerType = [Cts.Pilot.HostAdmission.Authority.CtsPilotAuthoritySigner]
    if ($null -eq $Signer -or $Signer -isnot $signerType) {
        throw 'G1B live approval requires a CtsPilotAuthoritySigner instance.'
    }
    if ($RunId -eq [guid]::Empty -or $AttemptId -eq [guid]::Empty) {
        throw 'G1B live approval requires non-empty RunId and AttemptId GUIDs.'
    }
    $defLabRoot = Get-CtsPropValue $Definition 'labRoot'
    $defGuest = Get-CtsPropValue $Definition 'guest'
    $defGuestRoot = Get-CtsPropValue $defGuest 'rootPath'
    if ($defLabRoot -isnot [string] -or [string]::IsNullOrWhiteSpace($defLabRoot) -or $defLabRoot -cnotmatch '\AC:\\[^:]*\z') {
        throw 'G1B live approval requires Definition.labRoot to reside on C:\.'
    }
    if ($defGuestRoot -isnot [string] -or [string]::IsNullOrWhiteSpace($defGuestRoot) -or $defGuestRoot -cnotmatch '\AC:\\[^:]*\z') {
        throw 'G1B live approval requires Definition.guest.rootPath to reside on C:\.'
    }

    $runIdStr = $RunId.ToString('D')
    $resolved = Resolve-CtsG1bLivePlan -Definition $Definition -SnapshotBytes $SnapshotBytes -RunId $RunId `
        -BinarySha256 $BinarySha256 -Architecture $Architecture -ScenarioPath $ScenarioPath
    $plan = $resolved.plan
    $srvParticipant = $resolved.participants[0]
    $cliParticipant = $resolved.participants[1]

    $executablePath = "$defGuestRoot\tools\ctsTraffic.exe"
    $hostLabRootVal = [string](ConvertTo-CtsG1bHostLabRoot $defLabRoot)
    $hostRunDirVal = "$hostLabRootVal\runs\baseline-$runIdStr"
    $guestRunDirVal = "$(ConvertTo-CtsGuestRootPath $defGuestRoot)\runs\baseline-$runIdStr"

    # The plan's argv plus the adapter-owned per-process output files; slot Sn is process client-n (S0 is warm-up).
    $serverArgs = [string[]](@($plan.run.instances[0].argv) + "-ConnectionFilename:$guestRunDirVal\server-connection.csv" +
        "-StatusFilename:$guestRunDirVal\server-status.csv")
    $clientSlots = @(
        for ($i = 0; $i -lt 6; $i++) {
            , [string[]](@($plan.run.instances[1].argv) + "-ConnectionFilename:$guestRunDirVal\client-$i-connection.csv" +
                "-StatusFilename:$guestRunDirVal\client-$i-status.csv")
        }
    )
    $expected = Get-CtsG1bLiveExpectedArguments -ServerAddress $srvParticipant.address -ClientAddress $cliParticipant.address `
        -Port ([int](Get-CtsPropValue (Get-CtsPropValue $Definition 'test') 'ctsTrafficPort')) `
        -WatchdogMs $plan.run.watchdog.watchdogMs -GuestRunDirectory $guestRunDirVal
    Assert-CtsG1bLiveArgumentVector $serverArgs $expected.server 'serverArguments'
    for ($i = 0; $i -lt 6; $i++) { Assert-CtsG1bLiveArgumentVector $clientSlots[$i] $expected.clientSlots[$i] "clientSlots[$i]" }

    foreach ($pCheck in @(
        @{ Name = 'executable'; Value = $executablePath },
        @{ Name = 'hostLabRoot'; Value = $hostLabRootVal },
        @{ Name = 'hostRunDirectory'; Value = $hostRunDirVal },
        @{ Name = 'guestRunDirectory'; Value = $guestRunDirVal }
    )) {
        if ($pCheck.Value -cnotmatch '\AC:\\[^:]*\z') {
            throw "G1B live approval $($pCheck.Name) must reside on C:\."
        }
    }

    $approval = [ordered]@{
        purpose             = 'G1bLiveSeriesApproval'
        version             = 1
        canonicalFormat     = 'CTSG1B2'
        approved            = $true
        channel             = $Channel
        requireMachineScope = [bool]$RequireMachineScope
        runId               = $runIdStr
        attemptId           = $AttemptId.ToString('D')
        epoch               = [long]$Epoch
        endpointId          = $EndpointId
        scenarioId          = 'G1B-CLEAN-BASELINE'
        scenarioVersion     = [int]$plan.identity.scenarioVersion
        watchdogMs          = [long]$plan.run.watchdog.watchdogMs
        architecture        = [string]$plan.identity.architecture
        planSha256          = [string]$plan.planSha256
        snapshotId          = [string]$resolved.snapshot.snapshotId
        snapshotSha256      = ([string]$plan.identity.snapshotSha256).ToUpperInvariant()
        binarySha256        = $BinarySha256.ToUpperInvariant()
        executable          = $executablePath
        serverVMName        = [string]$srvParticipant.vmName
        clientVMName        = [string]$cliParticipant.vmName
        serverAddress       = [string]$srvParticipant.address
        clientAddress       = [string]$cliParticipant.address
        hostLabRoot         = $hostLabRootVal
        hostRunDirectory    = $hostRunDirVal
        guestRunDirectory   = $guestRunDirVal
        serverArguments     = $serverArgs
        clientSlots         = $clientSlots
    }

    $canonical = ConvertTo-CtsG1bLiveCanonicalApproval -Approval $approval
    $sigBase64 = $Signer.SignCanonicalAscii($canonical)
    $approval['publicKeyHex'] = [string]$Signer.PublicKeyHex
    $approval['publicKeySha256'] = [string]$Signer.PublicKeySha256
    $approval['algorithm'] = [string]$Signer.Algorithm
    $approval['signatureBase64'] = [string]$sigBase64
    return $approval
}

function Test-CtsG1bLiveApproval {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Approval,
        [Parameter(Mandatory)][string]$ExpectedPublicKeySha256,
        [bool]$ExpectedRequireMachineScope = $true,
        [switch]$AllowOfflineTestScope,
        [guid]$ExpectedRunId = [guid]::Empty,
        [guid]$ExpectedAttemptId = [guid]::Empty,
        $Definition = $null,
        [byte[]]$SnapshotBytes = $null,
        [string]$ScenarioPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'scenarios\g1b-clean-baseline.v3.json'),
        [ValidateSet('amd64', 'arm64')][string]$ExpectedArchitecture = 'amd64',
        [string]$ExpectedPlanSha256 = ''
    )

    $ExpectedArchitecture = $ExpectedArchitecture.ToLowerInvariant()

    if (-not $AllowOfflineTestScope) {
        if (-not $ExpectedRequireMachineScope) {
            throw 'PilotG1bLiveMachineScopeRequired: Test-CtsG1bLiveApproval requires ExpectedRequireMachineScope=$true unless -AllowOfflineTestScope is explicitly specified.'
        }
        if ($Approval['requireMachineScope'] -isnot [bool] -or -not [bool]$Approval['requireMachineScope']) {
            throw 'PilotG1bLiveMachineScopeRequired: G1B live approval requires requireMachineScope=true unless -AllowOfflineTestScope is explicitly specified.'
        }
    }

    Initialize-CtsPilotHostAdmissionAuthority
    $requiredKeys = @(
        'purpose', 'version', 'canonicalFormat', 'approved', 'channel', 'requireMachineScope',
        'runId', 'attemptId', 'epoch', 'endpointId', 'scenarioId', 'scenarioVersion', 'watchdogMs',
        'architecture', 'planSha256', 'snapshotId', 'snapshotSha256', 'binarySha256', 'executable',
        'serverVMName', 'clientVMName', 'serverAddress', 'clientAddress',
        'hostLabRoot', 'hostRunDirectory', 'guestRunDirectory', 'serverArguments', 'clientSlots',
        'publicKeyHex', 'publicKeySha256', 'algorithm', 'signatureBase64'
    )
    if ($Approval.Count -ne $requiredKeys.Count) {
        throw 'G1B live approval must contain exact schema fields without extra or missing keys.'
    }
    foreach ($k in $requiredKeys) {
        if (-not $Approval.Contains($k)) {
            throw "G1B live approval is missing required field '$k'."
        }
    }

    if ([string]$Approval['purpose'] -cne 'G1bLiveSeriesApproval' -or
        [int]$Approval['version'] -ne 1 -or
        [string]$Approval['canonicalFormat'] -cne 'CTSG1B2' -or
        [string]$Approval['algorithm'] -cne 'ECDSA_P256_SHA256') {
        throw 'G1B live approval header fields are invalid.'
    }
    if ($Approval['approved'] -isnot [bool] -or -not [bool]$Approval['approved']) {
        throw 'G1B live approval must have approved = true.'
    }
    if ([string]$Approval['channel'] -cne 'Direct') {
        throw 'G1B live approval strictly requires Channel = Direct.'
    }
    if ($Approval['requireMachineScope'] -isnot [bool] -or [bool]$Approval['requireMachineScope'] -ne $ExpectedRequireMachineScope) {
        throw 'G1B live approval requireMachineScope does not match expected scope.'
    }
    $contract = Get-CtsG1bScenarioContract -ScenarioPath $ScenarioPath
    if ([string]$Approval['scenarioId'] -cne 'G1B-CLEAN-BASELINE' -or
        [int]$Approval['scenarioVersion'] -ne $contract.Version -or
        [long]$Approval['watchdogMs'] -ne $contract.WatchdogMs) {
        throw "G1B live approval must bind scenarioId G1B-CLEAN-BASELINE, scenarioVersion $($contract.Version), watchdogMs $($contract.WatchdogMs)."
    }
    if ([string]$Approval['architecture'] -cne $ExpectedArchitecture) {
        throw "G1B live approval architecture does not match the expected architecture '$ExpectedArchitecture'."
    }
    if ([string]$Approval['planSha256'] -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'G1B live approval planSha256 must be 64 lowercase hex characters.'
    }
    if ($ExpectedPlanSha256 -and [string]$Approval['planSha256'] -cne $ExpectedPlanSha256) {
        throw 'G1B live approval planSha256 does not match the expected plan.'
    }

    $runGuid = [guid]::Empty
    $attemptGuid = [guid]::Empty
    if (-not [guid]::TryParseExact([string]$Approval['runId'], 'D', [ref]$runGuid) -or $runGuid -eq [guid]::Empty) {
        throw 'G1B live approval runId must be a non-empty D-format GUID.'
    }
    if (-not [guid]::TryParseExact([string]$Approval['attemptId'], 'D', [ref]$attemptGuid) -or $attemptGuid -eq [guid]::Empty) {
        throw 'G1B live approval attemptId must be a non-empty D-format GUID.'
    }
    if ($ExpectedRunId -ne [guid]::Empty -and $runGuid -ne $ExpectedRunId) {
        throw 'G1B live approval runId does not match ExpectedRunId.'
    }
    if ($ExpectedAttemptId -ne [guid]::Empty -and $attemptGuid -ne $ExpectedAttemptId) {
        throw 'G1B live approval attemptId does not match ExpectedAttemptId.'
    }
    if (([string]$Approval['binarySha256']) -cnotmatch '\A[0-9A-F]{64}\z' -or
        ([string]$Approval['snapshotSha256']) -cnotmatch '\A[0-9A-F]{64}\z') {
        throw 'G1B live approval binarySha256 and snapshotSha256 must be 64 uppercase hex characters.'
    }

    foreach ($pathKey in @('hostLabRoot', 'hostRunDirectory', 'guestRunDirectory', 'executable')) {
        $pathVal = $Approval[$pathKey]
        if ($pathVal -isnot [string] -or [string]::IsNullOrWhiteSpace($pathVal) -or $pathVal -cnotmatch '\AC:\\[^:]*\z') {
            throw "G1B live approval $pathKey must reside on C:\."
        }
    }

    $guestRunDir = [string]$Approval['guestRunDirectory']
    $expectedGuestRunDir = "C:\ctsReliability\runs\baseline-$($runGuid.ToString('D'))"
    if ($null -ne $Definition) {
        $defLabRoot = Get-CtsPropValue $Definition 'labRoot'
        $defGuest = Get-CtsPropValue $Definition 'guest'
        $defGuestRoot = Get-CtsPropValue $defGuest 'rootPath'
        if ($defLabRoot -isnot [string] -or [string]::IsNullOrWhiteSpace($defLabRoot) -or $defLabRoot -cnotmatch '\AC:\\[^:]*\z') {
            throw 'G1B live approval Definition.labRoot must reside on C:\.'
        }
        if ($defGuestRoot -isnot [string] -or [string]::IsNullOrWhiteSpace($defGuestRoot) -or $defGuestRoot -cnotmatch '\AC:\\[^:]*\z') {
            throw 'G1B live approval Definition.guest.rootPath must reside on C:\.'
        }
        $expectedGuestRunDir = "$defGuestRoot\runs\baseline-$($runGuid.ToString('D'))"
        $expectedExe = "$defGuestRoot\tools\ctsTraffic.exe"
        if ([string]$Approval['executable'] -cne $expectedExe) {
            throw "G1B live approval executable must be '$expectedExe'."
        }
        if ([string]$Approval['hostLabRoot'] -cne $defLabRoot) {
            throw 'G1B live approval hostLabRoot does not match Definition.labRoot.'
        }
    }
    if ($guestRunDir -cne $expectedGuestRunDir) {
        throw "G1B live approval guestRunDirectory must be '$expectedGuestRunDir'."
    }

    if ([string]$Approval['hostRunDirectory'] -cne "$($Approval['hostLabRoot'])\runs\baseline-$($runGuid.ToString('D'))") {
        throw 'G1B live approval hostRunDirectory does not belong to its runId.'
    }

    # Verify the exact G1B server and client argument vectors (Catch #5).
    $port = 4444
    if ($null -ne $Definition) {
        $port = Get-CtsPropValue (Get-CtsPropValue $Definition 'test') 'ctsTrafficPort'
        if (($port -isnot [int] -and $port -isnot [long]) -or $port -lt 1 -or $port -gt 65535) {
            throw 'G1B live approval Definition.test.ctsTrafficPort must be a port number.'
        }
    }
    $expectedArgs = Get-CtsG1bLiveExpectedArguments -ServerAddress ([string]$Approval['serverAddress']) `
        -ClientAddress ([string]$Approval['clientAddress']) -Port $port -WatchdogMs $contract.WatchdogMs `
        -GuestRunDirectory $guestRunDir
    Assert-CtsG1bLiveArgumentVector @($Approval['serverArguments']) $expectedArgs.server 'serverArguments'
    $actualSlots = @($Approval['clientSlots'])
    if ($actualSlots.Count -ne 6) {
        throw 'G1B live approval clientSlots must contain 6 slots.'
    }
    for ($i = 0; $i -lt 6; $i++) {
        Assert-CtsG1bLiveArgumentVector @($actualSlots[$i]) $expectedArgs.clientSlots[$i] "clientSlots[$i]"
    }

    if ($null -ne $SnapshotBytes -and $null -ne $Definition) {
        $resolved = Resolve-CtsG1bLivePlan -Definition $Definition -SnapshotBytes $SnapshotBytes -RunId $runGuid `
            -BinarySha256 ([string]$Approval['binarySha256']) -Architecture $ExpectedArchitecture -ScenarioPath $ScenarioPath
        $plan = $resolved.plan
        if ([string]$plan.planSha256 -cne [string]$Approval['planSha256'] -or
            ([string]$plan.identity.snapshotSha256).ToUpperInvariant() -cne [string]$Approval['snapshotSha256'] -or
            [string]$resolved.snapshot.snapshotId -cne [string]$Approval['snapshotId'] -or
            [string]$resolved.participants[0].address -cne [string]$Approval['serverAddress'] -or
            [string]$resolved.participants[1].address -cne [string]$Approval['clientAddress'] -or
            [string]$resolved.participants[0].vmName -cne [string]$Approval['serverVMName'] -or
            [string]$resolved.participants[1].vmName -cne [string]$Approval['clientVMName']) {
            throw 'G1B live approval does not match the plan re-derived from the snapshot.'
        }
    }

    $expKeyHash = $ExpectedPublicKeySha256.ToUpperInvariant()
    if (([string]$Approval['publicKeySha256']).ToUpperInvariant() -cne $expKeyHash) {
        throw 'G1B live approval publicKeySha256 does not match enrolled authority key.'
    }

    $canonical = ConvertTo-CtsG1bLiveCanonicalApproval -Approval $Approval
    $verified = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::VerifySignedReconciliation(
        $canonical,
        [string]$Approval['publicKeyHex'],
        $expKeyHash,
        [string]$Approval['signatureBase64'])
    if (-not $verified) {
        throw 'G1B live approval ECDSA P-256 signature verification failed.'
    }
    return $true
}

function Invoke-CtsG1bDirectJob {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 30,
        [string]$Operation = 'LiveGuestProbe'
    )

    $session = Get-CtsPropValue $GuestSession 'Session'
    $channel = Get-CtsPropValue $GuestSession 'Channel'
    $target = Get-CtsPropValue $GuestSession 'Target'
    $logPath = Get-CtsPropValue $GuestSession 'LogPath'
    if ($channel -cne 'Direct' -or $null -eq $session) {
        throw "$Operation requires an active PowerShell Direct session."
    }

    return Invoke-CtsLogged -Operation $Operation -Channel $channel -Target ([string]$target) -LogPath ([string]$logPath) -Action {
        $job = $null
        try {
            $job = Invoke-Command -Session $session -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -AsJob -ErrorAction Stop
            $done = Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop
            if ($null -eq $done) {
                throw "$Operation timed out after $TimeoutSeconds seconds on '$target'."
            }
            if ($job.State -ne 'Completed') {
                $reason = if ($job.ChildJobs.Count -gt 0 -and $null -ne $job.ChildJobs[0].JobStateInfo.Reason) {
                    $job.ChildJobs[0].JobStateInfo.Reason.Message
                } else { "Job state $($job.State)" }
                throw "$Operation failed on '$target': $reason"
            }
            $results = @(Receive-Job -Job $job -ErrorAction Stop)
            if ($results.Count -eq 0) { return $null }
            if ($results.Count -eq 1) { return $results[0] }
            return , $results
        }
        finally {
            if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
        }
    }
}

function Get-CtsG1bHostResourceTelemetry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ServerVMName,
        [Parameter(Mandatory)][string]$ClientVMName,
        [string]$CapturePoint = '',
        $ElapsedMs = $null
    )

    $capturedUtc = [DateTime]::UtcNow.ToString('o')
    $errors = [System.Collections.Generic.List[string]]::new()
    $hostAvailBytes = $null
    $hostTotalBytes = $null
    $hostCpuPct = $null
    $vmRecords = @()

    try {
        $os = Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop
        if ($null -ne $os -and $null -ne $os.FreePhysicalMemory) {
            $hostAvailBytes = [int64]$os.FreePhysicalMemory * 1024L
        }
        if ($null -ne $os -and $null -ne $os.TotalVisibleMemorySize) {
            $hostTotalBytes = [int64]$os.TotalVisibleMemorySize * 1024L
        }
    }
    catch {
        $errors.Add("Host Win32_OperatingSystem query failed: $($_.Exception.Message)")
    }

    try {
        $procPerf = Get-CimInstance -ClassName 'Win32_PerfFormattedData_PerfOS_Processor' -Filter "Name='_Total'" -ErrorAction Stop
        if ($null -ne $procPerf -and $null -ne $procPerf.PercentProcessorTime) {
            $hostCpuPct = [double]$procPerf.PercentProcessorTime
        }
    }
    catch {
        try {
            $cpus = @(Get-CimInstance -ClassName 'Win32_Processor' -ErrorAction Stop | Where-Object { $null -ne $_.LoadPercentage })
            if ($cpus.Count -gt 0) {
                $sum = 0.0
                foreach ($c in $cpus) { $sum += [double]$c.LoadPercentage }
                $hostCpuPct = [double]($sum / $cpus.Count)
            }
        }
        catch {
            $errors.Add("Host CPU query failed: $($_.Exception.Message)")
        }
    }

    try {
        $vms = @(Get-VM -Name @($ServerVMName, $ClientVMName) -ErrorAction Stop)
        $vmRecords = @(foreach ($vm in $vms) {
            [pscustomobject][ordered]@{
                name                 = [string]$vm.Name
                id                   = $vm.Id.ToString('D')
                state                = [string]$vm.State
                dynamicMemoryEnabled = [bool]$vm.DynamicMemoryEnabled
                memoryAssignedBytes  = [int64]$vm.MemoryAssigned
                memoryStartupBytes   = [int64]$vm.MemoryStartup
                memoryMinimumBytes   = [int64]$vm.MemoryMinimum
                memoryMaximumBytes   = [int64]$vm.MemoryMaximum
                memoryDemandBytes    = [int64]$vm.MemoryDemand
                memoryStatus         = [string]$vm.MemoryStatus
            }
        })
    }
    catch {
        $errors.Add("Host Get-VM dynamic memory query failed: $($_.Exception.Message)")
    }

    return [pscustomobject][ordered]@{
        capturedUtc              = $capturedUtc
        capturePoint             = $CapturePoint
        elapsedMs                = $ElapsedMs
        hostAvailableMemoryBytes = $hostAvailBytes
        hostTotalMemoryBytes     = $hostTotalBytes
        hostCpuPercent           = $hostCpuPct
        vms                      = $vmRecords
        errors                   = @($errors.ToArray())
    }
}

$script:CtsG1bLiveGuestSnapshotMetricsScript = {
    param(
        [string]$Role,
        [int]$ServerPid,
        [int]$TestPort,
        [string]$ServerConnectionCsvPath
    )
    $ErrorActionPreference = 'Stop'

    $tcpStateNames = @{
        1 = 'Closed'; 2 = 'Listen'; 3 = 'SynSent'; 4 = 'SynReceived'
        5 = 'Established'; 6 = 'FinWait1'; 7 = 'FinWait2'; 8 = 'CloseWait'
        9 = 'Closing'; 10 = 'LastAck'; 11 = 'TimeWait'; 12 = 'DeleteTCB'; 100 = 'Bound'
    }

    $machineGuid = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -ErrorAction Stop).MachineGuid
    $os = Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop
    if ($null -eq $os -or $null -eq $os.LastBootUpTime) { throw 'Win32_OperatingSystem.LastBootUpTime unavailable.' }
    $bootUtc = ([DateTime]$os.LastBootUpTime).ToUniversalTime().ToString('o')

    $memPerf = Get-CimInstance -ClassName 'Win32_PerfFormattedData_PerfOS_Memory' -ErrorAction Stop
    $procTotal = Get-CimInstance -ClassName 'Win32_PerfFormattedData_PerfProc_Process' -Filter "Name='_Total'" -ErrorAction Stop

    $poolTotals = @{
        pagedBytes    = [int64]$memPerf.PoolPagedBytes
        nonPagedBytes = [int64]$memPerf.PoolNonpagedBytes
    }
    $systemMemory = @{
        committedBytes = [int64]$memPerf.CommittedBytes
        availableBytes = [int64]$memPerf.AvailableBytes
    }
    $systemObjects = @{
        handleCount  = [int64]$procTotal.HandleCount
        processCount = [int64]$os.NumberOfProcesses
        threadCount  = [int64]$procTotal.ThreadCount
    }

    $serverProcess = $null
    if ($Role -ceq 'server' -and $ServerPid -gt 0) {
        $sp = Get-Process -Id $ServerPid -ErrorAction Stop
        $serverProcess = @{
            pid             = [int64]$sp.Id
            privateBytes    = [int64]$sp.PrivateMemorySize64
            workingSetBytes = [int64]$sp.WorkingSet64
            handleCount     = [int64]$sp.HandleCount
            threadCount     = [int64]$sp.Threads.Count
        }
    }

    $conns = @(Get-CimInstance -Namespace 'root\StandardCimv2' -ClassName 'MSFT_NetTCPConnection' -ErrorAction Stop)
    $tcpStates = @{}
    [int64]$residual = 0L
    foreach ($c in $conns) {
        $stNum = [int]$c.State
        $stName = if ($tcpStateNames.ContainsKey($stNum)) { $tcpStateNames[$stNum] } else { "State$stNum" }
        if (-not $tcpStates.ContainsKey($stName)) { $tcpStates[$stName] = 0L }
        $tcpStates[$stName] = [int64]$tcpStates[$stName] + 1L

        $lp = [int]$c.LocalPort
        $rp = [int]$c.RemotePort
        if ($lp -eq $TestPort -or $rp -eq $TestPort) {
            $isServerListener = ($Role -ceq 'server') -and ($stNum -eq 2) -and ($lp -eq $TestPort) -and
                ($ServerPid -le 0 -or [int]$c.OwningProcess -eq $ServerPid)
            if (-not $isServerListener) {
                $residual++
            }
        }
    }
    if ($tcpStates.Count -eq 0) { $tcpStates['Listen'] = 0L }

    $serverWork = $null
    $serverWorkError = $null
    if (-not [string]::IsNullOrWhiteSpace($ServerConnectionCsvPath)) {
        try {
            $fs = [System.IO.FileStream]::new($ServerConnectionCsvPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            $sr = [System.IO.StreamReader]::new($fs, [System.Text.Encoding]::UTF8, $true)
            try {
                $hdr = $sr.ReadLine()
                if ($hdr -cne 'TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId') {
                    throw 'Unsupported server connection CSV header.'
                }
                [int64]$rows = 0L
                [int64]$sent = 0L
                [int64]$recv = 0L
                while ($null -ne ($line = $sr.ReadLine())) {
                    if ([string]::IsNullOrWhiteSpace($line)) { continue }
                    $fields = $line.Split(',')
                    if ($fields.Count -ne 10) { throw 'Invalid server connection CSV row.' }
                    $sb = [int64]0
                    $rb = [int64]0
                    if (-not [int64]::TryParse($fields[3], [ref]$sb) -or -not [int64]::TryParse($fields[5], [ref]$rb)) {
                        throw 'Non-numeric byte count in server connection CSV.'
                    }
                    $rows++
                    $sent += $sb
                    $recv += $rb
                }
                $serverWork = @{
                    completedConnections = $rows
                    bytesSent            = $sent
                    bytesRecv            = $recv
                }
            }
            finally {
                $sr.Dispose()
                $fs.Dispose()
            }
        }
        catch {
            $serverWorkError = $_.Exception.Message
        }
    }

    [pscustomobject]@{
        computerName    = $env:COMPUTERNAME
        machineGuid     = $machineGuid
        bootUtc         = $bootUtc
        poolTotals      = $poolTotals
        systemMemory    = $systemMemory
        systemObjects   = $systemObjects
        serverProcess   = $serverProcess
        networkState    = @{
            tcpStates                        = $tcpStates
            residualNonListenerTestPortCount = $residual
        }
        serverWork      = $serverWork
        serverWorkError = $serverWorkError
    }
}

function ConvertTo-CtsG1bBootAnchor {
    param(
        [Parameter(Mandatory)][guid]$VmId,
        [Parameter(Mandatory)][string]$MachineGuid,
        [Parameter(Mandatory)][string]$BootUtc
    )
    $seed = [System.Text.Encoding]::UTF8.GetBytes("$($VmId.ToString('D'))|$MachineGuid|$BootUtc")
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($seed))).Replace('-', '').ToUpperInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-CtsG1bLiveSnapshotBundle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$CapturePoint,
        [Parameter(Mandatory)][string]$DeviceId,
        [Parameter(Mandatory)][ValidateSet('server', 'client')][string]$Role,
        [Parameter(Mandatory)][long]$ElapsedMs,
        [Parameter(Mandatory)][guid]$VmId,
        [string]$EvidenceDirectory = '',
        [int]$ServerPid = 0,
        [int]$TestPort = 4444,
        $Quiescence = $null,
        [string]$ServerConnectionCsvPath = '',
        $ClientCumulativeWork = $null,
        [ValidateRange(5, 120)][int]$TimeoutSeconds = 30
    )

    $errors = [System.Collections.Generic.List[string]]::new()
    $poolTags = $null
    $csvPath = $null
    if (-not [string]::IsNullOrWhiteSpace($EvidenceDirectory)) {
        if (-not [System.IO.Directory]::Exists($EvidenceDirectory)) {
            $null = [System.IO.Directory]::CreateDirectory($EvidenceDirectory)
        }
        $csvPath = Join-Path $EvidenceDirectory "pooltags-$CapturePoint-$Role.csv"
    }

    try {
        $poolArgs = @{ GuestSession = $GuestSession }
        if ($null -ne $csvPath) { $poolArgs['Path'] = $csvPath }
        $rawTags = @(Get-CtsPoolTagSnapshot @poolArgs)
        $poolTags = @(foreach ($r in $rawTags) {
            @{
                Tag            = [string]$r.Tag
                PagedAllocs    = [int64]$r.PagedAllocs
                PagedFrees     = [int64]$r.PagedFrees
                PagedDiff      = [int64]$r.PagedDiff
                PagedUsed      = [int64]$r.PagedUsed
                NonPagedAllocs = [int64]$r.NonPagedAllocs
                NonPagedFrees  = [int64]$r.NonPagedFrees
                NonPagedDiff   = [int64]$r.NonPagedDiff
                NonPagedUsed   = [int64]$r.NonPagedUsed
            }
        })
    }
    catch {
        $errors.Add("PoolTagSnapshot ($CapturePoint/$Role) failed: $($_.Exception.Message)")
        $poolTags = $null
    }

    $isSPoint = $CapturePoint -cmatch '\AS[0-5]\z'
    $srvConnCsvArg = if ($isSPoint -and $Role -ceq 'server') { $ServerConnectionCsvPath } else { '' }

    $metrics = $null
    try {
        $metrics = Invoke-CtsG1bDirectJob -GuestSession $GuestSession `
            -ScriptBlock $script:CtsG1bLiveGuestSnapshotMetricsScript `
            -ArgumentList @($Role, $ServerPid, $TestPort, $srvConnCsvArg) `
            -TimeoutSeconds $TimeoutSeconds `
            -Operation "SnapshotMetrics:$CapturePoint`:$Role"
    }
    catch {
        $errors.Add("SnapshotMetrics ($CapturePoint/$Role) failed: $($_.Exception.Message)")
        $metrics = $null
    }

    $bootId = $null
    $poolTotals = $null
    $systemMemory = $null
    $systemObjects = $null
    $serverProcess = $null
    $networkState = $null
    $cumulativeWork = $null

    if ($null -ne $metrics) {
        $mg = Get-CtsPropValue $metrics 'machineGuid'
        $bu = Get-CtsPropValue $metrics 'bootUtc'
        if ($mg -is [string] -and -not [string]::IsNullOrWhiteSpace($mg) -and
            $bu -is [string] -and -not [string]::IsNullOrWhiteSpace($bu)) {
            $bootId = ConvertTo-CtsG1bBootAnchor -VmId $VmId -MachineGuid $mg -BootUtc $bu
        } else {
            $errors.Add("Missing guest MachineGuid or BootUtc for $CapturePoint/$Role.")
        }
        $poolTotals = Get-CtsPropValue $metrics 'poolTotals'
        $systemMemory = Get-CtsPropValue $metrics 'systemMemory'
        $systemObjects = Get-CtsPropValue $metrics 'systemObjects'
        if ($Role -ceq 'server') {
            $serverProcess = Get-CtsPropValue $metrics 'serverProcess'
        }
        $networkState = Get-CtsPropValue $metrics 'networkState'
        if ($isSPoint) {
            if ($Role -ceq 'server') {
                $sw = Get-CtsPropValue $metrics 'serverWork'
                $swErr = Get-CtsPropValue $metrics 'serverWorkError'
                if ($null -ne $sw) {
                    $cumulativeWork = $sw
                } elseif (-not [string]::IsNullOrWhiteSpace([string]$swErr)) {
                    $errors.Add("Server cumulativeWork unavailable at $CapturePoint`: $swErr")
                } else {
                    $errors.Add("Server cumulativeWork unavailable at $CapturePoint.")
                }
            } else {
                if ($null -ne $ClientCumulativeWork) {
                    $cumulativeWork = $ClientCumulativeWork
                } else {
                    $errors.Add("Client cumulativeWork unavailable at $CapturePoint.")
                }
            }
        }
    }

    return New-CtsG1bSnapshotBundle `
        -CapturePoint $CapturePoint `
        -DeviceId $DeviceId `
        -Role $Role `
        -ElapsedMs $ElapsedMs `
        -BootId $bootId `
        -Quiescence $Quiescence `
        -PoolTags $poolTags `
        -PoolTotals $poolTotals `
        -SystemMemory $systemMemory `
        -SystemObjects $systemObjects `
        -ServerProcess $serverProcess `
        -NetworkState $networkState `
        -CumulativeWork $cumulativeWork `
        -Errors @($errors.ToArray())
}

$script:CtsG1bLiveClientSampleScript = {
    param([int]$ClientPid)
    $ErrorActionPreference = 'Stop'
    $proc = Get-Process -Id $ClientPid -ErrorAction Stop
    [pscustomobject]@{
        pid          = [int64]$proc.Id
        privateBytes = [int64]$proc.PrivateMemorySize64
        handleCount  = [int64]$proc.HandleCount
        threadCount  = [int64]$proc.Threads.Count
    }
}

function Get-CtsG1bLiveClientSample {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][int]$ClientPid,
        [Parameter(Mandatory)][long]$ElapsedMs,
        [ValidateRange(2, 60)][int]$TimeoutSeconds = 10
    )

    if ($ClientPid -le 0) {
        return [pscustomobject][ordered]@{
            elapsedMs = $ElapsedMs
            status    = 'Missing'
            error     = 'ClientPid must be positive.'
        }
    }

    try {
        $sample = Invoke-CtsG1bDirectJob -GuestSession $GuestSession `
            -ScriptBlock $script:CtsG1bLiveClientSampleScript `
            -ArgumentList @($ClientPid) `
            -TimeoutSeconds $TimeoutSeconds `
            -Operation "ClientSample:$ClientPid"
        if ($null -eq $sample) {
            return [pscustomobject][ordered]@{
                elapsedMs = $ElapsedMs
                status    = 'Missing'
                error     = 'Client sample returned null.'
            }
        }
        return [pscustomobject][ordered]@{
            elapsedMs     = $ElapsedMs
            status        = 'Present'
            clientProcess = [pscustomobject][ordered]@{
                pid          = [int64](Get-CtsPropValue $sample 'pid')
                privateBytes = [int64](Get-CtsPropValue $sample 'privateBytes')
                handleCount  = [int64](Get-CtsPropValue $sample 'handleCount')
                threadCount  = [int64](Get-CtsPropValue $sample 'threadCount')
            }
        }
    }
    catch {
        return [pscustomobject][ordered]@{
            elapsedMs = $ElapsedMs
            status    = 'Missing'
            error     = $_.Exception.Message
        }
    }
}

$script:CtsG1bLiveQuiescenceProbeScript = {
    param([string]$Role, [int]$TargetPid, [int]$TestPort)
    $ErrorActionPreference = 'Stop'
    if (-not ('CtsReliability.G1bCpuTimeProbe' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading;

namespace CtsReliability {
    public static class G1bCpuTimeProbe {
        [StructLayout(LayoutKind.Sequential)]
        private struct FILETIME {
            public uint dwLowDateTime;
            public uint dwHighDateTime;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSystemTimes(
            out FILETIME lpIdleTime,
            out FILETIME lpKernelTime,
            out FILETIME lpUserTime);

        private static ulong ToUInt64(FILETIME ft) {
            return ((ulong)ft.dwHighDateTime << 32) | (ulong)ft.dwLowDateTime;
        }

        public static double MeasureCpuPercent(int intervalMs) {
            if (intervalMs <= 0) { intervalMs = 1000; }
            FILETIME idle1, kernel1, user1;
            if (!GetSystemTimes(out idle1, out kernel1, out user1)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            Thread.Sleep(intervalMs);
            FILETIME idle2, kernel2, user2;
            if (!GetSystemTimes(out idle2, out kernel2, out user2)) {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            ulong dIdle = ToUInt64(idle2) - ToUInt64(idle1);
            ulong dKernel = ToUInt64(kernel2) - ToUInt64(kernel1);
            ulong dUser = ToUInt64(user2) - ToUInt64(user1);
            ulong total = dKernel + dUser;
            if (total == 0UL) { return 0.0; }
            double pct = 100.0 * (1.0 - ((double)dIdle / (double)total));
            if (pct < 0.0) { pct = 0.0; }
            if (pct > 100.0) { pct = 100.0; }
            return Math.Round(pct, 2);
        }
    }
}
'@
    }
    $procAlive = $false
    if ($TargetPid -gt 0) {
        $procAlive = $null -ne (Get-Process -Id $TargetPid -ErrorAction SilentlyContinue)
    }
    $conns = @(Get-CimInstance -Namespace 'root\StandardCimv2' -ClassName 'MSFT_NetTCPConnection' -ErrorAction Stop)
    [int64]$residual = 0L
    foreach ($c in $conns) {
        $stNum = [int]$c.State
        $lp = [int]$c.LocalPort
        $rp = [int]$c.RemotePort
        if ($lp -eq $TestPort -or $rp -eq $TestPort) {
            $isServerListener = ($Role -ceq 'server') -and ($stNum -eq 2) -and ($lp -eq $TestPort) -and
                ($TargetPid -le 0 -or [int]$c.OwningProcess -eq $TargetPid)
            if (-not $isServerListener) {
                $residual++
            }
        }
    }
    $cpuPct = [CtsReliability.G1bCpuTimeProbe]::MeasureCpuPercent(1000)
    [pscustomobject]@{
        procAlive  = $procAlive
        residual   = $residual
        cpuPercent = [double]$cpuPct
    }
}

function Test-CtsG1bLiveQuiescence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$ServerSession,
        [Parameter(Mandatory)]$ClientSession,
        [int]$ServerPid = 0,
        [int]$ClientPid = 0,
        [bool]$ClientExited = $false,
        $ClientExitCode = $null,
        [int]$TestPort = 4444,
        [ValidateRange(5, 60)][int]$TimeoutSeconds = 15
    )

    try {
        $srvRes = Invoke-CtsG1bDirectJob -GuestSession $ServerSession `
            -ScriptBlock $script:CtsG1bLiveQuiescenceProbeScript `
            -ArgumentList @('server', $ServerPid, $TestPort) `
            -TimeoutSeconds $TimeoutSeconds `
            -Operation 'QuiescenceProbe:Server'
        $cliRes = Invoke-CtsG1bDirectJob -GuestSession $ClientSession `
            -ScriptBlock $script:CtsG1bLiveQuiescenceProbeScript `
            -ArgumentList @('client', $ClientPid, $TestPort) `
            -TimeoutSeconds $TimeoutSeconds `
            -Operation 'QuiescenceProbe:Client'

        if ($null -eq $srvRes -or $null -eq $cliRes) {
            return @{ error = 'Quiescence probe returned null from guest.' }
        }
        $cliAlive = [bool](Get-CtsPropValue $cliRes 'procAlive')
        $clientsExitedNow = $ClientExited -and (-not $cliAlive)
        $totalResidual = [int64](Get-CtsPropValue $srvRes 'residual') + [int64](Get-CtsPropValue $cliRes 'residual')
        $maxCpu = [Math]::Max([double](Get-CtsPropValue $srvRes 'cpuPercent'), [double](Get-CtsPropValue $cliRes 'cpuPercent'))
        return @{
            clientsExited                    = $clientsExitedNow
            clientExitCode                   = $ClientExitCode
            residualNonListenerTestPortCount = $totalResidual
            cpuPercent                       = $maxCpu
        }
    }
    catch {
        return @{ error = $_.Exception.Message }
    }
}

$script:CtsG1bLiveHealthProbeScript = {
    param([string]$DumpDirectory, [string]$SystemDumpPath)
    $ErrorActionPreference = 'Stop'
    $machineGuid = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name 'MachineGuid' -ErrorAction Stop).MachineGuid
    $os = Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop
    if ($null -eq $os -or $null -eq $os.LastBootUpTime) { throw 'Guest LastBootUpTime unavailable.' }
    $bootUtc = ([DateTime]$os.LastBootUpTime).ToUniversalTime().ToString('o')

    $dumps = @()
    if ([System.IO.Directory]::Exists($DumpDirectory)) {
        $dumps = @(Get-ChildItem -LiteralPath $DumpDirectory -Filter '*.dmp' -File -ErrorAction Stop |
            Sort-Object FullName | ForEach-Object {
                "$($_.Name)|$($_.Length)|$($_.LastWriteTimeUtc.ToString('o'))"
            })
    }

    $sysDumpInfo = $null
    if ([System.IO.File]::Exists($SystemDumpPath)) {
        $item = Get-Item -LiteralPath $SystemDumpPath -Force -ErrorAction Stop
        $sysDumpInfo = "$($item.Length)|$($item.LastWriteTimeUtc.ToString('o'))"
    }

    [pscustomobject]@{
        computerName = $env:COMPUTERNAME
        machineGuid  = $machineGuid
        bootUtc      = $bootUtc
        dumps        = $dumps
        systemDump   = $sysDumpInfo
    }
}

function ConvertTo-CtsG1bStringList {
    param($Value)
    if ($null -eq $Value) { return , ([string[]]@()) }
    if ($Value -is [string]) { return , ([string[]]@($Value)) }
    $items = [System.Collections.Generic.List[string]]::new()
    foreach ($item in $Value) {
        if ($null -ne $item) {
            $items.Add([string]$item)
        }
    }
    return , ([string[]]$items.ToArray())
}

function Get-CtsG1bLiveDumpDirectory([hashtable]$State) {
    $root = Get-CtsPropValue (Get-CtsPropValue (Get-CtsPropValue $State 'definition') 'guest') 'rootPath'
    if (-not $root) { $root = 'C:\ctsReliability' }
    "$root\dumps"
}

function Test-CtsG1bLiveHealth {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$ServerSession,
        [Parameter(Mandatory)]$ClientSession,
        [Parameter(Mandatory)][guid]$ServerVmId,
        [Parameter(Mandatory)][guid]$ClientVmId,
        [hashtable]$BaselineHealth = $null,
        [string]$DumpDirectory = 'C:\ctsReliability\dumps',
        [string]$SystemDumpPath = 'C:\Windows\MEMORY.DMP',
        [ValidateRange(5, 60)][int]$TimeoutSeconds = 15
    )

    $bootIds = [ordered]@{}
    $details = [System.Collections.Generic.List[string]]::new()
    $rebooted = $false
    $crashed = $false
    $probeFailed = $false

    foreach ($entry in @(
        @{ Role = 'server'; Session = $ServerSession; VmId = $ServerVmId },
        @{ Role = 'client'; Session = $ClientSession; VmId = $ClientVmId }
    )) {
        $r = $entry.Role
        $res = $null
        try {
            $res = Invoke-CtsG1bDirectJob -GuestSession $entry.Session `
                -ScriptBlock $script:CtsG1bLiveHealthProbeScript `
                -ArgumentList @($DumpDirectory, $SystemDumpPath) `
                -TimeoutSeconds $TimeoutSeconds `
                -Operation "HealthProbe:$r"
        }
        catch {
            $probeFailed = $true
            $crashed = $true
            $details.Add("Health probe on $r failed or timed out: $($_.Exception.Message)")
            continue
        }

        if ($null -eq $res) {
            $probeFailed = $true
            $crashed = $true
            $details.Add("Health probe on $r returned null.")
            continue
        }

        $mg = Get-CtsPropValue $res 'machineGuid'
        $bu = Get-CtsPropValue $res 'bootUtc'
        if ($mg -isnot [string] -or [string]::IsNullOrWhiteSpace($mg) -or
            $bu -isnot [string] -or [string]::IsNullOrWhiteSpace($bu)) {
            $probeFailed = $true
            $crashed = $true
            $details.Add("Health probe on $r returned missing boot anchors.")
            continue
        }

        $bid = ConvertTo-CtsG1bBootAnchor -VmId $entry.VmId -MachineGuid $mg -BootUtc $bu
        $bootIds[$r] = $bid
        $dumpsNow = ConvertTo-CtsG1bStringList (Get-CtsPropValue $res 'dumps')
        $sysNow = Get-CtsPropValue $res 'systemDump'

        if ($null -ne $BaselineHealth) {
            if ($BaselineHealth.bootIds.Contains($r) -and $null -ne $BaselineHealth.bootIds[$r] -and
                $BaselineHealth.bootIds[$r] -cne $bid) {
                $rebooted = $true
                $details.Add("BootId changed on $r ($($BaselineHealth.bootIds[$r]) -> $bid).")
            }
            $baseDumps = ConvertTo-CtsG1bStringList $BaselineHealth.dumps[$r]
            $newDumps = @($dumpsNow | Where-Object { $baseDumps -notcontains $_ })
            if ($newDumps.Count -gt 0) {
                $crashed = $true
                $details.Add("New WER/crash dump detected on $r`: $($newDumps -join ', ').")
            }
            $baseSys = $BaselineHealth.systemDump[$r]
            if ($sysNow -cne $baseSys -and $null -ne $sysNow) {
                $crashed = $true
                $details.Add("System dump $SystemDumpPath created or modified on $r.")
            }
        } else {
            $bootIds["${r}_raw"] = [pscustomobject]@{
                machineGuid = $mg
                bootUtc     = $bu
                dumps       = $dumpsNow
                systemDump  = $sysNow
            }
        }
    }

    return [pscustomobject][ordered]@{
        rebooted          = $rebooted
        crashed           = $crashed
        healthProbeFailed = $probeFailed
        detail            = $(if ($details.Count -gt 0) { $details -join '; ' } else { $null })
        bootIds           = $bootIds
    }
}

function Copy-CtsG1bGuestFileVerified {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$GuestPath,
        [Parameter(Mandatory)][string]$HostDestinationPath,
        [ValidateRange(5, 300)][int]$TimeoutSeconds = 60
    )

    $destDir = Split-Path -Parent $HostDestinationPath
    if (-not [System.IO.Directory]::Exists($destDir)) {
        $null = [System.IO.Directory]::CreateDirectory($destDir)
    }
    if (([System.IO.File]::GetAttributes($destDir) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Destination directory cannot be a reparse point: '$destDir'."
    }
    if ([System.IO.File]::Exists($HostDestinationPath) -or [System.IO.Directory]::Exists($HostDestinationPath)) {
        throw "Destination artifact already exists: '$HostDestinationPath'."
    }
    $srcLeaf = [System.IO.Path]::GetFileName($GuestPath)
    if ([string]::IsNullOrWhiteSpace($srcLeaf)) {
        throw "Invalid guest source file name: '$GuestPath'."
    }

    $srcInfo = Invoke-CtsG1bDirectJob -GuestSession $GuestSession -TimeoutSeconds $TimeoutSeconds -Operation "HashGuestFile:$GuestPath" -ArgumentList @($GuestPath) -ScriptBlock {
        param([string]$Path)
        $ErrorActionPreference = 'Stop'
        if (-not [System.IO.File]::Exists($Path)) { return [pscustomobject]@{ exists = $false } }
        $attr = [System.IO.File]::GetAttributes($Path)
        if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Guest artifact '$Path' cannot be a reparse point."
        }
        $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $sha = [System.Security.Cryptography.SHA256]::Create()
            try {
                $hash = ([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '').ToUpperInvariant()
            }
            finally { $sha.Dispose() }
            return [pscustomobject]@{
                exists = $true
                bytes  = [int64]$fs.Length
                sha256 = $hash
            }
        }
        finally { $fs.Dispose() }
    }

    if ($null -eq $srcInfo -or -not [bool](Get-CtsPropValue $srcInfo 'exists')) {
        return [pscustomobject]@{ copied = $false; reason = "Missing on guest: $GuestPath" }
    }

    $stageDir = Join-Path $destDir ('.copy-' + [guid]::NewGuid().ToString('N'))
    $null = [System.IO.Directory]::CreateDirectory($stageDir)
    try {
        Copy-CtsFromGuest -GuestSession $GuestSession -Path $GuestPath -Destination $stageDir
        $stagedFile = Join-Path $stageDir $srcLeaf
        if (-not [System.IO.File]::Exists($stagedFile)) {
            throw "Copied host artifact missing in staging directory after Copy-CtsFromGuest: '$stagedFile'."
        }
        $stagedAttr = [System.IO.File]::GetAttributes($stagedFile)
        if (($stagedAttr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Copied staged artifact cannot be a reparse point: '$stagedFile'."
        }
        $stagedItem = Get-Item -LiteralPath $stagedFile -ErrorAction Stop
        $stagedStream = [System.IO.File]::Open($stagedFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try {
            $shaStaged = [System.Security.Cryptography.SHA256]::Create()
            try {
                $stagedHash = ([BitConverter]::ToString($shaStaged.ComputeHash($stagedStream))).Replace('-', '').ToUpperInvariant()
            }
            finally { $shaStaged.Dispose() }
        }
        finally { $stagedStream.Dispose() }

        if ([int64]$stagedItem.Length -ne [int64]$srcInfo.bytes -or $stagedHash -cne [string]$srcInfo.sha256) {
            throw "Verified copy mismatch for '$GuestPath' (expected $($srcInfo.bytes) bytes / $($srcInfo.sha256), got $($stagedItem.Length) bytes / $stagedHash)."
        }

        if ([System.IO.File]::Exists($HostDestinationPath) -or [System.IO.Directory]::Exists($HostDestinationPath)) {
            throw "Destination artifact already exists: '$HostDestinationPath'."
        }
        [System.IO.File]::Move($stagedFile, $HostDestinationPath)
    }
    finally {
        if ([System.IO.Directory]::Exists($stageDir)) {
            try { [System.IO.Directory]::Delete($stageDir, $true) } catch {}
        }
    }

    if (-not [System.IO.File]::Exists($HostDestinationPath)) {
        throw "Copied host artifact missing after Move to '$HostDestinationPath'."
    }
    $localAttr = [System.IO.File]::GetAttributes($HostDestinationPath)
    if (($localAttr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Destination artifact cannot be a reparse point: '$HostDestinationPath'."
    }
    $localItem = Get-Item -LiteralPath $HostDestinationPath -ErrorAction Stop
    $localStream = [System.IO.File]::Open($HostDestinationPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $shaLocal = [System.Security.Cryptography.SHA256]::Create()
        try {
            $localHash = ([BitConverter]::ToString($shaLocal.ComputeHash($localStream))).Replace('-', '').ToUpperInvariant()
        }
        finally { $shaLocal.Dispose() }
    }
    finally { $localStream.Dispose() }

    if ([int64]$localItem.Length -ne [int64]$srcInfo.bytes -or $localHash -cne [string]$srcInfo.sha256) {
        throw "Verified copy mismatch for '$GuestPath' (expected $($srcInfo.bytes) bytes / $($srcInfo.sha256), got $($localItem.Length) bytes / $localHash)."
    }

    return [pscustomobject]@{
        copied = $true
        path   = $HostDestinationPath
        bytes  = [int64]$localItem.Length
        sha256 = $localHash
    }
}

function ConvertTo-CtsG1bGuidFromSha256 {
    param([Parameter(Mandatory)][string]$Sha256Hex)
    $bytes = New-Object byte[] 16
    for ($i = 0; $i -lt 16; $i++) {
        $bytes[$i] = [Convert]::ToByte($Sha256Hex.Substring($i * 2, 2), 16)
    }
    return [guid]::new($bytes)
}

function Get-CtsG1bVerifiedGuardianResult {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$BundleDirGuest,
        [Parameter(Mandatory)][object]$SecretObj,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][guid]$AttemptId,
        [Parameter(Mandatory)][long]$Epoch,
        [Parameter(Mandatory)][string]$Role,
        [Parameter(Mandatory)][guid]$ExpectedStartId,
        [Parameter(Mandatory)][guid]$ExpectedChildPin,
        $ExpectedLaunched = $null,
        [int]$TimeoutSeconds = 15
    )

    $resultPathGuest = [System.IO.Path]::Combine($BundleDirGuest, 'guardian-result.json')
    $rawJson = Invoke-CtsG1bDirectJob -GuestSession $GuestSession -TimeoutSeconds $TimeoutSeconds -Operation "ReadGuardianResult:$Role" `
        -ArgumentList @($BundleDirGuest, $resultPathGuest) -ScriptBlock {
        param([string]$BundleDir, [string]$ResultPath)
        $ErrorActionPreference = 'Stop'
        if (-not [System.IO.Directory]::Exists($BundleDir) -or -not [System.IO.File]::Exists($ResultPath)) { return $null }
        if (([System.IO.File]::GetAttributes($BundleDir) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
        $fa = [System.IO.File]::GetAttributes($ResultPath)
        if (($fa -band [System.IO.FileAttributes]::Directory) -ne 0 -or ($fa -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
        $fs = [System.IO.File]::Open($ResultPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try {
            if ($fs.Length -le 0 -or $fs.Length -gt 1048576) { return $null }
            $buf = New-Object byte[] ([int]$fs.Length)
            $off = 0
            while ($off -lt $buf.Length) {
                $n = $fs.Read($buf, $off, $buf.Length - $off)
                if ($n -le 0) { break }
                $off += $n
            }
            return [System.Text.Encoding]::UTF8.GetString($buf, 0, $off)
        }
        finally { $fs.Dispose() }
    }

    if (-not ($rawJson -is [string]) -or [string]::IsNullOrWhiteSpace($rawJson)) { return $null }
    $parsed = ConvertFrom-CtsConnectedJson -Value (ConvertFrom-Json -InputObject $rawJson -ErrorAction Stop)
    if ($parsed -isnot [hashtable]) { return $null }

    $expRun = $RunId.ToString('D')
    $expAtt = $AttemptId.ToString('D')
    if ([string]$parsed['RunId'] -cne $expRun -or [string]$parsed['AttemptId'] -cne $expAtt -or
        [long]$parsed['Epoch'] -ne $Epoch -or [string]$parsed['Role'] -cne $Role -or
        -not $parsed.ContainsKey('ResultHmacSha256') -or ([string]$parsed['ResultHmacSha256']) -cnotmatch '\A[0-9A-F]{64}\z') {
        return $null
    }

    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $sb = if ($parsed.ContainsKey('StartedBinding') -and $null -ne $parsed['StartedBinding']) { $parsed['StartedBinding'] }
        elseif ($null -ne $ExpectedLaunched -and $ExpectedLaunched.Contains('startedBinding')) { $ExpectedLaunched['startedBinding'] }
        else { $null }

    $isLaunched = ($null -ne $parsed['ChildExitCode']) -and ($null -ne $sb) -and
        ([string]$parsed['StartId'] -ceq $ExpectedStartId.ToString('D')) -and
        ([string]$parsed['ChildPin'] -ceq $ExpectedChildPin.ToString('D'))

    $canonStartId = ''
    $canonChildPin = ''
    $canonPid = ''
    $canonStartFt = ''
    $canonExit = ''
    $canonReason = [string]$parsed['Reason']
    $canonCreated = ''
    $canonSpec = ''
    if ($isLaunched) {
        $canonStartId = $ExpectedStartId.ToString('D')
        $canonChildPin = $ExpectedChildPin.ToString('D')
        if ($null -ne $parsed['ChildProcessId']) { $canonPid = ([long]$parsed['ChildProcessId']).ToString($inv) }
        if ($null -ne $parsed['ChildStartFileTime']) { $canonStartFt = [string]$parsed['ChildStartFileTime'] }
        $canonExit = ([long]$parsed['ChildExitCode']).ToString($inv)
        $canonCreated = ([long]$sb['Created']).ToString($inv)
        $canonSpec = [string]$sb['Binding']['SpecHash']
    }

    $canonical = "CTS-FINAL-RESULT/1|$expRun|$expAtt|$($Epoch.ToString($inv))|$Role|$canonStartId|$canonChildPin|$canonPid|$canonStartFt|$canonExit|$canonReason|$canonCreated|$canonSpec"
    $canonBytes = [System.Text.Encoding]::UTF8.GetBytes($canonical)
    $secretBuf = $SecretObj.Secret
    $hmac = $null
    try {
        $hmac = [System.Security.Cryptography.HMACSHA256]::new($secretBuf)
        $expectedMac = ([BitConverter]::ToString($hmac.ComputeHash($canonBytes))).Replace('-', '').ToUpperInvariant()
    }
    finally {
        if ($null -ne $hmac) { $hmac.Dispose() }
        [Array]::Clear($secretBuf, 0, $secretBuf.Length)
    }
    if ($expectedMac -cne ([string]$parsed['ResultHmacSha256'])) {
        return $null
    }

    $shaCanon = [System.Security.Cryptography.SHA256]::Create()
    try {
        $canonDigest = ([BitConverter]::ToString($shaCanon.ComputeHash($canonBytes))).Replace('-', '').ToUpperInvariant()
    }
    finally { $shaCanon.Dispose() }

    return [pscustomobject]@{
        Result          = $parsed
        IsLaunched      = $isLaunched
        CanonicalDigest = $canonDigest
    }
}

function Invoke-CtsG1bLiveEnsureHostAuxDirs {
    param([Parameter(Mandatory)][hashtable]$State)

    if (-not [System.IO.Directory]::Exists($State.evidenceDir)) {
        $c1 = New-CtsPilotConnectedProtectedDirectory -Path $State.evidenceDir -RequireAdminOwner $State.requireMachineScope
        $c1.Dispose()
    }
    if (-not [System.IO.Directory]::Exists($State.slotsRootDir)) {
        $c2 = New-CtsPilotConnectedProtectedDirectory -Path $State.slotsRootDir -RequireAdminOwner $State.requireMachineScope
        $c2.Dispose()
    }
}

function Invoke-CtsG1bLiveRenewServerLease {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [switch]$Force
    )

    if ($State.serverExited -or $null -eq $State.serverGuardian -or $null -eq $State.serverHostAuth -or -not $State.serverHostAuth.Authenticated) {
        return
    }
    if (-not $Force -and $null -ne $State.serverRenewTimer -and $State.serverRenewTimer.ElapsedMilliseconds -lt $State.renewIntervalMs) {
        return
    }
    $chalResp = Send-CtsPilotConnectedAuthFrameRpc `
        -HostAuthSession $State.serverHostAuth `
        -FrameType 'RenewStart' `
        -Body @{} `
        -Token $State.serverGuardian.Token `
        -TimeoutSeconds 15 `
        -GuestSession $State.sessions.Server
    if ($chalResp.FrameType -cne 'LeaseRenewalChallenge') {
        throw "Unexpected response to Server RenewStart: $($chalResp.FrameType)."
    }
    $grantFrame = Approve-CtsPilotGuestRenewalChallenge -HostSession $State.serverHostAuth -GuestChallengeFrame $chalResp.RawFrame
    $compResp = Invoke-CtsPilotConnectedGuardianRpc `
        -Token $State.serverGuardian.Token `
        -RequestMessage @{ type = 'AuthFrame'; frame = $grantFrame } `
        -TimeoutSeconds 15 `
        -GuestSession $State.sessions.Server
    $unp = Unprotect-CtsPilotAuthenticatedFrame -Session $State.serverHostAuth -Frame $compResp['frame']
    if ($unp['FrameType'] -cne 'RenewCompleted') {
        throw "Unexpected response to Server LeaseRenewalGrant: $($unp['FrameType'])."
    }
    if ($null -eq $State.serverRenewTimer) {
        $State.serverRenewTimer = [System.Diagnostics.Stopwatch]::StartNew()
    } else {
        $State.serverRenewTimer.Restart()
    }
}

function Invoke-CtsG1bLiveRenewClientLease {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [switch]$Force
    )

    $ac = $State.activeClient
    if ($null -eq $ac -or $ac.exited -or $null -eq $ac.guardian -or $null -eq $ac.hostAuth -or -not $ac.hostAuth.Authenticated) {
        return
    }
    if (-not $Force -and $null -ne $ac.renewTimer -and $ac.renewTimer.ElapsedMilliseconds -lt $State.renewIntervalMs) {
        return
    }
    $chalResp = Send-CtsPilotConnectedAuthFrameRpc `
        -HostAuthSession $ac.hostAuth `
        -FrameType 'RenewStart' `
        -Body @{} `
        -Token $ac.guardian.Token `
        -TimeoutSeconds 15 `
        -GuestSession $State.sessions.Client
    if ($chalResp.FrameType -cne 'LeaseRenewalChallenge') {
        throw "Unexpected response to Client RenewStart: $($chalResp.FrameType)."
    }
    $grantFrame = Approve-CtsPilotGuestRenewalChallenge -HostSession $ac.hostAuth -GuestChallengeFrame $chalResp.RawFrame
    $compResp = Invoke-CtsPilotConnectedGuardianRpc `
        -Token $ac.guardian.Token `
        -RequestMessage @{ type = 'AuthFrame'; frame = $grantFrame } `
        -TimeoutSeconds 15 `
        -GuestSession $State.sessions.Client
    $unp = Unprotect-CtsPilotAuthenticatedFrame -Session $ac.hostAuth -Frame $compResp['frame']
    if ($unp['FrameType'] -cne 'RenewCompleted') {
        throw "Unexpected response to Client LeaseRenewalGrant: $($unp['FrameType'])."
    }
    $ac.renewTimer.Restart()
}

function Invoke-CtsG1bLiveRecordServerLoss {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [AllowEmptyString()][AllowNull()][string]$Digest = $null
    )

    if ([string]::IsNullOrEmpty($Digest)) { $Digest = $State.binarySha256 }
    if ($State.serverLossLatched -or -not $State.serverAttemptStarted) { return }
    $State.serverLossLatched = $true
    try {
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Observe -Data @{
            Kind              = 'Loss'
            ObservationId     = [guid]::NewGuid()
            Run               = $State.runId
            Attempt           = $State.attemptId
            Epoch             = $State.epoch
            Reservation       = [guid]::Empty
            Start             = [guid]::Empty
            ChildPin          = [guid]::Empty
            Created           = 0L
            ExitCode          = $null
            PositiveExitProof = $false
            EvidenceDigest    = $Digest
        }
    }
    catch {}
}

function Invoke-CtsG1bLiveFinalizeServerExitArtifacts {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [int]$ExitCode,
        [AllowEmptyString()][AllowNull()][string]$StopReason = ''
    )

    if (-not $State.serverPositiveExit -and $State.serverChildBound -and $null -ne $State.serverStartedBinding) {
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Observe -Data @{
            Kind              = 'PositiveExit'
            ObservationId     = [guid]::NewGuid()
            Run               = $State.runId
            Attempt           = $State.attemptId
            Epoch             = $State.epoch
            Reservation       = $State.serverReservationId
            Start             = $State.serverStartId
            ChildPin          = $State.serverChildPin
            Created           = [long]$State.serverStartedBinding.Created
            ExitCode          = $ExitCode
            PositiveExitProof = $true
            EvidenceDigest    = [string]$State.serverStartedBinding.Binding.SpecHash
        }
        $State.serverPositiveExit = $true
    }
    $State.serverExited = $true
    $State.serverExitCode = $ExitCode

    Invoke-CtsG1bLiveEnsureHostAuxDirs -State $State
    $addServerError = {
        param([string]$Msg)
        if (-not $State.ContainsKey('errors') -or $null -eq $State['errors']) {
            $State['errors'] = [System.Collections.Generic.List[string]]::new()
        }
        $State['errors'].Add($Msg)
    }
    foreach ($pair in @(
        @{ Name = 'server-stdout.txt'; Guest = $State.serverStdoutGuest; Host = (Join-Path $State.evidenceDir 'server-stdout.txt'); IsStdout = $true },
        @{ Name = 'server-stderr.txt'; Guest = $State.serverStderrGuest; Host = (Join-Path $State.evidenceDir 'server-stderr.txt'); IsStdout = $false },
        @{ Name = 'server-connection.csv'; Guest = $State.serverConnCsvGuest; Host = (Join-Path $State.evidenceDir 'server-connection.csv'); IsStdout = $false },
        @{ Name = 'server-status.csv'; Guest = $State.serverStatusCsvGuest; Host = (Join-Path $State.evidenceDir 'server-status.csv'); IsStdout = $false }
    )) {
        try {
            $copiedNow = $false
            if (-not [System.IO.File]::Exists($pair.Host)) {
                $cp = Copy-CtsG1bGuestFileVerified -GuestSession $State.sessions.Server -GuestPath $pair.Guest -HostDestinationPath $pair.Host
                if ($null -eq $cp -or -not [bool](Get-CtsPropValue $cp 'copied')) {
                    $reason = Get-CtsPropValue $cp 'reason'
                    & $addServerError "Server $($pair.Name) file was not copied ($($pair.Guest)): $reason"
                    if ($pair.IsStdout) { $State.serverSummary = $null }
                    continue
                }
                $copiedNow = $true
            }
            if ($pair.IsStdout -and ($copiedNow -or [string]::IsNullOrWhiteSpace($State.serverSummary))) {
                $sumRes = Get-CtsTrafficTcpSummary -Path $pair.Host
                if ($null -ne $sumRes -and $sumRes.Complete -and -not [string]::IsNullOrWhiteSpace($sumRes.Summary)) {
                    $State.serverSummary = $sumRes.Summary
                } else {
                    $State.serverSummary = $null
                    $issue = if ($null -ne $sumRes) { $sumRes.Issue } else { 'Null summary result' }
                    & $addServerError "Server stdout summary incomplete ($($pair.Guest)): $issue"
                }
            }
        }
        catch {
            if ($pair.IsStdout) { $State.serverSummary = $null }
            & $addServerError "Server $($pair.Name) copy/parse failed ($($pair.Guest)): $($_.Exception.Message)"
        }
    }
}

function Invoke-CtsG1bLiveCloseoutClientSlot {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        $Ac,
        [AllowEmptyString()][AllowNull()][string]$StopMode = '',
        [AllowEmptyString()][AllowNull()][string]$Reason = ''
    )

    if ($null -eq $Ac -or $Ac.closed) { return $Ac }
    $Ac.closed = $true
    $exitCodeOut = $null
    $summaryOut = $null
    $evPipe = $null

    # closed is already set, so no later call retries: dispose on every exit path, and only
    # after the guardian-result fallback has used the secret.
    try {
        try {
            if ($null -ne $Ac.guardian -and $null -ne $Ac.hostAuth -and $Ac.hostAuth.Authenticated) {
                if (-not $Ac.exited -and -not [string]::IsNullOrEmpty($StopMode)) {
                    try {
                        $stopResp = Send-CtsPilotConnectedAuthFrameRpc `
                            -HostAuthSession $Ac.hostAuth `
                            -FrameType 'StopChild' `
                            -Body @{ mode = $StopMode; reason = $Reason } `
                            -Token $Ac.guardian.Token `
                            -TimeoutSeconds 45 `
                            -GuestSession $State.sessions.Client
                        $evPipe = $stopResp.Body
                    }
                    catch {}
                }
                try {
                    $finalResp = Send-CtsPilotConnectedAuthFrameRpc `
                        -HostAuthSession $Ac.hostAuth `
                        -FrameType 'Shutdown' `
                        -Body @{} `
                        -Token $Ac.guardian.Token `
                        -TimeoutSeconds 20 `
                        -GuestSession $State.sessions.Client
                    if ($null -eq $evPipe) { $evPipe = $finalResp.Body }
                }
                catch {}
            }
        }
        finally {
            if ($null -ne $Ac.guardian) {
                try { $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Client -Token $Ac.guardian.Token } catch {}
            }
        }

        if ($null -eq $evPipe -and $null -ne $Ac.bundle -and $null -ne $Ac.secret) {
            try {
                $fb = Get-CtsG1bVerifiedGuardianResult `
                    -GuestSession $State.sessions.Client `
                    -BundleDirGuest ([string]$Ac.bundle.BundleDirectory) `
                    -SecretObj $Ac.secret `
                    -RunId $State.runId `
                    -AttemptId $State.attemptId `
                    -Epoch $State.epoch `
                    -Role 'Client' `
                    -ExpectedStartId $Ac.startId `
                    -ExpectedChildPin $Ac.childPin `
                    -ExpectedLaunched $Ac.launched
                if ($null -ne $fb) { $evPipe = $fb.Result }
            }
            catch {}
        }

        if ($evPipe -is [System.Collections.IDictionary]) {
            $ecRaw = if ($evPipe.Contains('ChildExitCode')) { $evPipe['ChildExitCode'] }
                elseif ($evPipe.Contains('childExitCode')) { $evPipe['childExitCode'] }
                else { $null }
            if ($ecRaw -is [int] -or $ecRaw -is [long]) {
                $exitCodeOut = [int]$ecRaw
                $Ac.exited = $true
            }
        }

        if ($Ac.attemptStarted -and $Ac.childBound -and $null -ne $exitCodeOut -and $null -ne $Ac.startedBinding) {
            try {
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $Ac.slotAuthorityBinding -Operation Observe -Data @{
                    Kind              = 'PositiveExit'
                    ObservationId     = [guid]::NewGuid()
                    Run               = $State.runId
                    Attempt           = $State.attemptId
                    Epoch             = $State.epoch
                    Reservation       = $Ac.reservationId
                    Start             = $Ac.startId
                    ChildPin          = $Ac.childPin
                    Created           = [long]$Ac.startedBinding.Created
                    ExitCode          = $exitCodeOut
                    PositiveExitProof = $true
                    EvidenceDigest    = [string]$Ac.startedBinding.Binding.SpecHash
                }
                $kindFin = if ($exitCodeOut -eq 0 -and -not $Ac.loss) { 'CleanCompletionObserved' } else { 'Loss' }
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $Ac.slotAuthorityBinding -Operation Observe -Data @{
                    Kind              = $kindFin
                    ObservationId     = [guid]::NewGuid()
                    Run               = $State.runId
                    Attempt           = $State.attemptId
                    Epoch             = $State.epoch
                    Reservation       = [guid]::Empty
                    Start             = [guid]::Empty
                    ChildPin          = [guid]::Empty
                    Created           = 0L
                    ExitCode          = $null
                    PositiveExitProof = $false
                    EvidenceDigest    = $State.binarySha256
                }
            }
            catch {}
        } elseif ($Ac.attemptStarted -and $Ac.useObserved -and -not $Ac.childBound) {
            try {
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $Ac.slotAuthorityBinding -Operation Observe -Data @{
                    Kind              = 'Loss'
                    ObservationId     = [guid]::NewGuid()
                    Run               = $State.runId
                    Attempt           = $State.attemptId
                    Epoch             = $State.epoch
                    Reservation       = [guid]::Empty
                    Start             = [guid]::Empty
                    ChildPin          = [guid]::Empty
                    Created           = 0L
                    ExitCode          = $null
                    PositiveExitProof = $false
                    EvidenceDigest    = $State.binarySha256
                }
            }
            catch {}
        }

        Invoke-CtsG1bLiveEnsureHostAuxDirs -State $State
        $slotName = $Ac.slotName
        $connHost = Join-Path $State.evidenceDir "$slotName-connection.csv"
        $statusHost = Join-Path $State.evidenceDir "$slotName-status.csv"
        $stdoutHost = Join-Path $State.evidenceDir "$slotName-stdout.txt"
        $stderrHost = Join-Path $State.evidenceDir "$slotName-stderr.txt"
        $addSlotError = {
            param([string]$Msg)
            if (-not $State.ContainsKey('errors') -or $null -eq $State['errors']) {
                $State['errors'] = [System.Collections.Generic.List[string]]::new()
            }
            $State['errors'].Add($Msg)
        }

        try {
            $cpOut = Copy-CtsG1bGuestFileVerified -GuestSession $State.sessions.Client -GuestPath $Ac.stdoutGuest -HostDestinationPath $stdoutHost
            if ($cpOut.copied) {
                $sumObj = Get-CtsTrafficTcpSummary -Path $stdoutHost
                if ($sumObj.Complete -and -not [string]::IsNullOrWhiteSpace($sumObj.Summary)) {
                    $summaryOut = $sumObj.Summary
                } else {
                    & $addSlotError "Client $slotName stdout summary incomplete ($($Ac.stdoutGuest)): $($sumObj.Issue)"
                }
            } else {
                & $addSlotError "Client $slotName stdout file was not copied ($($Ac.stdoutGuest)): $($cpOut.reason)"
            }
        }
        catch {
            & $addSlotError "Client $slotName stdout copy/parse failed ($($Ac.stdoutGuest)): $($_.Exception.Message)"
        }
        try {
            $cpErr = Copy-CtsG1bGuestFileVerified -GuestSession $State.sessions.Client -GuestPath $Ac.stderrGuest -HostDestinationPath $stderrHost
            if (-not $cpErr.copied) {
                & $addSlotError "Client $slotName stderr file was not copied ($($Ac.stderrGuest)): $($cpErr.reason)"
            }
        }
        catch {
            & $addSlotError "Client $slotName stderr copy failed ($($Ac.stderrGuest)): $($_.Exception.Message)"
        }
        try {
            $cpConn = Copy-CtsG1bGuestFileVerified -GuestSession $State.sessions.Client -GuestPath $Ac.connCsvGuest -HostDestinationPath $connHost
            if ($cpConn.copied) {
                $connRes = Get-CtsTrafficTcpConnectionResults -Path $connHost
                $sr = [System.IO.StreamReader]::new($connHost, [System.Text.Encoding]::UTF8, $true)
                try {
                    $hdr = $sr.ReadLine()
                    if ($null -eq $hdr) {
                        throw "Connection CSV '$connHost' is empty."
                    }
                    $lineNo = 1
                    while ($null -ne ($line = $sr.ReadLine())) {
                        $lineNo++
                        if ([string]::IsNullOrWhiteSpace($line)) { continue }
                        $f = $line.Split(',')
                        if ($f.Count -ne 10) {
                            throw "Connection CSV '$connHost' line $lineNo has $($f.Count) fields (expected 10)."
                        }
                        $State.clientWorkCumulative.completedConnections += 1L
                        $State.clientWorkCumulative.bytesSent += [int64]$f[3]
                        $State.clientWorkCumulative.bytesRecv += [int64]$f[5]
                    }
                }
                finally { $sr.Dispose() }
                $Ac.connectionSummary = $connRes
            } else {
                & $addSlotError "Client $slotName connection CSV was not copied ($($Ac.connCsvGuest)): $($cpConn.reason)"
            }
        }
        catch {
            & $addSlotError "Client $slotName connection CSV copy/parse failed ($($Ac.connCsvGuest)): $($_.Exception.Message)"
        }
        try {
            $cpSt = Copy-CtsG1bGuestFileVerified -GuestSession $State.sessions.Client -GuestPath $Ac.statusCsvGuest -HostDestinationPath $statusHost
            if ($cpSt.copied) {
                $Ac.statusSummary = Get-CtsTrafficTcpStatus -Path $statusHost
            } else {
                & $addSlotError "Client $slotName status CSV was not copied ($($Ac.statusCsvGuest)): $($cpSt.reason)"
            }
        }
        catch {
            & $addSlotError "Client $slotName status CSV copy/parse failed ($($Ac.statusCsvGuest)): $($_.Exception.Message)"
        }

        $Ac.exitCode = $exitCodeOut
        $Ac.summary = $summaryOut
        $State.slotResults[$Ac.slotIndex] = $Ac
        return $Ac
    }
    finally {
        if ($null -ne $Ac.hostAuth) { try { $Ac.hostAuth.Dispose() } catch {} }
        if ($null -ne $Ac.secret) { try { $Ac.secret.Dispose() } catch {} }
        if ($null -ne $Ac.slotSigner) { try { $Ac.slotSigner.Dispose() } catch {} }
    }
}

function Invoke-CtsG1bLiveCloseoutServerForAbort {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [string]$Reason = 'WatchdogLost'
    )

    if (-not $State.serverAttemptStarted) {
        if ($null -ne $State.serverGuardian -and -not $State.serverGuardianStopped) {
            try { $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Server -Token $State.serverGuardian.Token } catch {}
            $State.serverGuardianStopped = $true
        }
        return
    }

    $ec = $null
    $sbFromStop = $null
    $fb = $null
    if ($null -ne $State.serverGuardian -and -not $State.serverGuardianStopped -and
        $null -ne $State.serverHostAuth -and $State.serverHostAuth.Authenticated) {
        if (-not $State.serverExited) {
            try {
                $stopR = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $State.serverHostAuth -FrameType 'StopChild' `
                    -Body @{ mode = 'Force'; reason = $Reason } -Token $State.serverGuardian.Token `
                    -TimeoutSeconds 20 -GuestSession $State.sessions.Server
                $stopBody = if ($null -ne $stopR) { Get-CtsPropValue $stopR 'Body' } else { $null }
                $ecCandidate = Get-CtsPropValue $stopBody 'childExitCode'
                if ($ecCandidate -is [int] -or $ecCandidate -is [long]) { $ec = [int]$ecCandidate }
                $sbCandidate = Get-CtsPropValue $stopBody 'startedBinding'
                if ($null -ne $sbCandidate) { $sbFromStop = $sbCandidate }
            }
            catch {}
            try {
                $shutR = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $State.serverHostAuth -FrameType 'Shutdown' `
                    -Body @{} -Token $State.serverGuardian.Token -TimeoutSeconds 20 -GuestSession $State.sessions.Server
                $shutBody = if ($null -ne $shutR) { Get-CtsPropValue $shutR 'Body' } else { $null }
                if ($null -eq $ec) {
                    $ecShut = Get-CtsPropValue $shutBody 'childExitCode'
                    if ($ecShut -is [int] -or $ecShut -is [long]) { $ec = [int]$ecShut }
                }
                if ($null -eq $sbFromStop) {
                    $sbShut = Get-CtsPropValue $shutBody 'startedBinding'
                    if ($null -ne $sbShut) { $sbFromStop = $sbShut }
                }
            }
            catch {}
        }
        try { $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Server -Token $State.serverGuardian.Token } catch {}
        $State.serverGuardianStopped = $true
    } elseif ($null -ne $State.serverGuardian -and -not $State.serverGuardianStopped) {
        try { $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Server -Token $State.serverGuardian.Token } catch {}
        $State.serverGuardianStopped = $true
    }

    if ($null -eq $State.serverStartedBinding -and $null -ne $sbFromStop) {
        $State.serverStartedBinding = $sbFromStop
    }

    if ($State.serverUseObserved -and -not $State.serverPositiveExit -and -not $State.serverPreLaunchAborted) {
        if (($null -eq $ec -or (-not $State.serverChildBound -and $null -eq $State.serverStartedBinding)) -and
            $null -ne $State.serverBundle -and $null -ne $State.serverSecret) {
            try {
                $fb = Get-CtsG1bVerifiedGuardianResult -GuestSession $State.sessions.Server `
                    -BundleDirGuest ([string]$State.serverBundle.BundleDirectory) -SecretObj $State.serverSecret `
                    -RunId $State.runId -AttemptId $State.attemptId -Epoch $State.epoch -Role 'Server' `
                    -ExpectedStartId $State.serverStartId -ExpectedChildPin $State.serverChildPin `
                    -ExpectedLaunched $State.serverLaunched
            }
            catch {}
        }

        if ($null -eq $State.serverStartedBinding -and $null -ne $fb -and $fb.IsLaunched -and $null -ne $fb.Result['StartedBinding']) {
            $State.serverStartedBinding = $fb.Result['StartedBinding']
        }
        if ($null -eq $ec -and $null -ne $fb -and $fb.IsLaunched -and ($fb.Result['ChildExitCode'] -is [int] -or $fb.Result['ChildExitCode'] -is [long])) {
            $ec = [int]$fb.Result['ChildExitCode']
        }

        if (-not $State.serverChildBound -and $null -ne $State.serverStartedBinding) {
            try {
                $sbCreated = [long](Get-CtsPropValue $State.serverStartedBinding 'Created')
                $sbBinding = Get-CtsPropValue $State.serverStartedBinding 'Binding'
                $sbSpecHash = [string](Get-CtsPropValue $sbBinding 'SpecHash')
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Observe -Data @{
                    Kind              = 'ChildBound'
                    ObservationId     = [guid]::NewGuid()
                    Run               = $State.runId
                    Attempt           = $State.attemptId
                    Epoch             = $State.epoch
                    Reservation       = $State.serverReservationId
                    Start             = $State.serverStartId
                    ChildPin          = $State.serverChildPin
                    Created           = $sbCreated
                    ExitCode          = $null
                    PositiveExitProof = $false
                    EvidenceDigest    = $sbSpecHash
                }
                $State.serverChildBound = $true
            }
            catch {}
        }

        if ($State.serverChildBound -and -not $State.serverPositiveExit -and ($ec -is [int] -or $ec -is [long]) -and $null -ne $State.serverStartedBinding) {
            try {
                $sbCreated = [long](Get-CtsPropValue $State.serverStartedBinding 'Created')
                $sbBinding = Get-CtsPropValue $State.serverStartedBinding 'Binding'
                $sbSpecHash = [string](Get-CtsPropValue $sbBinding 'SpecHash')
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Observe -Data @{
                    Kind              = 'PositiveExit'
                    ObservationId     = [guid]::NewGuid()
                    Run               = $State.runId
                    Attempt           = $State.attemptId
                    Epoch             = $State.epoch
                    Reservation       = $State.serverReservationId
                    Start             = $State.serverStartId
                    ChildPin          = $State.serverChildPin
                    Created           = $sbCreated
                    ExitCode          = [int]$ec
                    PositiveExitProof = $true
                    EvidenceDigest    = $sbSpecHash
                }
                $State.serverPositiveExit = $true
                $State.serverExited = $true
                $State.serverExitCode = [int]$ec
            }
            catch {}
        } elseif (-not $State.serverChildBound -and -not $State.serverPreLaunchAborted -and $null -ne $fb -and -not $fb.IsLaunched) {
            try {
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Observe -Data @{
                    Kind              = 'PreLaunchAborted'
                    ObservationId     = [guid]::NewGuid()
                    Run               = $State.runId
                    Attempt           = $State.attemptId
                    Epoch             = $State.epoch
                    Reservation       = $State.serverReservationId
                    Start             = $State.serverStartId
                    ChildPin          = [guid]::Empty
                    Created           = 0L
                    ExitCode          = $null
                    PositiveExitProof = $false
                    EvidenceDigest    = $fb.CanonicalDigest
                }
                $State.serverPreLaunchAborted = $true
            }
            catch {}
        }
    }

    Invoke-CtsG1bLiveRecordServerLoss -State $State
}

function Invoke-CtsG1bLiveStartServer {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [long]$NowMs,
        [long]$DeadlineMs
    )

    try {
        Invoke-CtsG1bLiveEnsureHostAuxDirs -State $State

        foreach ($pair in @(
            @{ Role = 'Server'; Name = $State.serverVmName },
            @{ Role = 'Client'; Name = $State.clientVmName }
        )) {
            $vm = Get-VM -Name $pair.Name -ErrorAction Stop
            if ($vm.Id -isnot [guid] -or $vm.Id -eq [guid]::Empty) {
                throw "Failed to resolve Hyper-V VM ID for '$($pair.Name)'."
            }
            $gs = New-CtsGuestSession -VMName $pair.Name -Channel Direct -Credential $State.credential `
                -LogPath (Join-Path $State.evidenceDir "transport-$($pair.Role.ToLowerInvariant()).jsonl")
            $State.sessions[$pair.Role] = $gs
            $State.vmIds[$pair.Role] = $vm.Id
        }
        if ($State.vmIds.Server -eq $State.vmIds.Client) {
            throw 'Server and Client Hyper-V VM IDs must be distinct.'
        }

        # Baseline health & boot anchors
        $baseHealth = Test-CtsG1bLiveHealth `
            -ServerSession $State.sessions.Server `
            -ClientSession $State.sessions.Client `
            -ServerVmId $State.vmIds.Server `
            -ClientVmId $State.vmIds.Client `
            -DumpDirectory (Get-CtsG1bLiveDumpDirectory $State)
        if ($baseHealth.healthProbeFailed -or $baseHealth.crashed -or $baseHealth.rebooted) {
            $State.healthProbeFailed = $true
            $State.bootstrapFailed = $true
            throw "Baseline health check failed: $($baseHealth.detail)"
        }
        $srvRaw = $baseHealth.bootIds['server_raw']
        $cliRaw = $baseHealth.bootIds['client_raw']
        $State.bootAnchors = @{ server = $baseHealth.bootIds['server']; client = $baseHealth.bootIds['client'] }
        $State.bootGuids = @{
            Server = ConvertTo-CtsG1bGuidFromSha256 -Sha256Hex $State.bootAnchors.server
            Client = ConvertTo-CtsG1bGuidFromSha256 -Sha256Hex $State.bootAnchors.client
        }
        $State.guestInstallIds = @{
            Server = [guid]$srvRaw.machineGuid
            Client = [guid]$cliRaw.machineGuid
        }
        $State.baselineHealth = @{
            bootIds    = @{ server = $State.bootAnchors.server; client = $State.bootAnchors.client }
            dumps      = @{ server = (ConvertTo-CtsG1bStringList $srvRaw.dumps); client = (ConvertTo-CtsG1bStringList $cliRaw.dumps) }
            systemDump = @{ server = $srvRaw.systemDump; client = $cliRaw.systemDump }
        }

        # Verify live binary SHA-256 on both guests + server port free
        $null = Get-CtsPilotLiveBinary -GuestSession $State.sessions.Server `
            -ExpectedComputerName $State.serverDeviceId -Path $State.executable `
            -ExpectedSha256 $State.binarySha256 -TimeoutSeconds 15
        $null = Get-CtsPilotLiveBinary -GuestSession $State.sessions.Client `
            -ExpectedComputerName $State.clientDeviceId -Path $State.executable `
            -ExpectedSha256 $State.binarySha256 -TimeoutSeconds 15
        Assert-CtsPilotServerPortFree -GuestSession $State.sessions.Server `
            -ExpectedGuest $State.serverDeviceId -Port $State.serverPort -TimeoutSeconds 10

        $srvArgStr = ConvertTo-CtsWindowsCommandLine -Argv @($State.approval['serverArguments']) -CtsTrafficRegistry -ApplicationPath $State.executable
        $srvSpecObj = [CtsReliability.PilotSuspended.LaunchSpec]::Create(
            $State.executable, $srvArgStr, $State.guestRunDir, $State.childEnv)

        $expectedRoles = @(
            @{
                Role              = 'Server'
                Vm                = $State.vmIds.Server.ToString('D')
                Boot              = $State.bootGuids.Server.ToString('D')
                GuestInstallation = $State.guestInstallIds.Server.ToString('D')
                SpecHash          = $srvSpecObj.SpecSha256
                ExecutableHash    = $State.binarySha256
                GuardianPin       = $State.serverGuardianPin.ToString('D')
            }
        )
        $startAdm = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Start -Data @{
            Run           = $State.runId
            Attempt       = $State.attemptId
            Epoch         = $State.epoch
            ExpectedRoles = $expectedRoles
        }
        $State.serverAttemptSession = $startAdm.AttemptSession
        $State.serverAttemptStarted = $true

        $State.serverRoleBinding = @{
            HostInstallation  = $State.hostInstallId.ToString('D')
            GuestInstallation = $State.guestInstallIds.Server.ToString('D')
            Run               = $State.runId.ToString('D')
            Attempt           = $State.attemptId.ToString('D')
            Epoch             = $State.epoch
            Role              = 'Server'
            Vm                = $State.vmIds.Server.ToString('D')
            Boot              = $State.bootGuids.Server.ToString('D')
            SpecHash          = $srvSpecObj.SpecSha256
            ExecutableHash    = $State.binarySha256
            GuardianPin       = $State.serverGuardianPin.ToString('D')
            Reservation       = $State.serverReservationId.ToString('D')
        }
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Reserve `
            -Data $State.serverRoleBinding -AttemptSession $State.serverAttemptSession

        $secObj = New-CtsPilotGuardianSecret -VmId $State.vmIds.Server -GuardianPin $State.serverGuardianPin
        $State.serverSecret = $secObj
        $secBytes = $secObj.Secret
        try { $secB64 = [Convert]::ToBase64String($secBytes) } finally { [Array]::Clear($secBytes, 0, $secBytes.Length) }

        $pipeName = 'ctsPilotGuardian-' + ([guid]::NewGuid().ToString('N'))
        $specTemplate = @{
            version                = 1
            role                   = 'Server'
            runId                  = $State.runId.ToString('D')
            attemptId              = $State.attemptId.ToString('D')
            epoch                  = $State.epoch
            vmId                   = $State.vmIds.Server.ToString('D')
            bootId                 = $State.bootGuids.Server.ToString('D')
            guardianPin            = $State.serverGuardianPin.ToString('D')
            reservationId          = $State.serverReservationId.ToString('D')
            hostInstallation       = $State.hostInstallId.ToString('D')
            guestInstallation      = $State.guestInstallIds.Server.ToString('D')
            specHash               = $srvSpecObj.SpecSha256
            executableHash         = $State.binarySha256
            executablePath         = $State.executable
            workingDirectory       = $State.guestRunDir
            arguments              = @($State.approval['serverArguments'])
            argumentPolicy         = 'ctsTraffic'
            environmentVariables   = $State.childEnv
            createNewProcessGroup  = $true
            stdoutPath             = $State.serverStdoutGuest
            stderrPath             = $State.serverStderrGuest
            scriptHashes           = $State.depManifest.Hashes
            requireAdminOwner      = [bool]$State.requireMachineScope
            strictVolumeRootAcl    = $false
            pipeMode               = 'NamedPipe'
            pipeName               = $pipeName
            minimumFreeMemoryBytes = 104857600L
            minimumFreeDiskBytes   = 1073741824L
            gracefulStopTimeoutMs  = [int]$State.gracefulStopTimeoutMs
            maxLeaseMs             = [long]$State.serverMaxLeaseMs
            maxListenerAgeMs       = [long]$State.maxListenerAgeMs
        }

        $srvStageDir = "$($State.guestRunDir)\server"
        $staged = Invoke-CtsG1bDirectJob -GuestSession $State.sessions.Server -TimeoutSeconds 30 -Operation 'StageServerGuardian' `
            -ScriptBlock $script:CtsPilotConnectedGuestStageScript -ArgumentList @(
                $srvStageDir, $State.depManifest.Base64Files, $State.depManifest.Hashes,
                $secB64, $secObj.SecretSha256, $specTemplate, $State.serverRoleBinding,
                [bool]$State.requireMachineScope, $false, $State.executable, $State.binarySha256
            )
        if ($null -eq $staged) { throw 'Failed to stage Server guardian bundle.' }
        $State.serverBundle = $staged

        $hostSec = $secObj.Secret
        try {
            $State.serverHostAuth = New-CtsPilotPeerAuthSession -SharedSecret $hostSec -Role 'Host' -Direction 'Server' `
                -RunId $State.runId -AttemptId $State.attemptId -Epoch $State.epoch `
                -VmId $State.vmIds.Server -BootId $State.bootGuids.Server -GuardianPin $State.serverGuardianPin
        }
        finally { [Array]::Clear($hostSec, 0, $hostSec.Length) }

        $gStart = Start-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Server `
            -GuardianScriptPath $staged.GuardianScriptPath -SpecPath $staged.SpecPath `
            -PipeName $pipeName -PowerShellPath $State.powerShellPath -TimeoutSeconds 20
        $State.serverGuardian = $gStart
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $State.serverHostAuth `
            -Token $gStart.Token -TimeoutSeconds 15 -GuestSession $State.sessions.Server

        if ((& $State.clock.GetElapsedMs) -ge $DeadlineMs) {
            throw "Server startup deadline ($DeadlineMs ms) expired before admission Use."
        }
        $srvUse = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Use -Data @{
            Binding = $State.serverRoleBinding; Start = $State.serverStartId
        } -AttemptSession $State.serverAttemptSession
        $State.serverUseObserved = $true
        $useReceipt = ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $srvUse

        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $State.serverHostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $useReceipt; leaseDurationMs = $State.serverLeaseMs } `
            -Token $gStart.Token -TimeoutSeconds 15 -GuestSession $State.sessions.Server
        $State.serverRenewTimer = [System.Diagnostics.Stopwatch]::StartNew()

        if ((& $State.clock.GetElapsedMs) -ge $DeadlineMs) {
            throw "Server startup deadline ($DeadlineMs ms) expired before SpendAndLaunch."
        }
        $launchResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $State.serverHostAuth -FrameType 'SpendAndLaunch' `
            -Body @{
                startId        = $State.serverStartId.ToString('D')
                childPin       = $State.serverChildPin.ToString('D')
                hostUseReceipt = $useReceipt
            } `
            -Token $gStart.Token -TimeoutSeconds 20 -GuestSession $State.sessions.Server
        $srvLaunchElapsedMs = if ($State.ContainsKey('clock') -and $null -ne $State['clock']) {
            [long](& $State['clock'].GetElapsedMs)
        } else {
            $NowMs
        }
        $State.serverLaunched = $launchResp.Body
        $State.serverStartedBinding = $launchResp.Body.startedBinding
        $State.serverPid = [int]$launchResp.Body.childProcessId

        if ((& $State.clock.GetElapsedMs) -ge $DeadlineMs) {
            throw "Server startup deadline ($DeadlineMs ms) expired before ChildBound observation."
        }
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $State.authorityBinding -Operation Observe -Data @{
            Kind              = 'ChildBound'
            ObservationId     = [guid]::NewGuid()
            Run               = $State.runId
            Attempt           = $State.attemptId
            Epoch             = $State.epoch
            Reservation       = $State.serverReservationId
            Start             = $State.serverStartId
            ChildPin          = $State.serverChildPin
            Created           = [long]$State.serverStartedBinding.Created
            ExitCode          = $null
            PositiveExitProof = $false
            EvidenceDigest    = [string]$State.serverStartedBinding.Binding.SpecHash
        }
        $State.serverChildBound = $true

        $srvProbe = $null
        while ((& $State.clock.GetElapsedMs) -lt $DeadlineMs) {
            Invoke-CtsG1bLiveRenewServerLease -State $State
            try {
                $srvProbe = Invoke-CtsPilotConnectedServerProbe -HostAuthSession $State.serverHostAuth `
                    -Token $gStart.Token -ServerAddress $State.serverAddress -ServerPort $State.serverPort `
                    -ChildProcessId $State.serverPid -TimeoutSeconds 10 -GuestSession $State.sessions.Server
                break
            }
            catch [CtsReliability.PilotConnected.ConnectedLaunchException] {
                if ($_.Exception.Error -ne [CtsReliability.PilotConnected.ConnectedLaunchError]::ProbeFailed) { throw }
                [System.Threading.Thread]::Sleep(250)
            }
        }
        if ($null -eq $srvProbe) {
            throw "Server listener probe did not succeed before deadline ($DeadlineMs ms)."
        }
        $State.serverLastProbe = $srvProbe
        $State.serverStartElapsedMs = $srvLaunchElapsedMs
        Invoke-CtsG1bLiveRenewServerLease -State $State

        return @{
            started = $true
            pid     = $State.serverPid
            bootIds = $State.bootAnchors
        }
    }
    catch {
        $errMsg = $_.Exception.Message
        $State.bootstrapFailed = $true
        # Catch #3: If Start/Use already fired, close out child (ChildBound + PositiveExit or PreLaunchAborted) and latch Loss so retries are blocked.
        Invoke-CtsG1bLiveCloseoutServerForAbort -State $State -Reason 'WatchdogLost'
        return @{
            started = $false
            detail  = $errMsg
            bootIds = $State.bootAnchors
        }
    }
}

function Invoke-CtsG1bLiveCheckListener {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [long]$NowMs
    )

    try {
        if ($State.serverExited -or $null -eq $State.serverGuardian) {
            return @{ listening = $false; pid = $State.serverPid }
        }
        Invoke-CtsG1bLiveRenewServerLease -State $State
        $stResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $State.serverHostAuth -FrameType 'PollStatus' `
            -Body @{} -Token $State.serverGuardian.Token -TimeoutSeconds 15 -GuestSession $State.sessions.Server
        if ([bool]$stResp.Body['lost'] -or [bool]$stResp.Body['exited']) {
            return @{ listening = $false; pid = $State.serverPid }
        }
        $probe = Invoke-CtsPilotConnectedServerProbe -HostAuthSession $State.serverHostAuth `
            -Token $State.serverGuardian.Token -ServerAddress $State.serverAddress -ServerPort $State.serverPort `
            -ChildProcessId $State.serverPid -TimeoutSeconds 10 -GuestSession $State.sessions.Server
        $State.serverLastProbe = $probe
        return @{ listening = [bool]$probe.Listening; pid = $State.serverPid }
    }
    catch {
        return @{ listening = $false; pid = $State.serverPid }
    }
}

function Invoke-CtsG1bLiveStartClient {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [int]$SlotIndex,
        [string]$SlotName,
        [long]$NowMs,
        [long]$DeadlineMs
    )

    $ac = @{
        slotIndex            = $SlotIndex
        slotName             = $SlotName
        guardianPin          = [guid]::NewGuid()
        reservationId        = [guid]::NewGuid()
        startId              = [guid]::NewGuid()
        childPin             = [guid]::NewGuid()
        slotStoreDir         = (Join-Path $State.slotsRootDir "$SlotName-admission")
        slotSigner           = $null
        slotAuthorityBinding = $null
        attemptSession       = $null
        attemptStarted       = $false
        useObserved          = $false
        childBound           = $false
        secret               = $null
        hostAuth             = $null
        guardian             = $null
        bundle               = $null
        launched             = $null
        startedBinding       = $null
        pid                  = 0
        renewTimer           = $null
        exited               = $false
        exitCode             = $null
        summary              = $null
        loss                 = $false
        closed               = $false
        stdoutGuest          = "$($State.guestRunDir)\$SlotName-stdout.txt"
        stderrGuest          = "$($State.guestRunDir)\$SlotName-stderr.txt"
        connCsvGuest         = "$($State.guestRunDir)\client-$SlotIndex-connection.csv"
        statusCsvGuest       = "$($State.guestRunDir)\client-$SlotIndex-status.csv"
        startedElapsedMs     = $null
    }

    try {
        Invoke-CtsG1bLiveEnsureHostAuxDirs -State $State
        Invoke-CtsG1bLiveRenewServerLease -State $State

        # Host-domain listener freshness fence against Server probe
        $srvSb = $State.serverStartedBinding
        $srvFb = [CtsFiniteBinding]::new()
        $srvFb.Run = [guid]$srvSb.Binding.Run; $srvFb.Attempt = [guid]$srvSb.Binding.Attempt
        $srvFb.Epoch = [long]$srvSb.Binding.Epoch; $srvFb.Role = [CtsFiniteRole]::Server
        $srvFb.Vm = [guid]$srvSb.Binding.Vm; $srvFb.Boot = [guid]$srvSb.Binding.Boot
        $srvFb.SpecHash = [string]$srvSb.Binding.SpecHash; $srvFb.ExecutableHash = [string]$srvSb.Binding.ExecutableHash
        $srvFb.GuardianPin = [guid]$srvSb.Binding.GuardianPin; $srvFb.Reservation = [guid]$srvSb.Binding.Reservation

        $srvStarted = [CtsFiniteStartedBinding]::new()
        $srvStarted.Binding = $srvFb; $srvStarted.Start = [guid]$srvSb.Start
        $srvStarted.ChildPin = [guid]$srvSb.ChildPin; $srvStarted.Created = [long]$srvSb.Created

        $cliArgs = @($State.approval['clientSlots'][$SlotIndex])
        $cliSpecObj = [CtsReliability.PilotSuspended.LaunchSpec]::Create(
            $State.executable, (ConvertTo-CtsWindowsCommandLine -Argv $cliArgs -CtsTrafficRegistry -ApplicationPath $State.executable), $State.guestRunDir, $State.childEnv)

        $cliFb = [CtsFiniteBinding]::new()
        $cliFb.Run = $State.runId; $cliFb.Attempt = $State.attemptId; $cliFb.Epoch = $State.epoch
        $cliFb.Role = [CtsFiniteRole]::Client; $cliFb.Vm = $State.vmIds.Client; $cliFb.Boot = $State.bootGuids.Client
        $cliFb.SpecHash = $cliSpecObj.SpecSha256; $cliFb.ExecutableHash = $State.binarySha256
        $cliFb.GuardianPin = $ac.guardianPin; $cliFb.Reservation = $ac.reservationId

        $freshProbe = Invoke-CtsPilotConnectedServerProbe -HostAuthSession $State.serverHostAuth `
            -Token $State.serverGuardian.Token -ServerAddress $State.serverAddress -ServerPort $State.serverPort `
            -ChildProcessId $State.serverPid -TimeoutSeconds 10 -GuestSession $State.sessions.Server
        $State.serverLastProbe = $freshProbe

        $hostNow = [long][System.Diagnostics.Stopwatch]::GetTimestamp()
        $cliLeaseMs = 60000
        $hostDispatchFence = [CtsFiniteFence]::new(
            [CtsFiniteSite]::HostDispatch, $cliFb, $srvStarted,
            $hostNow, [long]($hostNow + ($cliLeaseMs * $State.ticksPerMs)),
            [long](600000L * $State.ticksPerMs), [long]($State.maxListenerAgeMs * $State.ticksPerMs))
        $cliRoleBinding = @{
            HostInstallation  = $State.hostInstallId.ToString('D')
            GuestInstallation = $State.guestInstallIds.Client.ToString('D')
            Run               = $State.runId.ToString('D')
            Attempt           = $State.attemptId.ToString('D')
            Epoch             = $State.epoch
            Role              = 'Client'
            Vm                = $State.vmIds.Client.ToString('D')
            Boot              = $State.bootGuids.Client.ToString('D')
            SpecHash          = $cliSpecObj.SpecSha256
            ExecutableHash    = $State.binarySha256
            GuardianPin       = $ac.guardianPin.ToString('D')
            Reservation       = $ac.reservationId.ToString('D')
        }
        $fenceRes = Use-CtsPilotGuestReservationHostDispatchFence -Fence $hostDispatchFence `
            -Binding $cliRoleBinding -OfflineContract -OriginalServer $srvStarted `
            -Listener $srvStarted -ListenerObservedTimestamp $freshProbe.HostObservedTicks
        if ($fenceRes.Outcome -ne [PilotGuestReservationOutcome]::LeaseValid) {
            throw "Host dispatch fence rejected $SlotName ($($fenceRes.Reason))."
        }

        # Provision per-slot host admission store (keeps singleton server store clean for Role|Vm uniqueness)
        $dirCust = New-CtsPilotConnectedProtectedDirectory -Path $ac.slotStoreDir -RequireAdminOwner $State.requireMachineScope -MustBeEmpty
        $dirCust.Dispose()
        $slotProv = New-CtsPilotHostAdmissionStoreOffline -TrustedRootPath $ac.slotStoreDir `
            -HostInstallation $State.hostInstallId -SupervisorPin ([guid]$State.authorityBinding.StoreEnrollment.SupervisorPin) `
            -RequireAdminOwner $State.requireMachineScope
        $ac.slotSigner = New-CtsPilotAuthoritySigner
        $slotAnchorRoot = if ($State.requireMachineScope) { 'HKLM:\SOFTWARE\ctsReliability\Anchor' } else { 'HKCU:\Software\ctsReliability-Test\Anchor' }
        $slotStoreGuidN = ([guid]$slotProv.Enrollment.StoreId).ToString('N')
        $slotAnchorPath = "$slotAnchorRoot\$slotStoreGuidN"
        $ac.slotAuthorityBinding = New-CtsPilotHostAuthorityBinding `
            -StoreEnrollment $slotProv.Enrollment `
            -AuthorityPublicKeySha256 $ac.slotSigner.PublicKeySha256 `
            -RegistryAnchorPath $slotAnchorPath `
            -RequireMachineScope $State.requireMachineScope

        $slotStart = Invoke-CtsPilotAnchoredAdmission -Binding $ac.slotAuthorityBinding -Operation Start -Data @{
            Run = $State.runId; Attempt = $State.attemptId; Epoch = $State.epoch
            ExpectedRoles = @(@{
                Role = 'Client'; Vm = $State.vmIds.Client.ToString('D'); Boot = $State.bootGuids.Client.ToString('D')
                GuestInstallation = $State.guestInstallIds.Client.ToString('D'); SpecHash = $cliSpecObj.SpecSha256
                ExecutableHash = $State.binarySha256; GuardianPin = $ac.guardianPin.ToString('D')
            })
        }
        $ac.attemptSession = $slotStart.AttemptSession
        $ac.attemptStarted = $true

        $null = Invoke-CtsPilotAnchoredAdmission -Binding $ac.slotAuthorityBinding -Operation Reserve `
            -Data $cliRoleBinding -AttemptSession $ac.attemptSession

        $secObj = New-CtsPilotGuardianSecret -VmId $State.vmIds.Client -GuardianPin $ac.guardianPin
        $ac.secret = $secObj
        $secBytes = $secObj.Secret
        try { $secB64 = [Convert]::ToBase64String($secBytes) } finally { [Array]::Clear($secBytes, 0, $secBytes.Length) }

        $pipeName = 'ctsPilotGuardian-' + ([guid]::NewGuid().ToString('N'))
        $specTemplate = @{
            version                = 1
            role                   = 'Client'
            runId                  = $State.runId.ToString('D')
            attemptId              = $State.attemptId.ToString('D')
            epoch                  = $State.epoch
            vmId                   = $State.vmIds.Client.ToString('D')
            bootId                 = $State.bootGuids.Client.ToString('D')
            guardianPin            = $ac.guardianPin.ToString('D')
            reservationId          = $ac.reservationId.ToString('D')
            hostInstallation       = $State.hostInstallId.ToString('D')
            guestInstallation      = $State.guestInstallIds.Client.ToString('D')
            specHash               = $cliSpecObj.SpecSha256
            executableHash         = $State.binarySha256
            executablePath         = $State.executable
            workingDirectory       = $State.guestRunDir
            arguments              = $cliArgs
            argumentPolicy         = 'ctsTraffic'
            environmentVariables   = $State.childEnv
            createNewProcessGroup  = $true
            stdoutPath             = $ac.stdoutGuest
            stderrPath             = $ac.stderrGuest
            scriptHashes           = $State.depManifest.Hashes
            requireAdminOwner      = [bool]$State.requireMachineScope
            strictVolumeRootAcl    = $false
            pipeMode               = 'NamedPipe'
            pipeName               = $pipeName
            minimumFreeMemoryBytes = 104857600L
            minimumFreeDiskBytes   = 1073741824L
            gracefulStopTimeoutMs  = [int]$State.gracefulStopTimeoutMs
            maxLeaseMs             = 600000L
            maxListenerAgeMs       = 30000L
        }

        $cliStageDir = "$($State.guestRunDir)\$SlotName"
        $staged = Invoke-CtsG1bDirectJob -GuestSession $State.sessions.Client -TimeoutSeconds 30 -Operation "StageClientGuardian:$SlotName" `
            -ScriptBlock $script:CtsPilotConnectedGuestStageScript -ArgumentList @(
                $cliStageDir, $State.depManifest.Base64Files, $State.depManifest.Hashes,
                $secB64, $secObj.SecretSha256, $specTemplate, $cliRoleBinding,
                [bool]$State.requireMachineScope, $false, $State.executable, $State.binarySha256
            )
        if ($null -eq $staged) { throw "Failed to stage Client guardian bundle for $SlotName." }
        $ac.bundle = $staged

        $hostSec = $secObj.Secret
        try {
            $ac.hostAuth = New-CtsPilotPeerAuthSession -SharedSecret $hostSec -Role 'Host' -Direction 'Client' `
                -RunId $State.runId -AttemptId $State.attemptId -Epoch $State.epoch `
                -VmId $State.vmIds.Client -BootId $State.bootGuids.Client -GuardianPin $ac.guardianPin
        }
        finally { [Array]::Clear($hostSec, 0, $hostSec.Length) }

        $gStart = Start-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Client `
            -GuardianScriptPath $staged.GuardianScriptPath -SpecPath $staged.SpecPath `
            -PipeName $pipeName -PowerShellPath $State.powerShellPath -TimeoutSeconds 20
        $ac.guardian = $gStart
        $null = Invoke-CtsPilotConnectedAuthHandshake -HostAuthSession $ac.hostAuth `
            -Token $gStart.Token -TimeoutSeconds 15 -GuestSession $State.sessions.Client

        if ((& $State.clock.GetElapsedMs) -ge $DeadlineMs) {
            throw "Client $SlotName startup deadline ($DeadlineMs ms) expired before admission Use."
        }
        $cliUse = Invoke-CtsPilotAnchoredAdmission -Binding $ac.slotAuthorityBinding -Operation Use -Data @{
            Binding = $cliRoleBinding; Start = $ac.startId
        } -AttemptSession $ac.attemptSession
        $ac.useObserved = $true
        $useReceipt = ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $cliUse

        $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $ac.hostAuth -FrameType 'Claim' `
            -Body @{ hostUseReceipt = $useReceipt; leaseDurationMs = $cliLeaseMs; originalServer = $State.serverStartedBinding } `
            -Token $gStart.Token -TimeoutSeconds 15 -GuestSession $State.sessions.Client
        $ac.renewTimer = [System.Diagnostics.Stopwatch]::StartNew()

        Invoke-CtsG1bLiveRenewServerLease -State $State
        # ProbePort = 0: NEVER touch the test port; verify Route + ICMP + Neighbor!
        $null = Invoke-CtsPilotConnectedClientProbe -HostAuthSession $ac.hostAuth -Token $gStart.Token `
            -ServerAddress $State.serverAddress -ClientAddress $State.clientAddress -ProbePort 0 `
            -TimeoutSeconds 15 -GuestSession $State.sessions.Client

        Invoke-CtsG1bLiveRenewServerLease -State $State
        if ((& $State.clock.GetElapsedMs) -ge $DeadlineMs) {
            throw "Client $SlotName startup deadline ($DeadlineMs ms) expired before SpendAndLaunch."
        }
        $launchResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $ac.hostAuth -FrameType 'SpendAndLaunch' `
            -Body @{
                startId        = $ac.startId.ToString('D')
                childPin       = $ac.childPin.ToString('D')
                hostUseReceipt = $useReceipt
            } `
            -Token $gStart.Token -TimeoutSeconds 20 -GuestSession $State.sessions.Client
        $ac.startedElapsedMs = if ($State.ContainsKey('clock') -and $null -ne $State['clock']) {
            [long](& $State['clock'].GetElapsedMs)
        } else {
            $NowMs
        }
        $ac.launched = $launchResp.Body
        $ac.startedBinding = $launchResp.Body.startedBinding
        $ac.pid = [int]$launchResp.Body.childProcessId

        $null = Invoke-CtsPilotAnchoredAdmission -Binding $ac.slotAuthorityBinding -Operation Observe -Data @{
            Kind              = 'ChildBound'
            ObservationId     = [guid]::NewGuid()
            Run               = $State.runId
            Attempt           = $State.attemptId
            Epoch             = $State.epoch
            Reservation       = $ac.reservationId
            Start             = $ac.startId
            ChildPin          = $ac.childPin
            Created           = [long]$ac.startedBinding.Created
            ExitCode          = $null
            PositiveExitProof = $false
            EvidenceDigest    = [string]$ac.startedBinding.Binding.SpecHash
        }
        $ac.childBound = $true
        $State.activeClient = $ac
        return @{ started = $true; pid = $ac.pid }
    }
    catch {
        $ac.loss = $true
        $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $State -Ac $ac -StopMode 'Force' -Reason 'StartClientFailed'
        $State.activeClient = $null
        return @{ started = $false; detail = $_.Exception.Message }
    }
}

function Invoke-CtsG1bLiveSampleIteration {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [int]$SlotIndex,
        [string]$SlotName,
        [long]$NowMs
    )

    try { Invoke-CtsG1bLiveRenewServerLease -State $State } catch {}
    $ac = $State.activeClient
    if ($null -eq $ac -or $ac.pid -le 0) {
        return @{ elapsedMs = $NowMs; status = 'Missing'; error = "No active client PID for $SlotName." }
    }
    return Get-CtsG1bLiveClientSample -GuestSession $State.sessions.Client -ClientPid $ac.pid -ElapsedMs $NowMs -TimeoutSeconds 10
}

function Invoke-CtsG1bLivePollClient {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [int]$SlotIndex,
        [string]$SlotName,
        [long]$NowMs
    )

    $ac = $State.activeClient
    if ($null -eq $ac) {
        return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $true }
    }
    try {
        Invoke-CtsG1bLiveRenewServerLease -State $State
        Invoke-CtsG1bLiveRenewClientLease -State $State
        $stResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $ac.hostAuth -FrameType 'PollStatus' `
            -Body @{} -Token $ac.guardian.Token -TimeoutSeconds 15 -GuestSession $State.sessions.Client
        $st = $stResp.Body
        if ([bool]$st['lost']) {
            $ac.loss = $true
            $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $State -Ac $ac -StopMode 'Force' -Reason 'ClientGuardianLost'
            return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $true }
        }
        if ([bool]$st['exited']) {
            $ec = Get-CtsPropValue $st 'childExitCode'
            if ($ec -is [int] -or $ec -is [long]) {
                $ac.exited = $true
                $ac.exitCode = [int]$ec
            }
            $closed = Invoke-CtsG1bLiveCloseoutClientSlot -State $State -Ac $ac -StopMode '' -Reason 'Exited'
            return @{
                exited   = ($null -ne $closed.exitCode)
                exitCode = $closed.exitCode
                summary  = $closed.summary
                rebooted = $false
                crashed  = $false
            }
        }
        return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $false }
    }
    catch {
        $ac.loss = $true
        $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $State -Ac $ac -StopMode 'Force' -Reason 'ClientPollError'
        return @{ exited = $false; exitCode = $null; summary = $null; rebooted = $false; crashed = $true }
    }
}

function Invoke-CtsG1bLiveStopClient {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [int]$SlotIndex,
        [string]$SlotName,
        [long]$NowMs,
        [AllowEmptyString()][AllowNull()][string]$Reason = ''
    )

    try { Invoke-CtsG1bLiveRenewServerLease -State $State } catch {}
    $ac = $State.activeClient
    if ($null -eq $ac) { return @{ exitProven = $false } }
    $ac.loss = $true
    $closed = Invoke-CtsG1bLiveCloseoutClientSlot -State $State -Ac $ac -StopMode 'Graceful' -Reason $Reason
    $State.activeClient = $null
    return @{ exitProven = ($null -ne $closed.exitCode) }
}

function Invoke-CtsG1bLiveProbeQuiescence {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [int]$SlotIndex,
        [string]$SlotName,
        [long]$ElapsedMs,
        [long]$DeadlineMs
    )

    try { Invoke-CtsG1bLiveRenewServerLease -State $State } catch {}
    $slotInfo = if ($State.slotResults.ContainsKey($SlotIndex)) { $State.slotResults[$SlotIndex] } else { $State.activeClient }
    $cliPid = if ($null -ne $slotInfo) { [int]$slotInfo.pid } else { 0 }
    $cliExited = if ($null -ne $slotInfo) { [bool]$slotInfo.exited } else { $false }
    $cliExitCode = if ($null -ne $slotInfo) { $slotInfo.exitCode } else { $null }
    return Test-CtsG1bLiveQuiescence `
        -ServerSession $State.sessions.Server `
        -ClientSession $State.sessions.Client `
        -ServerPid $State.serverPid `
        -ClientPid $cliPid `
        -ClientExited $cliExited `
        -ClientExitCode $cliExitCode `
        -TestPort $State.serverPort `
        -TimeoutSeconds 15
}

function Invoke-CtsG1bLiveCaptureSnapshot {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [string]$PointName,
        [long]$CapStartMs,
        $Quiescence = $null
    )

    Invoke-CtsG1bLiveEnsureHostAuxDirs -State $State
    if (-not $State.serverExited) {
        Invoke-CtsG1bLiveRenewServerLease -State $State -Force
    }

    $telemetry = Get-CtsG1bHostResourceTelemetry `
        -ServerVMName $State.serverVmName `
        -ClientVMName $State.clientVmName `
        -CapturePoint $PointName `
        -ElapsedMs $CapStartMs
    $State.hostTelemetry.Add($telemetry)
    try {
        $tPath = Join-Path $State.evidenceDir "host-telemetry-$PointName.json"
        [System.IO.File]::WriteAllText($tPath, (ConvertTo-Json -InputObject $telemetry -Depth 10), [System.Text.UTF8Encoding]::new($false))
    }
    catch {}

    $isSPoint = $PointName -cmatch '\AS[0-5]\z'
    $cliWork = if ($isSPoint) {
        @{
            completedConnections = [int64]$State.clientWorkCumulative.completedConnections
            bytesSent            = [int64]$State.clientWorkCumulative.bytesSent
            bytesRecv            = [int64]$State.clientWorkCumulative.bytesRecv
        }
    } else { $null }

    $effectiveServerPid = if ($PointName -ceq 'PostCooldown' -or $State.serverExited -eq $true) {
        0
    } else {
        [int]$State.serverPid
    }

    $srvBundle = Get-CtsG1bLiveSnapshotBundle `
        -GuestSession $State.sessions.Server `
        -CapturePoint $PointName `
        -DeviceId $State.serverDeviceId `
        -Role 'server' `
        -ElapsedMs $CapStartMs `
        -VmId $State.vmIds.Server `
        -EvidenceDirectory $State.evidenceDir `
        -ServerPid $effectiveServerPid `
        -TestPort $State.serverPort `
        -Quiescence $Quiescence `
        -ServerConnectionCsvPath $State.serverConnCsvGuest `
        -TimeoutSeconds 30

    $cliBundle = Get-CtsG1bLiveSnapshotBundle `
        -GuestSession $State.sessions.Client `
        -CapturePoint $PointName `
        -DeviceId $State.clientDeviceId `
        -Role 'client' `
        -ElapsedMs $CapStartMs `
        -VmId $State.vmIds.Client `
        -EvidenceDirectory $State.evidenceDir `
        -ServerPid 0 `
        -TestPort $State.serverPort `
        -Quiescence $Quiescence `
        -ClientCumulativeWork $cliWork `
        -TimeoutSeconds 30

    if (-not $State.serverExited) {
        Invoke-CtsG1bLiveRenewServerLease -State $State -Force
    }
    return @{ server = $srvBundle; client = $cliBundle }
}

function Invoke-CtsG1bLiveDispatchStop {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        $Intent,
        [long]$NowMs
    )

    $kind = [string](Get-CtsPropValue $Intent 'kind')
    if ($State.serverExited) {
        return @{
            acknowledged = $true
            exitProven   = $true
            exitCode     = [int]$State.serverExitCode
            summary      = $State.serverSummary
            identityLost = $false
        }
    }
    if ($null -eq $State.serverGuardian -or $null -eq $State.serverHostAuth -or -not $State.serverHostAuth.Authenticated) {
        Invoke-CtsG1bLiveRecordServerLoss -State $State
        return @{ acknowledged = $false; exitProven = $false; exitCode = $null; summary = $null; identityLost = $true }
    }

    $stopMode = if ($kind -ceq 'ForcedStop') { 'Force' } else { 'Graceful' }
    $stopReason = if ($kind -ceq 'ForcedStop') { 'ForcedStop' } else { 'StopRequested' }
    $rpcTimeout = if ($kind -ceq 'ForcedStop') { 30 } else { 60 }

    try {
        Invoke-CtsG1bLiveRenewServerLease -State $State -Force
        $stopResp = Send-CtsPilotConnectedAuthFrameRpc `
            -HostAuthSession $State.serverHostAuth `
            -FrameType 'StopChild' `
            -Body @{ mode = $stopMode; reason = $stopReason } `
            -Token $State.serverGuardian.Token `
            -TimeoutSeconds $rpcTimeout `
            -GuestSession $State.sessions.Server

        $ecRaw = Get-CtsPropValue $stopResp.Body 'childExitCode'
        if ($ecRaw -is [int] -or $ecRaw -is [long]) {
            try {
                $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $State.serverHostAuth -FrameType 'Shutdown' `
                    -Body @{} -Token $State.serverGuardian.Token -TimeoutSeconds 20 -GuestSession $State.sessions.Server
            }
            catch {}
            try { $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Server -Token $State.serverGuardian.Token } catch {}
            $State.serverGuardianStopped = $true
            Invoke-CtsG1bLiveFinalizeServerExitArtifacts -State $State -ExitCode ([int]$ecRaw) -StopReason $stopReason
            return @{
                acknowledged = $true
                exitProven   = $true
                exitCode     = [int]$State.serverExitCode
                summary      = $State.serverSummary
                identityLost = $false
            }
        }
        return @{
            acknowledged = $true
            exitProven   = $false
            exitCode     = $null
            summary      = $null
            identityLost = $false
        }
    }
    catch {
        # Fallback: try Shutdown + guardian-result.json before declaring TrackedIdentityLost
        try {
            $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Server -Token $State.serverGuardian.Token
        }
        catch {}
        $State.serverGuardianStopped = $true
        if ($null -ne $State.serverBundle -and $null -ne $State.serverSecret) {
            try {
                $fb = Get-CtsG1bVerifiedGuardianResult -GuestSession $State.sessions.Server `
                    -BundleDirGuest ([string]$State.serverBundle.BundleDirectory) -SecretObj $State.serverSecret `
                    -RunId $State.runId -AttemptId $State.attemptId -Epoch $State.epoch -Role 'Server' `
                    -ExpectedStartId $State.serverStartId -ExpectedChildPin $State.serverChildPin `
                    -ExpectedLaunched $State.serverLaunched
                if ($null -ne $fb -and $fb.IsLaunched -and $null -ne $fb.Result['ChildExitCode']) {
                    Invoke-CtsG1bLiveFinalizeServerExitArtifacts -State $State -ExitCode ([int]$fb.Result['ChildExitCode']) -StopReason $stopReason
                    return @{
                        acknowledged = $true
                        exitProven   = $true
                        exitCode     = [int]$State.serverExitCode
                        summary      = $State.serverSummary
                        identityLost = $false
                    }
                }
            }
            catch {}
        }
        Invoke-CtsG1bLiveRecordServerLoss -State $State
        return @{
            acknowledged = $false
            exitProven   = $false
            exitCode     = $null
            summary      = $null
            identityLost = $true
        }
    }
}

function Invoke-CtsG1bLivePollServerExit {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [long]$NowMs
    )

    if ($State.serverExited) {
        return @{
            exitProven   = $true
            exitCode     = [int]$State.serverExitCode
            summary      = $State.serverSummary
            identityLost = $false
        }
    }
    if ($null -eq $State.serverGuardian -or $null -eq $State.serverHostAuth -or -not $State.serverHostAuth.Authenticated) {
        Invoke-CtsG1bLiveRecordServerLoss -State $State
        return @{ exitProven = $false; exitCode = $null; summary = $null; identityLost = $true }
    }
    try {
        Invoke-CtsG1bLiveRenewServerLease -State $State
        $stResp = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $State.serverHostAuth -FrameType 'PollStatus' `
            -Body @{} -Token $State.serverGuardian.Token -TimeoutSeconds 15 -GuestSession $State.sessions.Server
        $st = $stResp.Body
        if ([bool]$st['exited'] -and ($st['childExitCode'] -is [int] -or $st['childExitCode'] -is [long])) {
            try {
                $null = Send-CtsPilotConnectedAuthFrameRpc -HostAuthSession $State.serverHostAuth -FrameType 'Shutdown' `
                    -Body @{} -Token $State.serverGuardian.Token -TimeoutSeconds 20 -GuestSession $State.sessions.Server
            }
            catch {}
            try { $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Server -Token $State.serverGuardian.Token } catch {}
            $State.serverGuardianStopped = $true
            Invoke-CtsG1bLiveFinalizeServerExitArtifacts -State $State -ExitCode ([int]$st['childExitCode']) -StopReason ([string]$st['reason'])
            return @{
                exitProven   = $true
                exitCode     = [int]$State.serverExitCode
                summary      = $State.serverSummary
                identityLost = $false
            }
        }
        return @{ exitProven = $false; exitCode = $null; summary = $null; identityLost = $false }
    }
    catch {
        Invoke-CtsG1bLiveRecordServerLoss -State $State
        return @{ exitProven = $false; exitCode = $null; summary = $null; identityLost = $true }
    }
}

function Invoke-CtsG1bLiveCheckRebootOrCrash {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [long]$AtMs
    )

    if (-not $State.serverExited -and $null -ne $State.serverGuardian) {
        try { Invoke-CtsG1bLiveRenewServerLease -State $State } catch {}
    }
    $h = Test-CtsG1bLiveHealth `
        -ServerSession $State.sessions.Server `
        -ClientSession $State.sessions.Client `
        -ServerVmId $State.vmIds.Server `
        -ClientVmId $State.vmIds.Client `
        -BaselineHealth $State.baselineHealth `
        -DumpDirectory (Get-CtsG1bLiveDumpDirectory $State)
    if ($null -eq $h -or -not ($h.rebooted -is [bool]) -or -not ($h.crashed -is [bool]) -or $h.healthProbeFailed) {
        $State.healthProbeFailed = $true
        $State.healthChecked = $false
        return @{
            rebooted = $(if ($null -ne $h -and $h.rebooted -is [bool]) { [bool]$h.rebooted } else { $false })
            crashed  = $true
            detail   = $(if ($null -ne $h -and -not [string]::IsNullOrWhiteSpace([string]$h.detail)) { [string]$h.detail } else { 'Health probe failed or returned null.' })
            bootIds  = $(if ($null -ne $h) { $h.bootIds } else { $null })
        }
    }
    $State.healthChecked = $true
    return @{
        rebooted = [bool]$h.rebooted
        crashed  = [bool]$h.crashed
        detail   = $h.detail
        bootIds  = $h.bootIds
    }
}

function Invoke-CtsG1bLiveCleanup {
    param([Parameter(Mandatory)][hashtable]$State)

    if ($State.disposed) { return }
    $State.disposed = $true
    if ($null -ne $State.activeClient) {
        try { $null = Invoke-CtsG1bLiveCloseoutClientSlot -State $State -Ac $State.activeClient -StopMode 'Force' -Reason 'Cleanup' } catch {}
        $State.activeClient = $null
    }
    if ($State.serverAttemptStarted -and (-not $State.serverPositiveExit -and -not $State.serverPreLaunchAborted) -and
        ($State.serverChildBound -or $State.serverUseObserved -or $null -ne $State.serverGuardian)) {
        try { Invoke-CtsG1bLiveCloseoutServerForAbort -State $State -Reason 'Cleanup' } catch {}
    } elseif ($null -ne $State.serverGuardian -and -not $State.serverGuardianStopped) {
        try { $null = Stop-CtsPilotConnectedGuestGuardian -GuestSession $State.sessions.Server -Token $State.serverGuardian.Token } catch {}
        $State.serverGuardianStopped = $true
    }
    if ($null -ne $State.serverHostAuth) { try { $State.serverHostAuth.Dispose() } catch {} }
    if ($null -ne $State.serverSecret) { try { $State.serverSecret.Dispose() } catch {} }
    foreach ($roleKey in @($State.sessions.Keys)) {
        $gs = $State.sessions[$roleKey]
        if ($null -ne $gs -and $null -ne $gs.Session) {
            try { Remove-PSSession -Session $gs.Session -ErrorAction SilentlyContinue } catch {}
        }
    }
}

function New-CtsG1bLiveAdapters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Approval,
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][object]$Definition,
        [Parameter(Mandatory)][byte[]]$SnapshotBytes,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][string]$HostRunDirectory,
        [Parameter(Mandatory)][object]$Clock,
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = '',
        [ValidateRange(1, 65535)][int]$ServerPort = 4444,
        [ValidateRange(10000, 120000)][int]$ServerLeaseDurationMs = 60000,
        [ValidateRange(60000, 7200000)][long]$ServerMaxLeaseMs = 6500000L,
        [ValidateRange(5000, 60000)][long]$MaxListenerAgeMs = 15000L,
        [ValidateRange(10000, 60000)][int]$GracefulStopTimeoutMs = 30000,
        [string]$PowerShellPath = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
        [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64'
    )

    if (-not $RequireMachineScope) {
        throw 'PilotG1bLiveMachineScopeRequired: New-CtsG1bLiveAdapters requires RequireMachineScope=$true for live execution.'
    }
    if (-not [string]::IsNullOrWhiteSpace($EnrollmentRegistryPath)) {
        throw 'PilotG1bLiveMachineScopeRequired: New-CtsG1bLiveAdapters forbids EnrollmentRegistryPath overrides on live execution.'
    }
    if ($RunId -eq [guid]::Empty) { throw 'G1B live adapters require a non-empty RunId.' }

    Initialize-CtsPilotConnectedLaunchType
    Initialize-CtsPilotHostAdmissionAuthority
    Initialize-CtsPilotHostAdmissionEngine
    Initialize-CtsPilotGuestReservationType
    Initialize-CtsPilotSuspendedLaunchType
    Initialize-CtsPilotTransportAuthType

    $hostState = Get-CtsPilotConnectedHostState -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
    if ($hostState.Disposition -cne 'Idle') {
        throw [CtsReliability.PilotConnected.ConnectedLaunchException]::new(
            [CtsReliability.PilotConnected.ConnectedLaunchError]::UnresolvedBlock,
            'PilotConnectedHostUnresolvedBlock',
            "UnresolvedBlock: Host admission store is '$($hostState.Disposition)' ($($hostState.Reason)); reconciliation is required.")
    }
    $authorityBinding = $hostState.AuthorityBinding
    $null = Test-CtsG1bLiveApproval `
        -Approval $Approval `
        -ExpectedPublicKeySha256 $authorityBinding.AuthorityPublicKeySha256 `
        -ExpectedRequireMachineScope $RequireMachineScope `
        -Definition $Definition `
        -SnapshotBytes $SnapshotBytes `
        -ExpectedRunId $RunId `
        -ExpectedArchitecture $Architecture
    if (-not $PSBoundParameters.ContainsKey('ServerPort')) {
        $ServerPort = [int](Get-CtsPropValue (Get-CtsPropValue $Definition 'test') 'ctsTrafficPort')
    }
    if (@($Approval['serverArguments']) -cnotcontains "-Port:$ServerPort") {
        throw "G1B live adapters ServerPort $ServerPort does not match the approved server arguments."
    }

    $runId = [guid]$Approval['runId']
    $attemptId = [guid]$Approval['attemptId']
    $epoch = [long]$Approval['epoch']
    $srvVmName = [string]$Approval['serverVMName']
    $cliVmName = [string]$Approval['clientVMName']
    $srvAddr = [string]$Approval['serverAddress']
    $cliAddr = [string]$Approval['clientAddress']
    $exePath = [string]$Approval['executable']
    $exeSha256 = [string]$Approval['binarySha256']
    $guestRunDir = [string]$Approval['guestRunDirectory']
    $hostRunDir = [System.IO.Path]::GetFullPath($HostRunDirectory).TrimEnd('\')
    $evidenceDir = Join-Path $hostRunDir 'evidence'
    $slotsRootDir = Join-Path $hostRunDir 'slots'

    $childEnv = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    $childEnv['SystemRoot'] = 'C:\Windows'
    $childEnv['WINDIR'] = 'C:\Windows'
    $childEnv['SystemDrive'] = 'C:'
    $childEnv['PATH'] = 'C:\Windows\System32;C:\Windows'

    $depManifest = Get-CtsPilotConnectedDependencyManifest
    $freq = [long][System.Diagnostics.Stopwatch]::Frequency
    $ticksPerMs = [long][Math]::Floor($freq / 1000)
    if ($ticksPerMs -le 0) { $ticksPerMs = 1L }

    $state = @{
        approval              = $Approval
        credential            = $Credential
        definition            = $Definition
        clock                 = $Clock
        requireMachineScope   = $RequireMachineScope
        enrollmentRegistryPath = $EnrollmentRegistryPath
        authorityBinding      = $authorityBinding
        hostInstallId         = [guid]$authorityBinding.StoreEnrollment.HostInstallation
        runId                 = $runId
        attemptId             = $attemptId
        epoch                 = $epoch
        serverPort            = $ServerPort
        serverVmName          = $srvVmName
        clientVmName          = $cliVmName
        serverDeviceId        = $srvVmName.ToUpperInvariant()
        clientDeviceId        = $cliVmName.ToUpperInvariant()
        serverAddress         = $srvAddr
        clientAddress         = $cliAddr
        executable            = $exePath
        binarySha256          = $exeSha256
        guestRunDir           = $guestRunDir
        hostRunDir            = $hostRunDir
        evidenceDir           = $evidenceDir
        slotsRootDir          = $slotsRootDir
        childEnv              = $childEnv
        depManifest           = $depManifest
        ticksPerMs            = $ticksPerMs
        serverLeaseMs         = $ServerLeaseDurationMs
        serverMaxLeaseMs      = $ServerMaxLeaseMs
        maxListenerAgeMs      = $MaxListenerAgeMs
        gracefulStopTimeoutMs = $GracefulStopTimeoutMs
        powerShellPath        = $PowerShellPath
        renewIntervalMs       = [Math]::Max(5000, [int]($ServerLeaseDurationMs / 3))

        sessions              = @{}
        vmIds                 = @{}
        bootGuids             = @{}
        bootAnchors           = @{}
        guestInstallIds       = @{}
        baselineHealth        = $null
        bootstrapFailed       = $false
        healthProbeFailed     = $false
        healthChecked         = $false

        serverAttemptStarted  = $false
        serverAttemptSession  = $null
        serverUseObserved     = $false
        serverChildBound      = $false
        serverPreLaunchAborted = $false
        serverPositiveExit    = $false
        serverLossLatched     = $false
        serverGuardianStopped = $false
        serverRoleBinding     = $null
        serverGuardianPin     = [guid]::NewGuid()
        serverReservationId   = [guid]::NewGuid()
        serverStartId         = [guid]::NewGuid()
        serverChildPin        = [guid]::NewGuid()
        serverSecret          = $null
        serverHostAuth        = $null
        serverGuardian        = $null
        serverBundle          = $null
        serverLaunched        = $null
        serverStartedBinding  = $null
        serverPid             = 0
        serverRenewTimer      = $null
        serverLastProbe       = $null
        serverExited          = $false
        serverExitCode        = $null
        serverSummary         = $null
        serverStartElapsedMs  = $null
        serverStdoutGuest     = "$guestRunDir\server-stdout.txt"
        serverStderrGuest     = "$guestRunDir\server-stderr.txt"
        serverConnCsvGuest    = "$guestRunDir\server-connection.csv"
        serverStatusCsvGuest  = "$guestRunDir\server-status.csv"

        activeClient          = $null
        slotResults           = @{}
        slotTimings           = @{}
        clientWorkCumulative  = @{ completedConnections = 0L; bytesSent = 0L; bytesRecv = 0L }
        hostTelemetry         = [System.Collections.Generic.List[object]]::new()
        errors                = [System.Collections.Generic.List[string]]::new()
        disposed              = $false
    }

    $mod = $ExecutionContext.SessionState.Module

    $adapters = @{
        StartServer = {
            param([long]$NowMs, [long]$DeadlineMs)
            if ($null -ne $mod) {
                & $mod { param($s, $n, $d) Invoke-CtsG1bLiveStartServer -State $s -NowMs $n -DeadlineMs $d } $state $NowMs $DeadlineMs
            } else {
                Invoke-CtsG1bLiveStartServer -State $state -NowMs $NowMs -DeadlineMs $DeadlineMs
            }
        }.GetNewClosure()

        CheckListener = {
            param([long]$NowMs)
            if ($null -ne $mod) {
                & $mod { param($s, $n) Invoke-CtsG1bLiveCheckListener -State $s -NowMs $n } $state $NowMs
            } else {
                Invoke-CtsG1bLiveCheckListener -State $state -NowMs $NowMs
            }
        }.GetNewClosure()

        StartClient = {
            param([int]$SlotIndex, [string]$SlotName, [long]$NowMs, [long]$DeadlineMs)
            if ($null -ne $mod) {
                & $mod { param($s, $i, $sn, $n, $d) Invoke-CtsG1bLiveStartClient -State $s -SlotIndex $i -SlotName $sn -NowMs $n -DeadlineMs $d } $state $SlotIndex $SlotName $NowMs $DeadlineMs
            } else {
                Invoke-CtsG1bLiveStartClient -State $state -SlotIndex $SlotIndex -SlotName $SlotName -NowMs $NowMs -DeadlineMs $DeadlineMs
            }
        }.GetNewClosure()

        SampleIteration = {
            param([int]$SlotIndex, [string]$SlotName, [long]$NowMs)
            if ($null -ne $mod) {
                & $mod { param($s, $i, $sn, $n) Invoke-CtsG1bLiveSampleIteration -State $s -SlotIndex $i -SlotName $sn -NowMs $n } $state $SlotIndex $SlotName $NowMs
            } else {
                Invoke-CtsG1bLiveSampleIteration -State $state -SlotIndex $SlotIndex -SlotName $SlotName -NowMs $NowMs
            }
        }.GetNewClosure()

        PollClient = {
            param([int]$SlotIndex, [string]$SlotName, [long]$NowMs)
            if ($null -ne $mod) {
                & $mod { param($s, $i, $sn, $n) Invoke-CtsG1bLivePollClient -State $s -SlotIndex $i -SlotName $sn -NowMs $n } $state $SlotIndex $SlotName $NowMs
            } else {
                Invoke-CtsG1bLivePollClient -State $state -SlotIndex $SlotIndex -SlotName $SlotName -NowMs $NowMs
            }
        }.GetNewClosure()

        StopClient = {
            param([int]$SlotIndex, [string]$SlotName, [long]$NowMs, [AllowEmptyString()][AllowNull()][string]$Reason = '')
            if ($null -ne $mod) {
                & $mod { param($s, $i, $sn, $n, $r) Invoke-CtsG1bLiveStopClient -State $s -SlotIndex $i -SlotName $sn -NowMs $n -Reason $r } $state $SlotIndex $SlotName $NowMs $Reason
            } else {
                Invoke-CtsG1bLiveStopClient -State $state -SlotIndex $SlotIndex -SlotName $SlotName -NowMs $NowMs -Reason $Reason
            }
        }.GetNewClosure()

        ProbeQuiescence = {
            param([int]$SlotIndex, [string]$SlotName, [long]$ElapsedMs, [long]$DeadlineMs)
            if ($null -ne $mod) {
                & $mod { param($s, $i, $sn, $e, $d) Invoke-CtsG1bLiveProbeQuiescence -State $s -SlotIndex $i -SlotName $sn -ElapsedMs $e -DeadlineMs $d } $state $SlotIndex $SlotName $ElapsedMs $DeadlineMs
            } else {
                Invoke-CtsG1bLiveProbeQuiescence -State $state -SlotIndex $SlotIndex -SlotName $SlotName -ElapsedMs $ElapsedMs -DeadlineMs $DeadlineMs
            }
        }.GetNewClosure()

        CaptureSnapshot = {
            param([string]$PointName, [long]$CapStartMs, $Quiescence = $null)
            if ($null -ne $mod) {
                & $mod { param($s, $p, $c, $q) Invoke-CtsG1bLiveCaptureSnapshot -State $s -PointName $p -CapStartMs $c -Quiescence $q } $state $PointName $CapStartMs $Quiescence
            } else {
                Invoke-CtsG1bLiveCaptureSnapshot -State $state -PointName $PointName -CapStartMs $CapStartMs -Quiescence $Quiescence
            }
        }.GetNewClosure()

        DispatchStop = {
            param($Intent, [long]$NowMs)
            if ($null -ne $mod) {
                & $mod { param($s, $i, $n) Invoke-CtsG1bLiveDispatchStop -State $s -Intent $i -NowMs $n } $state $Intent $NowMs
            } else {
                Invoke-CtsG1bLiveDispatchStop -State $state -Intent $Intent -NowMs $NowMs
            }
        }.GetNewClosure()

        PollServerExit = {
            param([long]$NowMs)
            if ($null -ne $mod) {
                & $mod { param($s, $n) Invoke-CtsG1bLivePollServerExit -State $s -NowMs $n } $state $NowMs
            } else {
                Invoke-CtsG1bLivePollServerExit -State $state -NowMs $NowMs
            }
        }.GetNewClosure()

        CheckRebootOrCrash = {
            param([long]$AtMs)
            if ($null -ne $mod) {
                & $mod { param($s, $a) Invoke-CtsG1bLiveCheckRebootOrCrash -State $s -AtMs $a } $state $AtMs
            } else {
                Invoke-CtsG1bLiveCheckRebootOrCrash -State $state -AtMs $AtMs
            }
        }.GetNewClosure()
    }

    $renewServerLease = {
        param([switch]$Force)
        if ($null -ne $mod) {
            & $mod { param($s, $f) Invoke-CtsG1bLiveRenewServerLease -State $s -Force:$f } $state ([bool]$Force)
        } else {
            Invoke-CtsG1bLiveRenewServerLease -State $state -Force:$Force
        }
    }.GetNewClosure()

    $cleanup = {
        if ($null -ne $mod) {
            & $mod { param($s) Invoke-CtsG1bLiveCleanup -State $s } $state
        } else {
            Invoke-CtsG1bLiveCleanup -State $state
        }
    }.GetNewClosure()

    return [pscustomobject]@{
        Adapters          = $adapters
        State             = $state
        RenewServerLease  = $renewServerLease
        Cleanup           = $cleanup
    }
}

function Invoke-CtsG1bLiveHealthProofWrapper {
    param(
        [Parameter(Mandatory)]$HealthAdapter,
        [Parameter(Mandatory)][hashtable]$HealthProofState,
        [long]$ElapsedMs
    )

    $hr = & $HealthAdapter $ElapsedMs
    if ($null -eq $hr -or -not (Test-CtsEvidenceMap $hr) -or
        -not ((Get-CtsPropValue $hr 'rebooted') -is [bool]) -or
        -not ((Get-CtsPropValue $hr 'crashed') -is [bool])) {
        $HealthProofState.failed = $true
        $HealthProofState.failureDetail = 'CheckRebootOrCrash returned null or invalid result.'
        return @{ rebooted = $false; crashed = $true; detail = $HealthProofState.failureDetail; bootIds = $null }
    }
    $HealthProofState.checked = $true
    return $hr
}

function Initialize-CtsG1bBoundedLineReader {
    if (-not ('CtsTrafficBoundedLineReader' -as [type])) {
        Add-Type -Language CSharp -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using System.Text;

public sealed class CtsTrafficBoundedLineResult
{
    public string Line { get; set; }
    public bool TooLong { get; set; }
    public bool Eof { get; set; }
}

public static class CtsTrafficBoundedLineReader
{
    public static CtsTrafficBoundedLineResult ReadLine(TextReader reader, int maxChars)
    {
        if (reader == null)
        {
            throw new ArgumentNullException("reader");
        }
        if (maxChars <= 0)
        {
            return new CtsTrafficBoundedLineResult { Eof = false, TooLong = true, Line = null };
        }

        int first = reader.Read();
        if (first < 0)
        {
            return new CtsTrafficBoundedLineResult { Eof = true, TooLong = false, Line = null };
        }
        if (first == 13)
        {
            if (reader.Peek() == 10)
            {
                reader.Read();
            }
            return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = string.Empty };
        }
        if (first == 10)
        {
            return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = string.Empty };
        }

        int capacity = maxChars < 256 ? maxChars : 256;
        var sb = new StringBuilder(capacity);
        sb.Append((char)first);
        int ch;
        while ((ch = reader.Read()) >= 0)
        {
            if (ch == 13)
            {
                if (reader.Peek() == 10)
                {
                    reader.Read();
                }
                return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = sb.ToString() };
            }
            if (ch == 10)
            {
                return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = sb.ToString() };
            }
            if (sb.Length >= maxChars)
            {
                return new CtsTrafficBoundedLineResult { Eof = false, TooLong = true, Line = null };
            }
            sb.Append((char)ch);
        }

        return new CtsTrafficBoundedLineResult { Eof = false, TooLong = false, Line = sb.ToString() };
    }
}
'@
    }
}

function Read-CtsG1bBoundedLine {
    <#
    .SYNOPSIS
    Reads one line from a TextReader with a hard character limit per line.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.IO.TextReader]$Reader,
        [Parameter(Mandatory)][int]$MaxChars
    )

    Initialize-CtsG1bBoundedLineReader
    $res = [CtsTrafficBoundedLineReader]::ReadLine($Reader, $MaxChars)
    return [pscustomobject]@{
        Eof     = $res.Eof
        TooLong = $res.TooLong
        Line    = $res.Line
    }
}

function Test-CtsG1bServerResetProvenance {
    <#
    .SYNOPSIS
    Proves that all non-Succeeded server connections are strictly attributable
    to client -TimeLimit slot cutoffs (10054 bursts, -TimeLimit 10053
    WSAECONNABORTED tear-downs, and/or -TimeLimit ErrorNotAllDataTransferred
    tear-downs).

    .DESCRIPTION
    Threat-model boundary:
        Copy-CtsG1bGuestFileVerified verifies host-guest copy integrity
        (size + SHA-256 over PowerShell Direct) and does not independently
        authenticate the guest OS against a compromised or untrusted guest.
        Every error row (10054, 10053, ErrorNotAllDataTransferred) must fall in
        a valid slot's -TimeLimit cutoff window within the per-slot connection
        cap, so a pure-10054 run with any reset needs valid SlotTimings and
        ServerStartElapsedMs and fails closed without them. 10054 rows carry no
        remote address, so only 10053 and ErrorNotAllDataTransferred rows get
        the per-row address cross-checks; empty provenance rows are normal for
        pure 10054. A run with no errors returns true without timing input.
        A run with any error needs SlotCount, MaxSlotConnections and an existing
        EvidenceDir even for pure 10054 (no stdout is needed beyond the summary
        counts); without them it returns false.
        Test-CtsG1bServerResetProvenance operates within the pinned
        ctsTraffic.exe SHA-256 and provisioned-guest trust boundary to prevent
        misattributing mid-iteration protocol/network failures or data-integrity
        errors as -TimeLimit cutoffs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ServerStdoutPath,
        [Parameter(Mandatory)][string]$ServerConnectionCsvPath,
        [Parameter(Mandatory)][int]$ServerExitCode,
        [Parameter(Mandatory)][int]$MaxResets,
        [int]$SlotCount = 0,
        [int]$MaxSlotConnections = 0,
        $ServerStartElapsedMs = $null,
        $SlotTimings = $null,
        [string]$EvidenceDir = '',
        [long]$MaxArtifactBytes = 268435456L,
        [int]$MaxLineChars = 8192
    )

    $tryFiniteDouble = {
        param($Val)
        if ($null -eq $Val) { return $null }
        if ($Val -is [int] -or $Val -is [long] -or $Val -is [double] -or $Val -is [float] -or
            $Val -is [decimal] -or $Val -is [int16] -or $Val -is [uint32] -or $Val -is [uint64] -or $Val -is [byte]) {
            $d = [double]$Val
            if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return $null }
            return $d
        }
        return $null
    }

    try {
        if ($ServerExitCode -lt 0 -or $MaxResets -lt 0 -or $ServerExitCode -gt $MaxResets) {
            return $false
        }
        if ($MaxArtifactBytes -le 0L -or $MaxLineChars -le 0) {
            return $false
        }
        if (-not [System.IO.File]::Exists($ServerStdoutPath) -or -not [System.IO.File]::Exists($ServerConnectionCsvPath)) {
            return $false
        }
        if ([System.IO.FileInfo]::new($ServerStdoutPath).Length -gt $MaxArtifactBytes -or
            [System.IO.FileInfo]::new($ServerConnectionCsvPath).Length -gt $MaxArtifactBytes) {
            return $false
        }

        $srvSumObj = Get-CtsTrafficTcpSummary -Path $ServerStdoutPath -MaxArtifactBytes $MaxArtifactBytes -MaxLineChars $MaxLineChars
        if ($null -eq $srvSumObj -or -not $srvSumObj.Complete -or [string]::IsNullOrWhiteSpace($srvSumObj.Summary)) {
            return $false
        }
        $m = [regex]::Match($srvSumObj.Summary, '(?m)^\s*SuccessfulConnections\s+\[(\d+)\]\s+NetworkErrors\s+\[(\d+)\]\s+ProtocolErrors\s+\[(\d+)\]\s*$')
        if (-not $m.Success) {
            return $false
        }

        [long]$succCount = 0L
        [long]$netErrCount = 0L
        [long]$protoErrCount = 0L
        if (-not [long]::TryParse($m.Groups[1].Value, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$succCount) -or
            -not [long]::TryParse($m.Groups[2].Value, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$netErrCount) -or
            -not [long]::TryParse($m.Groups[3].Value, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$protoErrCount)) {
            return $false
        }

        if ($succCount -le 0L -or $netErrCount -lt 0L -or $protoErrCount -lt 0L) {
            return $false
        }
        if (($netErrCount + $protoErrCount) -ne [long]$ServerExitCode) {
            return $false
        }

        $srvConnRes = Get-CtsTrafficTcpConnectionResults -Path $ServerConnectionCsvPath -MaxArtifactBytes $MaxArtifactBytes -MaxLineChars $MaxLineChars
        if ($null -eq $srvConnRes -or $srvConnRes.RecordedRows -le 0L) {
            return $false
        }

        [long]$csvSuccCount = 0L
        [long]$reset10054Count = 0L
        [long]$abort10053Count = 0L
        [long]$protoErrCsvCount = 0L
        foreach ($rc in @($srvConnRes.ResultCounts)) {
            $rName = [string]$rc.Result
            $rCount = [long]$rc.Count
            if ($rName -ceq 'Succeeded') {
                $csvSuccCount += $rCount
            } elseif ($rName -cmatch '\A10054(?::|\z)') {
                $reset10054Count += $rCount
            } elseif ($rName -cmatch '\A10053(?::|\z)') {
                $abort10053Count += $rCount
            } elseif ($rName -ceq 'ErrorNotAllDataTransferred') {
                $protoErrCsvCount += $rCount
            } else {
                return $false
            }
        }

        if ($csvSuccCount -ne $succCount -or ($reset10054Count + $abort10053Count) -ne $netErrCount -or $protoErrCsvCount -ne $protoErrCount) {
            return $false
        }

        if ($protoErrCount -eq 0L -and $abort10053Count -eq 0L -and $reset10054Count -eq 0L) {
            return $true
        }

        if ($SlotCount -le 0 -or $MaxSlotConnections -le 0 -or ($reset10054Count + $abort10053Count) -le 0L) {
            return $false
        }
        if ([string]::IsNullOrWhiteSpace($EvidenceDir) -or -not [System.IO.Directory]::Exists($EvidenceDir)) {
            return $false
        }
        $srvStartMs = & $tryFiniteDouble $ServerStartElapsedMs
        if ($null -eq $srvStartMs -or $srvStartMs -lt 0.0) {
            return $false
        }

        $rawSlotTimings = if ($null -eq $SlotTimings) {
            @()
        } elseif ($SlotTimings -is [System.Collections.IDictionary]) {
            @($SlotTimings.Values)
        } else {
            @($SlotTimings)
        }
        if ($rawSlotTimings.Count -eq 0) {
            return $false
        }

        $validSlots = [System.Collections.Generic.List[object]]::new()
        foreach ($stItem in $rawSlotTimings) {
            if ($null -eq $stItem) { continue }
            $sName = [string](Get-CtsPropValue $stItem 'slotName')
            if ([string]::IsNullOrWhiteSpace($sName) -or $sName -cnotmatch '\A[A-Za-z0-9_-]+\z') { continue }
            $sStart = & $tryFiniteDouble (Get-CtsPropValue $stItem 'startedElapsedMs')
            $sEnd = & $tryFiniteDouble (Get-CtsPropValue $stItem 'endedElapsedMs')
            $sTl = & $tryFiniteDouble (Get-CtsPropValue $stItem 'timeLimitMs')
            if ($null -eq $sStart -or $null -eq $sEnd -or $null -eq $sTl) { continue }
            if ($sTl -le 0.0 -or $sStart -lt 0.0 -or $sEnd -lt $sStart) { continue }
            if (($sEnd - $sStart) -lt ($sTl - 2000.0)) { continue }
            $validSlots.Add([pscustomobject]@{
                slotName         = $sName
                startedElapsedMs = $sStart
                endedElapsedMs   = $sEnd
                timeLimitMs      = $sTl
            })
        }
        if ($validSlots.Count -eq 0 -or $validSlots.Count -gt $SlotCount) {
            return $false
        }
        if ($validSlots.Count -gt 1) {
            $validSlots.Sort([System.Comparison[object]]{
                param($a, $b)
                $a.startedElapsedMs.CompareTo($b.startedElapsedMs)
            })
        }

        $expectedHeader = 'TimeSlice,LocalAddress,RemoteAddress,SendBytes,SendBps,RecvBytes,RecvBps,TimeMs,Result,ConnectionId'
        $reset10054Times = [System.Collections.Generic.List[double]]::new()
        $abort10053Times = [System.Collections.Generic.List[double]]::new()
        $netErrTimes = [System.Collections.Generic.List[double]]::new()
        $protoErrRows = [System.Collections.Generic.List[object]]::new()
        $provenanceRows = [System.Collections.Generic.List[object]]::new()
        $allErrorTimes = [System.Collections.Generic.List[double]]::new()
        $invCulture = [System.Globalization.CultureInfo]::InvariantCulture

        if ([System.IO.FileInfo]::new($ServerConnectionCsvPath).Length -gt $MaxArtifactBytes) {
            return $false
        }

        Initialize-CtsG1bBoundedLineReader
        $csvReader = [System.IO.StreamReader]::new($ServerConnectionCsvPath, [System.Text.Encoding]::UTF8, $true)
        try {
            $hdrRes = [CtsTrafficBoundedLineReader]::ReadLine($csvReader, $MaxLineChars)
            if ($hdrRes.TooLong -or $hdrRes.Eof -or $hdrRes.Line -cne $expectedHeader) {
                return $false
            }
            while ($true) {
                $lineRes = [CtsTrafficBoundedLineReader]::ReadLine($csvReader, $MaxLineChars)
                if ($lineRes.TooLong) {
                    return $false
                }
                if ($lineRes.Eof) {
                    break
                }
                $line = $lineRes.Line
                $fields = $line.Split(',')
                if ($fields.Count -ne 10 -or $fields[0] -cnotmatch '\A\d+(?:\.\d+)?\z') {
                    return $false
                }
                [double]$tSlice = 0.0
                if (-not [double]::TryParse($fields[0], [System.Globalization.NumberStyles]::AllowDecimalPoint, $invCulture, [ref]$tSlice) -or
                    [double]::IsNaN($tSlice) -or [double]::IsInfinity($tSlice)) {
                    return $false
                }
                $resField = $fields[8]
                if ($resField -ceq 'Succeeded') {
                    continue
                } elseif ($resField -cmatch '\A10054(?::|\z)') {
                    if ($allErrorTimes.Count -ge $MaxResets) {
                        return $false
                    }
                    $reset10054Times.Add($tSlice)
                    $netErrTimes.Add($tSlice)
                    $allErrorTimes.Add($tSlice)
                } elseif ($resField -cmatch '\A10053(?::|\z)') {
                    if ($allErrorTimes.Count -ge $MaxResets) {
                        return $false
                    }
                    if ([string]::IsNullOrWhiteSpace($fields[2]) -or $fields[7] -cnotmatch '\A\d+\z') {
                        return $false
                    }
                    [long]$connTimeMs = 0L
                    if (-not [long]::TryParse($fields[7], [System.Globalization.NumberStyles]::None, $invCulture, [ref]$connTimeMs)) {
                        return $false
                    }
                    $abort10053Times.Add($tSlice)
                    $netErrTimes.Add($tSlice)
                    $provenanceRows.Add([pscustomobject]@{
                        TimeSlice     = $tSlice
                        RemoteAddress = $fields[2]
                        TimeMs        = $connTimeMs
                    })
                    $allErrorTimes.Add($tSlice)
                } elseif ($resField -ceq 'ErrorNotAllDataTransferred') {
                    if ($allErrorTimes.Count -ge $MaxResets) {
                        return $false
                    }
                    if ([string]::IsNullOrWhiteSpace($fields[2]) -or $fields[7] -cnotmatch '\A\d+\z') {
                        return $false
                    }
                    [long]$connTimeMs = 0L
                    if (-not [long]::TryParse($fields[7], [System.Globalization.NumberStyles]::None, $invCulture, [ref]$connTimeMs)) {
                        return $false
                    }
                    $protoRow = [pscustomobject]@{
                        TimeSlice     = $tSlice
                        RemoteAddress = $fields[2]
                        TimeMs        = $connTimeMs
                    }
                    $protoErrRows.Add($protoRow)
                    $provenanceRows.Add($protoRow)
                    $allErrorTimes.Add($tSlice)
                } else {
                    return $false
                }
            }
        }
        finally {
            $csvReader.Dispose()
        }

        if ($reset10054Times.Count -ne $reset10054Count -or
            $abort10053Times.Count -ne $abort10053Count -or
            $netErrTimes.Count -ne $netErrCount -or
            $protoErrRows.Count -ne $protoErrCount -or
            $allErrorTimes.Count -gt $MaxResets) {
            return $false
        }

        foreach ($pe in $protoErrRows) {
            $nearbyNetErr = 0
            foreach ($tNet in $netErrTimes) {
                if ([Math]::Abs($tNet - $pe.TimeSlice) -le 2.0) {
                    $nearbyNetErr++
                }
            }
            if ($nearbyNetErr -lt 1) {
                return $false
            }
        }

        foreach ($pr in $provenanceRows) {
            $nearbyAll = 0
            foreach ($tErr in $allErrorTimes) {
                if ([Math]::Abs($tErr - $pr.TimeSlice) -le 2.0) {
                    $nearbyAll++
                }
            }
            if ($nearbyAll -gt $MaxSlotConnections) {
                return $false
            }
        }

        $slotErrorCounts = @(0L) * $validSlots.Count
        foreach ($tErr in $allErrorTimes) {
            $errHostMs = $srvStartMs + ($tErr * 1000.0)
            $matchedSlotIdx = -1
            for ($slotIdx = 0; $slotIdx -lt $validSlots.Count; $slotIdx++) {
                $slot = $validSlots[$slotIdx]
                if ($errHostMs -ge ($slot.startedElapsedMs + $slot.timeLimitMs - 3000.0) -and
                    $errHostMs -le ($slot.endedElapsedMs + 22000.0)) {
                    $matchedSlotIdx = $slotIdx
                    break
                }
            }
            if ($matchedSlotIdx -lt 0) {
                return $false
            }
            $slotErrorCounts[$matchedSlotIdx]++
            if ($slotErrorCounts[$matchedSlotIdx] -gt [long]$MaxSlotConnections) {
                return $false
            }
        }

        $provenanceAddrSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($pr in $provenanceRows) {
            $null = $provenanceAddrSet.Add($pr.RemoteAddress)
        }

        $slotStdoutCache = @{}
        $claimedSlotAddrs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

        foreach ($pr in $provenanceRows) {
            $errHostMs = $srvStartMs + ($pr.TimeSlice * 1000.0)
            $matchedRow = $false

            foreach ($slot in $validSlots) {
                if ($errHostMs -lt ($slot.startedElapsedMs + $slot.timeLimitMs - 3000.0) -or
                    $errHostMs -gt ($slot.endedElapsedMs + 5000.0)) {
                    continue
                }
                $claimKey = "$($slot.slotName)|$($pr.RemoteAddress)"
                if ($claimedSlotAddrs.Contains($claimKey)) {
                    continue
                }

                if (-not $slotStdoutCache.ContainsKey($slot.slotName)) {
                    $cliStdoutPath = Join-Path $EvidenceDir "$($slot.slotName)-stdout.txt"
                    $parsedSlot = $null
                    if ([System.IO.File]::Exists($cliStdoutPath) -and
                        [System.IO.FileInfo]::new($cliStdoutPath).Length -le $MaxArtifactBytes) {
                        $hasBanner = $false
                        $bannerMismatch = $false
                        $lineTooLong = $false
                        $totalTimeMs = $null
                        $totalTimeCount = 0
                        $establishedByAddr = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[double]]]::new([StringComparer]::OrdinalIgnoreCase)
                        $succeededAddrs = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

                        $outReader = [System.IO.StreamReader]::new($cliStdoutPath, [System.Text.Encoding]::UTF8, $true)
                        try {
                            while ($true) {
                                $sLineRes = [CtsTrafficBoundedLineReader]::ReadLine($outReader, $MaxLineChars)
                                if ($sLineRes.TooLong) {
                                    $lineTooLong = $true
                                    break
                                }
                                if ($sLineRes.Eof) {
                                    break
                                }
                                $sLine = $sLineRes.Line
                                if ($sLine -cmatch '^\s*\*\*\*\*\s+Time-limit of (\d+) reached\s+\*\*\*\*\s*$') {
                                    [long]$bannerVal = 0L
                                    if (-not [long]::TryParse($Matches[1], [System.Globalization.NumberStyles]::None, $invCulture, [ref]$bannerVal) -or
                                        $bannerVal -ne [long]$slot.timeLimitMs) {
                                        $bannerMismatch = $true
                                        break
                                    }
                                    $hasBanner = $true
                                } elseif ($sLine -cmatch '^\s*Total Time\s*:\s*(\d+)\s+ms\.\s*$') {
                                    [long]$ttVal = 0L
                                    if (-not [long]::TryParse($Matches[1], [System.Globalization.NumberStyles]::None, $invCulture, [ref]$ttVal)) {
                                        $bannerMismatch = $true
                                        break
                                    }
                                    $totalTimeCount++
                                    $totalTimeMs = [double]$ttVal
                                } elseif ($sLine -cmatch '^\s*\[(\d+(?:\.\d+)?)\]\s+TCP connection established\s+\[(\S+)\s+-\s+(\S+)\]\s*$') {
                                    [double]$tEst = 0.0
                                    if ([double]::TryParse($Matches[1], [System.Globalization.NumberStyles]::AllowDecimalPoint, $invCulture, [ref]$tEst) -and
                                        -not [double]::IsNaN($tEst) -and -not [double]::IsInfinity($tEst)) {
                                        $addrKey = $Matches[2]
                                        if ($provenanceAddrSet.Contains($addrKey)) {
                                            if (-not $establishedByAddr.ContainsKey($addrKey)) {
                                                $establishedByAddr[$addrKey] = [System.Collections.Generic.List[double]]::new()
                                            }
                                            $establishedByAddr[$addrKey].Add($tEst)
                                        }
                                    }
                                } elseif ($sLine -cmatch '^\s*\[\d+(?:\.\d+)?\]\s+TCP connection succeeded\s*:\s*\[(\S+)\s+-\s+(\S+)\]') {
                                    $addrKey = $Matches[1]
                                    if ($provenanceAddrSet.Contains($addrKey)) {
                                        $null = $succeededAddrs.Add($addrKey)
                                    }
                                }
                            }
                        }
                        finally {
                            $outReader.Dispose()
                        }

                        $totalTimeOk = $true
                        if ($totalTimeCount -gt 1) {
                            $totalTimeOk = $false
                        } elseif ($null -ne $totalTimeMs) {
                            if ($totalTimeMs -lt ($slot.timeLimitMs - 2000.0) -or $totalTimeMs -gt ($slot.timeLimitMs + 30000.0)) {
                                $totalTimeOk = $false
                            }
                        }

                        if (-not $lineTooLong -and $hasBanner -and -not $bannerMismatch -and $totalTimeOk) {
                            $timeLimitSec = $slot.timeLimitMs / 1000.0
                            $upperSec = if ($null -ne $totalTimeMs) {
                                [Math]::Max($timeLimitSec + 10.0, ($totalTimeMs / 1000.0) + 5.0)
                            } else {
                                $timeLimitSec + 10.0
                            }
                            $parsedSlot = [pscustomobject]@{
                                lowerBoundSec     = $timeLimitSec - 0.5
                                upperBoundSec     = $upperSec
                                establishedByAddr = $establishedByAddr
                                succeededAddrs    = $succeededAddrs
                            }
                        }
                    }
                    $slotStdoutCache[$slot.slotName] = $parsedSlot
                }

                $stdoutInfo = $slotStdoutCache[$slot.slotName]
                if ($null -eq $stdoutInfo) { continue }
                if ($stdoutInfo.succeededAddrs.Contains($pr.RemoteAddress)) { continue }
                if (-not $stdoutInfo.establishedByAddr.ContainsKey($pr.RemoteAddress)) { continue }

                $connDurSec = [double]$pr.TimeMs / 1000.0
                $estMatch = $false
                foreach ($tEst in $stdoutInfo.establishedByAddr[$pr.RemoteAddress]) {
                    $endSec = $tEst + $connDurSec
                    if ($endSec -ge $stdoutInfo.lowerBoundSec -and $endSec -le $stdoutInfo.upperBoundSec) {
                        $estMatch = $true
                        break
                    }
                }
                if ($estMatch) {
                    $null = $claimedSlotAddrs.Add($claimKey)
                    $matchedRow = $true
                    break
                }
            }

            if (-not $matchedRow) {
                return $false
            }
        }

        return $true
    }
    catch {
        return $false
    }
}

function Invoke-CtsG1bLiveSeries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Approval,
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)]$Definition,
        [string]$OutputDirectory = (Join-Path $Definition.labRoot 'runs'),
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = '',
        [object]$ReconcileSigner = $null,
        [ValidateRange(1000, 10000)][int]$PollIntervalMs = 5000,
        [ValidateRange(0, 5000)][long]$NoiseJitterToleranceMs = 1000L,
        [object]$AdaptersOverride = $null,
        [switch]$AllowOfflineTestScope,
        [switch]$Apply,
        [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64',
        # Required with -Apply: the snapshot.json bytes and run the approval must match.
        [byte[]]$SnapshotBytes = $null,
        [guid]$RunId = [guid]::Empty
    )

    $offlineOverrideActive = ($null -ne $AdaptersOverride) -and [bool]$AllowOfflineTestScope
    if (-not $offlineOverrideActive) {
        if (-not $RequireMachineScope) {
            throw 'PilotG1bLiveMachineScopeRequired: Invoke-CtsG1bLiveSeries requires RequireMachineScope=$true on live execution.'
        }
        if (-not [string]::IsNullOrWhiteSpace($EnrollmentRegistryPath)) {
            throw 'PilotG1bLiveMachineScopeRequired: Invoke-CtsG1bLiveSeries forbids EnrollmentRegistryPath on live execution.'
        }
        $appReqMachine = Get-CtsPropValue $Approval 'requireMachineScope'
        if ($appReqMachine -isnot [bool] -or -not $appReqMachine) {
            throw 'PilotG1bLiveMachineScopeRequired: Invoke-CtsG1bLiveSeries requires Approval.requireMachineScope=$true on live execution.'
        }
    }

    $runIdStr = [string](Get-CtsPropValue $Approval 'runId')
    $attemptIdStr = [string](Get-CtsPropValue $Approval 'attemptId')
    $endpointId = [string](Get-CtsPropValue $Approval 'endpointId')
    if ([string]::IsNullOrWhiteSpace($endpointId)) { $endpointId = 'server-A' }

    if (-not $Apply) {
        return Invoke-CtsG1bOfflineSeries `
            -RunId $runIdStr `
            -AttemptId $attemptIdStr `
            -EndpointId $endpointId `
            -OutputDirectory $OutputDirectory `
            -PollIntervalMs $PollIntervalMs
    }

    $hostRunDir = Join-Path ([System.IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')) "baseline-$runIdStr"
    $stateHolder = @{ bundle = $null }
    $clock = New-CtsG1bLiveClock -TickIntervalMs 15000L -GuardTailMs 5000L -OnWaitTick ({
        param($nowMs, $remMs)
        $b = $stateHolder.bundle
        if ($null -ne $b -and -not $b.State.serverExited) {
            try { & $b.RenewServerLease } catch {}
        }
    }.GetNewClosure())

    if ($null -ne $AdaptersOverride) {
        # A substituted bundle skips the approval verification in New-CtsG1bLiveAdapters.
        if (-not $AllowOfflineTestScope) { throw 'AdaptersOverride requires -AllowOfflineTestScope.' }
        if ($null -eq (Get-CtsPropValue $AdaptersOverride 'Adapters') -or $null -eq (Get-CtsPropValue $AdaptersOverride 'State')) {
            throw 'AdaptersOverride must provide Adapters and State.'
        }
        $bundle = $AdaptersOverride
    } else {
        if ($null -eq $SnapshotBytes -or $RunId -eq [guid]::Empty) {
            throw 'G1B live series -Apply requires -SnapshotBytes and -RunId to verify the approval.'
        }
        $bundle = New-CtsG1bLiveAdapters `
            -Approval $Approval `
            -Credential $Credential `
            -Definition $Definition `
            -SnapshotBytes $SnapshotBytes `
            -RunId $RunId `
            -HostRunDirectory $hostRunDir `
            -Clock $clock `
            -RequireMachineScope $RequireMachineScope `
            -EnrollmentRegistryPath $EnrollmentRegistryPath `
            -Architecture $Architecture
    }
    $stateHolder.bundle = $bundle

    $healthProofState = @{ checked = $false; failed = $false; failureDetail = $null }
    $seriesAdapters = @{}
    foreach ($ak in $bundle.Adapters.Keys) { $seriesAdapters[$ak] = $bundle.Adapters[$ak] }
    $origHealthCheck = $bundle.Adapters['CheckRebootOrCrash']
    $mod = $ExecutionContext.SessionState.Module
    $seriesAdapters['CheckRebootOrCrash'] = {
        param([long]$AtMs)
        if ($null -ne $mod) {
            & $mod { param($ha, $hps, $e) Invoke-CtsG1bLiveHealthProofWrapper -HealthAdapter $ha -HealthProofState $hps -ElapsedMs $e } $origHealthCheck $healthProofState $AtMs
        } else {
            Invoke-CtsG1bLiveHealthProofWrapper -HealthAdapter $origHealthCheck -HealthProofState $healthProofState -ElapsedMs $AtMs
        }
    }.GetNewClosure()

    $seriesResult = $null
    $hostReconciled = $false
    $reconcileResult = $null
    $liveDisqualifiers = [System.Collections.Generic.List[string]]::new()

    $maxResets = 0
    $maxSlotConnections = 0
    $slotCount = 0
    $slotTimeLimits = @{}
    $appSlots = Get-CtsPropValue $Approval 'clientSlots'
    if ($null -ne $appSlots) {
        $slotIdxCounter = 0
        foreach ($slotEntry in @($appSlots)) {
            $slotCount++
            $slotArgs = if ($null -ne (Get-CtsPropValue $slotEntry 'arguments')) { @(Get-CtsPropValue $slotEntry 'arguments') } else { @($slotEntry) }
            foreach ($arg in @($slotArgs)) {
                if ($arg -is [string] -and $arg -imatch '\A-Connections:(\d+)\z') {
                    $connVal = [int]$Matches[1]
                    $maxResets += $connVal
                    if ($connVal -gt $maxSlotConnections) { $maxSlotConnections = $connVal }
                } elseif ($arg -is [string] -and $arg -imatch '\A-TimeLimit:(\d+)\z') {
                    $slotTimeLimits[$slotIdxCounter] = [long]$Matches[1]
                }
            }
            $slotIdxCounter++
        }
    }

    $timingState = @{
        serverStartElapsedMs = $null
        slotTimings          = @{}
    }
    $bundleState = $bundle.State
    if ($bundleState -is [System.Collections.IDictionary]) {
        if (-not $bundleState.Contains('serverStartElapsedMs')) {
            $bundleState['serverStartElapsedMs'] = $null
        }
        if (-not $bundleState.Contains('slotTimings') -or $null -eq $bundleState['slotTimings']) {
            $bundleState['slotTimings'] = @{}
        }
    }

    $readAdapterProp = {
        param($Obj, [string]$PropName)
        if ($null -eq $Obj) { return $null }
        if ($Obj -is [System.Collections.IDictionary]) {
            if ($Obj.Contains($PropName)) { return $Obj[$PropName] }
            return $null
        }
        $p = $Obj.PSObject.Properties[$PropName]
        if ($null -ne $p) { return $p.Value }
        return $null
    }

    if ($seriesAdapters.ContainsKey('StartServer') -and $seriesAdapters['StartServer'] -is [scriptblock]) {
        $origStartServer = $seriesAdapters['StartServer']
        $seriesAdapters['StartServer'] = {
            param([long]$NowMs, [long]$DeadlineMs)
            $sr = & $origStartServer $NowMs $DeadlineMs
            if ($null -ne $sr -and ((& $readAdapterProp $sr 'started') -eq $true)) {
                $existingStart = & $readAdapterProp $bundleState 'serverStartElapsedMs'
                $recordedMs = if ($null -ne $existingStart) { [long]$existingStart } else { [long](& $clock.GetElapsedMs) }
                $timingState.serverStartElapsedMs = $recordedMs
                if ($bundleState -is [System.Collections.IDictionary] -and $null -eq $existingStart) {
                    $bundleState['serverStartElapsedMs'] = $recordedMs
                }
            }
            return $sr
        }.GetNewClosure()
    }

    if ($seriesAdapters.ContainsKey('StartClient') -and $seriesAdapters['StartClient'] -is [scriptblock]) {
        $origStartClient = $seriesAdapters['StartClient']
        $seriesAdapters['StartClient'] = {
            param([int]$SlotIndex, [string]$SlotName, [long]$NowMs, [long]$DeadlineMs)
            $cr = & $origStartClient $SlotIndex $SlotName $NowMs $DeadlineMs
            if ($null -ne $cr -and ((& $readAdapterProp $cr 'started') -eq $true)) {
                $acRef = & $readAdapterProp $bundleState 'activeClient'
                $acStartedMs = $null
                if ($null -ne $acRef -and ((& $readAdapterProp $acRef 'slotIndex') -eq $SlotIndex)) {
                    $acStartedMs = & $readAdapterProp $acRef 'startedElapsedMs'
                }
                $startedMs = if ($null -ne $acStartedMs) { [long]$acStartedMs } else { [long](& $clock.GetElapsedMs) }
                $tlMs = if ($slotTimeLimits.ContainsKey($SlotIndex)) { [long]$slotTimeLimits[$SlotIndex] } else { $null }
                $entry = @{
                    slotIndex        = $SlotIndex
                    slotName         = $SlotName
                    startedElapsedMs = $startedMs
                    endedElapsedMs   = $null
                    timeLimitMs      = $tlMs
                }
                $timingState.slotTimings[$SlotName] = $entry
                if ($bundleState -is [System.Collections.IDictionary] -and $bundleState['slotTimings'] -is [System.Collections.IDictionary]) {
                    $bundleState['slotTimings'][$SlotName] = $entry
                }
            }
            return $cr
        }.GetNewClosure()
    }

    if ($seriesAdapters.ContainsKey('PollClient') -and $seriesAdapters['PollClient'] -is [scriptblock]) {
        $origPollClient = $seriesAdapters['PollClient']
        $seriesAdapters['PollClient'] = {
            param([int]$SlotIndex, [string]$SlotName, [long]$NowMs)
            $pr = & $origPollClient $SlotIndex $SlotName $NowMs
            if ($null -ne $pr -and ((& $readAdapterProp $pr 'exited') -eq $true)) {
                $endedMs = [long](& $clock.GetElapsedMs)
                if ($timingState.slotTimings.ContainsKey($SlotName) -and $null -eq $timingState.slotTimings[$SlotName]['endedElapsedMs']) {
                    $timingState.slotTimings[$SlotName]['endedElapsedMs'] = $endedMs
                }
                if ($bundleState -is [System.Collections.IDictionary] -and
                    $bundleState['slotTimings'] -is [System.Collections.IDictionary] -and
                    $bundleState['slotTimings'].Contains($SlotName) -and
                    $null -eq $bundleState['slotTimings'][$SlotName]['endedElapsedMs']) {
                    $bundleState['slotTimings'][$SlotName]['endedElapsedMs'] = $endedMs
                }
            }
            return $pr
        }.GetNewClosure()
    }

    try {
        # Get-CtsPoolTagSnapshot uses NtQuerySystemInformation(SystemPoolTagInformation), which enumerates
        # all active kernel PoolTrackTable entries; passing -TreatAbsentTagInCompleteSnapshotAsZero to
        # Invoke-CtsG1bOfflineSeries treats tags absent from a Complete live snapshot as 0 per goal1b-calibration.md.
        $seriesResult = Invoke-CtsG1bOfflineSeries `
            -RunId $runIdStr `
            -AttemptId $attemptIdStr `
            -EndpointId $endpointId `
            -OutputDirectory $OutputDirectory `
            -GetElapsedMs $clock.GetElapsedMs `
            -WaitMs $clock.WaitMs `
            -Adapters $seriesAdapters `
            -Approval $Approval `
            -PollIntervalMs $PollIntervalMs `
            -MeasuredIterations 5 `
            -IntervalJitterToleranceMs $NoiseJitterToleranceMs `
            -MaxExpectedTimeLimitServerResets $maxResets `
            -TreatAbsentTagInCompleteSnapshotAsZero `
            -Apply
    }
    finally {
        try { & $bundle.Cleanup } catch {}
    }

    # Evaluate Live Provenance Gate (Catch #6)
    $st = $seriesResult.stopState
    $measuredSlots = @($seriesResult.slots | Where-Object { $_.measured })
    [long]$totalMissingSamples = 0L
    $incompleteMeasuredSampleCount = $false
    $slotsList = @($seriesResult.slots)
    if ($slotsList.Count -ne 6) {
        $incompleteMeasuredSampleCount = $true
    }
    foreach ($sl in $slotsList) {
        $msc = Get-CtsPropValue $sl 'missingSampleCount'
        $sc = Get-CtsPropValue $sl 'samplingComplete'
        if (-not ($msc -is [int] -or $msc -is [long]) -or [long]$msc -lt 0L) {
            $incompleteMeasuredSampleCount = $true
        } else {
            $totalMissingSamples += [long]$msc
            if ([long]$msc -gt 0L -or -not ($sc -is [bool] -and $sc)) {
                $incompleteMeasuredSampleCount = $true
            }
        }
    }
    foreach ($msl in $measuredSlots) {
        $msc = Get-CtsPropValue $msl 'missingSampleCount'
        $sc = Get-CtsPropValue $msl 'samplingComplete'
        if (-not ($sc -is [bool] -and $sc) -or
            -not ($msc -is [int] -or $msc -is [long]) -or
            [long]$msc -ne 0L) {
            $incompleteMeasuredSampleCount = $true
        }
    }
    $allMeasuredSummaries = ($measuredSlots.Count -eq 5) -and
        (@($measuredSlots | Where-Object { $_.summaryStatus -cne 'Present' -or $_.clientExitCode -ne 0 }).Count -eq 0)
    $serverStopClean = ($st.stopOutcome -ceq 'StoppedClean') -and ($st.exitCode -is [int]) -and
        ($st.exitCode -ge 0) -and ($st.exitCode -le $maxResets) -and ($st.summaryStatus -ceq 'Present')

    if ($seriesResult.seriesOutcome -cne 'CompletedCharacterization') { $liveDisqualifiers.Add("SeriesOutcome:$($seriesResult.seriesOutcome)") }
    if (-not $serverStopClean) { $liveDisqualifiers.Add("ServerStop:$($st.stopOutcome):$($st.exitCode):$($st.summaryStatus)") }
    if ($serverStopClean) {
        $evDir = Get-CtsPropValue $bundle.State 'evidenceDir'
        if ([string]::IsNullOrWhiteSpace($evDir)) {
            $evDir = Join-Path $hostRunDir 'evidence'
        }
        $srvStdoutPath = Join-Path $evDir 'server-stdout.txt'
        $srvConnCsvPath = Join-Path $evDir 'server-connection.csv'
        $serverArtifactParseOk = $false
        $serverResetProven = $false
        try {
            if ([System.IO.File]::Exists($srvStdoutPath) -and [System.IO.File]::Exists($srvConnCsvPath) -and
                [System.IO.FileInfo]::new($srvStdoutPath).Length -le 268435456L -and
                [System.IO.FileInfo]::new($srvConnCsvPath).Length -le 268435456L) {
                $srvSumObj = Get-CtsTrafficTcpSummary -Path $srvStdoutPath -MaxArtifactBytes 268435456L -MaxLineChars 8192
                if ($null -ne $srvSumObj -and $srvSumObj.Complete -and -not [string]::IsNullOrWhiteSpace($srvSumObj.Summary)) {
                    $m = [regex]::Match($srvSumObj.Summary, '(?m)^\s*SuccessfulConnections\s+\[(\d+)\]\s+NetworkErrors\s+\[(\d+)\]\s+ProtocolErrors\s+\[(\d+)\]\s*$')
                    if ($m.Success) {
                        $srvConnRes = Get-CtsTrafficTcpConnectionResults -Path $srvConnCsvPath -MaxArtifactBytes 268435456L -MaxLineChars 8192
                        if ($null -ne $srvConnRes -and $srvConnRes.RecordedRows -gt 0L) {
                            $serverArtifactParseOk = $true
                            $srvStartMs = Get-CtsPropValue $bundle.State 'serverStartElapsedMs'
                            if ($null -eq $srvStartMs) { $srvStartMs = $timingState.serverStartElapsedMs }
                            $slotTimingsVal = Get-CtsPropValue $bundle.State 'slotTimings'
                            if ($null -eq $slotTimingsVal -or ($slotTimingsVal -is [System.Collections.IDictionary] -and $slotTimingsVal.Count -eq 0)) {
                                $slotTimingsVal = $timingState.slotTimings
                            }
                            $serverResetProven = Test-CtsG1bServerResetProvenance `
                                -ServerStdoutPath $srvStdoutPath `
                                -ServerConnectionCsvPath $srvConnCsvPath `
                                -ServerExitCode ([int]$st.exitCode) `
                                -MaxResets $maxResets `
                                -SlotCount $slotCount `
                                -MaxSlotConnections $maxSlotConnections `
                                -ServerStartElapsedMs $srvStartMs `
                                -SlotTimings $slotTimingsVal `
                                -EvidenceDir $evDir
                        }
                    }
                }
            }
        }
        catch {
            $serverArtifactParseOk = $false
            $serverResetProven = $false
        }
        if (-not $serverArtifactParseOk -and -not $liveDisqualifiers.Contains('LiveArtifactCopyOrParseFailed')) {
            $liveDisqualifiers.Add('LiveArtifactCopyOrParseFailed')
        }
        if (-not $serverResetProven) {
            $liveDisqualifiers.Add('UnexpectedServerNetworkOrProtocolErrors')
        }
    }
    $stateErrors = Get-CtsPropValue $bundle.State 'errors'
    if ($null -ne $stateErrors -and @($stateErrors).Count -gt 0) {
        if (-not $liveDisqualifiers.Contains('LiveArtifactCopyOrParseFailed')) {
            $liveDisqualifiers.Add('LiveArtifactCopyOrParseFailed')
        }
    }
    if (-not $allMeasuredSummaries) { $liveDisqualifiers.Add('MissingMeasuredClientSummariesOrNonZeroExit') }
    if ($totalMissingSamples -gt 0L) { $liveDisqualifiers.Add("MissingClientSamples:$totalMissingSamples") }
    if ($incompleteMeasuredSampleCount) { $liveDisqualifiers.Add('IncompleteMeasuredSampleCount') }
    $stateHealthFailed = [bool](Get-CtsPropValue $bundle.State 'healthProbeFailed')
    $hasStateHealthChecked = ($bundle.State -is [System.Collections.IDictionary] -and $bundle.State.Contains('healthChecked')) -or
        (Test-CtsHasProp -Object $bundle.State -Name 'healthChecked')
    $stateHealthCheckedOk = if ($hasStateHealthChecked) { (Get-CtsPropValue $bundle.State 'healthChecked') -eq $true } else { $true }
    if ($stateHealthFailed -or $healthProofState.failed -or -not $healthProofState.checked -or -not $stateHealthCheckedOk) {
        $liveDisqualifiers.Add('HealthProbeFailedOrTimedOut')
    }
    if ($bundle.State.bootstrapFailed) { $liveDisqualifiers.Add('BootstrapFailed') }
    if (-not $seriesResult.offlineContractChecksPassed) {
        foreach ($d in @($seriesResult.calibrationDisqualifiers)) {
            if ($d -cne 'InjectedOfflineAdapters' -and -not $liveDisqualifiers.Contains($d)) {
                $liveDisqualifiers.Add($d)
            }
        }
    }

    $cleanLiveExecution = ($liveDisqualifiers.Count -eq 0) -and (-not $bundle.State.serverLossLatched)
    if ($bundle.State.serverAttemptStarted) {
        if ($cleanLiveExecution) {
            try {
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $bundle.State.authorityBinding -Operation Observe -Data @{
                    Kind              = 'CleanCompletionObserved'
                    ObservationId     = [guid]::NewGuid()
                    Run               = $bundle.State.runId
                    Attempt           = $bundle.State.attemptId
                    Epoch             = $bundle.State.epoch
                    Reservation       = [guid]::Empty
                    Start             = [guid]::Empty
                    ChildPin          = [guid]::Empty
                    Created           = 0L
                    ExitCode          = $null
                    PositiveExitProof = $false
                    EvidenceDigest    = $bundle.State.binarySha256
                }
            }
            catch {
                $liveDisqualifiers.Add("CleanCompletionObservationFailed:$($_.Exception.Message)")
                $cleanLiveExecution = $false
            }
        } else {
            try {
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $bundle.State.authorityBinding -Operation Observe -Data @{
                    Kind              = 'Loss'
                    ObservationId     = [guid]::NewGuid()
                    Run               = $bundle.State.runId
                    Attempt           = $bundle.State.attemptId
                    Epoch             = $bundle.State.epoch
                    Reservation       = [guid]::Empty
                    Start             = [guid]::Empty
                    ChildPin          = [guid]::Empty
                    Created           = 0L
                    ExitCode          = $null
                    PositiveExitProof = $false
                    EvidenceDigest    = $bundle.State.binarySha256
                }
            }
            catch {}
        }
    }

    if ($cleanLiveExecution -and $null -ne $ReconcileSigner) {
        try {
            $reconcileResult = Invoke-CtsPilotConnectedReconciliation `
                -Signer $ReconcileSigner `
                -RequireMachineScope $RequireMachineScope `
                -EnrollmentRegistryPath $EnrollmentRegistryPath
            $hostReconciled = ($reconcileResult.Status -ceq 'Reconciled' -or $reconcileResult.Status -ceq 'AlreadyIdle')
        }
        catch {
            $liveDisqualifiers.Add("HostReconciliationFailed:$($_.Exception.Message)")
        }
    } elseif (-not $cleanLiveExecution) {
        $liveDisqualifiers.Add('HostAdmissionBlockedPendingReconciliation')
    } else {
        $liveDisqualifiers.Add('HostReconciliationNotExecuted')
    }

    $validForCalibration = $cleanLiveExecution -and $hostReconciled -and ($liveDisqualifiers.Count -eq 0)

    $liveResult = [pscustomobject][ordered]@{
        schemaVersion         = 1
        evidenceProvenance    = 'LivePowerShellDirect'
        offlineSimulationOnly = $false
        validForCalibration   = $validForCalibration
        runId                 = $runIdStr
        attemptId             = $attemptIdStr
        endpointId            = $endpointId
        seriesOutcome         = $seriesResult.seriesOutcome
        serverExitCode        = $st.exitCode
        serverSummaryStatus   = $st.summaryStatus
        measuredSummaryCount  = @($measuredSlots | Where-Object { $_.summaryStatus -ceq 'Present' }).Count
        missingClientSamples  = $totalMissingSamples
        healthProbeFailed     = [bool]$bundle.State.healthProbeFailed
        hostReconciled        = $hostReconciled
        reconciliation        = $reconcileResult
        disqualifiers         = @($liveDisqualifiers.ToArray())
        hostTelemetryCount    = $bundle.State.hostTelemetry.Count
        runDirectory          = $seriesResult.runDirectory
        closeoutPath          = $seriesResult.closeoutPath
        closeoutSha256        = $seriesResult.closeoutSha256
        seriesResult          = $seriesResult
    }

    if (-not [string]::IsNullOrWhiteSpace($seriesResult.runDirectory) -and [System.IO.Directory]::Exists($seriesResult.runDirectory)) {
        $utf8 = [System.Text.UTF8Encoding]::new($false)
        $telemetryPath = Join-Path $seriesResult.runDirectory 'host-telemetry.json'
        [System.IO.File]::WriteAllText($telemetryPath, (ConvertTo-Json -InputObject @($bundle.State.hostTelemetry.ToArray()) -Depth 15), $utf8)
        $livePath = Join-Path $seriesResult.runDirectory 'live-series-result.json'
        [System.IO.File]::WriteAllText($livePath, (ConvertTo-Json -InputObject $liveResult -Depth 20), $utf8)
    }

    return $liveResult
}

function Invoke-CtsG1bLiveFailureCleanupRehearsal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$Approval,
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][byte[]]$SnapshotBytes,
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][object]$ReconcileSigner,
        [string]$OutputDirectory = (Join-Path $Definition.labRoot 'runs'),
        [bool]$RequireMachineScope = $true,
        [string]$EnrollmentRegistryPath = '',
        [ValidateSet('ForcedStopAbort', 'WarmupAndAbort')][string]$Mode = 'WarmupAndAbort',
        [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64'
    )

    $runIdStr = [string](Get-CtsPropValue $Approval 'runId')
    $attemptIdStr = [string](Get-CtsPropValue $Approval 'attemptId')
    $hostRunDir = Join-Path ([System.IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')) "baseline-$runIdStr"

    $clock = New-CtsG1bLiveClock
    $bundle = New-CtsG1bLiveAdapters `
        -Approval $Approval `
        -Credential $Credential `
        -Definition $Definition `
        -SnapshotBytes $SnapshotBytes `
        -RunId $RunId `
        -HostRunDirectory $hostRunDir `
        -Clock $clock `
        -RequireMachineScope $RequireMachineScope `
        -EnrollmentRegistryPath $EnrollmentRegistryPath `
        -Architecture $Architecture
    if (-not [System.IO.Directory]::Exists($hostRunDir)) {
        $null = [System.IO.Directory]::CreateDirectory($hostRunDir)
    }

    $errors = [System.Collections.Generic.List[string]]::new()
    # ForcedStopAbort starts no client; otherwise only StopClient's exit proof sets this.
    $clientStopped = $Mode -ceq 'ForcedStopAbort'
    $serverStopped = $false
    $survivingProcesses = -1
    $port4444Listeners = -1
    $residualTcpTotal = -1
    $timeWaitTotal = -1
    $blockedDenied = $false
    $reconciledToIdle = $false

    try {
        $startSrvNowMs = & $clock.GetElapsedMs
        $startSrv = & $bundle.Adapters.StartServer $startSrvNowMs ($startSrvNowMs + 30000L)
        if (-not [bool]$startSrv.started) {
            throw "Cleanup rehearsal StartServer failed: $($startSrv.detail)"
        }

        if ($Mode -ceq 'WarmupAndAbort') {
            $startCliNowMs = & $clock.GetElapsedMs
            $startCli = & $bundle.Adapters.StartClient 0 'client-0' $startCliNowMs ($startCliNowMs + 60000L)
            if (-not [bool]$startCli.started) {
                throw "Cleanup rehearsal StartClient failed: $($startCli.detail)"
            }
            & $clock.WaitMs 2000L
            $stopCli = & $bundle.Adapters.StopClient 0 'client-0' (& $clock.GetElapsedMs) 'CleanupRehearsalAbort'
            $clientStopped = [bool]$stopCli.exitProven
        }

        $stopRes = & $bundle.Adapters.DispatchStop ([pscustomobject]@{ id = 'rehearsal-force'; kind = 'ForcedStop'; requestSequence = 1L }) (& $clock.GetElapsedMs)
        $serverStopped = [bool]$stopRes.exitProven

        # Record durable Loss in singleton store and verify Blocked restart denial
        $null = Invoke-CtsPilotAnchoredAdmission -Binding $bundle.State.authorityBinding -Operation Observe -Data @{
            Kind = 'Loss'; ObservationId = [guid]::NewGuid(); Run = $bundle.State.runId; Attempt = $bundle.State.attemptId
            Epoch = $bundle.State.epoch; Reservation = [guid]::Empty; Start = [guid]::Empty; ChildPin = [guid]::Empty
            Created = 0L; ExitCode = $null; PositiveExitProof = $false; EvidenceDigest = $bundle.State.binarySha256
        }

        $blockedState = Get-CtsPilotConnectedHostState -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
        if ($blockedState.Disposition -cne 'Blocked') {
            $errors.Add("Expected Blocked disposition after rehearsal abort, got '$($blockedState.Disposition)'.")
        }
        try {
            # A well-formed Start (the 7 role keys), so that only the sticky Loss can refuse it.
            $restartRole = @{}
            foreach ($key in 'Role', 'Vm', 'Boot', 'GuestInstallation', 'SpecHash', 'ExecutableHash', 'GuardianPin') {
                $restartRole[$key] = $bundle.State.serverRoleBinding[$key]
            }
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $blockedState.AuthorityBinding -Operation Start -Data @{
                Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = 1L
                ExpectedRoles = @($restartRole)
            }
            $errors.Add('Blocked singleton store unexpectedly permitted a new Start.')
        }
        catch {
            if (($_.FullyQualifiedErrorId -split ',')[0] -ceq 'PilotHostAdmissionBlocked') { $blockedDenied = $true }
            else { $errors.Add("Blocked restart check failed with an unexpected error: $($_.Exception.Message)") }
        }

        # Verify 0 surviving ctsTraffic processes and 0 test-port listeners on both guests
        $survivingTotal = 0
        $portTotal = 0
        $residualTcpTotal = 0
        $timeWaitTotal = 0
        foreach ($roleKey in @('Server', 'Client')) {
            $probe = Invoke-CtsG1bDirectJob -GuestSession $bundle.State.sessions[$roleKey] -TimeoutSeconds 15 -Operation "VerifyCleanGuest:$roleKey" -ArgumentList @($bundle.State.serverPort) -ScriptBlock {
                param([int]$Port)
                $procs = @(Get-Process -Name 'ctsTraffic' -ErrorAction SilentlyContinue)
                $conns = @(Get-CimInstance -Namespace 'root\StandardCimv2' -ClassName 'MSFT_NetTCPConnection' -ErrorAction Stop |
                    Where-Object { [int]$_.LocalPort -eq $Port -or [int]$_.RemotePort -eq $Port })
                $listeners = @($conns | Where-Object { [int]$_.State -eq 2 -and [int]$_.LocalPort -eq $Port })
                $nonListeners = @($conns | Where-Object { -not ([int]$_.State -eq 2 -and [int]$_.LocalPort -eq $Port) })
                $timeWait = @($nonListeners | Where-Object { [int]$_.State -eq 11 })
                [pscustomobject]@{
                    procCount        = $procs.Count
                    listenerCount    = $listeners.Count
                    portCount        = $listeners.Count
                    residualTcpCount = $nonListeners.Count
                    timeWaitCount    = $timeWait.Count
                }
            }
            $survivingTotal += [int](Get-CtsPropValue $probe 'procCount')
            $listenerVal = Get-CtsPropValue $probe 'listenerCount'
            if ($null -eq $listenerVal) { $listenerVal = Get-CtsPropValue $probe 'portCount' }
            $portTotal += [int]$listenerVal
            $residualVal = Get-CtsPropValue $probe 'residualTcpCount'
            if ($null -ne $residualVal) { $residualTcpTotal += [int]$residualVal }
            $twVal = Get-CtsPropValue $probe 'timeWaitCount'
            if ($null -ne $twVal) { $timeWaitTotal += [int]$twVal }
        }
        $survivingProcesses = $survivingTotal
        $port4444Listeners = $portTotal
        if ($survivingProcesses -ne 0) { $errors.Add("Found $survivingProcesses surviving ctsTraffic processes after cleanup.") }
        if ($port4444Listeners -ne 0) { $errors.Add("Found $port4444Listeners remaining port $($bundle.State.serverPort) TCP listeners after cleanup.") }

        # Reconcile back to Idle
        $rec = Invoke-CtsPilotConnectedReconciliation -Signer $ReconcileSigner `
            -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
        $idleState = Get-CtsPilotConnectedHostState -RequireMachineScope $RequireMachineScope -EnrollmentRegistryPath $EnrollmentRegistryPath
        $reconciledToIdle = ($idleState.Disposition -ceq 'Idle') -and ($rec.Status -ceq 'Reconciled' -or $rec.Status -ceq 'AlreadyIdle')
        if (-not $reconciledToIdle) { $errors.Add("Expected Idle disposition after reconciliation, got '$($idleState.Disposition)'.") }
    }
    catch {
        $errors.Add($_.Exception.Message)
    }
    finally {
        try { & $bundle.Cleanup } catch {}
    }

    $passed = $clientStopped -and $serverStopped -and ($survivingProcesses -eq 0) -and ($port4444Listeners -eq 0) -and
        $blockedDenied -and $reconciledToIdle -and ($errors.Count -eq 0)

    return [pscustomobject][ordered]@{
        rehearsalPassed                  = $passed
        mode                             = $Mode
        runId                            = $runIdStr
        attemptId                        = $attemptIdStr
        clientStopped                    = $clientStopped
        serverStopped                    = $serverStopped
        survivingProcessCount            = $survivingProcesses
        port4444ListenerCount            = $port4444Listeners
        residualNonListenerPort4444Count = $residualTcpTotal
        port4444TimeWaitCount            = $timeWaitTotal
        blockedRestartDenied             = $blockedDenied
        reconciledToIdle                 = $reconciledToIdle
        labRetainedReady                 = $reconciledToIdle
        runDirectory                     = $hostRunDir
        errors                           = @($errors.ToArray())
    }
}
