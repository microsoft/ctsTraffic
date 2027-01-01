#Requires -Version 7.5
<#
Purpose:
    Dot-sourced helper library holding the private, non-exported preset check of the legacy G1B builder
    (schemaVersion 1 and the G1B v2 draft preset shape). It is the former body of Test-CtsScenario, moved
    here unchanged except for the removed execution-unsupported line and file input. It is used only by the
    legacy builder tests and is deleted together with the legacy builder and presets (slice S11). The public
    Test-CtsScenario now validates only schemaVersion 2 (see ScenarioSchema.ps1 and Scenario.ps1).

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+; Get-CtsProp, Get-CtsPropValue, Get-CtsG1bWatchdogBudget,
      Get-CtsG1bV2Layout and Assert-CtsG1bPresetFields from sibling scripts of the same module.

Post-conditions:
    - Returns one string per problem found; returns nothing when the legacy preset is acceptable.
    - Reads nothing from disk and changes no state.
#>

function Test-CtsG1bTextEqual {
    # Ordinal text equality (culture-insensitive: zero-width and soft-hyphen characters are not ignored). The legacy
    # preset comparisons were case-insensitive unless they used -c operators, so -CaseSensitive keeps the latter exact.
    param([AllowNull()]$Left, [AllowNull()]$Right, [switch]$CaseSensitive)
    if ($Left -isnot [string] -or $Right -isnot [string]) { return $false }
    $comparison = if ($CaseSensitive) { [System.StringComparison]::Ordinal } else { [System.StringComparison]::OrdinalIgnoreCase }
    return [string]::Equals($Left, $Right, $comparison)
}

function Test-CtsG1bTextIn {
    param([AllowNull()]$Value, [AllowNull()]$List, [switch]$CaseSensitive)
    foreach ($item in @($List)) { if (Test-CtsG1bTextEqual $Value $item -CaseSensitive:$CaseSensitive) { return $true } }
    return $false
}

function Test-CtsG1bLegacyPreset {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Scenario)

    $version = Get-CtsProp $Scenario 'schemaVersion'
    if ($version -ne 1) { "unsupported schemaVersion '$version'" }
    $id = Get-CtsProp $Scenario 'scenarioId'
    if (-not (Test-CtsG1bTextEqual $id 'G1B-CLEAN-BASELINE')) { "unsupported scenarioId '$id'" }

    $scope = Get-CtsProp $Scenario 'scope'
    $workload = Get-CtsProp $Scenario 'workload'
    $instrumentation = Get-CtsProp $Scenario 'instrumentation'
    $safety = Get-CtsProp $Scenario 'safety'
    $artifacts = Get-CtsProp $Scenario 'artifacts'
    $scenarioVersion = Get-CtsPropValue $Scenario 'scenarioVersion'
    $isG1bV2 = ($scenarioVersion -is [int] -or $scenarioVersion -is [long]) -and $scenarioVersion -eq 2

    foreach ($check in @(
            @{ name = 'workload.verification'; value = (Get-CtsProp $workload 'verification'); expected = 'data' }
            @{ name = 'workload.protocol'; value = (Get-CtsProp $workload 'protocol'); expected = 'tcp' }
            @{ name = 'workload.io'; value = (Get-CtsProp $workload 'io'); expected = 'iocp' }
            @{ name = 'workload.pattern'; value = (Get-CtsProp $workload 'pattern'); expected = 'duplex' }
            @{ name = 'instrumentation.applicationVerifier'; value = (Get-CtsProp $instrumentation 'applicationVerifier'); expected = 'disabled' }
            @{ name = 'instrumentation.driverVerifier'; value = (Get-CtsProp $instrumentation 'driverVerifier'); expected = 'disabled' }
            @{ name = 'instrumentation.faultInjection'; value = (Get-CtsProp $instrumentation 'faultInjection'); expected = 'none' }
        )) {
        if (-not (Test-CtsG1bTextEqual $check.value $check.expected)) { "$($check.name) must be '$($check.expected)'" }
    }

    foreach ($name in 'connections', 'transferBytesPerConnection', 'measuredTimeLimitMs', 'pilotTimeLimitMs', 'warmupIterations', 'measuredIterations', 'statusUpdateMs') {
        $value = Get-CtsProp $workload $name
        if (($value -isnot [int] -and $value -isnot [long]) -or $value -le 0) {
            "workload.$name must be a positive integer"
        }
    }

    $interval = Get-CtsProp $instrumentation 'sampleIntervalMs'
    if (($interval -isnot [int] -and $interval -isnot [long]) -or $interval -le 0) {
        'instrumentation.sampleIntervalMs must be a positive integer'
    }
    elseif ($interval -ne (Get-CtsProp $workload 'statusUpdateMs')) {
        'workload.statusUpdateMs must match instrumentation.sampleIntervalMs'
    }

    $snapshotCount = Get-CtsProp $instrumentation 'noiseFloorSnapshotCount'
    if (($snapshotCount -isnot [int] -and $snapshotCount -isnot [long]) -or $snapshotCount -le 0) {
        'instrumentation.noiseFloorSnapshotCount must be a positive integer'
    }
    $noiseInterval = Get-CtsProp $instrumentation 'noiseFloorIntervalMs'
    if ($null -ne $noiseInterval -and
        (($noiseInterval -isnot [int] -and $noiseInterval -isnot [long]) -or $noiseInterval -le 0)) {
        'instrumentation.noiseFloorIntervalMs must be a positive integer'
    }
    if ((Get-CtsProp $workload 'persistentServer') -isnot [bool] -or
        -not (Get-CtsProp $workload 'persistentServer')) {
        'workload.persistentServer must be true'
    }
    $iterations = Get-CtsProp $workload 'measuredIterations'
    if (($iterations -is [int] -or $iterations -is [long]) -and $iterations -gt 0) {
        $snapshots = @(Get-CtsProp $instrumentation 'leakSnapshots')
        $validSnapshots = $snapshots.Count -eq ($iterations + 1)
        if ($validSnapshots) {
            for ($i = 0; $i -lt $snapshots.Count; $i++) {
                if (-not (Test-CtsG1bTextEqual $snapshots[$i] "S$i" -CaseSensitive)) { $validSnapshots = $false; break }
            }
        }
        if (-not $validSnapshots) {
            'instrumentation.leakSnapshots must contain S0 through S<measuredIterations> in order'
        }
    }

    $quiescence = Get-CtsProp $instrumentation 'quiescence'
    if ((Get-CtsProp $quiescence 'clientsExited') -isnot [bool] -or
        -not (Get-CtsProp $quiescence 'clientsExited')) {
        'instrumentation.quiescence.clientsExited must be true'
    }
    $connectionsRemaining = Get-CtsProp $quiescence 'testPortConnectionsRemaining'
    if (($connectionsRemaining -isnot [int] -and $connectionsRemaining -isnot [long]) -or $connectionsRemaining -ne 0) {
        'instrumentation.quiescence.testPortConnectionsRemaining must be zero'
    }
    $cpuLimit = Get-CtsProp $quiescence 'cpuBelowPercent'
    if (($cpuLimit -isnot [int] -and $cpuLimit -isnot [long] -and $cpuLimit -isnot [double] -and $cpuLimit -isnot [decimal]) -or
        [double]::IsNaN([double]$cpuLimit) -or [double]::IsInfinity([double]$cpuLimit) -or
        $cpuLimit -le 0 -or $cpuLimit -gt 100) {
        'instrumentation.quiescence.cpuBelowPercent must be greater than zero and at most 100'
    }
    $settle = Get-CtsProp $quiescence 'settleSeconds'
    $timeout = Get-CtsProp $quiescence 'timeoutSeconds'
    foreach ($check in @(@{ name = 'settleSeconds'; value = $settle }, @{ name = 'timeoutSeconds'; value = $timeout })) {
        if (($check.value -isnot [int] -and $check.value -isnot [long]) -or $check.value -le 0) {
            "instrumentation.quiescence.$($check.name) must be a positive integer"
        }
    }
    if (($settle -is [int] -or $settle -is [long]) -and ($timeout -is [int] -or $timeout -is [long]) -and
        $settle -gt 0 -and $timeout -gt 0 -and $timeout -lt $settle) {
        'instrumentation.quiescence.timeoutSeconds must be at least settleSeconds'
    }
    if (-not (Test-CtsG1bTextEqual (Get-CtsProp $quiescence 'onTimeout') 'capture-not-quiescent-and-mark-leak-analysis-inconclusive')) {
        'instrumentation.quiescence.onTimeout must capture and mark the leak analysis inconclusive'
    }

    $measurements = @(Get-CtsProp $Scenario 'measurements')
    $expectedIds = @(0..8 | ForEach-Object { 'G1B-{0:00}' -f $_ })
    $requiredSnapshotFields = @(
        'schemaVersion', 'snapshotId', 'labId', 'captureStartUtc', 'captureEndUtc', 'complete', 'hostOnly', 'topology'
        'devices.deviceId', 'devices.role', 'devices.vmName', 'devices.status'
        'devices.inventory.sections.identity', 'devices.inventory.sections.compute', 'devices.inventory.sections.storage'
        'devices.inventory.sections.adapters', 'devices.inventory.sections.ipAddresses', 'devices.inventory.sections.ipInterfaces'
        'devices.inventory.sections.routes', 'devices.inventory.sections.dns', 'devices.inventory.sections.firewall'
        'devices.inventory.sections.verifier', 'devices.inventory.sections.crashControl'
        'devices.inventory.sections.networkDrivers', 'devices.inventory.sections.tools', 'devices.inventory.sections.debuggers'
        'devices.inventory.sections.timeSync', 'devices.inventory.sections.health', 'host.inventory.sections.hyperV'
    )
    $snapshotFields = @(Get-CtsProp $scope 'requiredSnapshotFields')
    if (@($snapshotFields | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -gt 0 -or
        @($requiredSnapshotFields | Where-Object { -not (Test-CtsG1bTextIn $_ $snapshotFields -CaseSensitive) }).Count -gt 0) {
        'scope.requiredSnapshotFields must include all G1B snapshot fields'
    }
    foreach ($expectedId in $expectedIds) {
        $matchingMeasurements = @($measurements | Where-Object { Test-CtsG1bTextEqual (Get-CtsProp $_ 'id') $expectedId })
        if ($matchingMeasurements.Count -ne 1) {
            "measurements must contain exactly one '$expectedId'"
            continue
        }
        $measurement = $matchingMeasurements[0]
        foreach ($field in 'source', 'artifactPath', 'missingDataBehavior') {
            $value = Get-CtsProp $measurement $field
            if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) {
                "measurements.$expectedId.$field is unresolved"
            }
        }
        $missingDataBehavior = Get-CtsProp $measurement 'missingDataBehavior'
        if ($missingDataBehavior -is [string] -and
            -not (Test-CtsG1bTextEqual $missingDataBehavior 'inconclusive unless an observed failure already determines failure' -CaseSensitive)) {
            "measurements.$expectedId.missingDataBehavior conflicts with outcomeRules.missingEvidence"
        }
        foreach ($field in 'units', 'capturePoints') {
            $values = @(Get-CtsProp $measurement $field)
            if ($values.Count -eq 0 -or @($values | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
                "measurements.$expectedId.$field must contain nonempty strings"
            }
        }
    }
    foreach ($measurement in $measurements) {
        $measurementId = Get-CtsProp $measurement 'id'
        if (-not (Test-CtsG1bTextIn $measurementId $expectedIds)) { "unsupported measurement id '$measurementId'" }
    }
    foreach ($check in @(
            @{ id = 'G1B-03'; field = 'workTarget' }
            @{ id = 'G1B-03'; field = 'workRateTolerance' }
            @{ id = 'G1B-04'; field = 'leakThresholds' }
            @{ id = 'G1B-05'; field = 'leakThresholds' }
            @{ id = 'G1B-06'; field = 'leakThresholds' }
        )) {
        $measurement = @($measurements | Where-Object { Test-CtsG1bTextEqual (Get-CtsProp $_ 'id') $check.id }) | Select-Object -First 1
        $value = Get-CtsProp $measurement $check.field
        if ($null -eq $value -or
            ($value -is [string] -and [string]::IsNullOrWhiteSpace($value)) -or
            ($value -is [System.Collections.ICollection] -and $value.Count -eq 0) -or
            ($value -is [pscustomobject] -and @($value.PSObject.Properties).Count -eq 0)) {
            "measurements.$($check.id).$($check.field) is unresolved"
        }
    }

    $requiredArtifacts = @(Get-CtsProp $artifacts 'required')
    foreach ($artifact in 'per-process command lines', 'process stdout and stderr', 'final console summaries') {
        if (-not (Test-CtsG1bTextIn $artifact $requiredArtifacts)) { "artifacts.required must include '$artifact'" }
    }

    $argumentChecks = @(
        @{ role = 'server'; option = 'Listen'; value = '{serverAddress}' }
        @{ role = 'client'; option = 'Target'; value = '{serverAddress}' }
        @{ role = 'client'; option = 'Bind'; value = '{clientAddress}' }
        @{ role = 'client'; option = 'Connections'; value = (Get-CtsProp $workload 'connections') }
        @{ role = 'client'; option = 'TimeLimit'; value = '{timeLimitMs}' }
        @{ role = 'server'; option = 'ConnectionFilename'; value = '{serverConnectionCsv}' }
        @{ role = 'client'; option = 'ConnectionFilename'; value = '{clientConnectionCsv}' }
        @{ role = 'server'; option = 'StatusFilename'; value = '{serverStatusCsv}' }
        @{ role = 'client'; option = 'StatusFilename'; value = '{clientStatusCsv}' }
    )
    if ($isG1bV2) {
        $argumentChecks += @{ role = 'server'; option = 'TimeLimit'; value = 6000000 }
        try {
            $null = Get-CtsG1bWatchdogBudget -Timing (Get-CtsPropValue $Scenario 'watchdog')
            Assert-CtsG1bPresetFields (Get-CtsPropValue $Scenario 'scope') ([ordered]@{ architecture = 'amd64' }) 'scope' 2
            Assert-CtsG1bPresetFields (Get-CtsPropValue (Get-CtsPropValue $Scenario 'artifacts') 'paths') (Get-CtsG1bV2Layout) 'artifacts.paths' 2
        } catch {
            $_.Exception.Message
        }
    }
    foreach ($role in 'server', 'client') {
        $argumentChecks += @{ role = $role; option = 'Pattern'; value = 'duplex' }
        $argumentChecks += @{ role = $role; option = 'IO'; value = 'iocp' }
        $argumentChecks += @{ role = $role; option = 'Transfer'; value = (Get-CtsProp $workload 'transferBytesPerConnection') }
        $argumentChecks += @{ role = $role; option = 'Verify'; value = 'data' }
        $argumentChecks += @{ role = $role; option = 'StatusUpdate'; value = (Get-CtsProp $workload 'statusUpdateMs') }
    }
    foreach ($check in $argumentChecks) {
        $arguments = @(Get-CtsProp $workload "$($check.role)Arguments")
        $prefix = '-{0}:' -f $check.option
        $matching = @($arguments | Where-Object { $_ -is [string] -and $_.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
        $expected = '{0}{1}' -f $prefix, $check.value
        if ($matching.Count -ne 1 -or -not (Test-CtsG1bTextEqual $matching[0] $expected)) {
            "workload.$($check.role)Arguments must contain exactly one '$expected'"
        }
    }

    foreach ($check in @(
            @{ name = 'scope.requiredSnapshotFields'; value = (Get-CtsProp $scope 'requiredSnapshotFields') }
            @{ name = 'instrumentation.noiseFloorIntervalMs'; value = (Get-CtsProp $instrumentation 'noiseFloorIntervalMs') }
            @{ name = 'safety.resourceBounds'; value = (Get-CtsProp $safety 'resourceBounds') }
            @{ name = 'safety.stopConditions'; value = (Get-CtsProp $safety 'stopConditions') }
            @{ name = 'safety.monitorLossBehavior'; value = (Get-CtsProp $safety 'monitorLossBehavior') }
            @{ name = 'safety.cleanupAndRecovery'; value = (Get-CtsProp $safety 'cleanupAndRecovery') }
            @{ name = 'safety.allowedOperatorActions'; value = (Get-CtsProp $safety 'allowedOperatorActions') }
            @{ name = 'artifacts.paths'; value = (Get-CtsProp $artifacts 'paths') }
            @{ name = 'artifacts.completenessRules'; value = (Get-CtsProp $artifacts 'completenessRules') }
        )) {
        $value = $check.value
        if ($null -eq $value -or
            ($value -is [string] -and [string]::IsNullOrWhiteSpace($value)) -or
            ($value -is [System.Collections.ICollection] -and $value.Count -eq 0) -or
            ($value -is [pscustomobject] -and @($value.PSObject.Properties).Count -eq 0)) {
            "$($check.name) is unresolved"
        }
    }
    $resourceBounds = Get-CtsProp $safety 'resourceBounds'
    if ((Test-CtsG1bTextEqual (Get-CtsProp $resourceBounds 'status') 'waived') -and
        ((Get-CtsProp $resourceBounds 'ownerApproved') -isnot [bool] -or
            -not (Get-CtsProp $resourceBounds 'ownerApproved') -or
            [string]::IsNullOrWhiteSpace([string](Get-CtsProp $resourceBounds 'rationale')))) {
        'safety.resourceBounds waiver requires ownerApproved=true and a rationale'
    }
    $artifactPaths = Get-CtsProp $artifacts 'paths'
    foreach ($name in 'hostRunDirectory', 'guestRunDirectory', 'hostArtifactDirectory',
        'measurementDirectory', 'snapshotDirectory', 'closeoutManifest') {
        $value = Get-CtsProp $artifactPaths $name
        if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) {
            "artifacts.paths.$name is unresolved"
        }
    }
    $completenessRules = @(Get-CtsProp $artifacts 'completenessRules')
    if ($completenessRules.Count -eq 0 -or
        @($completenessRules | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
        'artifacts.completenessRules must contain nonempty strings'
    }
    $monitorLoss = Get-CtsProp $safety 'monitorLossBehavior'
    foreach ($name in 'affectedEndpoint', 'peerEndpoint', 'hostCoordinator') {
        $value = Get-CtsProp $monitorLoss $name
        if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) {
            "safety.monitorLossBehavior.$name is unresolved"
        }
    }
    $stopConditions = Get-CtsProp $safety 'stopConditions'
    foreach ($name in 'normalCompletion', 'endpointCrash', 'systemCrashOrReboot') {
        $value = Get-CtsProp $stopConditions $name
        if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) {
            "safety.stopConditions.$name is unresolved"
        }
    }
    foreach ($item in @(Get-CtsProp $Scenario 'unresolved')) {
        if ($item -is [string] -and -not [string]::IsNullOrWhiteSpace($item)) {
            "scenario unresolved requirement: $item"
        }
    }
}
