#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:ScenarioPath = Join-Path $PSScriptRoot '..\scenarios\g1b-clean-baseline.v1.json'
    $script:ScenarioJson = Get-Content -LiteralPath $script:ScenarioPath -Raw
}

Describe 'Test-CtsScenario' {
    It 'reports unresolved calibration and execution requirements' {
        $errors = @(Test-CtsScenario -Path $script:ScenarioPath)
        $errors | Should -Contain 'scenario execution validation is incomplete; execution is not supported'
        $errors | Should -Contain 'measurements.G1B-03.workTarget is unresolved'
        $errors | Should -Contain 'measurements.G1B-03.workRateTolerance is unresolved'
        $errors | Should -Contain 'measurements.G1B-04.leakThresholds is unresolved'
        $errors | Should -Contain 'measurements.G1B-05.leakThresholds is unresolved'
        $errors | Should -Contain 'measurements.G1B-06.leakThresholds is unresolved'
        $errors | Should -Contain 'scenario unresolved requirement: Work target, work-rate tolerance and leak thresholds'
        $errors | Should -Contain 'scenario unresolved requirement: Run-specific identities, addresses, output directories, and other selections'
        $errors | Should -Not -Contain 'scope.requiredSnapshotFields must include all G1B snapshot fields'
        $errors | Should -Not -Contain 'artifacts.paths is unresolved'
        $errors | Should -Not -Contain 'artifacts.completenessRules is unresolved'
        $errors | Should -Not -Contain 'measurements.G1B-00.artifactPath is unresolved'
        $errors | Should -Not -Contain 'measurements.G1B-00.missingDataBehavior is unresolved'
        @($errors | Where-Object { $_ -like 'workload.*Arguments must contain*' }) | Should -BeNullOrEmpty
        @($errors | Where-Object { $_ -like 'measurements must contain exactly one*' }) | Should -BeNullOrEmpty
        @($errors | Where-Object { $_ -like 'instrumentation.quiescence.*' }) | Should -BeNullOrEmpty
        @($errors | Where-Object { $_ -like 'artifacts.required must include*' }) | Should -BeNullOrEmpty
        $errors | Should -Not -Contain 'instrumentation.leakSnapshots must contain S0 through S<measuredIterations> in order'
    }

    It 'still blocks execution if a caller fills the known fields and changes the status' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.status = 'ready'
        $scenario.scope.requiredSnapshotFields = @('identity')
        $scenario.instrumentation.noiseFloorIntervalMs = 1000
        foreach ($property in $scenario.safety.PSObject.Properties) { $property.Value = 'filled' }
        $scenario.artifacts.paths = 'filled'
        $scenario.artifacts.completenessRules = 'filled'
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain 'scenario execution validation is incomplete; execution is not supported'
        $errors | Should -Not -Contain 'safety.resourceBounds is unresolved'
    }

    It 'reports unsafe verifier, fault, and verification settings' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.instrumentation.driverVerifier = 'enabled'
        $scenario.instrumentation.faultInjection = 'link-loss'
        $scenario.workload.verification = 'connection'
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain "instrumentation.driverVerifier must be 'disabled'"
        $errors | Should -Contain "instrumentation.faultInjection must be 'none'"
        $errors | Should -Contain "workload.verification must be 'data'"
    }

    It 'detects inconsistent workload settings and argument templates' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.workload.connections = 10
        $scenario.workload.serverArguments += '-Verify:connection'
        $scenario.workload.clientArguments = @($scenario.workload.clientArguments | Where-Object { $_ -notlike '-ConnectionFilename:*' })
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain "workload.clientArguments must contain exactly one '-Connections:10'"
        $errors | Should -Contain "workload.serverArguments must contain exactly one '-Verify:data'"
        $errors | Should -Contain "workload.clientArguments must contain exactly one '-ConnectionFilename:{clientConnectionCsv}'"
    }

    It 'reports invalid numeric values and mismatched sampling intervals' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.workload.connections = 0
        $scenario.workload.transferBytesPerConnection = 1.5
        $scenario.instrumentation.sampleIntervalMs = 1000
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain 'workload.connections must be a positive integer'
        $errors | Should -Contain 'workload.transferBytesPerConnection must be a positive integer'
        $errors | Should -Contain 'workload.statusUpdateMs must match instrumentation.sampleIntervalMs'
    }

    It 'reports missing and duplicate measurements and unresolved metadata' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.measurements = @($scenario.measurements | Where-Object { $_.id -ne 'G1B-01' })
        $scenario.measurements += $scenario.measurements[0]
        $scenario.measurements[1].source = ''
        $scenario.measurements[1].units = @()
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain "measurements must contain exactly one 'G1B-00'"
        $errors | Should -Contain "measurements must contain exactly one 'G1B-01'"
        $errors | Should -Contain 'measurements.G1B-02.source is unresolved'
        $errors | Should -Contain 'measurements.G1B-02.units must contain nonempty strings'
    }

    It 'requires complete snapshot fields, resolved artifact paths, and inconclusive missing-data behavior' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.scope.requiredSnapshotFields = @('identity')
        $scenario.measurements[0].missingDataBehavior = 'ignore'
        $scenario.artifacts.paths.closeoutManifest = ''
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain 'scope.requiredSnapshotFields must include all G1B snapshot fields'
        $errors | Should -Contain 'measurements.G1B-00.missingDataBehavior conflicts with outcomeRules.missingEvidence'
        $errors | Should -Contain 'artifacts.paths.closeoutManifest is unresolved'
    }

    It 'reports invalid leak-series and quiescence conditions' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.workload.persistentServer = $false
        $scenario.instrumentation.leakSnapshots = @('S0', 'S2', 'S1', 'S3', 'S4', 'S5')
        $scenario.instrumentation.noiseFloorIntervalMs = 0
        $scenario.instrumentation.quiescence.clientsExited = $false
        $scenario.instrumentation.quiescence.testPortConnectionsRemaining = 1
        $scenario.instrumentation.quiescence.cpuBelowPercent = 101
        $scenario.instrumentation.quiescence.timeoutSeconds = 10
        $scenario.instrumentation.quiescence.onTimeout = 'ignore'
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain 'workload.persistentServer must be true'
        $errors | Should -Contain 'instrumentation.leakSnapshots must contain S0 through S<measuredIterations> in order'
        $errors | Should -Contain 'instrumentation.noiseFloorIntervalMs must be a positive integer'
        $errors | Should -Contain 'instrumentation.quiescence.clientsExited must be true'
        $errors | Should -Contain 'instrumentation.quiescence.testPortConnectionsRemaining must be zero'
        $errors | Should -Contain 'instrumentation.quiescence.cpuBelowPercent must be greater than zero and at most 100'
        $errors | Should -Contain 'instrumentation.quiescence.timeoutSeconds must be at least settleSeconds'
        $errors | Should -Contain 'instrumentation.quiescence.onTimeout must capture and mark the leak analysis inconclusive'
    }

    It 'reports missing command and console evidence requirements' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.artifacts.required = @($scenario.artifacts.required | Where-Object {
                $_ -notin @('per-process command lines', 'process stdout and stderr', 'final console summaries')
            })
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain "artifacts.required must include 'per-process command lines'"
        $errors | Should -Contain "artifacts.required must include 'process stdout and stderr'"
        $errors | Should -Contain "artifacts.required must include 'final console summaries'"
    }

    It 'treats empty safety values as unresolved' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.safety.resourceBounds = [pscustomobject]@{}
        $scenario.safety.stopConditions = @()
        $scenario.safety.monitorLossBehavior = '  '
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain 'safety.resourceBounds is unresolved'
        $errors | Should -Contain 'safety.stopConditions is unresolved'
        $errors | Should -Contain 'safety.monitorLossBehavior is unresolved'
    }

    It 'requires owner approval for a resource-bound waiver and every stop condition' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.safety.resourceBounds.ownerApproved = $false
        $scenario.safety.stopConditions.systemCrashOrReboot = ''
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain 'safety.resourceBounds waiver requires ownerApproved=true and a rationale'
        $errors | Should -Contain 'safety.stopConditions.systemCrashOrReboot is unresolved'
    }

    It 'reports unsupported versions and missing nested settings without throwing' {
        $scenario = [pscustomobject]@{ schemaVersion = 2; scenarioId = 'other' }
        $errors = @(Test-CtsScenario -Scenario $scenario)
        $errors | Should -Contain "unsupported schemaVersion '2'"
        $errors | Should -Contain "unsupported scenarioId 'other'"
        $errors | Should -Contain 'safety.resourceBounds is unresolved'
        $errors | Should -Contain "instrumentation.applicationVerifier must be 'disabled'"
    }

    It 'rejects malformed JSON' {
        $path = Join-Path $TestDrive 'malformed.json'
        Set-Content -LiteralPath $path -Value '{'
        { Test-CtsScenario -Path $path } | Should -Throw
    }
}
