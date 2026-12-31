#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
Purpose:
    Tests the private Test-CtsG1bLegacyPreset (src\ScenarioLegacyPreset.ps1): the old G1B preset checks that the
    legacy builder still uses until the legacy files are deleted in S11. Test-CtsScenario no longer dispatches to it.
Preconditions:
    Pester 5; runs in Windows PowerShell 5.1 and PowerShell 7. Reads only Fixtures\LegacyG1b next to this script.
Post-conditions:
    No product state changes; nothing is written.
Side effects:
    None; no VM, network, or lab.local.json access.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:Module = Get-Module CtsReliability
    $script:ExecLine = 'scenario execution validation is incomplete; execution is not supported'
    $script:LegacyPath = Join-Path $PSScriptRoot 'Fixtures\LegacyG1b\g1b-clean-baseline.v1.json'
    $script:LegacyV2NamedPath = Join-Path $PSScriptRoot 'Fixtures\LegacyG1b\g1b-clean-baseline.v2.json'
    $script:ScenarioJson = Get-Content -LiteralPath $script:LegacyPath -Raw

    function Invoke-LegacyPreset($Scenario) {
        # The legacy G1B checks are private to the module; call them through module scope.
        return @(& $script:Module { param($s) Test-CtsG1bLegacyPreset -Scenario $s } $Scenario)
    }
}

Describe 'Test-CtsG1bLegacyPreset (private; kept until the legacy files go in S11)' -Tag 'SchemaV2' {
    It 'is a module-internal function that takes a parsed scenario and is not exported' {
        Get-Command -Module CtsReliability -Name Test-CtsG1bLegacyPreset -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        $parameters = & $script:Module { (Get-Command Test-CtsG1bLegacyPreset -CommandType Function).Parameters.Keys }
        $parameters | Should -Contain 'Scenario'
    }

    It 'reports unresolved calibration and execution requirements' {
        $errors = Invoke-LegacyPreset ($script:ScenarioJson | ConvertFrom-Json)
        # The execution-unsupported line is added by Test-CtsScenario; the preset reports only its own findings.
        $errors | Should -Not -Contain $script:ExecLine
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

    It 'still reports findings if a caller fills the known fields and changes the status, and Test-CtsScenario still blocks execution' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.status = 'ready'
        $scenario.scope.requiredSnapshotFields = @('identity')
        $scenario.instrumentation.noiseFloorIntervalMs = 1000
        foreach ($property in $scenario.safety.PSObject.Properties) { $property.Value = 'filled' }
        $scenario.artifacts.paths = 'filled'
        $scenario.artifacts.completenessRules = 'filled'
        $errors = Invoke-LegacyPreset $scenario
        $errors | Should -Not -Contain 'safety.resourceBounds is unresolved'
        $errors.Count | Should -BeGreaterThan 0
        (@(Test-CtsScenario -Scenario $scenario))[0] | Should -BeExactly $script:ExecLine
    }

    It 'reports unsafe verifier, fault, and verification settings' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.instrumentation.driverVerifier = 'enabled'
        $scenario.instrumentation.faultInjection = 'link-loss'
        $scenario.workload.verification = 'connection'
        $errors = Invoke-LegacyPreset $scenario
        $errors | Should -Contain "instrumentation.driverVerifier must be 'disabled'"
        $errors | Should -Contain "instrumentation.faultInjection must be 'none'"
        $errors | Should -Contain "workload.verification must be 'data'"
    }

    It 'detects inconsistent workload settings and argument templates' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.workload.connections = 10
        $scenario.workload.serverArguments += '-Verify:connection'
        $scenario.workload.clientArguments = @($scenario.workload.clientArguments | Where-Object { $_ -notlike '-ConnectionFilename:*' })
        $errors = Invoke-LegacyPreset $scenario
        $errors | Should -Contain "workload.clientArguments must contain exactly one '-Connections:10'"
        $errors | Should -Contain "workload.serverArguments must contain exactly one '-Verify:data'"
        $errors | Should -Contain "workload.clientArguments must contain exactly one '-ConnectionFilename:{clientConnectionCsv}'"
    }

    It 'reports invalid numeric values and mismatched sampling intervals' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.workload.connections = 0
        $scenario.workload.transferBytesPerConnection = 1.5
        $scenario.instrumentation.sampleIntervalMs = 1000
        $errors = Invoke-LegacyPreset $scenario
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
        $errors = Invoke-LegacyPreset $scenario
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
        $errors = Invoke-LegacyPreset $scenario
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
        $errors = Invoke-LegacyPreset $scenario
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
        $errors = Invoke-LegacyPreset $scenario
        $errors | Should -Contain "artifacts.required must include 'per-process command lines'"
        $errors | Should -Contain "artifacts.required must include 'process stdout and stderr'"
        $errors | Should -Contain "artifacts.required must include 'final console summaries'"
    }

    It 'treats empty safety values as unresolved' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.safety.resourceBounds = [pscustomobject]@{}
        $scenario.safety.stopConditions = @()
        $scenario.safety.monitorLossBehavior = '  '
        $errors = Invoke-LegacyPreset $scenario
        $errors | Should -Contain 'safety.resourceBounds is unresolved'
        $errors | Should -Contain 'safety.stopConditions is unresolved'
        $errors | Should -Contain 'safety.monitorLossBehavior is unresolved'
    }

    It 'requires owner approval for a resource-bound waiver and every stop condition' {
        $scenario = $script:ScenarioJson | ConvertFrom-Json
        $scenario.safety.resourceBounds.ownerApproved = $false
        $scenario.safety.stopConditions.systemCrashOrReboot = ''
        $errors = Invoke-LegacyPreset $scenario
        $errors | Should -Contain 'safety.resourceBounds waiver requires ownerApproved=true and a rationale'
        $errors | Should -Contain 'safety.stopConditions.systemCrashOrReboot is unresolved'
    }

    It 'reports unsupported versions and missing nested settings without throwing' {
        $scenario = [pscustomobject]@{ schemaVersion = 2; scenarioId = 'other' }
        $errors = Invoke-LegacyPreset $scenario
        $errors | Should -Contain "unsupported schemaVersion '2'"
        $errors | Should -Contain "unsupported scenarioId 'other'"
        $errors | Should -Contain 'safety.resourceBounds is unresolved'
        $errors | Should -Contain "instrumentation.applicationVerifier must be 'disabled'"
    }

    It 'both legacy fixtures report the same measurement findings' {
        $v1 = Invoke-LegacyPreset (Get-Content -LiteralPath $script:LegacyPath -Raw | ConvertFrom-Json)
        $v2 = Invoke-LegacyPreset (Get-Content -LiteralPath $script:LegacyV2NamedPath -Raw | ConvertFrom-Json)
        $measurementsV1 = @($v1 | Where-Object { $_ -like 'measurements.*' })
        $measurementsV1.Count | Should -Be 5
        @($v2 | Where-Object { $_ -like 'measurements.*' }) | Should -Be $measurementsV1
    }
}

Describe 'Test-CtsG1bLegacyPreset compares text ordinally (SEC-S5-03)' -Tag 'SchemaV2' {
    BeforeDiscovery {
        $script:LegacyHostile = foreach ($h in @(@('ZWSP', [string][char]0x200B), @('SHY', [string][char]0x00AD), @('WJ', [string][char]0x2060))) {
            @{ Name = $h[0]; Char = $h[1] }
        }
    }

    BeforeAll {
        function Get-LegacyBaseline { return @(Invoke-LegacyPreset ($script:ScenarioJson | ConvertFrom-Json)) }

        function Get-LegacyNew($Scenario) {
            # Findings that the unmodified fixture does not already report.
            $baseline = Get-LegacyBaseline
            return @(Invoke-LegacyPreset $Scenario | Where-Object { $baseline -cnotcontains $_ })
        }

        function Insert-Hostile([string]$Text, [string]$Char, [int]$Index) { return $Text.Substring(0, $Index) + $Char + $Text.Substring($Index) }

        function New-LegacyVariants([string]$Text, [string]$Char) {
            return @(
                (Insert-Hostile $Text $Char ([Math]::Min(3, $Text.Length - 1)))
                ($Text + $Char)
            )
        }
    }

    It 'the unmodified fixture does not report any of the findings these vectors look for' {
        $baseline = Get-LegacyBaseline
        $baseline | Should -Not -Contain "unsupported scenarioId 'G1B-CLEAN-BASELINE'"
        @($baseline | Where-Object { $_ -like 'instrumentation.quiescence.onTimeout*' -or $_ -like 'instrumentation.leakSnapshots*' -or $_ -like 'scope.requiredSnapshotFields must*' -or $_ -like '*missingDataBehavior conflicts*' -or $_ -like 'workload.*Arguments must*' -or $_ -like 'artifacts.required must*' -or $_ -like 'measurements must contain*' -or $_ -like 'workload.protocol*' }) | Should -BeNullOrEmpty
    }

    Context 'scenarioId (case-insensitive)' {
        It 'rejects <Name> in the id, inside and trailing' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants 'G1B-CLEAN-BASELINE' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $scenario.scenarioId = $variant
                @(Get-LegacyNew $scenario) | Should -BeExactly @("unsupported scenarioId '$variant'")
            }
        }

        It 'still accepts another letter case' {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $scenario.scenarioId = 'g1b-clean-baseline'
            @(Get-LegacyNew $scenario) | Should -BeNullOrEmpty
        }
    }

    Context 'quiescence.onTimeout (case-insensitive)' {
        It 'rejects <Name>, inside and trailing' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants 'capture-not-quiescent-and-mark-leak-analysis-inconclusive' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $scenario.instrumentation.quiescence.onTimeout = $variant
                @(Get-LegacyNew $scenario) | Should -BeExactly @('instrumentation.quiescence.onTimeout must capture and mark the leak analysis inconclusive')
            }
        }

        It 'still accepts another letter case' {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $scenario.instrumentation.quiescence.onTimeout = 'CAPTURE-Not-Quiescent-And-Mark-Leak-Analysis-Inconclusive'
            @(Get-LegacyNew $scenario) | Should -BeNullOrEmpty
        }
    }

    Context 'leakSnapshots (case-sensitive)' {
        It 'rejects <Name> in a snapshot name, inside and trailing' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants 'S1' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $scenario.instrumentation.leakSnapshots[1] = $variant
                @(Get-LegacyNew $scenario) | Should -BeExactly @('instrumentation.leakSnapshots must contain S0 through S<measuredIterations> in order')
            }
        }

        It 'still rejects another letter case' {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $scenario.instrumentation.leakSnapshots[1] = 's1'
            @(Get-LegacyNew $scenario) | Should -BeExactly @('instrumentation.leakSnapshots must contain S0 through S<measuredIterations> in order')
        }
    }

    Context 'requiredSnapshotFields (case-sensitive)' {
        It 'rejects <Name> in a required field, inside and trailing' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants 'snapshotId' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $index = [Array]::IndexOf([string[]]@($scenario.scope.requiredSnapshotFields), 'snapshotId')
                $index | Should -BeGreaterOrEqual 0
                $scenario.scope.requiredSnapshotFields[$index] = $variant
                @(Get-LegacyNew $scenario) | Should -BeExactly @('scope.requiredSnapshotFields must include all G1B snapshot fields')
            }
        }

        It 'still rejects another letter case' {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $index = [Array]::IndexOf([string[]]@($scenario.scope.requiredSnapshotFields), 'snapshotId')
            $scenario.scope.requiredSnapshotFields[$index] = 'SnapshotId'
            @(Get-LegacyNew $scenario) | Should -BeExactly @('scope.requiredSnapshotFields must include all G1B snapshot fields')
        }
    }

    Context 'measurements.missingDataBehavior (case-sensitive) and measurement ids (case-insensitive)' {
        It 'rejects <Name> in missingDataBehavior, inside and trailing' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants 'inconclusive unless an observed failure already determines failure' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $scenario.measurements[0].missingDataBehavior = $variant
                @(Get-LegacyNew $scenario) | Should -BeExactly @("measurements.$($scenario.measurements[0].id).missingDataBehavior conflicts with outcomeRules.missingEvidence")
            }
        }

        It 'still rejects another letter case of missingDataBehavior' {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $scenario.measurements[0].missingDataBehavior = 'Inconclusive unless an observed failure already determines failure'
            @(Get-LegacyNew $scenario) | Should -BeExactly @("measurements.$($scenario.measurements[0].id).missingDataBehavior conflicts with outcomeRules.missingEvidence")
        }

        It 'treats <Name> in a measurement id as a different id' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants 'G1B-01' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $scenario.measurements[1].id = $variant
                $new = @(Get-LegacyNew $scenario)
                $new | Should -Contain "measurements must contain exactly one 'G1B-01'"
                $new | Should -Contain "unsupported measurement id '$variant'"
            }
        }

        It 'still matches a measurement id in another letter case' {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $scenario.measurements[1].id = 'g1b-01'
            $new = @(Get-LegacyNew $scenario)
            $new | Should -Not -Contain "measurements must contain exactly one 'G1B-01'"
            $new | Should -Not -Contain "unsupported measurement id 'g1b-01'"
        }
    }

    Context 'workload settings, required artifacts, waiver status and expected arguments (case-insensitive)' {
        It 'rejects <Name> in workload.protocol, inside and trailing' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants 'tcp' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $scenario.workload.protocol = $variant
                @(Get-LegacyNew $scenario) | Should -BeExactly @("workload.protocol must be 'tcp'")
            }
        }

        It 'rejects <Name> in a required artifact name' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants 'per-process command lines' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $index = [Array]::IndexOf([string[]]@($scenario.artifacts.required), 'per-process command lines')
                $index | Should -BeGreaterOrEqual 0
                $scenario.artifacts.required[$index] = $variant
                @(Get-LegacyNew $scenario) | Should -BeExactly @("artifacts.required must include 'per-process command lines'")
            }
        }

        It 'rejects <Name> inside an expected argument value' -ForEach $script:LegacyHostile {
            foreach ($variant in (New-LegacyVariants '-Verify:data' $Char)) {
                $scenario = $script:ScenarioJson | ConvertFrom-Json
                $index = [Array]::IndexOf([string[]]@($scenario.workload.serverArguments), '-Verify:data')
                $index | Should -BeGreaterOrEqual 0
                $scenario.workload.serverArguments[$index] = $variant
                @(Get-LegacyNew $scenario) | Should -BeExactly @("workload.serverArguments must contain exactly one '-Verify:data'")
            }
        }

        It 'rejects <Name> inside the option name of an expected argument' -ForEach $script:LegacyHostile {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $index = [Array]::IndexOf([string[]]@($scenario.workload.clientArguments), '-Verify:data')
            $index | Should -BeGreaterOrEqual 0
            $scenario.workload.clientArguments[$index] = '-Ver' + $Char + 'ify:data'
            @(Get-LegacyNew $scenario) | Should -BeExactly @("workload.clientArguments must contain exactly one '-Verify:data'")
        }

        It 'still accepts another letter case in an expected argument' {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $index = [Array]::IndexOf([string[]]@($scenario.workload.serverArguments), '-Verify:data')
            $scenario.workload.serverArguments[$index] = '-verify:DATA'
            @(Get-LegacyNew $scenario) | Should -BeNullOrEmpty
        }

        It 'does not read a waiver status carrying <Name> as waived' -ForEach $script:LegacyHostile {
            $scenario = $script:ScenarioJson | ConvertFrom-Json
            $scenario.safety.resourceBounds.ownerApproved = $false
            $waived = @(Get-LegacyNew $scenario)
            $waived | Should -Contain 'safety.resourceBounds waiver requires ownerApproved=true and a rationale'
            $scenario.safety.resourceBounds.status = 'wai' + $Char + 'ved'
            @(Get-LegacyNew $scenario) | Should -Not -Contain 'safety.resourceBounds waiver requires ownerApproved=true and a rationale'
        }
    }
}
