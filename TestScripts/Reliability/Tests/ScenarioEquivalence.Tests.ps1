#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Independent Pester tests for slice S9a: G1B equivalence of the schema-v2 translator (Resolve-CtsScenarioPlan) with the
    legacy builder (Get-CtsG1bBaselinePlan v2), the 3-VM participant-subset proof and amd64/arm64 plan parity.

.DESCRIPTION
    Purpose:
        Proves, on in-memory labs and snapshots only, that the G1B scenario Tests\Fixtures\SchemaV2\g1b-clean-baseline.v3.json
        translates to a plan equivalent to the legacy G1B preset, field by field (argv, paths, S0..S5, timingBudgetMs,
        watchdog), and that every observed difference is one the reconciled contract sanctions (finding 10, pins 10-12,
        amendment 8). Expected values are hand-derived and live in Tests\Fixtures\SchemaV2\g1b-equivalence-vectors.json
        (the committed golden equivalence vectors that outlive the legacy builder, S11); they are never copied from
        translator output at test time. The legacy builder is asserted against the same vectors, so the vectors are the
        anchor and both sides are compared with them, not with each other.

        Sections:
          1. Legacy builder vs vectors (argv, paths, per-client artifacts, S0..S5, timingSubtotalMs, watchdog, derivation).
          2. Translator vs vectors on the 2-VM lab (argv, instances, slots, orders, captures, timingBudgetMs, watchdog,
             binary staging paths, identity, approvals) plus budget boundary and variant arithmetic.
          3. Legacy vs translator: the difference set is exactly the documented, classified one (vectors intendedDifferences).
          4. 3-VM participant subset: with a third, non-participating VM the plan differs only in lab-bound identity,
             approval digests and topology.nonParticipants; no instance or step mentions VM C.
          5. Architecture parity (pin 12): amd64 vs arm64 plans differ only at the pin-12 pointers; identity.binary.sha256 is equal.
          6. Determinism: repeated translation is byte-identical.

        Open points carried to the owner (not test failures), recorded as D3 and D8 in the vectors file: the plan carries no
        per-run directories, no -ConnectionFilename/-StatusFilename tokens, no slot-to-process mapping (legacy client-0..5 vs one
        client instance with slots S0..S5), no quiescence onTimeout/flags and no participant vmId/switchId/osBuild/vmName;
        it also omits status, scope.systemClass/guestOs/topology, measurements G1B-00..08, safety/stopConditions, the legacy
        stopPolicy, binaryDeclaration and snapshotId. This file pins D3 as implemented and compares everything the plan does carry.
        Ceil vs Floor on the 12.5 percent margin is covered by the non-multiple-of-8 work vector (noise interval 60001).

    Preconditions:
        - PowerShell 7 or Windows PowerShell 5.1 with Pester 5 or later; ..\CtsReliability.psm1, Tests\CtsTestLab.Fixture.ps1,
          Tests\SchemaV2.Support.ps1 and the two Tests\Fixtures\SchemaV2\g1b-* files present.
        - This file is ASCII only (Windows PowerShell 5.1 reads a BOM-less file as ANSI).
        - lab.local.json is never read.

    Post-conditions:
        - Nothing is written outside Pester's $TestDrive. No host, VM, firewall, registry or network state is touched;
          every lab, snapshot and scenario is built in memory and no traffic is generated.
#>

BeforeDiscovery {
    $script:VariantCases = @(
        @{ Name = 'measured 3'; Edits = @([pscustomobject]@{ op = 'replace'; path = '/iterations/measured'; value = 3 }); Warmup = 1; Measured = 3; TimeLimitMs = 300000; QuiescenceSeconds = 300; NoiseCount = 3; NoiseIntervalMs = 60000; ClientTimeLimit = '300000' }
        @{ Name = 'timeLimitMs 200000'; Edits = @([pscustomobject]@{ op = 'replace'; path = '/workload/timeLimitMs'; value = 200000 }); Warmup = 1; Measured = 5; TimeLimitMs = 200000; QuiescenceSeconds = 300; NoiseCount = 3; NoiseIntervalMs = 60000; ClientTimeLimit = '200000' }
        @{ Name = 'quiescence timeout 120 s'; Edits = @([pscustomobject]@{ op = 'replace'; path = '/iterations/coolDown/quiescence/timeoutSeconds'; value = 120 }); Warmup = 1; Measured = 5; TimeLimitMs = 300000; QuiescenceSeconds = 120; NoiseCount = 3; NoiseIntervalMs = 60000; ClientTimeLimit = '300000' }
        @{ Name = 'noise floor 2 x 30000'; Edits = @([pscustomobject]@{ op = 'replace'; path = '/collect/leak/noiseFloor/count'; value = 2 }, [pscustomobject]@{ op = 'replace'; path = '/collect/leak/noiseFloor/intervalMs'; value = 30000 }); Warmup = 1; Measured = 5; TimeLimitMs = 300000; QuiescenceSeconds = 300; NoiseCount = 2; NoiseIntervalMs = 30000; ClientTimeLimit = '300000' }
        @{ Name = 'noise interval 60001 (work 5190002 is not a multiple of 8, margin rounds up)'; Edits = @([pscustomobject]@{ op = 'replace'; path = '/collect/leak/noiseFloor/intervalMs'; value = 60001 }); Warmup = 1; Measured = 5; TimeLimitMs = 300000; QuiescenceSeconds = 300; NoiseCount = 3; NoiseIntervalMs = 60001; ClientTimeLimit = '300000' }
        @{ Name = 'measured 7 with watchdog 9000000'; Edits = @([pscustomobject]@{ op = 'replace'; path = '/iterations/measured'; value = 7 }, [pscustomobject]@{ op = 'replace'; path = '/watchdog/watchdogMs'; value = 9000000 }); Warmup = 1; Measured = 7; TimeLimitMs = 300000; QuiescenceSeconds = 300; NoiseCount = 3; NoiseIntervalMs = 60000; ClientTimeLimit = '300000' }
    )
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:Module = Get-Module CtsReliability
    $script:FixtureDir = Join-Path $PSScriptRoot 'Fixtures\SchemaV2'
    $script:LegacyPath = Join-Path $PSScriptRoot 'Fixtures\LegacyG1b\g1b-clean-baseline.v2.json'
    $script:G1bBytes = [IO.File]::ReadAllBytes((Join-Path $script:FixtureDir 'g1b-clean-baseline.v3.json'))
    $script:G1bText = [Text.UTF8Encoding]::new($false).GetString($script:G1bBytes)
    $script:Vec = [Text.UTF8Encoding]::new($false).GetString([IO.File]::ReadAllBytes((Join-Path $script:FixtureDir 'g1b-equivalence-vectors.json'))) | ConvertFrom-Json
    $script:SnapshotCache = @{}

    function Expand-S9Vector {
        # Fills the {placeholders} of a vector string; {index} and {name} are per-process.
        param([string]$Text, [string]$Index = '', [string]$Name = '')
        $run = $script:Vec.run
        $hostRun = $script:Vec.legacy.hostRunDirectory.Replace('{hostLabRoot}', $run.hostLabRoot).Replace('{runId}', $run.runId)
        $guestRun = $script:Vec.legacy.guestRunDirectory.Replace('{guestRoot}', $run.guestRoot).Replace('{runId}', $run.runId)
        return $Text.Replace('{hostRun}', $hostRun).Replace('{guestRun}', $guestRun).Replace('{hostLabRoot}', $run.hostLabRoot).Replace('{guestRoot}', $run.guestRoot).Replace('{runId}', $run.runId).Replace('{binarySha256}', $run.binarySha256).Replace('{index}', $Index).Replace('{name}', $Name)
    }

    function Get-S9SnapshotBytes {
        param([int]$VmCount, [string]$Architecture = 'AMD64')
        $key = "$VmCount|$Architecture"
        if (-not $script:SnapshotCache.ContainsKey($key)) {
            $lab = New-CtsTestLab -VmCount $VmCount
            $script:SnapshotCache[$key] = ConvertTo-CtsTestSnapshotBytes -Snapshot (New-CtsTestSnapshot -Definition $lab -ProcessorArchitecture $Architecture)
        }
        return , $script:SnapshotCache[$key]
    }

    function Invoke-S9Translate {
        # Never throws: returns @{ Threw; Plan; Tree; Errors; LabBytes; SnapshotBytes } so a test can assert on both outcomes.
        param([byte[]]$ScenarioBytes = $script:G1bBytes, [int]$VmCount = 2, [string]$Architecture = 'amd64')
        $labBytes = New-CtsTestLabBytes -VmCount $VmCount
        $snapshotBytes = Get-S9SnapshotBytes -VmCount $VmCount -Architecture $Architecture.ToUpperInvariant()
        $splat = @{
            ScenarioBytes      = $ScenarioBytes
            LabBytes           = $labBytes
            SnapshotBytes      = $snapshotBytes
            Architecture       = $Architecture
            BinarySha256       = $script:Vec.run.binarySha256
            BinaryArchitecture = $Architecture
            RunId              = $script:Vec.run.runId
            HostLabRoot        = $script:Vec.run.hostLabRoot
        }
        try {
            $out = @(& $script:Module { param($p) Resolve-CtsScenarioPlan @p } $splat)
        }
        catch {
            return @{ Threw = $true; Plan = $null; Tree = $null; Errors = @(Get-TestScenarioErrors -ErrorRecord $_); LabBytes = $labBytes; SnapshotBytes = $snapshotBytes; ErrorRecord = $_ }
        }
        if ($out.Count -ne 1) { throw "Resolve-CtsScenarioPlan returned $($out.Count) outputs, not exactly one plan." }
        return @{ Threw = $false; Plan = $out[0]; Tree = (ConvertTo-TestPlanTree $out[0]); Errors = @(); LabBytes = $labBytes; SnapshotBytes = $snapshotBytes }
    }

    function Get-S9LegacyPlan {
        $legacyScenario = [Text.UTF8Encoding]::new($false).GetString([IO.File]::ReadAllBytes($script:LegacyPath)) | ConvertFrom-Json
        $snapshotBytes = Get-S9SnapshotBytes -VmCount 2 -Architecture 'AMD64'
        $splat = @{ Scenario = $legacyScenario; SnapshotBytes = $snapshotBytes; RunId = $script:Vec.run.runId; Mode = 'Characterization'; BinarySha256 = $script:Vec.run.binarySha256; BinaryArchitecture = 'amd64'; HostLabRoot = $script:Vec.run.hostLabRoot }
        return (& $script:Module { param($p) Get-CtsG1bBaselinePlan @p } $splat)
    }

    function Get-S9ExpectedBudgetMs {
        # Hand-derived from the legacy approved timing (G1bWatchdog.ps1): one phase at a time, no closed form.
        param([int]$Warmup, [int]$Measured, [long]$TimeLimitMs, [long]$QuiescenceSeconds, [int]$NoiseCount, [long]$NoiseIntervalMs, [int]$Devices)
        $capture = [long]$Devices * 60000
        [long]$work = 30000
        for ($i = 0; $i -lt $NoiseCount; $i++) {
            if ($i -gt 0) { $work += $NoiseIntervalMs }
            $work += $capture
        }
        for ($s = 0; $s -lt ($Warmup + $Measured); $s++) {
            $work += 30000 + $TimeLimitMs + 30000
            $work += $QuiescenceSeconds * 1000
            $work += $capture
        }
        return ($work + 60000 + [long][Math]::Ceiling($work * 0.125))
    }

    function Join-S9 { param($Items) return (@($Items) -join "`n") }

    $script:Two = Invoke-S9Translate -VmCount 2
    $script:Legacy = Get-S9LegacyPlan
}

Describe 'G1B equivalence vectors are internally consistent (hand arithmetic)' -Tag 'S9a' {
    It 'derives the approved work, stop reserve, margin floor and minimum watchdog from the primitive timings' {
        $d = $script:Vec.derivation
        $capture = $d.snapshotDevices * $d.snapshotMsPerDevice
        $noise = $d.noiseSnapshots * $capture + ($d.noiseSnapshots - 1) * $d.noiseIntervalMs
        $slot = $d.clientStartupMs + $d.clientTimeLimitMs + $d.clientExitMs + $d.quiescenceMs + $capture
        $d.noiseWorkMs | Should -Be $noise
        $d.slotWorkMs | Should -Be $slot
        $work = $d.listenerStartupMs + $noise + $d.slots * $slot
        $d.workMs | Should -Be $work
        $d.workMs | Should -Be 5190000
        $floor = [long][Math]::Ceiling($work / 8)
        $d.marginFloorMs | Should -Be $floor
        $d.minimumWatchdogMs | Should -Be ($work + $d.stopReserveMs + $floor)
        $d.approvedWatchdogMs | Should -BeGreaterOrEqual $d.minimumWatchdogMs
        $d.legacyTimingSubtotalMs | Should -Be (($d.noiseSnapshots - 1) * $d.noiseIntervalMs + $d.slots * ($d.clientTimeLimitMs + $d.quiescenceMs))
    }
}

Describe 'Legacy builder (Get-CtsG1bBaselinePlan v2) matches the vectors' -Tag 'S9a' {
    It 'reports the preset identity, mode and execution blocker' {
        $script:Legacy.schemaVersion | Should -Be $script:Vec.legacy.schemaVersion
        $script:Legacy.scenarioId | Should -BeExactly 'G1B-CLEAN-BASELINE'
        $script:Legacy.scenarioVersion | Should -Be $script:Vec.legacy.scenarioVersion
        $script:Legacy.mode | Should -BeExactly $script:Vec.legacy.mode
        $script:Legacy.addressFamily | Should -BeExactly $script:Vec.legacy.addressFamily
        $script:Legacy.runId | Should -BeExactly $script:Vec.run.runId
        Join-S9 $script:Legacy.executionBlockers | Should -BeExactly (Join-S9 $script:Vec.legacy.executionBlockers)
    }

    It 'uses the vector run directories and host lab root' {
        $script:Legacy.hostLabRoot | Should -BeExactly $script:Vec.run.hostLabRoot
        $script:Legacy.hostRunDirectory | Should -BeExactly (Expand-S9Vector $script:Vec.legacy.hostRunDirectory)
        $script:Legacy.guestRunDirectory | Should -BeExactly (Expand-S9Vector $script:Vec.legacy.guestRunDirectory)
        $script:Legacy.hostArtifactDirectory | Should -BeExactly (Expand-S9Vector $script:Vec.legacy.hostArtifactDirectory)
    }

    It 'builds the server argument vector token by token' {
        $expected = @($script:Vec.legacy.serverArguments | ForEach-Object { Expand-S9Vector $_ })
        Join-S9 $script:Legacy.server.arguments | Should -BeExactly (Join-S9 $expected)
        $script:Legacy.server.executable | Should -BeExactly 'ctsTraffic.exe'
    }

    It 'builds the server artifact paths from the vector suffixes' {
        foreach ($name in $script:Vec.legacy.artifactSuffixes.PSObject.Properties.Name) {
            $expected = Expand-S9Vector $script:Vec.legacy.artifactSuffixes.$name -Name 'server'
            $script:Legacy.server.artifacts.$name | Should -BeExactly $expected -Because "server artifact $name"
        }
    }

    It 'has exactly six client slot processes, warm-up first, snapshots S0..S5 in order' {
        $clients = @($script:Legacy.clients)
        $clients.Count | Should -Be $script:Vec.legacy.clientCount
        for ($i = 0; $i -lt $clients.Count; $i++) {
            $clients[$i].index | Should -Be $i
            $clients[$i].snapshotAfterQuiescence | Should -BeExactly $script:Vec.legacy.clientSnapshots[$i]
            [bool]$clients[$i].warmup | Should -Be ($i -eq $script:Vec.legacy.warmupClientIndex)
        }
    }

    It 'builds every client argument vector and artifact path from the vectors' {
        $clients = @($script:Legacy.clients)
        for ($i = 0; $i -lt $clients.Count; $i++) {
            $expected = @($script:Vec.legacy.clientArguments | ForEach-Object { Expand-S9Vector $_ -Index "$i" })
            Join-S9 $clients[$i].process.arguments | Should -BeExactly (Join-S9 $expected) -Because "client $i argv"
            foreach ($name in $script:Vec.legacy.artifactSuffixes.PSObject.Properties.Name) {
                $path = Expand-S9Vector $script:Vec.legacy.artifactSuffixes.$name -Name "client-$i"
                $clients[$i].process.artifacts.$name | Should -BeExactly $path -Because "client $i artifact $name"
            }
        }
    }

    It 'reports the noise floor, sample interval and timing subtotal' {
        [bool]$script:Legacy.noiseFloor.afterServerListening | Should -Be $true
        $script:Legacy.noiseFloor.snapshotCount | Should -Be $script:Vec.legacy.noiseFloor.snapshotCount
        $script:Legacy.noiseFloor.intervalMs | Should -Be $script:Vec.legacy.noiseFloor.intervalMs
        $script:Legacy.sampleIntervalMs | Should -Be 5000
        $script:Legacy.timingSubtotalMs | Should -Be $script:Vec.legacy.timingSubtotalMs
        $script:Legacy.timingSubtotalMs | Should -Be 3720000
    }

    It 'reports the watchdog budget fields from the vectors' {
        foreach ($name in $script:Vec.legacy.watchdog.PSObject.Properties.Name) {
            $script:Legacy.watchdog.$name | Should -Be $script:Vec.legacy.watchdog.$name -Because "watchdog $name"
        }
        $script:Legacy.watchdog.workMs | Should -Be $script:Vec.derivation.workMs
        $script:Legacy.watchdog.marginMs | Should -Be ($script:Vec.derivation.approvedWatchdogMs - $script:Vec.derivation.workMs - $script:Vec.derivation.stopReserveMs)
    }
}

Describe 'Translator (Resolve-CtsScenarioPlan) on the 2-VM G1B fixture matches the vectors' -Tag 'S9a' {
    It 'translates cleanly with no blockers and one plan output' {
        $script:Two.Threw | Should -BeFalse
        $script:Two.Tree.planSchemaVersion | Should -Be 1
        @($script:Two.Tree.blockers).Count | Should -Be 0
    }

    It 'binds the scenario identity to the fixture bytes and the run inputs' {
        $id = $script:Two.Tree.identity
        $id.scenarioId | Should -BeExactly 'G1B-CLEAN-BASELINE'
        $id.scenarioVersion | Should -Be 3
        $id.scenarioSha256 | Should -BeExactly (Get-TestSha256Hex $script:G1bBytes)
        $id.labSha256 | Should -BeExactly (Get-TestSha256Hex $script:Two.LabBytes)
        $id.snapshotSha256 | Should -BeExactly (Get-TestSha256Hex $script:Two.SnapshotBytes)
        $id.runId | Should -BeExactly $script:Vec.run.runId
        $id.architecture | Should -BeExactly 'amd64'
        $id.binary.sha256 | Should -BeExactly $script:Vec.run.binarySha256
        $id.binary.architecture | Should -BeExactly 'amd64'
    }

    It 'plans exactly the two participants A (server) and B (client) with no non-participants' {
        $t = $script:Two.Tree.topology
        (@($t.participants | ForEach-Object { "$($_.role):$($_.vm)" }) -join ',') | Should -BeExactly 'server:A,client:B'
        (@($t.vms | ForEach-Object { $_.vm }) -join ',') | Should -BeExactly 'A,B'
        @($t.nonParticipants).Count | Should -Be 0
    }

    It 'builds the server argv token by token' {
        $server = @($script:Two.Tree.run.instances)[0]
        $server.id | Should -BeExactly 'server-a'
        $server.mode | Should -BeExactly 'server'
        $server.vm | Should -BeExactly 'A'
        Join-S9 $server.argv | Should -BeExactly (Join-S9 $script:Vec.translator.serverArgv)
        $server.port | Should -Be $script:Vec.run.port
        [bool]$server.persistent | Should -BeTrue
    }

    It 'builds the client argv token by token and targets the server listener' {
        $client = @($script:Two.Tree.run.instances)[1]
        $client.id | Should -BeExactly 'client-b'
        $client.mode | Should -BeExactly 'client'
        $client.vm | Should -BeExactly 'B'
        Join-S9 $client.argv | Should -BeExactly (Join-S9 $script:Vec.translator.clientArgv)
        $client.target.instance | Should -BeExactly 'server-a'
        $client.target.port | Should -Be $script:Vec.run.port
    }

    It 'has exactly two instances and the vector start and stop orders' {
        @($script:Two.Tree.run.instances).Count | Should -Be 2
        Join-S9 $script:Two.Tree.run.schedule.startOrder | Should -BeExactly (Join-S9 $script:Vec.translator.startOrder)
        Join-S9 $script:Two.Tree.run.schedule.stopOrder | Should -BeExactly (Join-S9 $script:Vec.translator.stopOrder)
    }

    It 'schedules S0 (warmup) then S1..S5 (measured) in order and captures S0..S5' {
        $slots = @($script:Two.Tree.run.schedule.slots)
        $slots.Count | Should -Be 6
        (@($slots | ForEach-Object { "$($_.slot):$($_.kind)" }) -join ',') | Should -BeExactly (@($script:Vec.translator.slots | ForEach-Object { "$($_.slot):$($_.kind)" }) -join ',')
        Join-S9 $script:Two.Tree.collect.leak.captures | Should -BeExactly (Join-S9 $script:Vec.translator.captures)
        $script:Two.Tree.collect.leak.noiseFloor.count | Should -Be $script:Vec.translator.noiseFloor.count
        $script:Two.Tree.collect.leak.noiseFloor.intervalMs | Should -Be $script:Vec.translator.noiseFloor.intervalMs
    }

    It 'reports timingBudgetMs and the watchdog from the hand derivation' {
        $script:Two.Tree.run.timingBudgetMs | Should -Be $script:Vec.translator.timingBudgetMs
        $script:Two.Tree.run.timingBudgetMs | Should -Be $script:Vec.derivation.minimumWatchdogMs
        $script:Two.Tree.run.watchdog.watchdogMs | Should -Be $script:Vec.translator.watchdogMs
        $script:Two.Tree.run.watchdog.watchdogMs | Should -BeGreaterOrEqual $script:Two.Tree.run.timingBudgetMs
        Join-S9 $script:Two.Tree.run.stopPolicy.ladder | Should -BeExactly (Join-S9 $script:Vec.translator.stopLadder)
        [bool]$script:Two.Tree.run.stopPolicy.retryUnknown | Should -BeFalse
    }

    It 'plans the staged-binary paths from the host lab root and guest root with the binary hash and no architecture segment' {
        $params = $script:Two.Tree.setup.binary.params
        $params.hostLabRoot | Should -BeExactly (Expand-S9Vector $script:Vec.translator.hostLabRoot)
        $params.guestRoot | Should -BeExactly (Expand-S9Vector $script:Vec.translator.guestRoot)
        $params.destination | Should -BeExactly $script:Vec.translator.destination
        $params.destination | Should -Not -Match '(?i)amd64|arm64'
        (Join-S9 $script:Two.Tree.setup.binary.target) | Should -BeExactly "A`nB"
    }

    It 'pins difference D3 as implemented: no per-run directory and no filename options are planned' {
        foreach ($instance in @($script:Two.Tree.run.instances)) {
            @($instance.argv | Where-Object { $_ -match '^-(Connection|Status)Filename' }).Count | Should -Be 0
        }
        $json = $script:Two.Tree | ConvertTo-Json -Depth 50 -Compress
        $json | Should -Not -Match 'baseline-run-0001'
        $json | Should -Not -Match '\\\\runs\\\\'
    }

    It 'requires the run, networkApply, firewall and binary approvals bound to the plan and the watchdog' {
        $required = @($script:Two.Tree.approvals.required)
        (@($required | ForEach-Object { $_.subject }) -join ',') | Should -BeExactly 'run,networkApply,firewall,binary'
        foreach ($approval in $required) {
            $approval.bindFields | Should -Contain '/planSha256'
            $approval.bindFields | Should -Contain '/run/watchdog/watchdogMs'
            $approval.subjectDigest | Should -Match '^[0-9a-f]{64}$'
            $approval.approvalSha256 | Should -Match '^[0-9a-f]{64}$'
        }
    }

    Context 'budget boundary' {
        It 'accepts watchdogMs at the minimum (5898750) and reports that value as timingBudgetMs' {
            $bytes = Edit-TestJson -Json $script:G1bText -Edits @([pscustomobject]@{ op = 'replace'; path = '/watchdog/watchdogMs'; value = 5898750 })
            $r = Invoke-S9Translate -ScenarioBytes $bytes
            $r.Threw | Should -BeFalse
            $r.Tree.run.timingBudgetMs | Should -Be 5898750
            $r.Tree.run.watchdog.watchdogMs | Should -Be 5898750
            (@($r.Tree.run.instances)[0].argv -join ' ') | Should -Match '-TimeLimit:5898750'
        }

        It 'rejects watchdogMs one millisecond below the minimum (5898749) with SCN-WATCHDOG-LOW' {
            $bytes = Edit-TestJson -Json $script:G1bText -Edits @([pscustomobject]@{ op = 'replace'; path = '/watchdog/watchdogMs'; value = 5898749 })
            $r = Invoke-S9Translate -ScenarioBytes $bytes
            $r.Threw | Should -BeTrue
            @($r.Errors | ForEach-Object { $_.code }) | Should -Contain 'SCN-WATCHDOG-LOW'
        }
    }

    Context 'margin rounding (work not a multiple of 8)' {
        It 'rounds the 12.5 percent margin up: noise interval 60001 gives work 5190002, margin 648751, minimum 5898753' {
            $n = $script:Vec.derivation.nonMultipleOf8
            $n.workMs | Should -Be (5190000 + 2 * ($n.noiseIntervalMs - 60000))
            ($n.workMs % 8) | Should -Not -Be 0
            $n.marginFloorMs | Should -Be ([long][Math]::Floor($n.workMs / 8) + 1)
            $n.minimumWatchdogMs | Should -Be ($n.workMs + 60000 + $n.marginFloorMs)
            $edit = [pscustomobject]@{ op = 'replace'; path = '/collect/leak/noiseFloor/intervalMs'; value = $n.noiseIntervalMs }
            $ok = Invoke-S9Translate -ScenarioBytes (Edit-TestJson -Json $script:G1bText -Edits @($edit, [pscustomobject]@{ op = 'replace'; path = '/watchdog/watchdogMs'; value = $n.minimumWatchdogMs }))
            $ok.Threw | Should -BeFalse
            $ok.Tree.run.timingBudgetMs | Should -Be $n.minimumWatchdogMs
            $low = Invoke-S9Translate -ScenarioBytes (Edit-TestJson -Json $script:G1bText -Edits @($edit, [pscustomobject]@{ op = 'replace'; path = '/watchdog/watchdogMs'; value = ($n.minimumWatchdogMs - 1) }))
            $low.Threw | Should -BeTrue
            @($low.Errors | ForEach-Object { $_.code }) | Should -Contain 'SCN-WATCHDOG-LOW'
        }
    }

    Context 'timing arithmetic follows the hand-derived budget' {
        It 'derives timingBudgetMs, slots and the client time limit for <Name>' -ForEach $script:VariantCases {
            $bytes = Edit-TestJson -Json $script:G1bText -Edits $Edits
            $r = Invoke-S9Translate -ScenarioBytes $bytes
            $r.Threw | Should -BeFalse
            $expected = Get-S9ExpectedBudgetMs -Warmup $Warmup -Measured $Measured -TimeLimitMs $TimeLimitMs -QuiescenceSeconds $QuiescenceSeconds -NoiseCount $NoiseCount -NoiseIntervalMs $NoiseIntervalMs -Devices 2
            $r.Tree.run.timingBudgetMs | Should -Be $expected
            $names = @(for ($i = 0; $i -lt ($Warmup + $Measured); $i++) { "S$i" })
            Join-S9 (@($r.Tree.run.schedule.slots) | ForEach-Object { $_.slot }) | Should -BeExactly (Join-S9 $names)
            Join-S9 $r.Tree.collect.leak.captures | Should -BeExactly (Join-S9 $names)
            (@($r.Tree.run.instances)[1].argv -join ' ') | Should -Match ('-TimeLimit:' + $ClientTimeLimit + '(\s|$)')
        }
    }
}

Describe 'Legacy vs translator: the difference set is exactly the documented, classified one' -Tag 'S9a' {
    BeforeAll {
        $script:LegacyServer = @($script:Legacy.server.arguments)
        $script:LegacyClient = @($script:Legacy.clients[0].process.arguments)
        $script:TransServer = @(@($script:Two.Tree.run.instances)[0].argv)
        $script:TransClient = @(@($script:Two.Tree.run.instances)[1].argv)
    }

    It 'adds only -Port and -Protocol and drops only the two filename options (server)' {
        $added = @($script:TransServer | Where-Object { $script:LegacyServer -cnotcontains $_ })
        $removed = @($script:LegacyServer | Where-Object { $script:TransServer -cnotcontains $_ })
        Join-S9 ($added | Sort-Object) | Should -BeExactly (Join-S9 @('-Port:4444', '-Protocol:tcp'))
        Join-S9 ($removed | ForEach-Object { ($_ -split ':', 2)[0] } | Sort-Object) | Should -BeExactly (Join-S9 @('-ConnectionFilename', '-StatusFilename'))
    }

    It 'adds only -Port and -Protocol and drops only the two filename options (client)' {
        $added = @($script:TransClient | Where-Object { $script:LegacyClient -cnotcontains $_ })
        $removed = @($script:LegacyClient | Where-Object { $script:TransClient -cnotcontains $_ })
        Join-S9 ($added | Sort-Object) | Should -BeExactly (Join-S9 @('-Port:4444', '-Protocol:tcp'))
        Join-S9 ($removed | ForEach-Object { ($_ -split ':', 2)[0] } | Sort-Object) | Should -BeExactly (Join-S9 @('-ConnectionFilename', '-StatusFilename'))
    }

    It 'keeps every shared option value identical (pattern, IO, transfer, verify, connections, time limits, status update, addresses)' {
        foreach ($pair in @(@($script:LegacyServer, $script:TransServer), @($script:LegacyClient, $script:TransClient))) {
            $legacyMap = @{}; foreach ($t in $pair[0]) { $p = $t -split ':', 2; $legacyMap[$p[0]] = $p[1] }
            $transMap = @{}; foreach ($t in $pair[1]) { $p = $t -split ':', 2; $transMap[$p[0]] = $p[1] }
            foreach ($key in $legacyMap.Keys) {
                if ($key -in @('-ConnectionFilename', '-StatusFilename')) { continue }
                $transMap[$key] | Should -BeExactly $legacyMap[$key] -Because "option $key"
            }
        }
    }

    It 'reorders tokens (D2): the translator order differs from the legacy order but is the pinned fixed order' {
        Join-S9 $script:TransServer | Should -Not -BeExactly (Join-S9 $script:LegacyServer)
        $order = @('-Listen', '-Port', '-Protocol', '-IO', '-Pattern', '-Verify', '-Transfer', '-TimeLimit', '-StatusUpdate')
        Join-S9 ($script:TransServer | ForEach-Object { ($_ -split ':', 2)[0] }) | Should -BeExactly (Join-S9 $order)
    }

    It 'keeps the watchdog and the S0..S5 schedule equivalent, and relates timingBudgetMs to the legacy work, stop reserve and margin floor (D4, D5, D7)' {
        $script:Two.Tree.run.watchdog.watchdogMs | Should -Be $script:Legacy.watchdog.watchdogMs
        $floor = [long][Math]::Ceiling($script:Legacy.watchdog.workMs * 0.125)
        $script:Two.Tree.run.timingBudgetMs | Should -Be ($script:Legacy.watchdog.workMs + $script:Legacy.watchdog.stopReserveMs + $floor)
        $script:Legacy.watchdog.marginMs | Should -BeGreaterOrEqual $floor
        $script:Two.Tree.run.timingBudgetMs | Should -Not -Be $script:Legacy.timingSubtotalMs
        Join-S9 (@($script:Two.Tree.run.schedule.slots) | ForEach-Object { $_.slot }) | Should -BeExactly (Join-S9 (@($script:Legacy.clients) | ForEach-Object { $_.snapshotAfterQuiescence }))
        $legacyWarmup = @($script:Legacy.clients | Where-Object { $_.warmup } | ForEach-Object { $_.snapshotAfterQuiescence })
        $transWarmup = @($script:Two.Tree.run.schedule.slots | Where-Object { $_.kind -ceq 'warmup' } | ForEach-Object { $_.slot })
        Join-S9 $transWarmup | Should -BeExactly (Join-S9 $legacyWarmup)
        $script:Two.Tree.collect.leak.noiseFloor.count | Should -Be $script:Legacy.noiseFloor.snapshotCount
        $script:Two.Tree.collect.leak.noiseFloor.intervalMs | Should -Be $script:Legacy.noiseFloor.intervalMs
        $script:Two.Tree.collect.sampleIntervalMs | Should -Be $script:Legacy.sampleIntervalMs
    }

    It 'carries the legacy required snapshot fields unchanged and in order, and pins the collect metrics literally' {
        $legacyFields = @([Text.UTF8Encoding]::new($false).GetString([IO.File]::ReadAllBytes($script:LegacyPath)) | ConvertFrom-Json | ForEach-Object { $_.scope.requiredSnapshotFields })
        $legacyFields.Count | Should -Be 29
        $planFields = @($script:Two.Tree.collect.requiredSnapshotFields)
        $planFields.Count | Should -Be 29
        Join-S9 $planFields | Should -BeExactly (Join-S9 $legacyFields)
        Join-S9 $script:Two.Tree.collect.metrics | Should -BeExactly (Join-S9 @('process', 'system', 'pool'))
        (@($script:Two.Tree.collect.metrics).Count) | Should -Be 3
        Join-S9 $script:Two.Tree.collect.metrics | Should -BeExactly (Join-S9 $script:Vec.carried.metrics)
        $planFields.Count | Should -Be $script:Vec.carried.requiredSnapshotFieldCount
    }

    It 'carries the legacy quiescence thresholds, iteration counts, leak captures and instrumentation unchanged' {
        $legacyScenario = [Text.UTF8Encoding]::new($false).GetString([IO.File]::ReadAllBytes($script:LegacyPath)) | ConvertFrom-Json
        $lq = $legacyScenario.instrumentation.quiescence
        $pq = $script:Two.Tree.run.iterations.coolDown.quiescence
        $pq.cpuBelowPercent | Should -Be $lq.cpuBelowPercent
        $pq.settleSeconds | Should -Be $lq.settleSeconds
        $pq.timeoutSeconds | Should -Be $lq.timeoutSeconds
        $pq.testPortConnectionsRemaining | Should -Be $lq.testPortConnectionsRemaining
        [bool]$pq.clientsExited | Should -Be ([bool]$lq.clientsExited)
        $pq.cpuBelowPercent | Should -Be 5
        $pq.settleSeconds | Should -Be 60
        $pq.timeoutSeconds | Should -Be 300
        $pq.testPortConnectionsRemaining | Should -Be 0
        [bool]$pq.clientsExited | Should -BeTrue
        @($pq.PSObject.Properties.Name).Count | Should -Be 5
        $script:Two.Tree.run.iterations.warmup | Should -Be $legacyScenario.workload.warmupIterations
        $script:Two.Tree.run.iterations.measured | Should -Be $legacyScenario.workload.measuredIterations
        Join-S9 $script:Two.Tree.collect.leak.captures | Should -BeExactly (Join-S9 $legacyScenario.instrumentation.leakSnapshots)
        [bool]$script:Two.Tree.collect.leak.enabled | Should -BeTrue
        foreach ($name in 'applicationVerifier', 'driverVerifier', 'faultInjection') {
            $script:Two.Tree.run.instrumentation.$name | Should -BeExactly $legacyScenario.instrumentation.$name
        }
        @($script:Two.Tree.run.instrumentation.PSObject.Properties.Name).Count | Should -Be 3
    }

    It 'plans the same host lab root as the legacy plan (paths)' {
        $script:Two.Tree.setup.binary.params.hostLabRoot | Should -BeExactly $script:Legacy.hostLabRoot
    }

    It 'plans the same addresses as the legacy participants' {
        $legacyServer = @($script:Legacy.participants | Where-Object { $_.role -ceq 'server' })[0]
        $legacyClient = @($script:Legacy.participants | Where-Object { $_.role -ceq 'client' })[0]
        (@($script:Two.Tree.run.instances)[0].argv -join ' ') | Should -Match ('-Listen:' + [regex]::Escape($legacyServer.address) + '(\s|$)')
        (@($script:Two.Tree.run.instances)[1].argv -join ' ') | Should -Match ('-Bind:' + [regex]::Escape($legacyClient.address) + '(\s|$)')
        $nicMac = @(@($script:Two.Tree.topology.vms)[0].nics)[0].mac
        ($nicMac -replace '-', '') | Should -BeExactly $legacyServer.macAddress
    }

    It 'has every intended difference classified, with the open question explicit' {
        $ids = @($script:Vec.intendedDifferences | ForEach-Object { $_.id })
        Join-S9 $ids | Should -BeExactly (Join-S9 @('D1', 'D2', 'D3', 'D4', 'D5', 'D6', 'D7', 'D8', 'D9'))
        foreach ($d in $script:Vec.intendedDifferences) { $d.status | Should -BeIn @('sanctioned', 'observation', 'open-question') }
        (@($script:Vec.intendedDifferences | Where-Object { $_.status -ceq 'open-question' } | ForEach-Object { $_.id }) -join ',') | Should -BeExactly 'D3'
    }

    It 'plans no ExecutionUnsupported blocker (D6): the legacy blocker is a Test-CtsScenario concern' {
        $script:Legacy.executionBlockers | Should -Contain 'ExecutionUnsupported'
        $json = $script:Two.Tree.blockers | ConvertTo-Json -Compress
        @($script:Two.Tree.blockers).Count | Should -Be 0
        [string]$json | Should -Not -Match 'ExecutionUnsupported'
    }
}

Describe 'Participant subset: a third, non-participating VM leaves the plan subtrees unchanged' -Tag 'S9a' {
    BeforeAll {
        $script:Three = Invoke-S9Translate -VmCount 3
        $script:ThreeDiff = @(Compare-TestPlan $script:Two.Tree $script:Three.Tree)
    }

    It 'translates cleanly against the 3-VM lab and snapshot' {
        $script:Three.Threw | Should -BeFalse
        @($script:Three.Tree.blockers).Count | Should -Be 0
    }

    It 'has equal run, collect, setup, cleanup, links, participants and VM subtrees' {
        foreach ($pointer in '/run', '/collect', '/setup', '/cleanup', '/topology/participants', '/topology/links', '/topology/vms', '/topology/reachability', '/addresses', '/verdictInputs') {
            $a = ConvertTo-TestCanonJson (Get-TestNode $script:Two.Tree $pointer)
            $b = ConvertTo-TestCanonJson (Get-TestNode $script:Three.Tree $pointer)
            $b | Should -BeExactly $a -Because "subtree $pointer"
        }
    }

    It 'differs only in lab-bound identity hashes, nonParticipants, approval digests and planSha256' {
        $allowed = @(
            '^/identity/(labSha256|addressPlanSha256|snapshotSha256)$',
            '^/topology/nonParticipants(/\d+)?$',
            '^/approvals/required/\d+/(subjectDigest|approvalSha256)$',
            '^/planSha256$')
        foreach ($d in $script:ThreeDiff) {
            $hit = @($allowed | Where-Object { $d.Pointer -match $_ })
            $hit.Count | Should -BeGreaterThan 0 -Because "unexpected 2-VM vs 3-VM difference at $($d.Pointer)"
        }
        @($script:ThreeDiff | ForEach-Object { $_.Pointer }) | Should -Contain '/identity/labSha256'
        @($script:ThreeDiff | ForEach-Object { $_.Pointer }) | Should -Contain '/identity/snapshotSha256'
    }

    It 'lists C as the only non-participant and binds the 3-VM lab and snapshot bytes' {
        Join-S9 $script:Three.Tree.topology.nonParticipants | Should -BeExactly 'C'
        $script:Three.Tree.identity.labSha256 | Should -BeExactly (Get-TestSha256Hex $script:Three.LabBytes)
        $script:Three.Tree.identity.snapshotSha256 | Should -BeExactly (Get-TestSha256Hex $script:Three.SnapshotBytes)
        $script:Three.Tree.identity.labSha256 | Should -Not -BeExactly $script:Two.Tree.identity.labSha256
    }

    It 'plans no instance, step, rule or NIC for VM C' {
        @($script:Three.Tree.run.instances | Where-Object { $_.vm -ceq 'C' }).Count | Should -Be 0
        foreach ($step in @($script:Three.Tree.setup.network, $script:Three.Tree.setup.firewall, $script:Three.Tree.setup.binary) + @($script:Three.Tree.setup.preflight) + @($script:Three.Tree.cleanup)) {
            if ($null -ne $step -and $step.PSObject.Properties['target']) { @($step.target) | Should -Not -Contain 'C' }
        }
        (@($script:Three.Tree.topology.vms | ForEach-Object { $_.vm }) -join ',') | Should -BeExactly 'A,B'
        $json = ($script:Three.Tree | ConvertTo-Json -Depth 50 -Compress)
        ([regex]::Matches($json, '"C"')).Count | Should -Be 1
        $json | Should -Not -Match '(?i)ctsrel-c"|ctsrel-c\b|-AC\b|"AC"|"BC"|"C-'
    }
}

Describe 'Architecture parity: arm64 vs amd64 plans differ exactly where pin 12 allows' -Tag 'S9a' {
    BeforeAll {
        $script:Arm = Invoke-S9Translate -VmCount 2 -Architecture 'arm64'
        $script:ArchDiff = @(Compare-TestPlan $script:Two.Tree $script:Arm.Tree)
        $script:Pin12 = @(
            '^/identity/architecture$',
            '^/identity/binary/architecture$',
            '^/identity/snapshotSha256$',
            '^/topology/vms/\d+/architecture$',
            '^/planSha256$',
            '^/approvals/required/\d+/(subjectDigest|approvalSha256)$')
    }

    It 'translates the same scenario for arm64' {
        $script:Arm.Threw | Should -BeFalse
        $script:Arm.Tree.identity.architecture | Should -BeExactly 'arm64'
        $script:Arm.Tree.identity.binary.architecture | Should -BeExactly 'arm64'
    }

    It 'differs at no pointer outside the pin-12 set' {
        $outside = @($script:ArchDiff | Where-Object { $p = $_.Pointer; @($script:Pin12 | Where-Object { $p -match $_ }).Count -eq 0 } | ForEach-Object { $_.Pointer })
        Join-S9 $outside | Should -BeExactly ''
    }

    It 'does differ at the architecture, snapshot-digest, plan-digest and approval-digest pointers it must' {
        $pointers = @($script:ArchDiff | ForEach-Object { $_.Pointer })
        foreach ($required in '/identity/architecture', '/identity/binary/architecture', '/identity/snapshotSha256', '/topology/vms/0/architecture', '/topology/vms/1/architecture', '/planSha256',
            '/approvals/required/0/approvalSha256', '/approvals/required/1/approvalSha256', '/approvals/required/2/approvalSha256', '/approvals/required/3/approvalSha256', '/approvals/required/3/subjectDigest') {
            $pointers | Should -Contain $required
        }
    }

    It 'keeps identity.binary.sha256 equal (the binary hash is the same input) and plans no architecture path segment' {
        $script:Arm.Tree.identity.binary.sha256 | Should -BeExactly $script:Two.Tree.identity.binary.sha256
        @($script:ArchDiff | ForEach-Object { $_.Pointer }) | Should -Not -Contain '/identity/binary/sha256'
        $script:Arm.Tree.setup.binary.params.destination | Should -BeExactly $script:Two.Tree.setup.binary.params.destination
        $script:Arm.Tree.identity.snapshotSha256 | Should -BeExactly (Get-TestSha256Hex $script:Arm.SnapshotBytes)
    }

    It 'keeps the whole run subtree identical across architectures (argv, slots, timingBudgetMs, watchdog)' {
        ConvertTo-TestCanonJson (Get-TestNode $script:Arm.Tree '/run') | Should -BeExactly (ConvertTo-TestCanonJson (Get-TestNode $script:Two.Tree '/run'))
        ConvertTo-TestCanonJson (Get-TestNode $script:Arm.Tree '/collect') | Should -BeExactly (ConvertTo-TestCanonJson (Get-TestNode $script:Two.Tree '/collect'))
    }
}

Describe 'Determinism of the G1B translation' -Tag 'S9a' {
    It 'produces byte-identical plans and the same planSha256 on repeated translation' {
        $again = Invoke-S9Translate -VmCount 2
        $again.Threw | Should -BeFalse
        ($again.Plan | ConvertTo-Json -Depth 50 -Compress) | Should -BeExactly ($script:Two.Plan | ConvertTo-Json -Depth 50 -Compress)
        $again.Tree.planSha256 | Should -BeExactly $script:Two.Tree.planSha256
    }
}
