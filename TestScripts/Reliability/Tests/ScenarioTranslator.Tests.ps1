#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Independent Pester tests for Resolve-CtsScenarioPlan (slice S4): determinism, pairing, ports, wildcard listen,
    firewall, approvals, architecture, text sanitising and fail-closed behaviour.

.DESCRIPTION
    Purpose:
        Pins the S4 translator against the reconciled plan (section 2, finding 6, "amend S4", pins 1-14 and the
        amendments) with expected values derived by hand or by an independent reference (Get-TestSha256Hex,
        ConvertTo-TestCanonJson), never copied from translator output. The schema table rows, the per-field effect
        manifest, the approval vectors and the canonical-JSON vectors live in ScenarioSchemaV2.Tests.ps1; this file
        adds what those do not cover. The semantic extraArguments registry has its own file (CtsTrafficArguments.Tests.ps1).

        Where the implementation departs from the contract the test asserts the CONTRACT and fails (a defect to fix in
        src), except for the documented departures below, which are asserted as implemented so that any further change
        is noticed ("Pinned as implemented"):
          - -Transfer and -IO tokens (the contract text says -TransferBytes and omits -IO; -Transfer is the real ctsTraffic option),
          - the server -TimeLimit is the watchdog, UDP omits the TCP-only tokens and carries the UDP-NOT-LAUNCHABLE blocker,
          - SCN-FIREWALL-UNSUPPORTED / SCN-TEXT-INVALID / SCN-SNAPSHOT-INVALID are the codes used.

    Preconditions:
        - PowerShell 7 or Windows PowerShell 5.1 with Pester 5 or later; ..\CtsReliability.psm1, ..\lab.v1.json,
          Tests\CtsTestLab.Fixture.ps1, Tests\SchemaV2.Support.ps1 and Tests\Fixtures\SchemaV2\base.scenario.json present.
        - This file is ASCII only (Windows PowerShell 5.1 reads a BOM-less file as ANSI); non-ASCII text is built with [char].
        - lab.local.json is never read.

    Post-conditions:
        - Nothing is written outside Pester's $TestDrive. No host, VM, firewall or network state is touched; every lab,
          snapshot and scenario is built in memory.
        #>

BeforeAll {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:Module = Get-Module CtsReliability
    $script:FixtureDir = Join-Path $PSScriptRoot 'Fixtures\SchemaV2'
    $script:BaseBytes = [IO.File]::ReadAllBytes((Join-Path $script:FixtureDir 'base.scenario.json'))
    $script:BaseText = [Text.UTF8Encoding]::new($false).GetString($script:BaseBytes)
    $script:SrcDir = Join-Path $PSScriptRoot '..\src'
    $script:SnapshotCache = @{}

    function Get-TestSnapshotBytes {
        param([int]$VmCount, [string]$Architecture = 'AMD64', [hashtable]$ByVm = @{})
        $key = '{0}|{1}|{2}' -f $VmCount, $Architecture, (($ByVm.Keys | Sort-Object | ForEach-Object { "$_=$($ByVm[$_])" }) -join ',')
        if (-not $script:SnapshotCache.ContainsKey($key)) {
            $lab = New-CtsTestLab -VmCount $VmCount
            $snapshot = New-CtsTestSnapshot -Definition $lab -ProcessorArchitecture $Architecture -ArchitectureByVm $ByVm
            $script:SnapshotCache[$key] = ConvertTo-CtsTestSnapshotBytes -Snapshot $snapshot
        }
        return , $script:SnapshotCache[$key]
    }

    function Invoke-TestTranslate {
        # Never throws: returns @{ Threw; Plan; Tree; Errors; ErrorRecord } so a test can assert on both outcomes.
        param(
            [byte[]]$ScenarioBytes = $script:BaseBytes,
            [hashtable]$Override = @{},
            [int]$VmCount = 3
        )
        $arch = if ($Override.ContainsKey('architecture')) { [string]$Override.architecture } else { 'amd64' }
        $binaryArch = if ($Override.ContainsKey('binaryArchitecture')) { [string]$Override.binaryArchitecture } else { $arch }
        $snapshotArch = if ($Override.ContainsKey('snapshotArchitecture')) { [string]$Override.snapshotArchitecture } else { $arch }
        $byVm = @{}
        if ($Override.ContainsKey('snapshotArchitectureByVm')) {
            $map = $Override.snapshotArchitectureByVm
            foreach ($name in @($map.Keys)) { $byVm[[string]$name] = ([string]$map[$name]).ToUpperInvariant() }
        }
        $labBytes = if ($Override.ContainsKey('labBytes')) { $Override.labBytes } else { New-CtsTestLabBytes -VmCount $VmCount }
        $snapshotBytes = if ($Override.ContainsKey('snapshotBytes')) { $Override.snapshotBytes } else { Get-TestSnapshotBytes -VmCount $VmCount -Architecture $snapshotArch.ToUpperInvariant() -ByVm $byVm }
        $splat = @{
            ScenarioBytes      = $ScenarioBytes
            LabBytes           = $labBytes
            SnapshotBytes      = $snapshotBytes
            Architecture       = $arch
            BinarySha256       = $(if ($Override.ContainsKey('binarySha256')) { $Override.binarySha256 } else { 'a' * 64 })
            BinaryArchitecture = $binaryArch
            RunId              = $(if ($Override.ContainsKey('runId')) { $Override.runId } else { 'run-0001' })
            HostLabRoot        = $(if ($Override.ContainsKey('hostLabRoot')) { $Override.hostLabRoot } else { 'C:\ctsReliability' })
        }
        try {
            $out = @(& $script:Module { param($p) Resolve-CtsScenarioPlan @p } $splat)
            $plan = $(if ($out.Count -ge 1) { $out[0] } else { $null })
            return @{ Threw = $false; Plan = $plan; Outputs = $out.Count; Errors = @(); ErrorRecord = $null; Tree = (ConvertTo-TestPlanTree $plan) }
        }
        catch {
            return @{ Threw = $true; Plan = $null; Outputs = 0; Errors = @(Get-TestScenarioErrors -ErrorRecord $_); ErrorRecord = $_; Tree = $null }
        }
    }

    function Invoke-TestTranslateMulti {
        # Lab with more than one address per link and family (the loader accepts up to 24 IPv4 / 64 IPv6).
        param([byte[]]$ScenarioBytes, [int]$Ipv4Count = 2, [int]$Ipv6Count = 0, [int]$VmCount = 3)
        $labArgs = @{ VmCount = $VmCount; Ipv4Count = $Ipv4Count }
        if ($Ipv6Count -gt 0) { $labArgs.Ipv6Count = $Ipv6Count }
        $definition = New-CtsTestLab @labArgs
        $labBytes = ConvertTo-TestUtf8 ($definition | ConvertTo-Json -Depth 20)
        $snapshotBytes = ConvertTo-CtsTestSnapshotBytes -Snapshot (New-CtsTestSnapshot -Definition $definition)
        return (Invoke-TestTranslate -ScenarioBytes $ScenarioBytes -Override @{ labBytes = $labBytes; snapshotBytes = $snapshotBytes } -VmCount $VmCount)
    }

    function New-TestEdit([string]$Op, [string]$Path, $Value) {
        if ($Op -eq 'remove') { return [pscustomobject]@{ op = $Op; path = $Path } }
        return [pscustomobject]@{ op = $Op; path = $Path; value = $Value }
    }

    function New-TestScenario {
        # Base scenario with edits applied (replace / add / remove) as UTF-8 bytes.
        param([object[]]$Edits = @())
        if ($Edits.Count -eq 0) { return , $script:BaseBytes }
        return , (Edit-TestJson -Json $script:BaseText -Edits $Edits)
    }

    function Get-TestWildcardEdits {
        # The client family follows the listener: an IPv6 wildcard ('::') needs an IPv6 client and 0.0.0.0 an IPv4 one;
        # 'any' accepts either. Pass -ClientFamily to override (the family-mismatch tests).
        param([string]$Listen, $Port = 5000, [string]$ClientFamily = '')
        if ($ClientFamily -eq '' -and $Listen -ceq '::') { $ClientFamily = 'ipv6' }
        $edits = @(
            (New-TestEdit replace '/instances/0/listen' $Listen),
            (New-TestEdit remove '/instances/0/bind'),
            (New-TestEdit replace '/instances/0/port' $Port))
        if ($ClientFamily -ne '') { $edits += (New-TestEdit replace '/instances/1/bind/family' $ClientFamily) }
        return $edits
    }

    function Get-TestSpecificEdits {
        # The specific-address layout that matches a wildcard case: same port, server and client families.
        param([string]$Family = 'ipv4', $Port = 5000)
        return @((New-TestEdit replace '/instances/0/port' $Port), (New-TestEdit replace '/instances/0/bind/family' $Family), (New-TestEdit replace '/instances/1/bind/family' $Family))
    }

    function Add-TestTrailingNewline([byte[]]$Bytes) {
        $copy = New-Object byte[] ($Bytes.Length + 1)
        [Array]::Copy($Bytes, $copy, $Bytes.Length)
        $copy[$Bytes.Length] = 10
        return , $copy
    }

    function Get-TestInstance($Tree, [string]$Id) {
        foreach ($instance in @($Tree.run.instances)) { if ($instance.id -ceq $Id) { return $instance } }
        return $null
    }

    function Get-TestErrorKeys($Result) { @($Result.Errors | ForEach-Object { '{0} {1}' -f $_.code, $_.path }) }

    function Get-TestPlanCore($Tree) {
        $core = $Tree | ConvertTo-Json -Depth 50 | ConvertFrom-Json
        $core.PSObject.Properties.Remove('approvals')
        $core.PSObject.Properties.Remove('planSha256')
        return $core
    }

    function Get-TestPlanHash($Tree) { Get-TestSha256Hex (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson (Get-TestPlanCore $Tree))) }

    function Get-TestApproval($Tree, [string]$Subject) {
        foreach ($entry in @($Tree.approvals.required)) { if ($entry.subject -ceq $Subject) { return $entry } }
        return $null
    }

    function Get-TestApprovalPreimageHash($Tree, [string]$Subject, [string]$SubjectDigest) {
        # Section 6 preimage written out member by member.
        $id = $Tree.identity
        $preimage = [ordered]@{
            approvalSchemaVersion = 1; subject = $Subject; scenarioId = $id.scenarioId; scenarioVersion = $id.scenarioVersion
            scenarioSha256 = $id.scenarioSha256; labSha256 = $id.labSha256; addressPlanSha256 = $id.addressPlanSha256
            snapshotSha256 = $id.snapshotSha256; architecture = $id.architecture
            binary = [ordered]@{ sha256 = $id.binary.sha256; architecture = $id.binary.architecture }
            runId = $id.runId; planSha256 = $Tree.planSha256; watchdogMs = $Tree.run.watchdog.watchdogMs; subjectDigest = $SubjectDigest
        }
        return (Get-TestSha256Hex (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $preimage)))
    }

    function Get-TestExpectedSubjectDigest($Tree, [string]$Subject) {
        switch ($Subject) {
            'run' { return (Get-TestSha256Hex (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $Tree.run))) }
            'networkApply' { return (Get-TestSha256Hex (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $Tree.setup.network))) }
            'firewall' { return (Get-TestSha256Hex (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $Tree.setup.firewall.rules))) }
            'binary' { return (Get-TestSha256Hex (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $Tree.identity.binary))) }
        }
    }

    function Get-TestRulesForVm($Tree, [string]$Vm) { @($Tree.setup.firewall.rules | Where-Object { $_.vm -ceq $Vm }) }

    function ConvertFrom-TestJsonText([string]$Text) {
        # PowerShell 7 turns ISO-8601 strings into DateTime unless told not to; the canonicaliser needs strings.
        if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { return ($Text | ConvertFrom-Json -DateKind String) }
        return ($Text | ConvertFrom-Json)
    }

    function ConvertTo-TestCanonBytes([string]$JsonText) { ConvertTo-TestUtf8 (ConvertTo-TestCanonJson (ConvertFrom-TestJsonText $JsonText)) }

    $script:Base = Invoke-TestTranslate
}

Describe 'Resolve-CtsScenarioPlan: identity, hashing and determinism' -Tag 'S4', 'S4Translator' {
    BeforeAll {
        $script:LabBytes3 = New-CtsTestLabBytes -VmCount 3
        $script:SnapBytes3 = Get-TestSnapshotBytes -VmCount 3
    }

    It 'the base scenario translates to exactly one plan object' {
        $script:Base.Threw | Should -BeFalse -Because (($script:Base.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        $script:Base.Outputs | Should -Be 1
    }

    It 'the plan has exactly the section 9 top-level members and planSchemaVersion 1' {
        $names = @($script:Base.Tree.PSObject.Properties.Name | Sort-Object) -join ','
        $names | Should -BeExactly (@('addresses', 'approvals', 'blockers', 'cleanup', 'collect', 'identity', 'planSchemaVersion', 'planSha256', 'run', 'setup', 'topology', 'verdictInputs') -join ',')
        $script:Base.Tree.planSchemaVersion | Should -Be 1
    }

    It 'identity hashes are the SHA-256 of the raw input bytes' {
        $id = $script:Base.Tree.identity
        $id.scenarioSha256 | Should -BeExactly (Get-TestSha256Hex $script:BaseBytes)
        $id.labSha256 | Should -BeExactly (Get-TestSha256Hex $script:LabBytes3)
        $id.snapshotSha256 | Should -BeExactly (Get-TestSha256Hex $script:SnapBytes3)
    }

    It 'identity carries the requested facts verbatim and lower-cases the binary hash' {
        $r = Invoke-TestTranslate -Override @{ binarySha256 = ('AB' * 32); runId = 'Run-Abc_9' }
        $r.Threw | Should -BeFalse
        $r.Tree.identity.binary.sha256 | Should -BeExactly ('ab' * 32)
        $r.Tree.identity.runId | Should -BeExactly 'Run-Abc_9'
        $r.Tree.identity.labId | Should -BeExactly 'ctsrel-v1'
        $r.Tree.identity.scenarioId | Should -BeExactly 'schema-v2-base'
        $r.Tree.identity.scenarioVersion | Should -Be 1
        $r.Tree.identity.architecture | Should -BeExactly 'amd64'
        $r.Tree.identity.binary.architecture | Should -BeExactly 'amd64'
    }

    It 'planSha256 is the lower-hex SHA-256 of the canonical plan without approvals and planSha256' {
        $script:Base.Tree.planSha256 | Should -MatchExactly '^[0-9a-f]{64}$'
        $script:Base.Tree.planSha256 | Should -BeExactly (Get-TestPlanHash $script:Base.Tree)
    }

    It 'repeated translation is byte-identical (canonical plan text and planSha256)' {
        $again = Invoke-TestTranslate
        (ConvertTo-TestCanonJson $again.Tree) | Should -BeExactly (ConvertTo-TestCanonJson $script:Base.Tree)
        $again.Tree.planSha256 | Should -BeExactly $script:Base.Tree.planSha256
    }

    It 'a re-spaced scenario changes the plan hash (raw bytes are bound) but not run or setup' {
        $respaced = [byte[]]($script:BaseBytes + [byte[]](10, 10))
        $r = Invoke-TestTranslate -ScenarioBytes $respaced
        $r.Threw | Should -BeFalse
        $r.Tree.planSha256 | Should -Not -BeExactly $script:Base.Tree.planSha256
        $r.Tree.identity.scenarioSha256 | Should -Not -BeExactly $script:Base.Tree.identity.scenarioSha256
        (ConvertTo-TestCanonJson $r.Tree.run) | Should -BeExactly (ConvertTo-TestCanonJson $script:Base.Tree.run)
        (ConvertTo-TestCanonJson $r.Tree.setup) | Should -BeExactly (ConvertTo-TestCanonJson $script:Base.Tree.setup)
    }

    It 'golden bytes: canonical inputs give the pinned planSha256, ruleSetSha256 and run digest (identical on pwsh and 5.1)' {
        # Inputs are canonical (LF, no BOM, sorted keys) so neither a CRLF checkout nor the edition's ConvertTo-Json
        # layout can move the hash. Update the pins only for a deliberate plan change.
        $definition = New-CtsTestLab -VmCount 3
        $scenario = ConvertTo-TestCanonBytes $script:BaseText
        $lab = ConvertTo-TestCanonBytes ($definition | ConvertTo-Json -Depth 20)
        $snapshot = ConvertTo-TestCanonBytes ([Text.Encoding]::UTF8.GetString((ConvertTo-CtsTestSnapshotBytes -Snapshot (New-CtsTestSnapshot -Definition $definition))))
        $r = Invoke-TestTranslate -ScenarioBytes $scenario -Override @{ labBytes = $lab; snapshotBytes = $snapshot }
        $r.Threw | Should -BeFalse -Because (($r.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        Get-TestSha256Hex $scenario | Should -BeExactly '752ef25ec9e6d4130fd097dddbf43156bcf4164385051804fd267b72b19ce8a5'
        $r.Tree.identity.scenarioSha256 | Should -BeExactly '752ef25ec9e6d4130fd097dddbf43156bcf4164385051804fd267b72b19ce8a5'
        $r.Tree.planSha256 | Should -BeExactly 'e2d3e0b00bbe52bf5e605b544215032ddac176b3f83a1029e518df9874c4417d'
        $r.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly '6371746756035092d7ba50f209ea8367faa028b8e7245e01c6efe33d2260e950'
        (Get-TestExpectedSubjectDigest $r.Tree 'run') | Should -BeExactly 'e3a2278e28c80c61dad155519f15501ec708bf3ecc657258ce1452562c467c0f'
    }
}

Describe 'Resolve-CtsScenarioPlan: every bound input flips planSha256 and the approvals' -Tag 'S4', 'S4Translator' -ForEach @(
    @{ Name = 'hostLabRoot'; Make = { @{ Override = @{ hostLabRoot = 'D:\ctsLabElsewhere' } } } }
    @{ Name = 'workload.connections'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/workload/connections' 9))) } } }
    @{ Name = 'workload.transferBytes'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/workload/transferBytes' 2))) } } }
    @{ Name = 'workload.statusUpdateMs'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/workload/statusUpdateMs' 6000))) } } }
    @{ Name = 'workload.timeLimitMs'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/workload/timeLimitMs' 300001))) } } }
    @{ Name = 'workload.io'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/workload/io' 'rioiocp'))) } } }
    @{ Name = 'workload.pattern'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/workload/pattern' 'push'))) } } }
    @{ Name = 'workload.protocol'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/workload/protocol' 'udp'))) } } }
    @{ Name = 'workload.extraArguments'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit add '/workload/extraArguments' @([pscustomobject]@{ name = '-ShardCount'; value = '4' })))) } } }
    @{ Name = 'instances[0].port (explicit)'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/instances/0/port' 4500))) } } }
    @{ Name = 'instances[0].persistent'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/instances/0/persistent' $true))) } } }
    @{ Name = 'instances[1].connections'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit add '/instances/1/connections' 3))) } } }
    @{ Name = 'instances[0].listen (any)'; Make = { @{ Scenario = (New-TestScenario (Get-TestWildcardEdits 'any' 4444)) } } }
    @{ Name = 'reachability (mesh)'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/reachability' 'mesh'))) } } }
    @{ Name = 'iterations.coolDown.cpuBelowPercent'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/iterations/coolDown/quiescence/cpuBelowPercent' 6))) } } }
    @{ Name = 'collect.sampleIntervalMs'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/collect/sampleIntervalMs' 6000))) } } }
    @{ Name = 'collect.metrics'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/collect/metrics' @('process')))) } } }
    @{ Name = 'requires.linkLocal (verify)'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/requires/linkLocal' 'verify'))) } } }
    @{ Name = 'description (scenario bytes only)'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit replace '/description' 'another description'))) } } }
    @{ Name = 'thresholds'; Make = { @{ Scenario = (New-TestScenario @((New-TestEdit add '/thresholds' ([pscustomobject]@{ maxLeakBytes = 10 })))) } } }
) {
    BeforeAll {
        $made = & $Make
        $scenario = if ($made.ContainsKey('Scenario')) { $made.Scenario } else { $script:BaseBytes }
        $override = if ($made.ContainsKey('Override')) { $made.Override } else { @{} }
        $script:Flip = Invoke-TestTranslate -ScenarioBytes $scenario -Override $override
    }

    It '<Name>: the changed input still translates' {
        $script:Flip.Threw | Should -BeFalse -Because (Get-TestErrorKeys $script:Flip)
    }

    It '<Name>: planSha256 differs from the base plan and recomputes from the plan body' {
        $script:Flip.Tree.planSha256 | Should -Not -BeExactly $script:Base.Tree.planSha256
        $script:Flip.Tree.planSha256 | Should -BeExactly (Get-TestPlanHash $script:Flip.Tree)
    }

    It '<Name>: every approval digest differs from the base approvals' {
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            (Get-TestApproval $script:Flip.Tree $subject).approvalSha256 | Should -Not -BeExactly (Get-TestApproval $script:Base.Tree $subject).approvalSha256
        }
    }
}

Describe 'Resolve-CtsScenarioPlan: base plan facts derived by hand from the contract' -Tag 'S4', 'S4Translator' {
    It 'topology: participants, links, reachability and non-participants of the 3-VM lab' {
        $t = $script:Base.Tree.topology
        @($t.participants | ForEach-Object { "$($_.role)=$($_.vm)" }) -join ',' | Should -BeExactly 'server=A,client=B'
        @($t.links).Count | Should -Be 1
        $t.links[0].linkId | Should -BeExactly 'AB'
        @($t.links[0].vms) -join ',' | Should -BeExactly 'A,B'
        $t.reachability | Should -BeExactly 'diagonal'
        , @($t.nonParticipants) | Should -BeOfType [object[]]
        @($t.nonParticipants) -join ',' | Should -BeExactly 'C'
    }

    It 'a 2-VM lab has an empty nonParticipants array (still an array in the JSON text)' {
        $r = Invoke-TestTranslate -VmCount 2
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.topology.nonParticipants).Count | Should -Be 0
        (ConvertTo-TestCanonJson $r.Tree.topology) | Should -Match '"nonParticipants":\[\]'
    }

    It 'a 3-VM lab with a single non-participant keeps nonParticipants an array' {
        (ConvertTo-TestCanonJson $script:Base.Tree.topology) | Should -Match '"nonParticipants":\["C"\]'
    }

    It 'topology.vms lists only participants, with the guest architecture' {
        @($script:Base.Tree.topology.vms | ForEach-Object { $_.vm }) -join ',' | Should -BeExactly 'A,B'
        foreach ($vm in @($script:Base.Tree.topology.vms)) { $vm.architecture | Should -BeExactly 'amd64' }
        $script:Base.Tree.topology.vms[0].computerName | Should -BeExactly 'CTSREL-A'
        $script:Base.Tree.topology.vms[1].computerName | Should -BeExactly 'CTSREL-B'
    }

    It 'addresses: link AB gives A 192.168.1.1 / fd00:1::1 and B .2 / ::2 with prefixes 24 and 64' {
        $byVm = @{}
        foreach ($entry in @($script:Base.Tree.addresses)) { $byVm[$entry.vm] = $entry }
        $byVm['A'].linkId | Should -BeExactly 'AB'
        $byVm['A'].ipv4[0].address | Should -BeExactly '192.168.1.1'
        $byVm['A'].ipv4[0].prefixLength | Should -Be 24
        $byVm['A'].ipv6[0].address | Should -BeExactly 'fd00:1::1'
        $byVm['A'].ipv6[0].prefixLength | Should -Be 64
        $byVm['B'].ipv4[0].address | Should -BeExactly '192.168.1.2'
        $byVm['B'].ipv6[0].address | Should -BeExactly 'fd00:1::2'
    }

    It 'server argv is the contract order with the pinned-as-implemented -IO and -Transfer tokens' {
        $argv = @((Get-TestInstance $script:Base.Tree 'server-a').argv)
        $argv -join ' ' | Should -BeExactly '-Listen:192.168.1.1 -Port:4444 -Protocol:tcp -IO:iocp -Pattern:duplex -Verify:data -Transfer:1073741824 -TimeLimit:6000000 -StatusUpdate:5000'
    }

    It 'client argv is -Port -Connections -Target -Bind then the workload tokens; its -TimeLimit is the workload timeLimitMs' {
        $argv = @((Get-TestInstance $script:Base.Tree 'client-b').argv)
        $argv -join ' ' | Should -BeExactly '-Port:4444 -Connections:8 -Target:192.168.1.1 -Bind:192.168.1.2 -Protocol:tcp -IO:iocp -Pattern:duplex -Verify:data -Transfer:1073741824 -TimeLimit:300000 -StatusUpdate:5000'
    }

    It 'argv and argvTemplate are equal for every instance (no run-time placeholder in S4)' {
        foreach ($instance in @($script:Base.Tree.run.instances)) { @($instance.argv) -join [char]0 | Should -BeExactly (@($instance.argvTemplate) -join [char]0) }
    }

    It 'client target names the server instance, its resolved port and a listener endpoint id' {
        $client = Get-TestInstance $script:Base.Tree 'client-b'
        $client.target.instance | Should -BeExactly 'server-a'
        $client.target.port | Should -Be 4444
        $client.target.listenerEndpointId | Should -BeExactly (Get-TestInstance $script:Base.Tree 'server-a').listenerEndpointId
    }

    It 'the server listen record is kind addresses with one ipv4 endpoint at the planned address' {
        $listen = (Get-TestInstance $script:Base.Tree 'server-a').listen
        $listen.kind | Should -BeExactly 'addresses'
        @($listen.endpoints).Count | Should -Be 1
        $listen.endpoints[0].vm | Should -BeExactly 'A'
        $listen.endpoints[0].linkId | Should -BeExactly 'AB'
        $listen.endpoints[0].family | Should -BeExactly 'ipv4'
        $listen.endpoints[0].index | Should -Be 0
        $listen.endpoints[0].address | Should -BeExactly '192.168.1.1'
    }

    It 'schedule: warmup + measured slots S0..S5, start order servers first, stop order reversed' {
        $s = $script:Base.Tree.run.schedule
        @($s.slots | ForEach-Object { '{0}:{1}' -f $_.slot, $_.kind }) -join ',' | Should -BeExactly 'S0:warmup,S1:measured,S2:measured,S3:measured,S4:measured,S5:measured'
        @($s.startOrder) -join ',' | Should -BeExactly 'server-a,client-b'
        @($s.stopOrder) -join ',' | Should -BeExactly 'client-b,server-a'
    }

    It 'timingBudgetMs recomputes from the schema budget formula (hand-derived: 5898750 for the base)' {
        # devices 2, captureMs 120000, 6 slots of 780000 ms: work = 30000 + 3*120000 + 2*60000 + 6*780000 = 5190000;
        # budget = work + 60000 + ceil(work / 8) = 5898750; the base watchdog 6000000 is above it.
        $script:Base.Tree.run.timingBudgetMs | Should -Be 5898750
        $script:Base.Tree.run.watchdog.watchdogMs | Should -Be 6000000
        $script:Base.Tree.run.timingBudgetMs | Should -BeLessOrEqual $script:Base.Tree.run.watchdog.watchdogMs
    }

    It 'timingBudgetMs rounds the 1/8 margin UP (non-multiple-of-8 vector: timeLimitMs 300001 gives 5898757, not 5898756)' {
        # Six slots each add 1 ms: work = 5190006; work / 8 = 648750.75 -> ceiling 648751; budget = 5190006 + 60000 + 648751 = 5898757.
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/workload/timeLimitMs' 300001), (New-TestEdit replace '/watchdog/watchdogMs' 5898757)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $r.Tree.run.timingBudgetMs | Should -Be 5898757
        $r.Tree.run.watchdog.watchdogMs | Should -Be 5898757
    }

    It 'a watchdog one millisecond below the ceiling budget (5898756) is SCN-WATCHDOG-LOW at /watchdog/watchdogMs' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/workload/timeLimitMs' 300001), (New-TestEdit replace '/watchdog/watchdogMs' 5898756)))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-WATCHDOG-LOW /watchdog/watchdogMs'
    }

    It 'leak captures follow the slots when leak is enabled and are empty when disabled' {
        @($script:Base.Tree.collect.leak.captures) -join ',' | Should -BeExactly 'S0,S1,S2,S3,S4,S5'
        $off = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/collect/leak/enabled' $false)))
        $off.Threw | Should -BeFalse -Because (Get-TestErrorKeys $off)
        $off.Tree.collect.leak.enabled | Should -BeFalse
        @($off.Tree.collect.leak.captures).Count | Should -Be 0
    }

    It 'cleanup: stop instances, remove owned firewall rules, remove the staged binary - all mutating, target plan' {
        $steps = @($script:Base.Tree.cleanup.steps)
        @($steps | ForEach-Object { $_.kind }) -join ',' | Should -BeExactly 'stopInstances,removeOwnedFirewallRules,removeStagedBinary'
        foreach ($step in $steps) {
            $step.target | Should -BeExactly 'plan'
            $step.mutates | Should -BeTrue
        }
    }

    It 'setup: network, firewall and binary steps mutate; the base has no preflight step' {
        $setup = $script:Base.Tree.setup
        $setup.network.kind | Should -BeExactly 'network'
        $setup.firewall.kind | Should -BeExactly 'firewall'
        $setup.binary.kind | Should -BeExactly 'stageBinary'
        foreach ($step in @($setup.network, $setup.firewall, $setup.binary)) { $step.mutates | Should -BeTrue }
        @($setup.preflight).Count | Should -Be 0
        $setup.binary.params.destination | Should -BeExactly '{guestRoot}\tools\{binarySha256}\ctsTraffic.exe'
        $setup.binary.params.hostLabRoot | Should -BeExactly 'C:\ctsReliability'
    }

    It 'requires.linkLocal verify adds exactly one non-mutating link-local preflight step' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/requires/linkLocal' 'verify')))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.setup.preflight).Count | Should -Be 1
        $r.Tree.setup.preflight[0].kind | Should -BeExactly 'linkLocalDiscovery'
        $r.Tree.setup.preflight[0].mutates | Should -BeFalse
    }

    It 'stop policy is the graceful/forced/unknown ladder with no retry of unknown' {
        $p = $script:Base.Tree.run.stopPolicy
        @($p.ladder) -join ',' | Should -BeExactly 'graceful,forced,unknown'
        $p.retryUnknown | Should -BeFalse
    }

    It 'no verdict is computed: verdictInputs is empty without thresholds and carries them byte-canonical with them' {
        $script:Base.Tree.verdictInputs.PSObject.Properties.Name.Count | Should -Be 0
        $thresholds = [pscustomobject]@{ zeta = 1; alpha = @(3, 2, 1); nested = [pscustomobject]@{ b = 'x'; a = $true } }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/thresholds' $thresholds)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        (ConvertTo-TestCanonJson $r.Tree.verdictInputs.thresholds) | Should -BeExactly (ConvertTo-TestCanonJson $thresholds)
        (ConvertTo-TestCanonJson $r.Tree.verdictInputs.thresholds) | Should -BeExactly '{"alpha":[3,2,1],"nested":{"a":true,"b":"x"},"zeta":1}'
    }

    It 'thresholds never influence pass/fail: an impossible threshold still yields a plan and no verdict member exists' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/thresholds' ([pscustomobject]@{ maxLeakBytes = -1; passRate = 2 }))))
        $r.Threw | Should -BeFalse
        $text = ConvertTo-TestCanonJson $r.Tree
        $text | Should -Not -Match '"verdict"'
        $text | Should -Not -Match '"passed"'
    }
}

Describe 'Resolve-CtsScenarioPlan: finite runs (workload.stopAfterIterations)' -Tag 'S4', 'S4Translator' {
    BeforeAll {
        function Get-TestFiniteEdits([int]$Iterations = 3) {
            return @(
                (New-TestEdit add '/workload/stopAfterIterations' $Iterations),
                (New-TestEdit replace '/iterations/warmup' 0), (New-TestEdit replace '/iterations/measured' 1),
                (New-TestEdit replace '/collect/leak' ([pscustomobject]@{ enabled = $false })))
        }
        function Get-TestBlockerIds($Result) { @($Result.Tree.blockers | ForEach-Object { $_.id } | Where-Object { $_ -like 'FINITE-*' }) }
        function Get-TestFiniteTokens($Instance) { @($Instance.argv | Where-Object { $_ -match '^-(Iterations|ServerExitLimit):' }) }
        $script:Finite = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestFiniteEdits))
    }

    It 'gives the client -Iterations and the server -ServerExitLimit (iterations x connections), with expectedConnections' {
        $script:Finite.Threw | Should -BeFalse -Because (Get-TestErrorKeys $script:Finite)
        $server = Get-TestInstance $script:Finite.Tree 'server-a'
        $client = Get-TestInstance $script:Finite.Tree 'client-b'
        Get-TestFiniteTokens $client | Should -BeExactly '-Iterations:3'
        Get-TestFiniteTokens $server | Should -BeExactly '-ServerExitLimit:24'
        $client.argvTemplate | Should -Contain '-Iterations:3'
        $server.argvTemplate | Should -Contain '-ServerExitLimit:24'
        $client.expectedConnections | Should -Be 24
        $server.expectedConnections | Should -Be 24
        @(Get-TestBlockerIds $script:Finite).Count | Should -Be 0
    }

    It 'binds the finite options into the plan hash and the run approval digest' {
        $other = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestFiniteEdits 4))
        $other.Tree.planSha256 | Should -Not -BeExactly $script:Finite.Tree.planSha256
        (Get-TestExpectedSubjectDigest $other.Tree 'run') | Should -Not -BeExactly (Get-TestExpectedSubjectDigest $script:Finite.Tree 'run')
        (Get-TestApproval $script:Finite.Tree 'run').subjectDigest | Should -BeExactly (Get-TestExpectedSubjectDigest $script:Finite.Tree 'run')
    }

    It 'emits argument vectors that pass the ctsTraffic launch boundary' {
        foreach ($instance in @($script:Finite.Tree.run.instances)) {
            $verdict = & $script:Module { param($a) Test-CtsTrafficLaunchArgv -Argv $a } @([string[]]$instance.argv)
            $verdict.Ok | Should -BeTrue -Because "$($instance.id): $($verdict.Message)"
        }
    }

    It 'sums every client of a listener into its -ServerExitLimit' {
        $second = ConvertFrom-TestJsonText '{"id":"client-b2","role":"client","mode":"client","bind":{"link":"AB","family":"ipv4","indices":[0]},"peer":{"instance":"server-a"}}'
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario ((Get-TestFiniteEdits) + @(New-TestEdit add '/instances/-' $second)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        Get-TestFiniteTokens (Get-TestInstance $r.Tree 'server-a') | Should -BeExactly '-ServerExitLimit:48'
        (Get-TestInstance $r.Tree 'server-a').expectedConnections | Should -Be 48
        (Get-TestInstance $r.Tree 'client-b2').expectedConnections | Should -Be 24
    }

    It 'adds no finite options or members without the field' {
        foreach ($instance in @($script:Base.Tree.run.instances)) {
            @(Get-TestFiniteTokens $instance).Count | Should -Be 0
            $instance.PSObject.Properties.Name | Should -Not -Contain 'expectedConnections'
        }
        $script:Base.Tree.setup.firewall.PSObject.Properties.Name | Should -Not -Contain 'ndRules'
    }

    It 'blocks a mesh client as FINITE-UNDETERMINED and emits no -ServerExitLimit' {
        $edits = (Get-TestFiniteEdits) + @(
            (New-TestEdit replace '/requires/ipv4Min' 2),
            (New-TestEdit replace '/instances/0/bind/indices' @(0, 1)),
            (New-TestEdit replace '/instances/1/bind/indices' @(0, 1)),
            (New-TestEdit replace '/reachability' 'mesh'))
        $r = Invoke-TestTranslateMulti -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @(Get-TestBlockerIds $r) | Should -Be @('FINITE-UNDETERMINED')
        $server = Get-TestInstance $r.Tree 'server-a'
        @(Get-TestFiniteTokens $server).Count | Should -Be 0
        $server.PSObject.Properties.Name | Should -Not -Contain 'expectedConnections'
    }

    It 'blocks a listener without a client as FINITE-UNDETERMINED' {
        $orphan = ConvertFrom-TestJsonText '{"id":"server-x","role":"server","mode":"server","bind":{"link":"AB","family":"ipv4","indices":[0]},"port":"auto","persistent":false,"listen":"bind"}'
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario ((Get-TestFiniteEdits) + @(New-TestEdit add '/instances/-' $orphan)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @(Get-TestBlockerIds $r) | Should -Be @('FINITE-UNDETERMINED')
    }

    It 'blocks warmup <Warmup> + measured <Measured> as FINITE-MULTI-SLOT' -ForEach @(
        @{ Warmup = 0; Measured = 2 }, @{ Warmup = 1; Measured = 1 }
    ) {
        $edits = @(
            (New-TestEdit add '/workload/stopAfterIterations' 3),
            (New-TestEdit replace '/iterations/warmup' $Warmup), (New-TestEdit replace '/iterations/measured' $Measured))
        if ($Warmup -eq 0) { $edits += (New-TestEdit replace '/collect/leak' ([pscustomobject]@{ enabled = $false })) }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @(Get-TestBlockerIds $r) | Should -Be @('FINITE-MULTI-SLOT')
    }

    It 'adds the two ICMPv6 neighbor discovery rules to a finite IPv6 plan only' {
        $v6 = @(
            (New-TestEdit replace '/requires/ipv6Min' 1),
            (New-TestEdit replace '/instances/0/bind/family' 'ipv6'), (New-TestEdit replace '/instances/1/bind/family' 'ipv6'))
        $finite = Invoke-TestTranslate -ScenarioBytes (New-TestScenario ((Get-TestFiniteEdits) + $v6))
        $finite.Threw | Should -BeFalse -Because (Get-TestErrorKeys $finite)
        @($finite.Tree.setup.firewall.ndRules) -join ',' | Should -BeExactly 'CoreNet-ICMP6-NDA-In,CoreNet-ICMP6-NDS-In'
        $finite.Tree.planSha256 | Should -BeExactly (Get-TestPlanHash $finite.Tree)
        $endless = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $v6)
        $endless.Tree.setup.firewall.PSObject.Properties.Name | Should -Not -Contain 'ndRules'
        $script:Finite.Tree.setup.firewall.PSObject.Properties.Name | Should -Not -Contain 'ndRules'
    }
}

Describe 'Resolve-CtsScenarioPlan: diagonal pairing and the mesh opt-in (2 addresses per link)' -Tag 'S4', 'S4Translator' {
    BeforeAll {
        $twoIndices = @(
            (New-TestEdit replace '/requires/ipv4Min' 2),
            (New-TestEdit replace '/instances/0/bind/indices' @(0, 1)),
            (New-TestEdit replace '/instances/1/bind/indices' @(0, 1)))
        $script:Diagonal = Invoke-TestTranslateMulti -ScenarioBytes (New-TestScenario $twoIndices)
        $script:Mesh = Invoke-TestTranslateMulti -ScenarioBytes (New-TestScenario ($twoIndices + @((New-TestEdit replace '/reachability' 'mesh'))))
        $script:OneIndex = Invoke-TestTranslateMulti -ScenarioBytes $script:BaseBytes
    }

    It 'the lab address plan is 192.168.L.(V+10k): A has .1 and .11, B has .2 and .12 on link AB' {
        $script:Diagonal.Threw | Should -BeFalse -Because (Get-TestErrorKeys $script:Diagonal)
        $a = @($script:Diagonal.Tree.addresses | Where-Object { $_.vm -ceq 'A' })[0]
        $b = @($script:Diagonal.Tree.addresses | Where-Object { $_.vm -ceq 'B' })[0]
        @($a.ipv4 | ForEach-Object { $_.address }) -join ',' | Should -BeExactly '192.168.1.1,192.168.1.11'
        @($b.ipv4 | ForEach-Object { $_.address }) -join ',' | Should -BeExactly '192.168.1.2,192.168.1.12'
    }

    It 'diagonal: the server is one instance listening on both addresses in index order' {
        $server = Get-TestInstance $script:Diagonal.Tree 'server-a'
        @($server.argv | Where-Object { $_.StartsWith('-Listen:') }) -join ' ' | Should -BeExactly '-Listen:192.168.1.1 -Listen:192.168.1.11'
        @($server.listen.endpoints | ForEach-Object { $_.index }) -join ',' | Should -BeExactly '0,1'
    }

    It 'diagonal: one client instance per index pair, ids with a -pK suffix, k to k addresses' {
        @($script:Diagonal.Tree.run.instances | ForEach-Object { $_.id }) -join ',' | Should -BeExactly 'server-a,client-b-p0,client-b-p1'
        $p0 = Get-TestInstance $script:Diagonal.Tree 'client-b-p0'
        $p1 = Get-TestInstance $script:Diagonal.Tree 'client-b-p1'
        @($p0.argv | Where-Object { $_ -match '^-(Target|Bind):' }) -join ' ' | Should -BeExactly '-Target:192.168.1.1 -Bind:192.168.1.2'
        @($p1.argv | Where-Object { $_ -match '^-(Target|Bind):' }) -join ' ' | Should -BeExactly '-Target:192.168.1.11 -Bind:192.168.1.12'
    }

    It 'diagonal: start order is server then pairs; stop order is clients (pair order) before servers' {
        @($script:Diagonal.Tree.run.schedule.startOrder) -join ',' | Should -BeExactly 'server-a,client-b-p0,client-b-p1'
        @($script:Diagonal.Tree.run.schedule.stopOrder) -join ',' | Should -BeExactly 'client-b-p0,client-b-p1,server-a'
    }

    It 'a single index pair keeps the declared id with no -p suffix' {
        $script:OneIndex.Threw | Should -BeFalse
        @($script:OneIndex.Tree.run.instances | ForEach-Object { $_.id }) -join ',' | Should -BeExactly 'server-a,client-b'
    }

    It 'mesh (opt-in): ONE client instance carries every -Target and every -Bind, so the plan differs from diagonal' {
        # Contract: reachability "mesh" is an opt-in that differs from the diagonal k<->k pairing; the translator header
        # states "mesh: one client run-instance with every pair".
        $script:Mesh.Threw | Should -BeFalse -Because (Get-TestErrorKeys $script:Mesh)
        @($script:Mesh.Tree.run.instances | ForEach-Object { $_.id }) -join ',' | Should -BeExactly 'server-a,client-b'
        $client = Get-TestInstance $script:Mesh.Tree 'client-b'
        @($client.argv | Where-Object { $_ -match '^-Target:' }) -join ' ' | Should -BeExactly '-Target:192.168.1.1 -Target:192.168.1.11'
        @($client.argv | Where-Object { $_ -match '^-Bind:' }) -join ' ' | Should -BeExactly '-Bind:192.168.1.2 -Bind:192.168.1.12'
        $script:Mesh.Tree.planSha256 | Should -Not -BeExactly $script:Diagonal.Tree.planSha256
    }

    It 'S4-F2: a wildcard server (<Listen>) pairs client bind indices [0,1] k to k with the server VM address indices 0 and 1' -ForEach @(
        @{ Listen = 'any' }, @{ Listen = '0.0.0.0' }
    ) {
        $edits = @(
            (New-TestEdit replace '/requires/ipv4Min' 2),
            (New-TestEdit replace '/instances/0/listen' $Listen), (New-TestEdit remove '/instances/0/bind'), (New-TestEdit replace '/instances/0/port' 5000),
            (New-TestEdit replace '/instances/1/bind/indices' @(0, 1)))
        $r = Invoke-TestTranslateMulti -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.run.instances | ForEach-Object { $_.id }) -join ',' | Should -BeExactly 'server-a,client-b-p0,client-b-p1'
        $listenToken = if ($Listen -ceq 'any') { '-Listen:*' } else { '-Listen:0.0.0.0' }
        @((Get-TestInstance $r.Tree 'server-a').argv) | Should -Contain $listenToken
        $p0 = Get-TestInstance $r.Tree 'client-b-p0'
        $p1 = Get-TestInstance $r.Tree 'client-b-p1'
        @($p0.argv | Where-Object { $_ -match '^-(Target|Bind):' }) -join ' ' | Should -BeExactly '-Target:192.168.1.1 -Bind:192.168.1.2'
        @($p1.argv | Where-Object { $_ -match '^-(Target|Bind):' }) -join ' ' | Should -BeExactly '-Target:192.168.1.11 -Bind:192.168.1.12'
        $p0.target.port | Should -Be 5000
        $p1.target.port | Should -Be 5000
    }

    It 'S4-F2: a wildcard server with a single client index [1] targets the server VM address index 1' {
        $edits = @(
            (New-TestEdit replace '/requires/ipv4Min' 2),
            (New-TestEdit replace '/instances/0/listen' 'any'), (New-TestEdit remove '/instances/0/bind'), (New-TestEdit replace '/instances/0/port' 5000),
            (New-TestEdit replace '/instances/1/bind/indices' @(1)))
        $r = Invoke-TestTranslateMulti -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.run.instances | ForEach-Object { $_.id }) -join ',' | Should -BeExactly 'server-a,client-b'
        @((Get-TestInstance $r.Tree 'client-b').argv | Where-Object { $_ -match '^-(Target|Bind):' }) -join ' ' | Should -BeExactly '-Target:192.168.1.11 -Bind:192.168.1.12'
    }

    It 'S4-F2: a wildcard server with mesh gives one client carrying every target and bind' {
        $edits = @(
            (New-TestEdit replace '/requires/ipv4Min' 2), (New-TestEdit replace '/reachability' 'mesh'),
            (New-TestEdit replace '/instances/0/listen' 'any'), (New-TestEdit remove '/instances/0/bind'), (New-TestEdit replace '/instances/0/port' 5000),
            (New-TestEdit replace '/instances/1/bind/indices' @(0, 1)))
        $r = Invoke-TestTranslateMulti -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $client = Get-TestInstance $r.Tree 'client-b'
        @($client.argv | Where-Object { $_ -match '^-Target:' }) -join ' ' | Should -BeExactly '-Target:192.168.1.1 -Target:192.168.1.11'
        @($client.argv | Where-Object { $_ -match '^-Bind:' }) -join ' ' | Should -BeExactly '-Bind:192.168.1.2 -Bind:192.168.1.12'
    }

    It 'S4-F2: a client index the lab has no address for on the wildcard server VM is SCN-BIND-INVALID at the index' {
        $edits = @(
            (New-TestEdit replace '/instances/0/listen' 'any'), (New-TestEdit remove '/instances/0/bind'), (New-TestEdit replace '/instances/0/port' 5000),
            (New-TestEdit replace '/instances/1/bind/indices' @(0, 1)))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-BIND-INVALID /instances/1/bind/indices/1'
    }

    It 'diagonal pairing needs equal bind counts on client and listener (SCN-PEER-UNRESOLVED at the client peer)' {
        $edits = @((New-TestEdit replace '/requires/ipv4Min' 2), (New-TestEdit replace '/instances/0/bind/indices' @(0, 1)))
        $r = Invoke-TestTranslateMulti -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-PEER-UNRESOLVED /instances/1/peer'
    }

    It 'a client that binds another family than its listener is unresolved' {
        $edits = @((New-TestEdit replace '/requires/ipv6Min' 1), (New-TestEdit replace '/instances/1/bind/family' 'ipv6'))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-PEER-UNRESOLVED /instances/1/peer'
    }

    It 'a client and its server listener must not run on the same VM' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/1/role' 'server')))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-PEER-UNRESOLVED /instances/1/peer'
    }

    It 'a peer naming no server instance is unresolved (no dangling client)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/1/peer' ([pscustomobject]@{ instance = 'nobody' }))))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-PEER-UNRESOLVED /instances/1/peer/instance'
    }

    It 'pinned as implemented: the {link,family,indices} peer selector still resolves (pin 5 says {instance} only)' {
        $selector = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/1/peer' $selector)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        (Get-TestInstance $r.Tree 'client-b').target.instance | Should -BeExactly 'server-a'
    }

    It 'a per-instance connections override replaces the workload value in -Connections' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/instances/1/connections' 3)))
        $r.Threw | Should -BeFalse
        @((Get-TestInstance $r.Tree 'client-b').argv) | Should -Contain '-Connections:3'
        @((Get-TestInstance $r.Tree 'client-b').argv) | Should -Not -Contain '-Connections:8'
    }
}

Describe 'Resolve-CtsScenarioPlan: port allocation, reserved ports and the 64-port cap' -Tag 'S4', 'S4Translator' {
    BeforeAll {
        function Get-TestTwoServerEdits {
            # Servers on A and B, clients on C over links AC and BC. Instance order: srv-a, srv-b (or reversed), cli-a, cli-b.
            param($PortA = 'auto', $PortB = 'auto', [switch]$Reverse, [string]$LinkA = 'AC', [string]$LinkB = 'BC')
            $srvA = [pscustomobject]@{ id = 'srv-a'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = $LinkA; family = 'ipv4'; indices = @(0) }; port = $PortA; persistent = $false; listen = 'bind' }
            $srvB = [pscustomobject]@{ id = 'srv-b'; role = 'server2'; mode = 'server'; bind = [pscustomobject]@{ link = $LinkB; family = 'ipv4'; indices = @(0) }; port = $PortB; persistent = $false; listen = 'bind' }
            $cliA = [pscustomobject]@{ id = 'cli-a'; role = 'client'; mode = 'client'; bind = [pscustomobject]@{ link = $LinkA; family = 'ipv4'; indices = @(0) }; peer = [pscustomobject]@{ instance = 'srv-a' } }
            $cliB = [pscustomobject]@{ id = 'cli-b'; role = 'client'; mode = 'client'; bind = [pscustomobject]@{ link = $LinkB; family = 'ipv4'; indices = @(0) }; peer = [pscustomobject]@{ instance = 'srv-b' } }
            $servers = if ($Reverse) { @($srvB, $srvA) } else { @($srvA, $srvB) }
            return @(
                (New-TestEdit replace '/participants' @([pscustomobject]@{ role = 'server'; vm = 'A' }, [pscustomobject]@{ role = 'server2'; vm = 'B' }, [pscustomobject]@{ role = 'client'; vm = 'C' })),
                (New-TestEdit replace '/links' @([pscustomobject]@{ linkId = $LinkA; vms = @('A', 'C') }, [pscustomobject]@{ linkId = $LinkB; vms = @('B', 'C') })),
                (New-TestEdit replace '/instances' @($servers + @($cliA, $cliB))),
                (New-TestEdit replace '/watchdog/watchdogMs' 9000000))
        }

        function Get-TestLabBytesWithPort([int]$Port) {
            $definition = New-CtsTestLab -VmCount 3 -Mutate { param($d) $d.test.ctsTrafficPort = $Port }
            return , (ConvertTo-TestUtf8 ($definition | ConvertTo-Json -Depth 20))
        }

        function Get-TestPortOf($Tree, [string]$Id) { (Get-TestInstance $Tree $Id).port }
        $script:ServerPortCases = $null
    }

    It 'two auto servers get consecutive ports from the lab base 4444, ordered by VM' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestTwoServerEdits))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        Get-TestPortOf $r.Tree 'srv-a' | Should -Be 4444
        Get-TestPortOf $r.Tree 'srv-b' | Should -Be 4445
        @((Get-TestInstance $r.Tree 'cli-a').argv) | Should -Contain '-Port:4444'
        @((Get-TestInstance $r.Tree 'cli-b').argv) | Should -Contain '-Port:4445'
    }

    It 'auto allocation does not depend on declaration order' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestTwoServerEdits -Reverse))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        Get-TestPortOf $r.Tree 'srv-a' | Should -Be 4444
        Get-TestPortOf $r.Tree 'srv-b' | Should -Be 4445
    }

    It 'auto allocation orders by VM before link: the server on VM B gets the lower port even though its link id (BD) sorts after the link id (AC) of the server on VM C' {
        $ep = { param($l) [pscustomobject]@{ link = $l; family = 'ipv4'; indices = @(0) } }
        $edits = @(
            (New-TestEdit replace '/participants' @([pscustomobject]@{ role = 'serverB'; vm = 'B' }, [pscustomobject]@{ role = 'serverC'; vm = 'C' }, [pscustomobject]@{ role = 'clientD'; vm = 'D' }, [pscustomobject]@{ role = 'clientA'; vm = 'A' })),
            (New-TestEdit replace '/links' @([pscustomobject]@{ linkId = 'AC'; vms = @('A', 'C') }, [pscustomobject]@{ linkId = 'BD'; vms = @('B', 'D') })),
            (New-TestEdit replace '/instances' @(
                [pscustomobject]@{ id = 'srv-c'; role = 'serverC'; mode = 'server'; bind = (& $ep 'AC'); port = 'auto'; persistent = $false; listen = 'bind' },
                [pscustomobject]@{ id = 'srv-b'; role = 'serverB'; mode = 'server'; bind = (& $ep 'BD'); port = 'auto'; persistent = $false; listen = 'bind' },
                [pscustomobject]@{ id = 'cli-a'; role = 'clientA'; mode = 'client'; bind = (& $ep 'AC'); peer = [pscustomobject]@{ instance = 'srv-c' } },
                [pscustomobject]@{ id = 'cli-d'; role = 'clientD'; mode = 'client'; bind = (& $ep 'BD'); peer = [pscustomobject]@{ instance = 'srv-b' } })),
            (New-TestEdit replace '/watchdog/watchdogMs' 9000000))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits) -VmCount 4
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        Get-TestPortOf $r.Tree 'srv-b' | Should -Be 4444
        Get-TestPortOf $r.Tree 'srv-c' | Should -Be 4445
    }
    It 'auto allocation orders by link when one VM has two servers: the AB server gets 4444 and the AC server 4445 even when AC is declared first' -ForEach @(
        @{ Name = 'AC declared first'; AcFirst = $true }
        @{ Name = 'AB declared first'; AcFirst = $false }
    ) {
        $ep = { param($l) [pscustomobject]@{ link = $l; family = 'ipv4'; indices = @(0) } }
        $srvAc = [pscustomobject]@{ id = 'srv-ac'; role = 'server'; mode = 'server'; bind = (& $ep 'AC'); port = 'auto'; persistent = $false; listen = 'bind' }
        $srvAb = [pscustomobject]@{ id = 'srv-ab'; role = 'server'; mode = 'server'; bind = (& $ep 'AB'); port = 'auto'; persistent = $false; listen = 'bind' }
        $servers = if ($AcFirst) { @($srvAc, $srvAb) } else { @($srvAb, $srvAc) }
        $edits = @(
            (New-TestEdit replace '/participants' @([pscustomobject]@{ role = 'server'; vm = 'A' }, [pscustomobject]@{ role = 'clientB'; vm = 'B' }, [pscustomobject]@{ role = 'clientC'; vm = 'C' })),
            (New-TestEdit replace '/links' @([pscustomobject]@{ linkId = 'AB'; vms = @('A', 'B') }, [pscustomobject]@{ linkId = 'AC'; vms = @('A', 'C') })),
            (New-TestEdit replace '/instances' @($servers + @(
                    [pscustomobject]@{ id = 'cli-b'; role = 'clientB'; mode = 'client'; bind = (& $ep 'AB'); peer = [pscustomobject]@{ instance = 'srv-ab' } },
                    [pscustomobject]@{ id = 'cli-c'; role = 'clientC'; mode = 'client'; bind = (& $ep 'AC'); peer = [pscustomobject]@{ instance = 'srv-ac' } }))),
            (New-TestEdit replace '/watchdog/watchdogMs' 9000000))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        Get-TestPortOf $r.Tree 'srv-ab' | Should -Be 4444
        Get-TestPortOf $r.Tree 'srv-ac' | Should -Be 4445
        @((Get-TestInstance $r.Tree 'cli-b').argv) | Should -Contain '-Port:4444'
        @((Get-TestInstance $r.Tree 'cli-c').argv) | Should -Contain '-Port:4445'
    }

    It 'an auto port skips a port another server states explicitly' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestTwoServerEdits -PortA 4444 -PortB 'auto'))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        Get-TestPortOf $r.Tree 'srv-a' | Should -Be 4444
        Get-TestPortOf $r.Tree 'srv-b' | Should -Be 4445
    }

    It 'explicit ports are kept as stated' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestTwoServerEdits -PortA 6001 -PortB 6002))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        Get-TestPortOf $r.Tree 'srv-a' | Should -Be 6001
        Get-TestPortOf $r.Tree 'srv-b' | Should -Be 6002
        @((Get-TestInstance $r.Tree 'srv-a').argv) | Should -Contain '-Port:6001'
    }

    It 'auto allocation skips the reserved ports 5985 and 5986 when the lab base is 5984' {
        $labBytes = Get-TestLabBytesWithPort 5984
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestTwoServerEdits)) -Override @{ labBytes = $labBytes }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        Get-TestPortOf $r.Tree 'srv-a' | Should -Be 5984
        Get-TestPortOf $r.Tree 'srv-b' | Should -Be 5987
    }

    It 'auto allocation past 65535 is SCN-LIMIT at the second server port' {
        $labBytes = Get-TestLabBytesWithPort 65535
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestTwoServerEdits)) -Override @{ labBytes = $labBytes }
        $r.Threw | Should -BeTrue
        $codes = Get-TestErrorKeys $r
        ($codes | Where-Object { $_ -like 'SCN-LIMIT /instances/*' }).Count | Should -BeGreaterThan 0
    }

    It 'a lab whose test port is reserved is an argument fault, not a scenario error' {
        $labBytes = Get-TestLabBytesWithPort 5985
        $r = Invoke-TestTranslate -Override @{ labBytes = $labBytes }
        $r.Threw | Should -BeTrue
        $r.ErrorRecord.Exception | Should -BeOfType [System.ArgumentException]
        $r.ErrorRecord.Exception.GetType().FullName | Should -Not -BeExactly 'CtsReliability.CtsScenarioPlanException'
    }

    It 'a lab test port of <Port> is <Expect> (1024 through 65535 are the only valid bases)' -ForEach @(
        @{ Port = 1023; Expect = 'an argument fault' }, @{ Port = 1024; Expect = 'accepted' }
    ) {
        $labBytes = Get-TestLabBytesWithPort $Port
        $r = Invoke-TestTranslate -Override @{ labBytes = $labBytes }
        if ($Expect -eq 'accepted') { $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r) }
        else {
            $r.Threw | Should -BeTrue
            $r.ErrorRecord.Exception | Should -BeOfType [System.ArgumentException]
        }
    }
    It 'explicit port <Port>: <Expect>' -ForEach @(
        @{ Port = 1024; Expect = 'accepted' }, @{ Port = 65535; Expect = 'accepted' }, @{ Port = 4444; Expect = 'accepted' },
        @{ Port = 1023; Expect = 'SCN-PORT-INVALID' }, @{ Port = 65536; Expect = 'SCN-PORT-INVALID' }, @{ Port = 0; Expect = 'SCN-PORT-INVALID' }, @{ Port = -1; Expect = 'SCN-PORT-INVALID' },
        @{ Port = 22; Expect = 'SCN-PORT-INVALID' }, @{ Port = 135; Expect = 'SCN-PORT-INVALID' }, @{ Port = 445; Expect = 'SCN-PORT-INVALID' }, @{ Port = 3389; Expect = 'SCN-PORT-RESERVED' },
        @{ Port = 5985; Expect = 'SCN-PORT-RESERVED' }, @{ Port = 5986; Expect = 'SCN-PORT-RESERVED' }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/0/port' $Port)))
        if ($Expect -eq 'accepted') {
            $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
            Get-TestPortOf $r.Tree 'server-a' | Should -Be $Port
        }
        else {
            $r.Threw | Should -BeTrue
            Get-TestErrorKeys $r | Should -Contain "$Expect /instances/0/port"
        }
    }

    It 'a non-integer or non-auto port is rejected (<Name>)' -ForEach @(
        @{ Name = 'text'; Value = 'http' }, @{ Name = 'AUTO upper-case'; Value = 'AUTO' }, @{ Name = 'fraction'; Value = 4444.5 }, @{ Name = 'null'; Value = $null }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/0/port' $Value)))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.path -ceq '/instances/0/port' }).Count | Should -BeGreaterThan 0
    }

    It '64 distinct listener ports on one VM are accepted' {
        $edits = @((New-TestEdit replace '/instances/0/port' 6000))
        for ($i = 1; $i -lt 64; $i++) {
            $edits += (New-TestEdit add '/instances/-' ([pscustomobject]@{ id = "srv-extra-$i"; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = (6000 + $i); persistent = $false; listen = 'bind' }))
        }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.setup.firewall.rules | Where-Object { $_.vm -ceq 'A' -and $_.name -like 'ctsRel-ctsTraffic-TCP-*' }).Count | Should -Be 64
    }

    It 'a 65th distinct listener port is SCN-LIMIT at /instances' {
        $edits = @((New-TestEdit replace '/instances/0/port' 6000))
        for ($i = 1; $i -lt 65; $i++) {
            $edits += (New-TestEdit add '/instances/-' ([pscustomobject]@{ id = "srv-extra-$i"; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = (6000 + $i); persistent = $false; listen = 'bind' }))
        }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-LIMIT /instances'
    }

    It 'two servers on the same VM and port conflict (SCN-PORT-CONFLICT on the later instance port)' {
        $second = [pscustomobject]@{ id = 'srv-dup'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 4500; persistent = $false; listen = 'bind' }
        $edits = @((New-TestEdit replace '/instances/0/port' 4500), (New-TestEdit add '/instances/-' $second))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count | Should -BeGreaterThan 0
    }
}

Describe 'Resolve-CtsScenarioPlan: explicit wildcard listen (finding 6)' -Tag 'S4', 'S4Translator' {
    BeforeAll {
        $script:WildCases = @{}
        foreach ($case in @(@('any', '-Listen:*', 'any'), @('0.0.0.0', '-Listen:0.0.0.0', 'ipv4'), @('::', '-Listen:::', 'ipv6'))) {
            $script:WildCases[$case[0]] = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestWildcardEdits $case[0] 5000))
        }
    }

    It 'listen <Listen> with a specific port is accepted and renders <Token> as the first argv token' -ForEach @(
        @{ Listen = 'any'; Token = '-Listen:*' }, @{ Listen = '0.0.0.0'; Token = '-Listen:0.0.0.0' }, @{ Listen = '::'; Token = '-Listen:::' }
    ) {
        $r = $script:WildCases[$Listen]
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $server = Get-TestInstance $r.Tree 'server-a'
        $server.argv[0] | Should -BeExactly $Token
        $server.argv[1] | Should -BeExactly '-Port:5000'
        @($server.argv | Where-Object { $_.StartsWith('-Listen:') }).Count | Should -Be 1
    }

    It 'listen <Listen> is recorded as a wildcard with bindsAllInterfaces and scope <Scope>' -ForEach @(
        @{ Listen = 'any'; Scope = 'any' }, @{ Listen = '0.0.0.0'; Scope = 'ipv4' }, @{ Listen = '::'; Scope = 'ipv6' }
    ) {
        $listen = (Get-TestInstance $script:WildCases[$Listen].Tree 'server-a').listen
        $listen.kind | Should -BeExactly 'wildcard'
        $listen.scope | Should -BeExactly $Scope
        $listen.bindsAllInterfaces | Should -BeTrue
        $listen.PSObject.Properties.Name -contains 'endpoints' | Should -BeFalse
    }

    It 'listen <Listen> records its families as the JSON array <Families>' -ForEach @(
        @{ Listen = 'any'; Families = '["ipv4","ipv6"]' }, @{ Listen = '0.0.0.0'; Families = '["ipv4"]' }, @{ Listen = '::'; Families = '["ipv6"]' }
    ) {
        $listen = (Get-TestInstance $script:WildCases[$Listen].Tree 'server-a').listen
        (ConvertTo-TestCanonJson $listen.families) | Should -BeExactly $Families
    }

    It 'a wildcard listen still allows auto port allocation (ports are never wild)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestWildcardEdits 'any' 'auto'))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        (Get-TestInstance $r.Tree 'server-a').port | Should -Be 4444
        (Get-TestInstance $r.Tree 'server-a').argv[1] | Should -BeExactly '-Port:4444'
    }

    It 'wildcard client target is the server VM address on the client link and family (never wild): <Listen>' -ForEach @(
        @{ Listen = 'any'; Expected = '-Target:192.168.1.1 -Bind:192.168.1.2' }
        @{ Listen = '0.0.0.0'; Expected = '-Target:192.168.1.1 -Bind:192.168.1.2' }
        @{ Listen = '::'; Expected = '-Target:fd00:1::1 -Bind:fd00:1::2' }
    ) {
        $client = Get-TestInstance $script:WildCases[$Listen].Tree 'client-b'
        @($client.argv | Where-Object { $_ -match '^-(Target|Bind):' }) -join ' ' | Should -BeExactly $Expected
        $client.target.port | Should -Be 5000
        foreach ($token in @($client.argv)) { $token | Should -Not -Match '^-Target:(\*|0\.0\.0\.0|::)$' }
    }

    It 'wildcard scope and client family must agree: <Listen> with a <Client> client is SCN-PEER-UNRESOLVED at /instances/1/peer, message "family mismatch: ..."' -ForEach @(
        @{ Listen = '::'; Client = 'ipv4' }
        @{ Listen = '0.0.0.0'; Client = 'ipv6' }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestWildcardEdits $Listen 5000 $Client))
        $r.Threw | Should -BeTrue
        $r.Plan | Should -BeNullOrEmpty
        @($r.Errors).Count | Should -Be 1 -Because (Get-TestErrorKeys $r)
        $r.Errors[0].code | Should -BeExactly 'SCN-PEER-UNRESOLVED'
        $r.Errors[0].path | Should -BeExactly '/instances/1/peer'
        $r.Errors[0].message | Should -MatchExactly '^family mismatch: '
    }

    It 'listen any accepts both an IPv4 and an IPv6 client (control for the family-mismatch rule)' -ForEach @(
        @{ Client = 'ipv4'; Target = '-Target:192.168.1.1' }, @{ Client = 'ipv6'; Target = '-Target:fd00:1::1' }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestWildcardEdits 'any' 5000 $Client))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @((Get-TestInstance $r.Tree 'client-b').argv) | Should -Contain $Target
    }

    It 'a matching family is accepted for the scoped wildcards (control: 0.0.0.0 with IPv4, :: with IPv6 are the cases in WildCases)' {
        $script:WildCases['0.0.0.0'].Threw | Should -BeFalse
        $script:WildCases['::'].Threw | Should -BeFalse
    }

    It 'listen <Name> is rejected as <Code> at /instances/0/listen' -ForEach @(
        @{ Name = 'absent'; Code = 'SCN-LISTEN-UNSPECIFIED'; Edits = { @((New-TestEdit remove '/instances/0/listen')) } }
        @{ Name = 'empty'; Code = 'SCN-LISTEN-UNSPECIFIED'; Edits = { @((New-TestEdit replace '/instances/0/listen' '')) } }
        @{ Name = 'whitespace only'; Code = 'SCN-LISTEN-UNSPECIFIED'; Edits = { @((New-TestEdit replace '/instances/0/listen' '   ')) } }
        @{ Name = 'null'; Code = 'SCN-LISTEN-UNSPECIFIED'; Edits = { @((New-TestEdit replace '/instances/0/listen' $null)) } }
        @{ Name = '*'; Code = 'SCN-LISTEN-MALFORMED'; Edits = { @((New-TestEdit replace '/instances/0/listen' '*')) } }
        @{ Name = 'ANY (case variant)'; Code = 'SCN-LISTEN-MALFORMED'; Edits = { @((New-TestEdit replace '/instances/0/listen' 'ANY')) } }
        @{ Name = 'BIND (case variant)'; Code = 'SCN-LISTEN-MALFORMED'; Edits = { @((New-TestEdit replace '/instances/0/listen' 'BIND')) } }
        @{ Name = 'a host name'; Code = 'SCN-LISTEN-MALFORMED'; Edits = { @((New-TestEdit replace '/instances/0/listen' 'localhost')) } }
        @{ Name = 'a specific IPv4'; Code = 'SCN-LISTEN-MALFORMED'; Edits = { @((New-TestEdit replace '/instances/0/listen' '192.168.1.1')) } }
        @{ Name = 'the loopback ::1'; Code = 'SCN-LISTEN-MALFORMED'; Edits = { @((New-TestEdit replace '/instances/0/listen' '::1')) } }
        @{ Name = 'a number'; Code = 'SCN-LISTEN-MALFORMED'; Edits = { @((New-TestEdit replace '/instances/0/listen' 5)) } }
        @{ Name = 'an array'; Code = 'SCN-LISTEN-MALFORMED'; Edits = { @((New-TestEdit replace '/instances/0/listen' @('any'))) } }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (& $Edits))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain "$Code /instances/0/listen"
    }

    It 'a wild or non-specific port is rejected for a wildcard listen (<Port>)' -ForEach @(
        @{ Port = 0 }, @{ Port = '*' }, @{ Port = 'any' }, @{ Port = -1 }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestWildcardEdits 'any' $Port))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-PORT-INVALID /instances/0/port'
    }

    It 'a wildcard listen together with a bind selector is SCN-BIND-WILDCARD at the bind' {
        $edits = @((New-TestEdit replace '/instances/0/listen' 'any'), (New-TestEdit replace '/instances/0/port' 5000))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-BIND-WILDCARD /instances/0/bind'
    }

    It 'listen bind without a bind selector is SCN-REQUIRED-MISSING at the bind' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit remove '/instances/0/bind')))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-REQUIRED-MISSING /instances/0/bind'
    }

    It 'a wildcard literal as a client peer is rejected (<Peer>)' -ForEach @(
        @{ Peer = 'any' }, @{ Peer = '0.0.0.0' }, @{ Peer = '::' }, @{ Peer = '*' }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (@((New-TestEdit replace '/instances/1/peer' $Peer))))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.path -ceq '/instances/1/peer' -and $_.code -in 'SCN-PEER-WILDCARD', 'SCN-TYPE' }).Count | Should -BeGreaterThan 0
    }

    It 'a wildcard literal inside a peer selector or a bind is rejected (<Where>)' -ForEach @(
        @{ Where = 'peer link'; Path = '/instances/1/peer'; Value = { [pscustomobject]@{ link = 'any'; family = 'ipv4'; indices = @(0) } }; Expected = '/instances/1/peer/link' }
        @{ Where = 'peer family'; Path = '/instances/1/peer'; Value = { [pscustomobject]@{ link = 'AB'; family = '0.0.0.0'; indices = @(0) } }; Expected = '/instances/1/peer/family' }
        @{ Where = 'client bind link'; Path = '/instances/1/bind'; Value = { [pscustomobject]@{ link = '::'; family = 'ipv4'; indices = @(0) } }; Expected = '/instances/1/bind/link' }
        @{ Where = 'client bind family'; Path = '/instances/1/bind'; Value = { [pscustomobject]@{ link = 'AB'; family = 'any'; indices = @(0) } }; Expected = '/instances/1/bind/family' }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace $Path (& $Value))))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.path -ceq $Expected }).Count | Should -BeGreaterThan 0
    }

    It 'a client cannot carry listen (SCN-UNKNOWN-MEMBER)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/instances/1/listen' 'any')))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-UNKNOWN-MEMBER /instances/1/listen'
    }

    It 'a wildcard server is never link-local: a link-local client against it is rejected (<Listen>)' -ForEach @(
        @{ Listen = 'any' }, @{ Listen = '0.0.0.0' }, @{ Listen = '::' }
    ) {
        # Contract (finding 6 / pin 5): "wildcard never for link-local ... a wildcard server never makes the plan link-local".
        $edits = @(Get-TestWildcardEdits $Listen 5000) + @((New-TestEdit replace '/instances/1/bind/family' 'linklocal'), (New-TestEdit replace '/requires/linkLocal' 'verify'))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue -Because 'the plan must not carry a link-local binding for a wildcard listener'
    }

    It 'a wildcard server with link-local requested through requires adds no link-local port rules to the wildcard server' {
        $edits = @(Get-TestWildcardEdits 'any' 5000) + @((New-TestEdit replace '/requires/linkLocal' 'verify'))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @((Get-TestInstance $r.Tree 'client-b').argv | Where-Object { $_ -like '*{ll:*' }).Count | Should -Be 0
        @((Get-TestInstance $r.Tree 'server-a').argv | Where-Object { $_ -like '*{ll:*' }).Count | Should -Be 0
        # requires.linkLocal verify still adds the per-VM ICMPv6-Echo-LL rule; only port rules must stay routable.
        $portRules = @($r.Tree.setup.firewall.rules | Where-Object { $_.name -like 'ctsRel-ctsTraffic-*' })
        $portRules.Count | Should -BeGreaterThan 0
        @($portRules | Where-Object { $_.name -like '*-LL' -or (@($_.localAddress) + @($_.remoteAddress)) -like 'fe80*' }) | Should -BeNullOrEmpty
    }

    It 'two wildcard listeners on the same VM and port conflict; wildcard scopes overlap as the contract states' -ForEach @(
        @{ A = 'any'; B = 'bind4'; Conflict = $true }
        @{ A = 'any'; B = 'bind6'; Conflict = $true }
        @{ A = 'any'; B = '0.0.0.0'; Conflict = $true }
        @{ A = 'any'; B = '::'; Conflict = $true }
        @{ A = '0.0.0.0'; B = 'bind4'; Conflict = $true }
        @{ A = '0.0.0.0'; B = '0.0.0.0'; Conflict = $true }
        @{ A = '0.0.0.0'; B = '::'; Conflict = $false }
        @{ A = '0.0.0.0'; B = 'bind6'; Conflict = $false }
        @{ A = '::'; B = 'bind4'; Conflict = $false }
        @{ A = '::'; B = 'bind6'; Conflict = $true }
    ) {
        $first = if ($A -eq 'any' -or $A -eq '0.0.0.0' -or $A -eq '::') { Get-TestWildcardEdits $A 5000 } else { throw 'first listener is always a wildcard' }
        $family = if ($B -eq 'bind6') { 'ipv6' } else { 'ipv4' }
        $second = [pscustomobject]@{ id = 'srv-two'; role = 'server'; mode = 'server'; port = 5000; persistent = $false }
        if ($B -like 'bind*') {
            $second | Add-Member -NotePropertyName bind -NotePropertyValue ([pscustomobject]@{ link = 'AB'; family = $family; indices = @(0) })
            $second | Add-Member -NotePropertyName listen -NotePropertyValue 'bind'
        }
        else { $second | Add-Member -NotePropertyName listen -NotePropertyValue $B }
        $edits = @($first) + @((New-TestEdit replace '/requires/ipv6Min' 1), (New-TestEdit add '/instances/-' $second))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $conflicts = @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count
        if ($Conflict) { $conflicts | Should -BeGreaterThan 0 -Because (Get-TestErrorKeys $r) }
        else { $conflicts | Should -Be 0 -Because (Get-TestErrorKeys $r) }
    }

    It 'flipping listen flips planSha256 and the run approval, and the run body records the wildcard' {
        $any = $script:WildCases['any'].Tree
        $specific = (Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/0/port' 5000)))).Tree
        $any.planSha256 | Should -Not -BeExactly $specific.planSha256
        (Get-TestApproval $any 'run').subjectDigest | Should -Not -BeExactly (Get-TestApproval $specific 'run').subjectDigest
        (Get-TestApproval $any 'run').approvalSha256 | Should -Not -BeExactly (Get-TestApproval $specific 'run').approvalSha256
        @((Get-TestApproval $any 'run').bindFields) | Should -Contain '/run'
        (Get-TestInstance $any 'server-a').listen.bindsAllInterfaces | Should -BeTrue
    }

    It 'an approval issued for specific addresses cannot be replayed against the wildcard plan (every subject)' {
        $any = $script:WildCases['any'].Tree
        $specific = (Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/0/port' 5000)))).Tree
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            (Get-TestApproval $any $subject).approvalSha256 | Should -Not -BeExactly (Get-TestApproval $specific $subject).approvalSha256 -Because "$subject is bound to planSha256, which carries listen"
        }
        # The replayed value must also fail an independent recompute against the wildcard plan.
        $replayed = (Get-TestApproval $specific 'run').approvalSha256
        $replayed | Should -Not -BeExactly (Get-TestApprovalPreimageHash $any 'run' (Get-TestExpectedSubjectDigest $any 'run'))
    }

    It 'the firewall rule set is byte-identical between the wildcard and the specific layout (<Listen>)' -ForEach @(
        @{ Listen = 'any' }, @{ Listen = '0.0.0.0' }, @{ Listen = '::' }
    ) {
        $family = if ($Listen -ceq '::') { 'ipv6' } else { 'ipv4' }
        $specific = (Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestSpecificEdits $family 5000))).Tree
        $wild = $script:WildCases[$Listen].Tree
        (ConvertTo-TestCanonJson $wild.setup.firewall) | Should -BeExactly (ConvertTo-TestCanonJson $specific.setup.firewall)
        $wild.setup.firewall.ruleSetSha256 | Should -BeExactly $specific.setup.firewall.ruleSetSha256
    }

    It 'wildcard firewall: the test-port rule admits only the test link prefixes - no management range, no Any' {
        $rules = @((Get-TestRulesForVm $script:WildCases['any'].Tree 'A') | Where-Object { $_.name -like 'ctsRel-ctsTraffic-*' })
        $rules.Count | Should -Be 1
        $rules[0].name | Should -BeExactly 'ctsRel-ctsTraffic-TCP-5000-AB'
        @($rules[0].remoteAddress) -join ',' | Should -BeExactly '192.168.1.0/24,fd00:1::/64'
        @($rules[0].localAddress) -join ',' | Should -BeExactly '192.168.1.1,fd00:1::1'
        foreach ($rule in @($script:WildCases['any'].Tree.setup.firewall.rules | Where-Object { $_.name -ne 'ctsRel-WinRM-HTTP' })) {
            foreach ($address in @($rule.remoteAddress) + @($rule.localAddress)) {
                $address | Should -Not -Match '^(Any|\*|0\.0\.0\.0(/0)?|::(/0)?)$'
                $address | Should -Not -Match '^192\.168\.250\.'
            }
        }
    }
}

Describe 'Resolve-CtsScenarioPlan: firewall rule set (S5 names, ordering, hash vector)' -Tag 'S4', 'S4Translator' {
    It 'rules are grouped per VM in lab order and named per S5: ICMPv4, ICMPv6, test port (server VM only), WinRM' {
        @($script:Base.Tree.setup.firewall.rules | ForEach-Object { "$($_.vm):$($_.name)" }) -join ' ' |
            Should -BeExactly 'A:ctsRel-ICMPv4-Echo-AB A:ctsRel-ICMPv6-Echo-AB A:ctsRel-ctsTraffic-TCP-4444-AB A:ctsRel-WinRM-HTTP B:ctsRel-ICMPv4-Echo-AB B:ctsRel-ICMPv6-Echo-AB B:ctsRel-WinRM-HTTP'
    }

    It 'non-participant VM C gets no test or management-range rule beyond its own WinRM rule' {
        $r = Invoke-TestTranslate
        @(Get-TestRulesForVm $r.Tree 'C') | Should -HaveCount 0
    }

    It 'every rule is an inbound allow in the owned group and every name carries the ctsRel- prefix' {
        foreach ($rule in @($script:Base.Tree.setup.firewall.rules)) {
            $rule.name | Should -MatchExactly '^ctsRel-[A-Za-z0-9-]+$'
            $rule.direction | Should -BeExactly 'Inbound'
            $rule.action | Should -BeExactly 'Allow'
            $rule.group | Should -BeExactly 'ctsTraffic Reliability'
        }
    }

    It 'ICMP echo rules carry the echo request type numbers (8 for ICMPv4, 128 for ICMPv6)' {
        $v4 = @($script:Base.Tree.setup.firewall.rules | Where-Object { $_.protocol -ceq 'ICMPv4' })
        $v6 = @($script:Base.Tree.setup.firewall.rules | Where-Object { $_.protocol -ceq 'ICMPv6' })
        $v4.Count | Should -Be 2
        $v6.Count | Should -Be 2
        foreach ($rule in $v4) { [string]$rule.icmpType | Should -BeExactly '8' }
        foreach ($rule in $v6) { [string]$rule.icmpType | Should -BeExactly '128' }
    }

    It 'the test-port rule on the server VM is local-port 4444 scoped to the link prefixes' {
        $rule = @(Get-TestRulesForVm $script:Base.Tree 'A' | Where-Object { $_.name -ceq 'ctsRel-ctsTraffic-TCP-4444-AB' })[0]
        [string]$rule.localPort | Should -BeExactly '4444'
        $rule.protocol | Should -BeExactly 'TCP'
        @($rule.remoteAddress) -join ',' | Should -BeExactly '192.168.1.0/24,fd00:1::/64'
    }

    It 'WinRM management rules are the only rules that mention the management range, and only on 5985' {
        foreach ($rule in @($script:Base.Tree.setup.firewall.rules)) {
            $mgmt = @(@($rule.remoteAddress) + @($rule.localAddress) | Where-Object { $_ -like '192.168.250.*' })
            if ($rule.name -ceq 'ctsRel-WinRM-HTTP') { $mgmt.Count | Should -BeGreaterThan 0; [string]$rule.localPort | Should -BeExactly '5985' }
            else { $mgmt.Count | Should -Be 0 }
        }
    }

    It 'ruleSetSha256 is the SHA-256 of the canonical rules array and pins the vector' {
        $script:Base.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly (Get-TestSha256Hex (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $script:Base.Tree.setup.firewall.rules)))
        $script:Base.Tree.setup.firewall.ruleSetSha256 | Should -MatchExactly '^[0-9a-f]{64}$'
    }

    It 'the firewall approval subject digest is exactly ruleSetSha256' {
        (Get-TestApproval $script:Base.Tree 'firewall').subjectDigest | Should -BeExactly $script:Base.Tree.setup.firewall.ruleSetSha256
    }

    It 'UDP names the rule UDP-<port> (protocol upper-cased) and keeps the same scope' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/workload/protocol' 'udp')))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $rule = @(Get-TestRulesForVm $r.Tree 'A' | Where-Object { $_.name -like 'ctsRel-ctsTraffic-*' })[0]
        $rule.name | Should -BeExactly 'ctsRel-ctsTraffic-UDP-4444-AB'
        $rule.protocol | Should -BeExactly 'UDP'
    }

    It 'two servers on one VM give one rule per distinct port, in ascending port order' {
        $second = [pscustomobject]@{ id = 'srv-two'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 4600; persistent = $false; listen = 'bind' }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/0/port' 4700), (New-TestEdit add '/instances/-' $second)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @(Get-TestRulesForVm $r.Tree 'A' | Where-Object { $_.name -like 'ctsRel-ctsTraffic-*' } | ForEach-Object { $_.name }) -join ',' |
            Should -BeExactly 'ctsRel-ctsTraffic-TCP-4600-AB,ctsRel-ctsTraffic-TCP-4700-AB'
    }

    It 'link-local (requires.linkLocal verify) adds -LL rules scoped to fe80::/64 and never widens to Any' {
        $edits = @((New-TestEdit replace '/requires/linkLocal' 'verify'), (New-TestEdit replace '/instances/1/bind/family' 'linklocal'), (New-TestEdit replace '/instances/0/bind/family' 'linklocal'), (New-TestEdit replace '/instances/0/port' 5000))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $names = @(Get-TestRulesForVm $r.Tree 'A' | ForEach-Object { $_.name })
        $names | Should -Contain 'ctsRel-ctsTraffic-TCP-5000-LL'
        $names | Should -Contain 'ctsRel-ICMPv6-Echo-LL'
        $ll = @(Get-TestRulesForVm $r.Tree 'A' | Where-Object { $_.name -ceq 'ctsRel-ctsTraffic-TCP-5000-LL' })[0]
        @($ll.remoteAddress) -join ',' | Should -BeExactly 'fe80::/64'
        @($ll.localAddress) -join ',' | Should -BeExactly 'fe80::/64'
    }

    It 'no rule in any plan variant uses Any, a wildcard address or a /0 prefix' {
        foreach ($plan in @($script:Base.Tree, (Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestWildcardEdits '::' 5000))).Tree)) {
            foreach ($rule in @($plan.setup.firewall.rules)) {
                foreach ($address in @(@($rule.remoteAddress) + @($rule.localAddress))) { $address | Should -Not -MatchExactly '^(Any|\*|0\.0\.0\.0(/\d+)?|::(/\d+)?|.*/0)$' }
            }
        }
    }
}

Describe 'Resolve-CtsScenarioPlan: approvals preimage, subject digests and replay' -Tag 'S4', 'S4Translator' {
    It 'required approvals are run, networkApply, firewall, binary in that order' {
        @($script:Base.Tree.approvals.required | ForEach-Object { $_.subject }) -join ',' | Should -BeExactly 'run,networkApply,firewall,binary'
    }

    It 'the <Subject> subject digest is recomputed independently from the plan body' -ForEach @(
        @{ Subject = 'run' }, @{ Subject = 'networkApply' }, @{ Subject = 'firewall' }, @{ Subject = 'binary' }
    ) {
        (Get-TestApproval $script:Base.Tree $Subject).subjectDigest | Should -BeExactly (Get-TestExpectedSubjectDigest $script:Base.Tree $Subject)
    }

    It 'the <Subject> approvalSha256 is the SHA-256 of the 14-member canonical preimage' -ForEach @(
        @{ Subject = 'run' }, @{ Subject = 'networkApply' }, @{ Subject = 'firewall' }, @{ Subject = 'binary' }
    ) {
        $expected = Get-TestApprovalPreimageHash $script:Base.Tree $Subject (Get-TestExpectedSubjectDigest $script:Base.Tree $Subject)
        (Get-TestApproval $script:Base.Tree $Subject).approvalSha256 | Should -BeExactly $expected
    }

    It 'the <Subject> approvalSha256 equals a literal-JSON recompute of the preimage (members in ordinal order, written by hand)' -ForEach @(
        @{ Subject = 'run' }, @{ Subject = 'networkApply' }, @{ Subject = 'firewall' }, @{ Subject = 'binary' }
    ) {
        # No canonicaliser is involved: the preimage text is spelled out member by member in ordinal key order.
        $id = $script:Base.Tree.identity
        $approval = Get-TestApproval $script:Base.Tree $Subject
        $json = '{"addressPlanSha256":"' + $id.addressPlanSha256 + '","approvalSchemaVersion":1,"architecture":"amd64",' +
        '"binary":{"architecture":"amd64","sha256":"' + $id.binary.sha256 + '"},"labSha256":"' + $id.labSha256 + '","planSha256":"' + $script:Base.Tree.planSha256 + '",' +
        '"runId":"run-0001","scenarioId":"schema-v2-base","scenarioSha256":"' + $id.scenarioSha256 + '","scenarioVersion":1,' +
        '"snapshotSha256":"' + $id.snapshotSha256 + '","subject":"' + $Subject + '","subjectDigest":"' + $approval.subjectDigest + '","watchdogMs":6000000}'
        Get-TestSha256Hex ([Text.UTF8Encoding]::new($false).GetBytes($json)) | Should -BeExactly $approval.approvalSha256
        $approval.approvalSha256 | Should -Not -BeExactly $approval.subjectDigest
    }

    It 'the four approvals differ from one another (the subject is part of the preimage)' {
        $digests = @($script:Base.Tree.approvals.required | ForEach-Object { $_.approvalSha256 })
        ($digests | Select-Object -Unique).Count | Should -Be 4
    }

    It 'bindFields name the subject, the identity, the planSha256 and the watchdog for every approval' {
        $expectedSubject = @{ run = '/run'; networkApply = '/setup/network'; firewall = '/setup/firewall/ruleSetSha256'; binary = '/identity/binary' }
        foreach ($approval in @($script:Base.Tree.approvals.required)) {
            @($approval.bindFields) -join ',' | Should -BeExactly ($expectedSubject[$approval.subject] + ',/identity,/planSha256,/run/watchdog/watchdogMs')
        }
    }

    It 'only networkApply is pending observation; the other approvals carry no state' {
        (Get-TestApproval $script:Base.Tree 'networkApply').state | Should -BeExactly 'pending observation'
        foreach ($subject in 'run', 'firewall', 'binary') { (Get-TestApproval $script:Base.Tree $subject).PSObject.Properties.Name -contains 'state' | Should -BeFalse }
    }

    It 'changing <Name> changes every approval digest (replay is rejected) <Note>' -ForEach @(
        @{ Name = 'BinarySha256'; Override = @{ binarySha256 = ('b' * 64) }; Note = '' }
        @{ Name = 'RunId'; Override = @{ runId = 'run-0002' }; Note = '' }
        @{ Name = 'BinarySha256 case only (normalised, so the approvals must NOT change)'; Override = @{ binarySha256 = ('A' * 64) }; Same = $true; Note = '' }
    ) {
        $r = Invoke-TestTranslate -Override $Override
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            if ($Same) { (Get-TestApproval $r.Tree $subject).approvalSha256 | Should -BeExactly (Get-TestApproval $script:Base.Tree $subject).approvalSha256 }
            else { (Get-TestApproval $r.Tree $subject).approvalSha256 | Should -Not -BeExactly (Get-TestApproval $script:Base.Tree $subject).approvalSha256 }
        }
    }

    It 'changing the architecture to arm64 (binary and guests agree) flips identity.architecture and every approval' {
        $r = Invoke-TestTranslate -Override @{ architecture = 'arm64'; binaryArchitecture = 'arm64' }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $r.Tree.identity.architecture | Should -BeExactly 'arm64'
        $r.Tree.identity.binary.architecture | Should -BeExactly 'arm64'
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            (Get-TestApproval $r.Tree $subject).approvalSha256 | Should -Not -BeExactly (Get-TestApproval $script:Base.Tree $subject).approvalSha256
        }
        (Get-TestApproval $r.Tree 'firewall').subjectDigest | Should -BeExactly (Get-TestApproval $script:Base.Tree 'firewall').subjectDigest
    }

    It 'a different lab byte stream (trailing newline) changes labSha256, planSha256 and every approval' {
        $lab = Add-TestTrailingNewline (New-CtsTestLabBytes -VmCount 3)
        $r = Invoke-TestTranslate -Override @{ labBytes = $lab }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $r.Tree.identity.labSha256 | Should -Not -BeExactly $script:Base.Tree.identity.labSha256
        $r.Tree.planSha256 | Should -Not -BeExactly $script:Base.Tree.planSha256
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            (Get-TestApproval $r.Tree $subject).approvalSha256 | Should -Not -BeExactly (Get-TestApproval $script:Base.Tree $subject).approvalSha256
        }
    }

    It 'a different snapshot byte stream (trailing newline) changes snapshotSha256 and every approval' {
        $snapshot = Add-TestTrailingNewline (Get-TestSnapshotBytes -VmCount 3)
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = $snapshot }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $r.Tree.identity.snapshotSha256 | Should -Not -BeExactly $script:Base.Tree.identity.snapshotSha256
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            (Get-TestApproval $r.Tree $subject).approvalSha256 | Should -Not -BeExactly (Get-TestApproval $script:Base.Tree $subject).approvalSha256
        }
    }

    It 'a larger watchdog changes the run body, the watchdog member of every preimage and every approval' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/watchdog/watchdogMs' 6000001)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $r.Tree.run.watchdog.watchdogMs | Should -Be 6000001
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            (Get-TestApproval $r.Tree $subject).approvalSha256 | Should -Not -BeExactly (Get-TestApproval $script:Base.Tree $subject).approvalSha256
            (Get-TestApproval $r.Tree $subject).approvalSha256 | Should -BeExactly (Get-TestApprovalPreimageHash $r.Tree $subject (Get-TestApproval $r.Tree $subject).subjectDigest)
        }
    }

    It 'a replayed approval (from the base plan) never equals the digest the changed plan requires, for any subject' {
        $changed = Invoke-TestTranslate -Override @{ runId = 'run-0002' }
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            (Get-TestApproval $script:Base.Tree $subject).approvalSha256 | Should -Not -BeExactly (Get-TestApproval $changed.Tree $subject).approvalSha256
        }
    }

    It 'a plan with blockers (unresolved items) carries no approvals and still carries a planSha256' {
        $edits = @((New-TestEdit add '/unresolved' @([pscustomobject]@{ id = 'open-1'; note = 'decide the port policy' })))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.blockers).Count | Should -Be 1
        $r.Tree.blockers[0].id | Should -BeExactly 'open-1'
        $r.Tree.blockers[0].note | Should -BeExactly 'decide the port policy'
        @($r.Tree.approvals.required).Count | Should -Be 0
        $r.Tree.planSha256 | Should -MatchExactly '^[0-9a-f]{64}$'
    }

    It 'the base plan has no blockers' {
        @($script:Base.Tree.blockers).Count | Should -Be 0
    }
}

Describe 'Resolve-CtsScenarioPlan: architecture checks' -Tag 'S4', 'S4Translator' {
    It 'amd64 requested with an amd64 binary and amd64 guests translates' {
        $script:Base.Threw | Should -BeFalse
    }

    It 'arm64 requested with an arm64 binary and arm64 guests translates' {
        $r = Invoke-TestTranslate -Override @{ architecture = 'arm64'; binaryArchitecture = 'arm64' }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
    }

    It 'architecture names are case-insensitive on input and always recorded lower-case (identity and binary)' {
        $r = Invoke-TestTranslate -Override @{ architecture = 'AMD64'; binaryArchitecture = 'Amd64' }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $r.Tree.identity.architecture | Should -BeExactly 'amd64'
        $r.Tree.identity.binary.architecture | Should -BeExactly 'amd64'
        $r.Tree.planSha256 | Should -BeExactly $script:Base.Tree.planSha256
    }
    It '<Name>' -ForEach @(
        @{ Name = 'a binary of another architecture than requested is SCN-ARCH-MISMATCH at /identity/binary/architecture'; Override = @{ architecture = 'amd64'; binaryArchitecture = 'arm64' }; Expected = 'SCN-ARCH-MISMATCH /identity/binary/architecture' }
        @{ Name = 'an arm64 binary requested as amd64 the other way round is rejected too'; Override = @{ architecture = 'arm64'; binaryArchitecture = 'amd64'; snapshotArchitecture = 'arm64' }; Expected = 'SCN-ARCH-MISMATCH /identity/binary/architecture' }
        @{ Name = 'a participant guest of another architecture is SCN-ARCH-MISMATCH at /topology/vms/B/architecture'; Override = @{ snapshotArchitectureByVm = @{ B = 'arm64' } }; Expected = 'SCN-ARCH-MISMATCH /topology/vms/B/architecture' }
        @{ Name = 'a non-participant guest of another architecture is SCN-ARCH-MISMATCH at /topology/vms/C/architecture'; Override = @{ snapshotArchitectureByVm = @{ C = 'arm64' } }; Expected = 'SCN-ARCH-MISMATCH /topology/vms/C/architecture' }
        @{ Name = 'arm64 requested but amd64 guests: every guest is reported'; Override = @{ architecture = 'arm64'; binaryArchitecture = 'arm64'; snapshotArchitecture = 'amd64' }; Expected = 'SCN-ARCH-MISMATCH /topology/vms/A/architecture' }
    ) {
        $r = Invoke-TestTranslate -Override $Override
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain $Expected
    }

    It 'arm64 requested with amd64 guests reports all three VMs (A, B and the non-participant C) and no plan' {
        $r = Invoke-TestTranslate -Override @{ architecture = 'arm64'; binaryArchitecture = 'arm64'; snapshotArchitecture = 'amd64' }
        $keys = Get-TestErrorKeys $r
        foreach ($vm in 'A', 'B', 'C') { $keys | Should -Contain "SCN-ARCH-MISMATCH /topology/vms/$vm/architecture" }
        $r.Plan | Should -BeNullOrEmpty
    }

    It 'binary, guest and requested all different: the binary mismatch and every guest mismatch are all reported' {
        $r = Invoke-TestTranslate -Override @{ architecture = 'arm64'; binaryArchitecture = 'amd64'; snapshotArchitecture = 'amd64' }
        $keys = Get-TestErrorKeys $r
        $keys | Should -Contain 'SCN-ARCH-MISMATCH /identity/binary/architecture'
        $keys | Should -Contain 'SCN-ARCH-MISMATCH /topology/vms/A/architecture'
    }

    It 'an architecture outside amd64|arm64 is an argument fault, not a scenario error (x86, ia64, a near miss)' -ForEach @(
        @{ Value = 'x86' }, @{ Value = 'AMD64X' }, @{ Value = 'ia64' }
    ) {
        $r = Invoke-TestTranslate -Override @{ architecture = $Value; binaryArchitecture = $Value; snapshotArchitecture = 'amd64' }
        $r.Threw | Should -BeTrue
        $r.ErrorRecord.Exception.GetType().FullName | Should -Not -BeExactly 'CtsReliability.CtsScenarioPlanException'
    }

    It 'the guest architecture string is compared ordinally and case-insensitively against the enum (AMD64 in the snapshot matches amd64)' {
        $r = Invoke-TestTranslate
        $r.Threw | Should -BeFalse
        foreach ($vm in @($r.Tree.topology.vms)) { $vm.architecture | Should -BeExactly 'amd64' }
    }

    It 'source scan: the translator names an architecture literal only in the two ValidateSet attributes' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SrcDir 'ScenarioTranslator.ps1'))
        $lines = $text -split "`r?`n"
        $hits = @()
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '(?i)\b(amd64|arm64|x64|x86)\b' -and $lines[$i] -notmatch 'ValidateSet\(') { $hits += ('{0}: {1}' -f ($i + 1), $lines[$i].Trim()) }
        }
        $comments = @($hits | Where-Object { ($_ -split ': ', 2)[1] -match '^\s*#' -or ($_ -split ': ', 2)[1] -match '^[A-Za-z]' })
        $codeHits = @($hits | Where-Object { ($_ -split ': ', 2)[1] -match '[''"]\s*(amd64|arm64|x64|x86)\s*[''"]' })
        $codeHits | Should -HaveCount 0
        @($lines | Where-Object { $_ -match "ValidateSet\('amd64', 'arm64'\)" }).Count | Should -Be 2
    }

    It 'source scan: the architecture enum is the only place the registry and schema name architectures too' {
        foreach ($file in 'CtsTrafficArguments.ps1') {
            $text = [IO.File]::ReadAllText((Join-Path $script:SrcDir $file))
            $text | Should -Not -Match "['""](amd64|arm64)['""]"
        }
    }
}

Describe 'Resolve-CtsScenarioPlan: snapshot adapter name validation (SCN-SNAPSHOT-INVALID)' -Tag 'S4', 'S4Translator' {
    BeforeAll {
        function Get-TestSnapshotWithAdapterName([string]$Letter, [string]$Name) {
            # The test NIC on link AB is the second adapter (index 1) of the guest device of the VM; the lab lists VMs A, B, C in order.
            $lab = New-CtsTestLab -VmCount 3
            $snapshot = New-CtsTestSnapshot -Definition $lab
            $guests = @($snapshot.devices | Where-Object { $_.role -ceq 'guest' })
            $index = @('A', 'B', 'C').IndexOf($Letter)
            $guests[$index].inventory.sections.adapters.data[1].name = $Name
            return , (ConvertTo-CtsTestSnapshotBytes -Snapshot $snapshot)
        }

        function Get-TestAdapterNameCase([string]$Kind) {
            switch ($Kind) {
                'blank' { return '' }
                'spaces only' { return '   ' }
                'too long (257)' { return ('x' * 257) }
                'bell control' { return ('Eth' + [char]7 + 'x') }
                'bidi override' { return ('Eth' + [char]0x202E + 'x') }
                'zero-width space' { return ('Eth' + [char]0x200B + 'x') }
                'soft hyphen' { return ('Eth' + [char]0x00AD + 'x') }
                'no-break space' { return ('Eth' + [char]0x00A0 + 'x') }
                'leading space' { return ' Eth 2' }
                'trailing space' { return 'Eth 2 ' }
                'asterisk' { return 'Eth*' }
                'question mark' { return 'Eth?' }
                'backslash' { return 'Eth\x' }
                'slash' { return 'Eth/x' }
                'dot dot' { return 'Eth..x' }
                'only dot dot' { return '..' }
            }
        }
    }

    It 'a normal adapter alias is accepted and carried into the network nics (control)' {
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithAdapterName 'A' 'Ethernet 2') }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
    }

    It 'adapter alias <Kind> on VM <Letter> is SCN-SNAPSHOT-INVALID at /topology/vms/<Letter> and nothing else' -ForEach @(
        foreach ($letter in 'A', 'B') {
            foreach ($kind in 'blank', 'spaces only', 'too long (257)', 'bell control', 'bidi override', 'zero-width space', 'soft hyphen', 'no-break space', 'leading space', 'trailing space', 'asterisk', 'question mark', 'backslash', 'slash', 'dot dot', 'only dot dot') {
                @{ Letter = $letter; Kind = $kind }
            }
        }
    ) {
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithAdapterName $Letter (Get-TestAdapterNameCase $Kind)) }
        $r.Threw | Should -BeTrue
        $r.Plan | Should -BeNullOrEmpty
        @($r.Errors).Count | Should -Be 1 -Because (Get-TestErrorKeys $r)
        $r.Errors[0].code | Should -BeExactly 'SCN-SNAPSHOT-INVALID'
        $r.Errors[0].path | Should -BeExactly "/topology/vms/$Letter"
        $r.Errors[0].message | Should -Match 'not a safe adapter alias'
    }

    It 'the error message never carries the raw hostile character (<Kind> is escaped)' -ForEach @(
        @{ Kind = 'bell control'; Code = 7 }, @{ Kind = 'bidi override'; Code = 0x202E }, @{ Kind = 'zero-width space'; Code = 0x200B }, @{ Kind = 'soft hyphen'; Code = 0x00AD }
    ) {
        $raw = [string][char]$Code
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithAdapterName 'A' (Get-TestAdapterNameCase $Kind)) }
        $r.Threw | Should -BeTrue
        $r.Errors[0].message.Contains($raw) | Should -BeFalse
        $r.Errors[0].path.Contains($raw) | Should -BeFalse
    }

    It 'a 256-character adapter alias is accepted; 257 is rejected (length boundary)' {
        $ok = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithAdapterName 'A' ('x' * 256)) }
        $ok.Threw | Should -BeFalse -Because (Get-TestErrorKeys $ok)
        $bad = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithAdapterName 'A' ('x' * 257)) }
        $bad.Threw | Should -BeTrue
    }

    It 'a single dot, inner spaces, hyphens, parentheses and digits are accepted in an adapter alias' -ForEach @(
        @{ Name = 'a.b' }, @{ Name = 'Lab NIC (AB)-1' }, @{ Name = 'Ethernet 12' }
    ) {
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithAdapterName 'B' $Name) }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
    }

    It 'an adapter alias on a VM that no instance binds is not validated (only the matched test NIC is)' {
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithAdapterName 'C' 'Eth*') }
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
    }
}

Describe 'Resolve-CtsScenarioPlan: guest device named like a dictionary member (BS05-R1)' -Tag 'S4', 'S4Translator' {
    BeforeAll {
        function Get-TestSnapshotWithExtraGuest([string]$VmName) {
            # A fourth guest device that is not a lab VM; the lab lists VMs A, B, C.
            $snapshot = New-CtsTestSnapshot -Definition (New-CtsTestLab -VmCount 3)
            $extra = ($snapshot.devices | Where-Object { $_.role -ceq 'guest' } | Select-Object -First 1) | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
            $extra.vmName = $VmName
            $extra.deviceId = "EXTRA-$VmName"
            $snapshot.devices = @($snapshot.devices) + $extra
            return , (ConvertTo-CtsTestSnapshotBytes -Snapshot $snapshot)
        }
    }

    It 'control: an extra guest device named <Name> is reported as not a lab VM by that name' -ForEach @(
        @{ Name = 'Extra' }, @{ Name = 'Count' }
    ) {
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithExtraGuest $Name) }
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-SNAPSHOT-INVALID' -and $_.message -match "guest device '$Name' that is not a lab VM" }).Count | Should -Be 1 -Because (Get-TestErrorKeys $r)
    }

    It 'an extra guest device literally named Keys is reported by name, not lost to the hashtable member' {
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotWithExtraGuest 'Keys') }
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-SNAPSHOT-INVALID' -and $_.message -match "guest device 'Keys' that is not a lab VM" }).Count | Should -Be 1 -Because (Get-TestErrorKeys $r)
    }
}

Describe 'Resolve-CtsScenarioPlan: id collisions (case-insensitive) after expansion' -Tag 'S4', 'S4Translator' {
    It 'instance ids differing only by case are rejected by the translator as SCN-ID-DUPLICATE' {
        $second = [pscustomobject]@{ id = 'SERVER-A'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 4601; persistent = $false; listen = 'bind' }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/instances/-' $second)))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-ID-DUPLICATE' }).Count | Should -BeGreaterThan 0
    }

    It 'a declared id that collides with an expanded -pK id is rejected (client-b-p0 vs client-b with two pairs)' {
        $oneSrv = [pscustomobject]@{ id = 'srv-one'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 4601; persistent = $false; listen = 'bind' }
        $extra = [pscustomobject]@{ id = 'CLIENT-B-P0'; role = 'client'; mode = 'client'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; peer = [pscustomobject]@{ instance = 'srv-one' } }
        $edits = @((New-TestEdit replace '/requires/ipv4Min' 2), (New-TestEdit replace '/instances/0/bind/indices' @(0, 1)), (New-TestEdit replace '/instances/1/bind/indices' @(0, 1)), (New-TestEdit add '/instances/-' $oneSrv), (New-TestEdit add '/instances/-' $extra))
        $r = Invoke-TestTranslateMulti -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-ID-DUPLICATE' }).Count | Should -BeGreaterThan 0
    }

    It 'an exact duplicate instance id is also SCN-ID-DUPLICATE' {
        $second = [pscustomobject]@{ id = 'server-a'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 4601; persistent = $false; listen = 'bind' }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/instances/-' $second)))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-ID-DUPLICATE /instances/2/id'
    }

    It 'distinct ids are accepted (control: ids that differ by more than case)' {
        $second = [pscustomobject]@{ id = 'server-a2'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 4601; persistent = $false; listen = 'bind' }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/instances/-' $second)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
    }
}

Describe 'Resolve-CtsScenarioPlan: free text, ordinal comparison and extraArguments through the translator' -Tag 'S4', 'S4Translator' {
    BeforeAll {
        function Get-TestHostileText([string]$Kind) {
            switch ($Kind) {
                'zero-width space' { return ('ab' + [char]0x200B + 'cd') }
                'soft hyphen' { return ('ab' + [char]0x00AD + 'cd') }
                'no-break space' { return ('ab' + [char]0x00A0 + 'cd') }
                'em space' { return ('ab' + [char]0x2003 + 'cd') }
                'ideographic space' { return ('ab' + [char]0x3000 + 'cd') }
                'astral letter then no-break space' { return ('ab' + [char]::ConvertFromUtf32(0x10400) + [char]0x00A0 + 'cd') }
                'astral letter then ideographic space' { return ('ab' + [char]::ConvertFromUtf32(0x10400) + [char]0x3000 + 'cd') }
                'astral letter only' { return ('ab' + [char]::ConvertFromUtf32(0x10400) + 'cd') }
                'bidi override' { return ('ab' + [char]0x202E + 'cd') }
                'bell control' { return ('ab' + [char]7 + 'cd') }
                'tab' { return ("ab`tcd") }
                'line feed' { return ("ab`ncd") }
                'line separator' { return ('ab' + [char]0x2028 + 'cd') }
                'private use' { return ('ab' + [char]0xE000 + 'cd') }
                'leading space' { return ' abcd' }
                'trailing space' { return 'abcd ' }
                'too long (1025)' { return ('x' * 1025) }
            }
        }

        function Get-TestExtraEdit($Entries) { return , (New-TestEdit add '/workload/extraArguments' @($Entries)) }
        function New-TestExtra([string]$Name, $Value) { [pscustomobject]@{ name = $Name; value = $Value } }
    }

    It 'description <Kind> is SCN-TEXT-INVALID at /description' -ForEach @(
        @{ Kind = 'zero-width space' }, @{ Kind = 'soft hyphen' }, @{ Kind = 'no-break space' }, @{ Kind = 'em space' }, @{ Kind = 'ideographic space' }, @{ Kind = 'astral letter then no-break space' }, @{ Kind = 'astral letter then ideographic space' }, @{ Kind = 'bidi override' }, @{ Kind = 'bell control' }, @{ Kind = 'tab' },
        @{ Kind = 'line feed' }, @{ Kind = 'line separator' }, @{ Kind = 'private use' }, @{ Kind = 'leading space' }, @{ Kind = 'trailing space' }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/description' (Get-TestHostileText $Kind))))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-TEXT-INVALID /description'
    }

    It 'a snapshot-field entry longer than 256 characters is SCN-TEXT-INVALID; 256 is accepted' {
        $bad = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/collect/requiredSnapshotFields/0' ('x' * 257))))
        $bad.Threw | Should -BeTrue
        Get-TestErrorKeys $bad | Should -Contain 'SCN-TEXT-INVALID /collect/requiredSnapshotFields/0'
        $ok = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/collect/requiredSnapshotFields/0' ('x' * 256))))
        $ok.Threw | Should -BeFalse -Because (Get-TestErrorKeys $ok)
    }

    It 'a supplementary-plane letter alone is accepted (control for the surrogate-pair text path)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/description' (Get-TestHostileText 'astral letter only'))))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
    }

    It 'a plain printable description with inner spaces and punctuation is accepted' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/description' 'Two VMs, one link (diagonal); 5 iterations.')))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
    }

    It 'an unresolved note is carried into the plan only when it is printable text (SCN-TEXT-INVALID at /unresolved/0/note)' -ForEach @(
        @{ Kind = 'zero-width space' }, @{ Kind = 'soft hyphen' }, @{ Kind = 'no-break space' }, @{ Kind = 'em space' }, @{ Kind = 'ideographic space' }, @{ Kind = 'bell control' }, @{ Kind = 'leading space' }, @{ Kind = 'too long (1025)' }
    ) {
        $edits = @((New-TestEdit add '/unresolved' @([pscustomobject]@{ id = 'open-1'; note = (Get-TestHostileText $Kind) })))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-TEXT-INVALID /unresolved/0/note'
    }

    It 'hostile text never reaches the plan: a rejected scenario throws, so no plan object is emitted' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/description' (Get-TestHostileText 'zero-width space'))))
        $r.Plan | Should -BeNullOrEmpty
        $r.Outputs | Should -Be 0
    }

    It 'enum and member comparisons are ordinal: <Name> is rejected, never treated as the valid value' -ForEach @(
        @{ Name = 'protocol with a zero-width space'; Path = '/workload/protocol'; Kind = 'tcp-zw' }
        @{ Name = 'protocol with a soft hyphen'; Path = '/workload/protocol'; Kind = 'tcp-sh' }
        @{ Name = 'listen with a zero-width space'; Path = '/instances/0/listen'; Kind = 'bind-zw' }
        @{ Name = 'mode with a soft hyphen'; Path = '/instances/1/mode'; Kind = 'client-sh' }
        @{ Name = 'family with a zero-width space'; Path = '/instances/1/bind/family'; Kind = 'ipv4-zw' }
        @{ Name = 'reachability upper case'; Path = '/reachability'; Kind = 'DIAGONAL' }
        @{ Name = 'verify with a zero-width space'; Path = '/workload/verify'; Kind = 'data-zw' }
    ) {
        $value = switch ($Kind) {
            'tcp-zw' { 't' + [char]0x200B + 'cp' }
            'tcp-sh' { 't' + [char]0x00AD + 'cp' }
            'bind-zw' { 'bi' + [char]0x200B + 'nd' }
            'client-sh' { 'cl' + [char]0x00AD + 'ient' }
            'ipv4-zw' { 'ipv' + [char]0x200B + '4' }
            'DIAGONAL' { 'DIAGONAL' }
            'data-zw' { 'da' + [char]0x200B + 'ta' }
        }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace $Path $value)))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.path -ceq $Path }).Count | Should -BeGreaterThan 0
    }

    It 'a peer instance id containing a soft hyphen does not resolve to the real server' {
        $peer = [pscustomobject]@{ instance = ('server' + [char]0x00AD + '-a') }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/1/peer' $peer)))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-PEER-UNRESOLVED /instances/1/peer/instance'
    }

    It 'a peer instance id that differs only by case does not resolve (ids are compared case-sensitively)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/1/peer' ([pscustomobject]@{ instance = 'SERVER-A' }))))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-PEER-UNRESOLVED /instances/1/peer/instance'
    }

    It 'safe extraArguments are appended to every instance after the workload tokens, ordered by canonical name (ordinal)' {
        $entries = @((New-TestExtra '-shardcount' '4'), (New-TestExtra '-MsgWaitAll' 'on'), (New-TestExtra '-Options' 'keepalive'))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit $entries))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        foreach ($id in 'server-a', 'client-b') {
            $argv = @((Get-TestInstance $r.Tree $id).argv)
            ($argv | Select-Object -Last 3) -join ' ' | Should -BeExactly '-MsgWaitAll:on -Options:keepalive -ShardCount:4'
            $argv[$argv.Count - 4] | Should -BeExactly '-StatusUpdate:5000'
        }
    }

    It 'the extraArguments order in the scenario does not change the argv (only the scenario hash differs)' {
        $a = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit @((New-TestExtra '-Options' 'keepalive'), (New-TestExtra '-MsgWaitAll' 'on'))))
        $b = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit @((New-TestExtra '-MsgWaitAll' 'on'), (New-TestExtra '-Options' 'keepalive'))))
        (ConvertTo-TestCanonJson $a.Tree.run) | Should -BeExactly (ConvertTo-TestCanonJson $b.Tree.run)
        $a.Tree.planSha256 | Should -Not -BeExactly $b.Tree.planSha256
    }

    It 'an empty extraArguments array adds no tokens and the argv equals the base argv' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit @()))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        (ConvertTo-TestCanonJson $r.Tree.run) | Should -BeExactly (ConvertTo-TestCanonJson $script:Base.Tree.run)
    }

    It 'extraArguments <Name> is SCN-ARGS-FORBIDDEN at /workload/extraArguments/0/<Field>' -ForEach @(
        @{ Name = 'forbidden option -Iterations'; Entry = { New-TestExtra '-Iterations' '2' }; Field = 'name' }
        @{ Name = 'forbidden option -Shutdown'; Entry = { New-TestExtra '-Shutdown' 'rude' }; Field = 'name' }
        @{ Name = 'translator-owned -Port'; Entry = { New-TestExtra '-Port' '4444' }; Field = 'name' }
        @{ Name = 'translator-owned -Target'; Entry = { New-TestExtra '-Target' '10.0.0.1' }; Field = 'name' }
        @{ Name = 'translator-owned -TimeLimit (case variant)'; Entry = { New-TestExtra '-timelimit' '5' }; Field = 'name' }
        @{ Name = 'an unknown option -Foo (default deny)'; Entry = { New-TestExtra '-Foo' 'bar' }; Field = 'name' }
        @{ Name = 'a console option -ConsoleVerbosity'; Entry = { New-TestExtra '-ConsoleVerbosity' '6' }; Field = 'name' }
        @{ Name = 'a file option -StatusFilename'; Entry = { New-TestExtra '-StatusFilename' 'x.csv' }; Field = 'name' }
        @{ Name = 'a name without the leading dash'; Entry = { New-TestExtra 'MsgWaitAll' 'on' }; Field = 'name' }
        @{ Name = 'a name with an embedded value'; Entry = { New-TestExtra '-MsgWaitAll:on' 'on' }; Field = 'name' }
        @{ Name = 'a value outside the list'; Entry = { New-TestExtra '-MsgWaitAll' 'maybe' }; Field = 'value' }
        @{ Name = 'a value with an injected option'; Entry = { New-TestExtra '-MsgWaitAll' 'on -Port:1' }; Field = 'value' }
        @{ Name = 'a value with a quote'; Entry = { New-TestExtra '-Options' 'keepalive"' }; Field = 'value' }
        @{ Name = 'a value with a zero-width space'; Entry = { New-TestExtra '-MsgWaitAll' ('o' + [char]0x200B + 'n') }; Field = 'value' }
        @{ Name = 'a digits value over its cap (-ShardCount 12345)'; Entry = { New-TestExtra '-ShardCount' '12345' }; Field = 'value' }
        @{ Name = 'a negative digits value'; Entry = { New-TestExtra '-ShardCount' '-1' }; Field = 'value' }
        @{ Name = 'an empty value'; Entry = { New-TestExtra '-ShardCount' '' }; Field = 'value' }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit @((& $Entry))))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain "SCN-ARGS-FORBIDDEN /workload/extraArguments/0/$Field"
    }

    It 'a name that carries a zero-width space is rejected at the name (free-text check or registry)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit @((New-TestExtra ('-Msg' + [char]0x200B + 'WaitAll') 'on'))))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.path -ceq '/workload/extraArguments/0/name' }).Count | Should -BeGreaterThan 0
    }

    It 'a duplicate option (names compare case-insensitively) is rejected at the later entry' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit @((New-TestExtra '-MsgWaitAll' 'on'), (New-TestExtra '-msgwaitall' 'off'))))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-ARGS-FORBIDDEN /workload/extraArguments/1/name'
    }

    It 'more than 64 extraArguments entries is SCN-LIMIT at /workload/extraArguments' {
        $entries = @(1..65 | ForEach-Object { New-TestExtra '-MsgWaitAll' 'on' })
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit $entries))
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-LIMIT /workload/extraArguments'
    }

    It 'every fault of a multi-fault extraArguments list is reported (not just the first)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit @((New-TestExtra '-Port' '1'), (New-TestExtra '-Foo' 'x'), (New-TestExtra '-ShardCount' '99999'))))
        $keys = Get-TestErrorKeys $r
        $keys | Should -Contain 'SCN-ARGS-FORBIDDEN /workload/extraArguments/0/name'
        $keys | Should -Contain 'SCN-ARGS-FORBIDDEN /workload/extraArguments/1/name'
        $keys | Should -Contain 'SCN-ARGS-FORBIDDEN /workload/extraArguments/2/value'
    }

    It 'an extraArguments entry with a non-string value or a missing member is an error under the entry' -ForEach @(
        @{ Name = 'integer value'; Entry = { [pscustomobject]@{ name = '-ShardCount'; value = 4 } } }
        @{ Name = 'missing value'; Entry = { [pscustomobject]@{ name = '-ShardCount' } } }
        @{ Name = 'missing name'; Entry = { [pscustomobject]@{ value = '4' } } }
        @{ Name = 'a bare string entry'; Entry = { '-ShardCount:4' } }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (Get-TestExtraEdit @((& $Entry))))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.path -like '/workload/extraArguments/0*' }).Count | Should -BeGreaterThan 0
    }
}

Describe 'Resolve-CtsScenarioPlan: plan shape, symbolic link-local, UDP and verdict inputs' -Tag 'S4', 'S4Translator' {
    It 'link-local pairs render the symbolic -Target:{ll:VM:LINK} placeholder, never a literal scope id' {
        $edits = @((New-TestEdit replace '/requires/linkLocal' 'verify'), (New-TestEdit replace '/instances/1/bind/family' 'linklocal'), (New-TestEdit replace '/instances/0/bind/family' 'linklocal'))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $client = Get-TestInstance $r.Tree 'client-b'
        @($client.argv) | Should -Contain '-Target:{ll:A:AB}'
        foreach ($token in @($client.argv)) { $token | Should -Not -Match '%' }
        $client.PSObject.Properties.Name -contains 'argvTemplate' | Should -BeTrue
    }

    It 'requires.linkLocal verify adds one non-mutating link-local discovery preflight step; none leaves preflight empty (pin 7)' {
        @($script:Base.Tree.setup.preflight).Count | Should -Be 0
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/requires/linkLocal' 'verify')))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.setup.preflight).Count | Should -Be 1
        $step = $r.Tree.setup.preflight[0]
        $step.kind | Should -BeExactly 'linkLocalDiscovery'
        $step.mutates | Should -BeFalse
        @($step.target) -join ',' | Should -BeExactly 'A,B'
    }

    It 'a requires shortfall against the lab address plan is SCN-ADDR-REQUIRES (ipv6Min 2 on a one-address lab)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/requires/ipv6Min' 2)))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-ADDR-REQUIRES' }).Count | Should -BeGreaterThan 0
    }
    It 'UDP omits -IO, -Pattern and -Transfer (TCP-only options), keeps -Protocol:udp, and rules are UDP (pinned as implemented)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/workload/protocol' 'udp')))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $argv = @((Get-TestInstance $r.Tree 'client-b').argv)
        $argv | Should -Contain '-Protocol:udp'
        foreach ($prefix in '-IO:', '-Pattern:', '-Transfer:') { @($argv | Where-Object { $_.StartsWith($prefix) }).Count | Should -Be 0 }
    }

    It 'a UDP plan carries exactly the UDP-NOT-LAUNCHABLE blocker and no approvals (not launchable)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/workload/protocol' 'udp')))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.blockers).Count | Should -Be 1
        $r.Tree.blockers[0].id | Should -BeExactly 'UDP-NOT-LAUNCHABLE'
        $r.Tree.blockers[0].note | Should -MatchExactly '^UDP is not launchable: '
        $r.Tree.blockers[0].note | Should -Match 'MediaStream'
        @($r.Tree.approvals.required).Count | Should -Be 0
        $r.Tree.planSha256 | Should -MatchExactly '^[0-9a-f]{64}$'
    }

    It 'a UDP plan stays usable for firewall rule generation: one UDP rule per VM, same scope and addresses as the TCP plan' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/workload/protocol' 'udp')))
        $udp = @($r.Tree.setup.firewall.rules | Where-Object { $_.vm -ceq 'A' -and $_.name -like '*ctsTraffic*' })
        $tcp = @($script:Base.Tree.setup.firewall.rules | Where-Object { $_.vm -ceq 'A' -and $_.name -like '*ctsTraffic*' })
        $udp.Count | Should -Be 1
        $tcp.Count | Should -Be 1
        $udp[0].name | Should -BeExactly 'ctsRel-ctsTraffic-UDP-4444-AB'
        (ConvertTo-TestCanonJson $udp[0].localAddress) | Should -BeExactly (ConvertTo-TestCanonJson $tcp[0].localAddress)
        (ConvertTo-TestCanonJson $udp[0].remoteAddress) | Should -BeExactly (ConvertTo-TestCanonJson $tcp[0].remoteAddress)
        $udp[0].localPort | Should -BeExactly $tcp[0].localPort
    }

    It 'a plan with blockers has empty approvals and no run approval, so nothing launchable can be derived (<Name>)' -ForEach @(
        @{ Name = 'unresolved only'; Edits = { @((New-TestEdit add '/unresolved' @([pscustomobject]@{ id = 'open-1'; note = 'decide the port policy' }))) }; Ids = 'open-1' }
        @{ Name = 'UDP only'; Edits = { @((New-TestEdit replace '/workload/protocol' 'udp')) }; Ids = 'UDP-NOT-LAUNCHABLE' }
        @{ Name = 'both'; Edits = { @((New-TestEdit replace '/workload/protocol' 'udp'), (New-TestEdit add '/unresolved' @([pscustomobject]@{ id = 'open-1'; note = 'decide the port policy' }))) }; Ids = 'both' }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario (& $Edits))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        @($r.Tree.blockers).Count | Should -BeGreaterThan 0
        if ($Ids -ceq 'both') { @($r.Tree.blockers).Count | Should -Be 2 } else { @($r.Tree.blockers | ForEach-Object { $_.id }) -join ',' | Should -BeExactly $Ids }
        @($r.Tree.approvals.required).Count | Should -Be 0
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') { Get-TestApproval $r.Tree $subject | Should -BeNullOrEmpty }
        @($r.Tree.approvals.PSObject.Properties.Name) -join ',' | Should -BeExactly 'required'
    }

    It 'blockers are bound by planSha256: removing the UDP blocker by hand would not reproduce the hash' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/workload/protocol' 'udp')))
        $r.Tree.planSha256 | Should -BeExactly (Get-TestPlanHash $r.Tree)
        $stripped = $r.Tree | ConvertTo-Json -Depth 50 | ConvertFrom-Json
        $stripped.blockers = @()
        Get-TestPlanHash $stripped | Should -Not -BeExactly $r.Tree.planSha256
    }

    It 'verdictInputs copy the thresholds verbatim and never evaluate them (no verdict members in the plan)' {
        $thresholds = [pscustomobject]@{ maxLeakBytes = 10; label = 'strict'; nested = [pscustomobject]@{ a = @(1, 2) } }
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/thresholds' $thresholds)))
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        (ConvertTo-TestCanonJson $r.Tree.verdictInputs.thresholds) | Should -BeExactly '{"label":"strict","maxLeakBytes":10,"nested":{"a":[1,2]}}'
        $text = ConvertTo-TestCanonJson $r.Tree
        foreach ($word in 'pass', 'fail', 'verdict', 'passed', 'failed') { $r.Tree.PSObject.Properties.Name | Should -Not -Contain $word }
        $text | Should -Not -Match '"(verdict|result|status)":"(pass|fail)'
    }

    It 'a thresholds value with a float is SCN-THRESH-NONCANON; a decimal string is fine' {
        $bad = Invoke-TestTranslate -ScenarioBytes ([Text.Encoding]::UTF8.GetBytes($script:BaseText.Replace('"watchdog":', '"thresholds": { "ratio": 0.5 }, "watchdog":')))
        $bad.Threw | Should -BeTrue
        @($bad.Errors | Where-Object { $_.code -ceq 'SCN-THRESH-NONCANON' }).Count | Should -BeGreaterThan 0
        $ok = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/thresholds' ([pscustomobject]@{ ratio = '0.5' }))))
        $ok.Threw | Should -BeFalse -Because (Get-TestErrorKeys $ok)
    }

    It 'absent thresholds give an empty verdictInputs object (no thresholds member is invented)' {
        (ConvertTo-TestCanonJson $script:Base.Tree.verdictInputs) | Should -BeExactly '{}'
    }

    It 'a threshold that the metrics would breach does not change success of translation or any non-threshold field' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/thresholds' ([pscustomobject]@{ maxLeakBytes = 0 }))))
        $r.Threw | Should -BeFalse
        (ConvertTo-TestCanonJson $r.Tree.run) | Should -BeExactly (ConvertTo-TestCanonJson $script:Base.Tree.run)
        (ConvertTo-TestCanonJson $r.Tree.setup) | Should -BeExactly (ConvertTo-TestCanonJson $script:Base.Tree.setup)
    }
}

Describe 'Resolve-CtsScenarioPlan: error reporting and hostile inputs fail closed' -Tag 'S4', 'S4Translator' {
    It 'all faults are reported together, sorted by path then code with ordinal comparison, without duplicates' {
        $edits = @(
            (New-TestEdit replace '/instances/0/port' 5985),
            (New-TestEdit replace '/description' (' ' + 'leading')),
            (New-TestEdit add '/surprise' 1),
            (New-TestEdit replace '/workload/protocol' 'sctp'))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        $r.Threw | Should -BeTrue
        $keys = Get-TestErrorKeys $r
        $keys | Should -Contain 'SCN-PORT-RESERVED /instances/0/port'
        $keys | Should -Contain 'SCN-TEXT-INVALID /description'
        $keys | Should -Contain 'SCN-UNKNOWN-MEMBER /surprise'
        @($r.Errors | Where-Object { $_.path -ceq '/workload/protocol' }).Count | Should -BeGreaterThan 0
        # Sort-Object is culture-aware; verify ordinal order explicitly.
        for ($i = 1; $i -lt $r.Errors.Count; $i++) {
            $pathOrder = [string]::CompareOrdinal([string]$r.Errors[$i - 1].path, [string]$r.Errors[$i].path)
            if ($pathOrder -eq 0) { [string]::CompareOrdinal([string]$r.Errors[$i - 1].code, [string]$r.Errors[$i].code) | Should -BeLessThan 0 }
            else { $pathOrder | Should -BeLessThan 0 }
        }
        @($keys | Select-Object -Unique).Count | Should -Be $keys.Count
    }

    It 'a forbidden extra argument is reported exactly once, at its own path (no duplicate errors)' {
        $extra = @([pscustomobject]@{ name = '-Iterations'; value = '5' })
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/workload/extraArguments' $extra)))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.path -ceq '/workload/extraArguments/0/name' }).Count | Should -Be 1
        @($r.Errors).Count | Should -Be 1
    }
    It 'every error has a non-empty code and message and a path that is empty or a JSON pointer' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/instances/0/port' 5985), (New-TestEdit add '/surprise' 1)))
        foreach ($error in @($r.Errors)) {
            $error.code | Should -MatchExactly '^SCN-[A-Z0-9-]+$'
            [string]$error.message | Should -Not -BeNullOrEmpty
            ([string]$error.path -eq '' -or ([string]$error.path).StartsWith('/')) | Should -BeTrue
        }
    }

    It 'a plan-level fault and a schema fault are reported together (mismatching architecture plus an unknown member)' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/surprise' 1))) -Override @{ binaryArchitecture = 'arm64' }
        $keys = Get-TestErrorKeys $r
        $keys | Should -Contain 'SCN-UNKNOWN-MEMBER /surprise'
        $keys | Should -Contain 'SCN-ARCH-MISMATCH /identity/binary/architecture'
    }

    It 'the exception is a CtsScenarioPlanException exposing Errors, and its text names the first code' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit add '/surprise' 1)))
        $inner = $r.ErrorRecord.Exception
        while ($inner.InnerException -and $inner.GetType().FullName -ne 'CtsReliability.CtsScenarioPlanException') { $inner = $inner.InnerException }
        $inner.GetType().FullName | Should -BeExactly 'CtsReliability.CtsScenarioPlanException'
        @($inner.Errors).Count | Should -BeGreaterThan 0
        $inner.Message | Should -Match 'SCN-UNKNOWN-MEMBER'
    }

    It 'hostile input <Name> fails closed with <Code> in under 5 seconds' -ForEach @(
        @{ Name = 'oversized (1 MiB + 1)'; Kind = 'big'; Code = 'SCN-JSON-TOO-LARGE' }
        @{ Name = 'nesting of 17 levels'; Kind = 'deep'; Code = 'SCN-JSON-TOO-DEEP' }
        @{ Name = 'duplicate member'; Kind = 'dup'; Code = 'SCN-JSON-DUPLICATE-KEY' }
        @{ Name = 'truncated JSON'; Kind = 'truncated'; Code = 'SCN-JSON-INVALID' }
        @{ Name = 'a JSON array root'; Kind = 'array'; Code = 'SCN-JSON-INVALID' }
        @{ Name = 'empty bytes'; Kind = 'empty'; Code = 'SCN-JSON-INVALID' }
        @{ Name = 'more than 10000 values'; Kind = 'many'; Code = 'SCN-JSON-TOO-LARGE' }
    ) {
        $bytes = switch ($Kind) {
            'big' { [Text.Encoding]::UTF8.GetBytes($script:BaseText + (' ' * 1048577)) }
            'deep' { [Text.Encoding]::UTF8.GetBytes($script:BaseText.Replace('"goal": "1B",', '"goal": "1B", "x": ' + ('[' * 17) + (']' * 17) + ',')) }
            'dup' { [Text.Encoding]::UTF8.GetBytes($script:BaseText.Replace('"goal": "1B",', '"goal": "1B", "goal": "1C",')) }
            'truncated' { [Text.Encoding]::UTF8.GetBytes('{"schemaVersion": 2,') }
            'array' { [Text.Encoding]::UTF8.GetBytes('[]') }
            'empty' { [byte[]]@() }
            'many' { [Text.Encoding]::UTF8.GetBytes($script:BaseText.Replace('"goal": "1B",', '"goal": "1B", "x": [' + ((1..10001) -join ',') + '],')) }
        }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-TestTranslate -ScenarioBytes ([byte[]]$bytes)
        $watch.Stop()
        $r.Threw | Should -BeTrue
        $r.Plan | Should -BeNullOrEmpty
        @($r.Errors | Where-Object { $_.code -ceq $Code }).Count | Should -BeGreaterThan 0 -Because (Get-TestErrorKeys $r)
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 5
    }

    It 'a UTF-8 BOM before a valid document is tolerated (current behaviour) but the raw bytes are what is hashed and approved' {
        $bom = [byte[]](@(0xEF, 0xBB, 0xBF) + @([Text.UTF8Encoding]::new($false).GetBytes($script:BaseText)))
        $r = Invoke-TestTranslate -ScenarioBytes $bom
        $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r)
        $r.Tree.identity.scenarioSha256 | Should -BeExactly (Get-TestSha256Hex $bom)
        $r.Tree.planSha256 | Should -Not -BeExactly $script:Base.Tree.planSha256
        (Get-TestApproval $r.Tree 'run').approvalSha256 | Should -Not -BeExactly (Get-TestApproval $script:Base.Tree 'run').approvalSha256
    }

    It 'invalid UTF-8 bytes fail closed' {
        $bytes = [byte[]](@([Text.UTF8Encoding]::new($false).GetBytes('{"schemaVersion": 2, "scenarioId": "')) + @(0xC3, 0x28) + @([Text.UTF8Encoding]::new($false).GetBytes('"}')))
        $r = Invoke-TestTranslate -ScenarioBytes $bytes
        $r.Threw | Should -BeTrue
        $r.Plan | Should -BeNullOrEmpty
    }

    It 'a legacy schemaVersion 1 scenario is rejected with SCN-SCHEMA-LEGACY' {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/schemaVersion' 1)))
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-SCHEMA-LEGACY' }).Count | Should -BeGreaterThan 0
    }

    It 'a null or empty lab or snapshot is an argument fault (never a plan)' -ForEach @(
        @{ Name = 'null lab'; Which = 'lab' }, @{ Name = 'empty snapshot'; Which = 'snapshot' }
    ) {
        $override = if ($Which -eq 'lab') { @{ labBytes = [byte[]]@() } } else { @{ snapshotBytes = [byte[]]@() } }
        $r = Invoke-TestTranslate -Override $override
        $r.Threw | Should -BeTrue
        $r.Plan | Should -BeNullOrEmpty
    }

    It 'a snapshot of another lab (labId mismatch) is SCN-SNAPSHOT-INVALID' {
        $other = New-CtsTestLab -VmCount 3 -Mutate { param($d) $d.labId = 'ctsrel-other' }
        $snapshotBytes = ConvertTo-CtsTestSnapshotBytes -Snapshot (New-CtsTestSnapshot -Definition $other)
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = $snapshotBytes }
        $r.Threw | Should -BeTrue
        Get-TestErrorKeys $r | Should -Contain 'SCN-SNAPSHOT-INVALID /identity/snapshotSha256'
    }

    It 'a snapshot lacking a lab VM is SCN-SNAPSHOT-INVALID (no silent partial plan)' {
        $r = Invoke-TestTranslate -Override @{ snapshotBytes = (Get-TestSnapshotBytes -VmCount 2) }
        $r.Threw | Should -BeTrue
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-SNAPSHOT-INVALID' }).Count | Should -BeGreaterThan 0
    }

    It 'a bad BinarySha256 (<Name>) is an argument fault, not a scenario error' -ForEach @(
        @{ Name = '63 characters'; Value = ('a' * 63) }, @{ Name = '65 characters'; Value = ('a' * 65) }, @{ Name = 'non-hex'; Value = ('g' * 64) },
        @{ Name = 'a trailing newline'; Value = (('a' * 64) + "`n") }, @{ Name = 'empty'; Value = '' }
    ) {
        $r = Invoke-TestTranslate -Override @{ binarySha256 = $Value }
        $r.Threw | Should -BeTrue
        $r.ErrorRecord.Exception.GetType().FullName | Should -Not -BeExactly 'CtsReliability.CtsScenarioPlanException'
    }

    It 'an unsafe RunId (<Name>) is an argument fault' -ForEach @(
        @{ Name = 'empty'; Value = '' }, @{ Name = 'path traversal'; Value = '..' }, @{ Name = 'a path separator'; Value = 'a\b' }, @{ Name = 'a space'; Value = 'run 1' },
        @{ Name = 'a device name'; Value = 'CON' }, @{ Name = 'an ADS colon'; Value = 'run:1' }, @{ Name = '65 characters'; Value = ('r' * 65) }, @{ Name = 'a trailing dot'; Value = 'run.' }
    ) {
        $r = Invoke-TestTranslate -Override @{ runId = $Value }
        $r.Threw | Should -BeTrue
        $r.ErrorRecord.Exception.GetType().FullName | Should -Not -BeExactly 'CtsReliability.CtsScenarioPlanException'
    }

    It 'an unsafe HostLabRoot (<Name>) is an argument fault' -ForEach @(
        @{ Name = 'relative'; Value = 'ctsReliability' }, @{ Name = 'traversal'; Value = 'C:\a\..\b' }, @{ Name = 'device prefix'; Value = '\\?\C:\ctsReliability' },
        @{ Name = 'UNC share'; Value = '\\server\share' }, @{ Name = 'empty'; Value = '' }
    ) {
        $r = Invoke-TestTranslate -Override @{ hostLabRoot = $Value }
        $r.Threw | Should -BeTrue
        $r.ErrorRecord.Exception.GetType().FullName | Should -Not -BeExactly 'CtsReliability.CtsScenarioPlanException'
    }

    It 'an invalid lab (lab id missing) is an argument fault or SCN fault, never a plan' {
        $broken = [Text.Encoding]::UTF8.GetBytes('{"labId": 5}')
        $r = Invoke-TestTranslate -Override @{ labBytes = $broken }
        $r.Threw | Should -BeTrue
        $r.Plan | Should -BeNullOrEmpty
    }

    It 'the translator is pure: it writes nothing to disk and calls no host command (source scan)' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SrcDir 'ScenarioTranslator.ps1'))
        foreach ($forbidden in 'Set-Content', 'Out-File', 'New-NetFirewallRule', 'Invoke-Command', 'Set-ItemProperty', 'Start-Process', 'Invoke-WebRequest', 'Get-NetAdapter', 'Test-Path', 'Get-Content', 'ReadAllBytes', 'ReadAllText') {
            ($text -split "`r?`n" | Where-Object { $_ -match "\b$forbidden\b" -and $_ -notmatch '^\s*#' }) | Should -HaveCount 0 -Because "the translator must not use $forbidden"
        }
    }
}

Describe 'Resolve-CtsScenarioPlan: contradictions pinned as implemented (schema wins over the contract text)' -Tag 'S4', 'S4Translator' {
    It 'pin 10 says -TransferBytes: the emitted token is the real ctsTraffic option -Transfer (and -TransferBytes is absent)' {
        $argv = @((Get-TestInstance $script:Base.Tree 'client-b').argv)
        $argv | Should -Contain '-Transfer:1073741824'
        @($argv | Where-Object { $_.StartsWith('-TransferBytes') }).Count | Should -Be 0
    }

    It 'the forge also emits -IO:<io>, which the contract argv list does not name' {
        @((Get-TestInstance $script:Base.Tree 'client-b').argv) | Should -Contain '-IO:iocp'
    }

    It 'pin 5 says family IPv6: the schema family enum is ipv4|ipv6|linklocal (lower case)' -ForEach @(
        @{ Family = 'ipv4'; Accepted = $true }, @{ Family = 'ipv6'; Accepted = $true }, @{ Family = 'IPv6'; Accepted = $false }, @{ Family = 'IPV4'; Accepted = $false }
    ) {
        $edits = @((New-TestEdit replace '/requires/ipv6Min' 1), (New-TestEdit replace '/instances/0/bind/family' $Family), (New-TestEdit replace '/instances/1/bind/family' $Family))
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario $edits)
        if ($Accepted) { $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r) }
        else { $r.Threw | Should -BeTrue }
    }

    It 'the contract lists requires.linkLocal "traffic": the schema accepts only none|verify' -ForEach @(
        @{ Value = 'none'; Accepted = $true }, @{ Value = 'verify'; Accepted = $true }, @{ Value = 'traffic'; Accepted = $false }
    ) {
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit replace '/requires/linkLocal' $Value)))
        if ($Accepted) { $r.Threw | Should -BeFalse -Because (Get-TestErrorKeys $r) }
        else { $r.Threw | Should -BeTrue; Get-TestErrorKeys $r | Should -Contain 'SCN-ENUM /requires/linkLocal' }
    }

    It 'the firewall fault code is SCN-FIREWALL-UNSUPPORTED (contract text says SCN-FW-UNSUPPORTED)' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SrcDir 'ScenarioTranslator.ps1'))
        $text | Should -Match 'SCN-FIREWALL-UNSUPPORTED'
        $text | Should -Not -Match 'SCN-FW-UNSUPPORTED'
    }

    It 'SCN-ADDR-PLAN-MISMATCH is named by the contract but cannot occur: the translator never receives a supplied address-plan hash' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SrcDir 'ScenarioTranslator.ps1'))
        $text | Should -Not -Match 'SCN-ADDR-PLAN-MISMATCH'
        $script:Base.Tree.identity.addressPlanSha256 | Should -MatchExactly '^[0-9a-f]{64}$'
    }

    It 'codes added beyond the contract list exist: SCN-TEXT-INVALID and SCN-SNAPSHOT-INVALID' {
        $translator = [IO.File]::ReadAllText((Join-Path $script:SrcDir 'ScenarioTranslator.ps1'))
        $schema = [IO.File]::ReadAllText((Join-Path $script:SrcDir 'ScenarioSchema.ps1'))
        $translator | Should -Match 'SCN-SNAPSHOT-INVALID'
        $schema | Should -Match 'SCN-TEXT-INVALID'
    }

    It 'the snapshot is IPv4-only: a snapshot whose adapter lacks the lab address is not cross-checked (no IP mismatch fault exists)' {
        $text = [IO.File]::ReadAllText((Join-Path $script:SrcDir 'ScenarioTranslator.ps1'))
        $text | Should -Not -Match 'SCN-ADDR-MISMATCH'
        $script:Base.Threw | Should -BeFalse
    }
}

Describe 'Resolve-CtsScenarioPlan: inferred mode (BS01)' -Tag 'S4', 'S4Translator' {
    It 'plans the client instance when its mode is omitted and the role is literally client' {
        $explicit = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @())
        $omitted = Invoke-TestTranslate -ScenarioBytes (New-TestScenario @((New-TestEdit remove '/instances/1/mode')))
        $explicit.Threw | Should -BeFalse
        $omitted.Threw | Should -BeFalse
        Get-TestInstance $explicit.Tree 'client-b' | Should -Not -BeNullOrEmpty
        Get-TestInstance $omitted.Tree 'client-b' | Should -Not -BeNullOrEmpty
    }
}