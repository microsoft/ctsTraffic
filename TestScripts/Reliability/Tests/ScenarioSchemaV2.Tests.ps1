#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Pester tests for the schemaVersion 2 scenario schema and the Resolve-CtsScenarioPlan translator (S2 data, S3/S4 behaviour).

.DESCRIPTION
    Purpose:
        Pins, from the reconciled plan (sections 2, 3, 6, 9 and the "Second review" rows), what the later S3/S4
        translator must do, using four data files under Tests\Fixtures\SchemaV2:
          - field-effect-manifest.json   every field of the base scenario, the plan pointers it must (or must not) change
          - negative-table.json          every rejected input, exact error code + path, and accepted boundary inputs
          - approval-vectors.json        golden SHA-256 values for the section 6 approval preimage and planSha256
          - canonical-json-vectors.json  golden canonical-JSON strings (section S13 rules)
        Two layers:
          1. DATA tests (tag SchemaV2Data) always run. They prove the data is self-consistent and sharp: every
             manifest edit really changes the base, every base leaf is covered, every negative row really mutates the base,
             the 9 spec-named codes all appear, the golden hashes recompute with an independent reference canonicalizer
             and every bound field flips the digest.
          2. TRANSLATOR tests (tag SchemaV2Translator) call Resolve-CtsScenarioPlan with the frozen signature
             (-ScenarioBytes -LabBytes -SnapshotBytes -Architecture -BinarySha256 -BinaryArchitecture -RunId -HostLabRoot).
             While that command does not exist in the CtsReliability module each one is reported as Skipped with an explicit
             reason (never as Passed). Once it exists they run for real and must pass.

    Preconditions:
        - PowerShell 7 + Pester 5 or later; ..\CtsReliability.psm1, ..\lab.v1.json, Tests\CtsTestLab.Fixture.ps1 and
          Tests\SchemaV2.Support.ps1 present. lab.local.json is never read.

    Post-conditions:
        - Nothing is written outside Pester's $TestDrive. No host, VM or network state is touched.
        - Fixture JSON files are only read.
#>

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    $fixtureDir = Join-Path $PSScriptRoot 'Fixtures\SchemaV2'
    $manifest = Get-Content -LiteralPath (Join-Path $fixtureDir 'field-effect-manifest.json') -Raw | ConvertFrom-Json
    $table = Get-Content -LiteralPath (Join-Path $fixtureDir 'negative-table.json') -Raw | ConvertFrom-Json
    $vectors = Get-Content -LiteralPath (Join-Path $fixtureDir 'approval-vectors.json') -Raw | ConvertFrom-Json
    $canon = Get-Content -LiteralPath (Join-Path $fixtureDir 'canonical-json-vectors.json') -Raw | ConvertFrom-Json

    $script:ManifestRows = @($manifest.rows | ForEach-Object { @{ Id = [string]$_.id; Row = $_ } })
    $script:ManifestEditRows = @($script:ManifestRows | Where-Object { $_.Row.kind -in 'effect', 'neutral', 'deferred', 'ambiguous' })
    $script:NegativeCases = @(Expand-TestRows -Rows $table.rows)
    $script:AcceptCases = @(Expand-TestRows -Rows $table.acceptRows)
    $script:CanonAccept = @($canon.accept | ForEach-Object { @{ Id = [string]$_.id; Vector = $_ } })
    $script:CanonReject = @($canon.rejectNumbers | ForEach-Object { @{ Id = [string]$_.id; Vector = $_ } })
    $script:Flips = @($vectors.flips | ForEach-Object { @{ Field = [string]$_.field; Flip = $_ } })
    $script:Subjects = @($vectors.subjects | ForEach-Object { @{ Subject = [string]$_.subject; Entry = $_ } })
    # Each Make block runs at test time (after BeforeAll) and returns the scenario bytes and/or translator input overrides.
    $script:FlipCases = @(
        @{ Name = 'runId'; Make = { @{ Override = @{ runId = 'run-0002' } } } }
        @{ Name = 'binary sha256'; Make = { @{ Override = @{ binarySha256 = 'b' * 64 } } } }
        @{ Name = 'scenarioVersion'; Make = { @{ Scenario = (Edit-TestJson -Json $script:BaseText -Edits @([pscustomobject]@{ op = 'replace'; path = '/scenarioVersion'; value = 7 })) } } }
        @{ Name = 'scenario bytes (whitespace only)'; Make = { @{ Scenario = [byte[]]($script:BaseBytes + [byte]10) } } }
        @{ Name = 'snapshot bytes (whitespace only)'; Make = { @{ Override = @{ snapshotBytes = [byte[]]((Get-TestSnapshotBytes -VmCount 3) + [byte]10) } } } }
        @{ Name = 'lab bytes (whitespace only)'; Make = { @{ Override = @{ labBytes = [byte[]]((New-CtsTestLabBytes -VmCount 3) + [byte]10) } } } }
        @{ Name = 'watchdogMs'; Make = { @{ Scenario = (Edit-TestJson -Json $script:BaseText -Edits @([pscustomobject]@{ op = 'replace'; path = '/watchdog/watchdogMs'; value = 7000000 })) } } }
        @{ Name = 'architecture'; Make = { @{ Override = @{ architecture = 'arm64'; binaryArchitecture = 'arm64'; snapshotArchitecture = 'arm64' } } } }
    )
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:FixtureDir = Join-Path $PSScriptRoot 'Fixtures\SchemaV2'
    $script:BaseBytes = [IO.File]::ReadAllBytes((Join-Path $script:FixtureDir 'base.scenario.json'))
    $script:BaseText = [Text.UTF8Encoding]::new($false).GetString($script:BaseBytes)
    $script:BaseTree = $script:BaseText | ConvertFrom-Json
    $script:Manifest = Get-Content -LiteralPath (Join-Path $script:FixtureDir 'field-effect-manifest.json') -Raw | ConvertFrom-Json
    $script:Table = Get-Content -LiteralPath (Join-Path $script:FixtureDir 'negative-table.json') -Raw | ConvertFrom-Json
    $script:Vectors = Get-Content -LiteralPath (Join-Path $script:FixtureDir 'approval-vectors.json') -Raw | ConvertFrom-Json
    $script:SpecCodes = 'SCN-SCHEMA-LEGACY', 'SCN-UNKNOWN-MEMBER', 'SCN-ADDR-REQUIRES', 'SCN-ARCH-MISMATCH',
    'SCN-LISTEN-UNSPECIFIED', 'SCN-LISTEN-MALFORMED', 'SCN-PORT-CONFLICT', 'SCN-THRESH-NONCANON'

    $script:Module = Get-Module CtsReliability
    $script:HasTranslator = [bool](& $script:Module { Get-Command -Name Resolve-CtsScenarioPlan -CommandType Function -ErrorAction SilentlyContinue })
    $script:SkipReason = 'TODO-S3-S4-TRANSLATOR: Resolve-CtsScenarioPlan is not defined in the CtsReliability module yet (S3/S4 not landed); this test runs for real once it exists.'

    $script:SnapshotCache = @{}
    function ConvertFrom-TestJsonCaseSensitive([string]$Json) {
        # Case-sensitive keys need -AsHashtable (PS 6+); on Windows PowerShell 5.1 a case-colliding text returns $null.
        if ($PSVersionTable.PSVersion.Major -ge 6) { return (ConvertFrom-Json -InputObject $Json -AsHashtable) }
        try { return (ConvertFrom-Json -InputObject $Json) } catch { return $null }
    }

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
        # Never throws: returns @{ Threw; Plan; Outputs; ErrorRecord; Errors } so a test can assert on both outcomes.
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
            return @{ Threw = $false; Plan = $(if ($out.Count -ge 1) { $out[0] } else { $null }); Outputs = $out.Count; ErrorRecord = $null; Errors = @() }
        }
        catch {
            $errors = Get-TestScenarioErrors -ErrorRecord $_
            return @{ Threw = $true; Plan = $null; Outputs = 0; ErrorRecord = $_; Errors = $errors }
        }
    }

    function ConvertTo-TestOverride([object]$Inputs) {
        $o = @{}
        if ($null -eq $Inputs) { return $o }
        foreach ($p in $Inputs.PSObject.Properties) {
            if ($p.Value -is [pscustomobject]) {
                $inner = @{}
                foreach ($q in $p.Value.PSObject.Properties) { $inner[$q.Name] = $q.Value }
                $o[$p.Name] = $inner
            }
            else { $o[$p.Name] = $p.Value }
        }
        return $o
    }

    function Get-TestChangedPointers {
        # Pointers that differ from the baseline plan, minus the always-allowed hash/approval pointers.
        param($BaseTree, $OtherTree)
        @(Compare-TestPlan -Before $BaseTree -After $OtherTree | ForEach-Object { $_.Pointer })
    }

    function Test-TestUnderAny([string]$Pointer, [object[]]$Prefixes) {
        foreach ($prefix in (Get-TestItems $Prefixes)) { if (Test-TestPointerUnder $Pointer ([string]$prefix)) { return $true } }
        return $false
    }

    function Get-TestApprovalEntries($Tree) {
        $node = Get-TestNode -Tree $Tree -Pointer '/approvals/required'
        if ($null -eq $node) { return @() }
        return @($node)
    }

    function Get-TestSubjectDigests($Tree) {
        $map = [ordered]@{}
        foreach ($entry in (Get-TestApprovalEntries $Tree)) { $map[[string]$entry.subject] = [string]$entry.approvalSha256 }
        return $map
    }

    function Get-TestCanonHashes([string]$CanonText) {
        # canon may or may not end with "\n" (the spec line is ambiguous); a recompute may match either form.
        @{
            Plain    = Get-TestSha256Hex -Bytes (ConvertTo-TestUtf8 $CanonText)
            Newline  = Get-TestSha256Hex -Bytes (ConvertTo-TestUtf8 ($CanonText + "`n"))
        }
    }
}

Describe 'SchemaV2 base scenario fixture' -Tag 'SchemaV2', 'SchemaV2Data' {
    It 'is schemaVersion 2 and carries none of the removed members' {
        $script:BaseTree.schemaVersion | Should -Be 2
        foreach ($removed in 'architecture', 'scope', 'topology', 'addressPlan', 'leakSnapshots', 'baseline', 'mode', 'safety', 'unresolved') {
            $script:BaseTree.PSObject.Properties[$removed] | Should -BeNullOrEmpty -Because "'$removed' must not exist in a v2 scenario"
        }
    }

    It 'names exactly the participants A and B over the single link AB (C is a non-participant of the 3-VM lab)' {
        (@($script:BaseTree.participants | ForEach-Object { $_.vm }) -join ',') | Should -Be 'A,B'
        (@($script:BaseTree.links | ForEach-Object { $_.linkId }) -join ',') | Should -Be 'AB'
    }

    It 'is canonicalizable (integers only, so a translator can hash and embed it)' {
        { ConvertTo-TestCanonJson $script:BaseTree } | Should -Not -Throw
    }
}

Describe 'SchemaV2 field-effect manifest (data)' -Tag 'SchemaV2', 'SchemaV2Data' {
    BeforeAll {
        $script:BaseLeaves = @(Get-TestLeafPointers $script:BaseTree)
        $script:NegativeIds = @($script:Table.rows | ForEach-Object { [string]$_.id })
    }

    It 'has unique row ids and only known kinds' {
        $ids = @($script:Manifest.rows | ForEach-Object { [string]$_.id })
        @($ids | Group-Object | Where-Object Count -GT 1 | ForEach-Object Name) | Should -BeNullOrEmpty
        @($script:Manifest.rows | Where-Object { $_.kind -notin 'effect', 'neutral', 'deferred', 'ambiguous', 'structural' } | ForEach-Object id) | Should -BeNullOrEmpty
    }

    It 'covers every leaf of the base scenario with at least one row (a new unclassified field cannot slip in)' {
        $uncovered = @($script:BaseLeaves | Where-Object {
                $leaf = $_
                -not (@($script:Manifest.rows | ForEach-Object { $_.covers }) | Where-Object { Test-TestPointerUnder $leaf ([string]$_) })
            })
        $uncovered | Should -BeNullOrEmpty -Because "uncovered base leaves: $($uncovered -join ', ')"
    }

    It 'declares the always-allowed pointers the translator tests ignore' {
        @($script:Manifest.alwaysAllowedPointerPrefixes) | Should -Contain '/identity/scenarioSha256'
        @($script:Manifest.alwaysAllowedPointerPrefixes) | Should -Contain '/approvals'
        @($script:Manifest.alwaysAllowedPointerSuffixes) | Should -Contain '/planSha256'
    }

    It '<Id>: row is well-formed and its edits really change the base inside its covered fields' -ForEach $script:ManifestRows {
        $row = $Row
        (Get-TestItems $row.covers).Count | Should -BeGreaterThan 0
        foreach ($cover in (Get-TestItems $row.covers)) {
            @($script:BaseLeaves | Where-Object { Test-TestPointerUnder $_ ([string]$cover) }).Count | Should -BeGreaterThan 0 -Because "covers '$cover' must name a real base field"
        }
        switch ([string]$row.kind) {
            'effect' { ((Get-TestItems $row.must).Count + (Get-TestItems $row.mustAny).Count) | Should -BeGreaterThan 0 -Because 'an effect row must name at least one plan pointer it changes' }
            'neutral' { $row.PSObject.Properties['allowed'] | Should -Not -BeNullOrEmpty; (Get-TestItems $row.allowed).Count | Should -Be 0 }
            'deferred' { (Get-TestItems $row.forbidden).Count | Should -BeGreaterThan 0 }
            'structural' {
                [string]$row.negativeRef | Should -Not -BeNullOrEmpty
                $script:NegativeIds | Should -Contain ([string]$row.negativeRef)
            }
        }
        foreach ($pointer in @((Get-TestItems $row.must) + (Get-TestItems $row.mustAny) + (Get-TestItems $row.allowed) + (Get-TestItems $row.forbidden))) {
            ([string]$pointer).StartsWith('/') | Should -BeTrue -Because "plan pointer '$pointer' must be a JSON pointer"
        }
        if ($row.kind -ne 'structural') {
            (Get-TestItems $row.edits).Count | Should -BeGreaterThan 0
            $edited = [Text.UTF8Encoding]::new($false).GetString((Edit-TestJson -Json $script:BaseText -Edits $row.edits)) | ConvertFrom-Json
            $changed = @(Compare-TestPlan -Before $script:BaseTree -After $edited)
            $changed.Count | Should -BeGreaterThan 0 -Because 'the edit must actually change the scenario'
            foreach ($change in $changed) {
                Test-TestUnderAny $change.Pointer ((Get-TestItems $row.covers) + (Get-TestItems $row.introduces)) | Should -BeTrue -Because "changed '$($change.Pointer)' must lie inside the covered (or introduced) fields"
            }
        }
    }
}

Describe 'SchemaV2 negative table (data)' -Tag 'SchemaV2', 'SchemaV2Data' {
    It 'has unique row ids' {
        @($script:Table.rows + $script:Table.acceptRows | Group-Object id | Where-Object Count -GT 1 | ForEach-Object Name) | Should -BeNullOrEmpty
    }

    It 'names every spec-defined code at least once' {
        $codes = @($script:Table.rows | ForEach-Object { $_.expect } | ForEach-Object { $_.code; $_.codeAnyOf })
        foreach ($code in $script:SpecCodes) { $codes | Should -Contain $code }
    }

    It 'exercises unknown members at all 16 levels of the schema, including the root' {
        $row = @($script:Table.rows | Where-Object id -EQ 'unknown-member-at')[0]
        @($row.variants).Count | Should -Be 16
        @($row.variants | Select-Object -Unique).Count | Should -Be 16
    }

    It '<Name>: mutates the base (or only the translator inputs) and states a checkable expectation' -ForEach $script:NegativeCases {
        $row = $Row
        $bytes = New-TestScenarioBytes -BaseText $script:BaseText -Row $row
        $changedBase = (Get-TestSha256Hex -Bytes $bytes) -ne (Get-TestSha256Hex -Bytes $script:BaseBytes)
        $mutates = ($row.PSObject.Properties['edits'] -and (Get-TestItems $row.edits).Count -gt 0) -or $row.PSObject.Properties['rawReplace'] -or $row.PSObject.Properties['rawText'] -or $row.PSObject.Properties['generate']
        if ($mutates) { $changedBase | Should -BeTrue -Because 'a negative row must alter the base scenario' }
        else {
            $changedBase | Should -BeFalse
            $row.PSObject.Properties['inputs'] | Should -Not -BeNullOrEmpty -Because 'a row without a scenario mutation must override a translator input'
        }
        if ($row.PSObject.Properties['generate'] -and $row.generate.kind -eq 'oversize') { $bytes.Length | Should -BeGreaterThan 1MB }
        $hasExpect = $row.PSObject.Properties['expect'] -and @($row.expect).Count -gt 0
        $hasThrow = $row.PSObject.Properties['expectThrow'] -and $row.expectThrow
        ($hasExpect -or $hasThrow) | Should -BeTrue
        $expectations = @(); if ($hasExpect) { $expectations = @($row.expect) }
        foreach ($expect in $expectations) {
            $selectors = @('code', 'codeAnyOf', 'codePattern' | Where-Object { $expect.PSObject.Properties[$_] })
            $selectors.Count | Should -Be 1 -Because 'exactly one of code/codeAnyOf/codePattern per expectation'
            if ($expect.PSObject.Properties['code']) { [string]$expect.code | Should -Match '^SCN-[A-Z0-9-]+$' }
            foreach ($c in @($expect.codeAnyOf)) { if ($null -ne $c) { [string]$c | Should -Match '^SCN-[A-Z0-9-]+$' } }
            if ($expect.PSObject.Properties['codePattern']) { { [regex]::new([string]$expect.codePattern) } | Should -Not -Throw }
        }
    }

    It '<Name>: accept row mutates the base or is the explicit control' -ForEach $script:AcceptCases {
        $row = $Row
        $bytes = New-TestScenarioBytes -BaseText $script:BaseText -Row $row
        $changed = (Get-TestSha256Hex -Bytes $bytes) -ne (Get-TestSha256Hex -Bytes $script:BaseBytes)
        if ((Get-TestItems $row.edits).Count -gt 0) { $changed | Should -BeTrue }
        $hasCheck = $row.PSObject.Properties['planContains'] -or $row.PSObject.Properties['thresholdsVerbatim'] -or $row.PSObject.Properties['note']
        $hasCheck | Should -BeTrue -Because 'every accept row must say what the produced plan is checked for'
    }
}

Describe 'SchemaV2 canonical JSON reference vectors (data)' -Tag 'SchemaV2', 'SchemaV2Data' {
    It '<Id>: the reference canonicalizer reproduces the hand-derived string' -ForEach $script:CanonAccept {
        $parsed = ConvertFrom-TestJsonCaseSensitive $Vector.input
        if ($null -eq $parsed -and $Vector.input -ne 'null') { Set-ItResult -Skipped -Because 'this JSON text has keys differing only by case, which needs ConvertFrom-Json -AsHashtable (PowerShell 6+)'; return }
        (ConvertTo-TestCanonJson $parsed) | Should -BeExactly ([string]$Vector.canonical)
    }

    It '<Id>: a number outside the canonical subset is rejected' -ForEach $script:CanonReject {
        { ConvertTo-TestCanonJson $Vector.value } | Should -Throw
    }

    It 'orders keys by UTF-8 bytes, not UTF-16 code units, and does not fold case (ordinal dictionary: runs on Windows PowerShell 5.1 too)' {
        $dictionary = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $dictionary['b'] = 1
        $dictionary['a'] = 2
        $dictionary['B'] = 3
        (ConvertTo-TestCanonJson $dictionary) | Should -BeExactly '{"B":3,"a":2,"b":1}'
    }

    It 'reference canonicalizer: U+E000 sorts before U+10000 (UTF-8 order; UTF-16 code unit order would reverse them)' {
        $dictionary = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $dictionary[[char]::ConvertFromUtf32(0x10000)] = 2
        $dictionary[[string][char]0xE000] = 1
        $dictionary['z'] = 0
        $expected = '{"z":0,"' + [char]0xE000 + '":1,"' + [char]::ConvertFromUtf32(0x10000) + '":2}'
        (ConvertTo-TestCanonJson $dictionary) | Should -BeExactly $expected
    }

    It 'product canonicalizer (ConvertTo-CtsCanonicalJson) uses the same UTF-8 key order on this edition' {
        $dictionary = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        $dictionary[[char]::ConvertFromUtf32(0x10000)] = 2
        $dictionary[[string][char]0xE000] = 1
        $dictionary['z'] = 0
        $expected = '{"z":0,"' + [char]0xE000 + '":1,"' + [char]::ConvertFromUtf32(0x10000) + '":2}'
        (& $script:Module { param($d) ConvertTo-CtsCanonicalJson $d } $dictionary) | Should -BeExactly $expected
        (& $script:Module { param($d) ConvertTo-CtsCanonicalJson $d } ([ordered]@{ b = 1; a = 2 })) | Should -BeExactly '{"a":2,"b":1}'
    }

    It 'orders keys by UTF-8 bytes, not UTF-16 code units, and does not fold case (JSON text; needs -AsHashtable)' {
        $parsed = ConvertFrom-TestJsonCaseSensitive '{"b":1,"a":2,"B":3}'
        if ($null -eq $parsed) { Set-ItResult -Skipped -Because 'needs ConvertFrom-Json -AsHashtable (PowerShell 6+) to keep keys that differ only by case'; return }
        (ConvertTo-TestCanonJson $parsed) | Should -BeExactly '{"B":3,"a":2,"b":1}'
    }
}

Describe 'SchemaV2 approval vectors (data)' -Tag 'SchemaV2', 'SchemaV2Data' {
    It 'baseline preimage has exactly the section 6 members and no mode' {
        $names = @($script:Vectors.baseline.preimage.PSObject.Properties.Name | Sort-Object)
        $expected = @('approvalSchemaVersion', 'subject', 'scenarioId', 'scenarioVersion', 'scenarioSha256', 'labSha256', 'addressPlanSha256', 'snapshotSha256', 'architecture', 'binary', 'runId', 'planSha256', 'watchdogMs', 'subjectDigest') | Sort-Object
        ($names -join ',') | Should -BeExactly ($expected -join ',')
        @($script:Vectors.baseline.preimage.binary.PSObject.Properties.Name | Sort-Object) -join ',' | Should -BeExactly 'architecture,sha256'
    }

    It 'baseline canonical string and SHA-256 recompute from the preimage' {
        $canon = ConvertTo-TestCanonJson $script:Vectors.baseline.preimage
        $canon | Should -BeExactly ([string]$script:Vectors.baseline.canonical)
        (Get-TestSha256Hex -Bytes (ConvertTo-TestUtf8 $canon)) | Should -BeExactly ([string]$script:Vectors.baseline.sha256)
    }

    It '<Subject>: subject vector recomputes and the four subjects have four distinct digests' -ForEach $script:Subjects {
        $pre = $script:Vectors.baseline.preimage | ConvertTo-Json -Depth 5 | ConvertFrom-Json
        $pre.subject = $Subject
        $canon = ConvertTo-TestCanonJson $pre
        $canon | Should -BeExactly ([string]$Entry.canonical)
        $digest = Get-TestSha256Hex -Bytes (ConvertTo-TestUtf8 $canon)
        $digest | Should -BeExactly ([string]$Entry.sha256)
        @($script:Vectors.subjects | ForEach-Object { $_.sha256 } | Select-Object -Unique).Count | Should -Be 4
    }

    It 'flipping <Field> changes the digest (every bound field is bound)' -ForEach $script:Flips {
        $flippedDigest = [string]$Flip.sha256
        $flippedDigest | Should -Not -BeExactly ([string]$script:Vectors.baseline.sha256)
        # Apply the flip to the baseline preimage, so a vector that changes a different (or an extra) member fails.
        $pre = $script:Vectors.baseline.preimage | ConvertTo-Json -Depth 5 | ConvertFrom-Json
        $path = ([string]$Field).Split('.')
        $target = $pre
        for ($i = 0; $i -lt $path.Count - 1; $i++) { $target = $target.($path[$i]) }
        $target.PSObject.Properties[$path[-1]] | Should -Not -BeNullOrEmpty -Because "'$Field' must be a bound member"
        $target.($path[-1]) = $Flip.value
        $canon = ConvertTo-TestCanonJson $pre
        $canon | Should -BeExactly ([string]$Flip.canonical)
        (Get-TestSha256Hex -Bytes (ConvertTo-TestUtf8 $canon)) | Should -BeExactly $flippedDigest
        $canon | Should -Not -BeExactly ([string]$script:Vectors.baseline.canonical)
    }

    It 'covers all 14 bound members with a flip (approvalSchemaVersion included)' {
        $fields = @($script:Vectors.flips | ForEach-Object { $_.field })
        foreach ($name in $script:Vectors.baseline.preimage.PSObject.Properties.Name) {
            if ($name -eq 'binary') { ($fields -contains 'binary.sha256') -and ($fields -contains 'binary.architecture') | Should -BeTrue }
            else { $fields | Should -Contain $name }
        }
    }

    It 'planSha256 is the digest of the plan WITHOUT approvals; approvals never feed it' {
        $plan = $script:Vectors.planCore.plan
        $plan.PSObject.Properties['approvals'] | Should -BeNullOrEmpty
        $canon = ConvertTo-TestCanonJson $plan
        $canon | Should -BeExactly ([string]$script:Vectors.planCore.canonical)
        (Get-TestSha256Hex -Bytes (ConvertTo-TestUtf8 $canon)) | Should -BeExactly ([string]$script:Vectors.planCore.planSha256)
        $withApprovals = $plan | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $withApprovals | Add-Member -NotePropertyName approvals -NotePropertyValue $script:Vectors.planCore.approvalsExample -Force
        $withApprovals.approvals | Should -Not -BeNullOrEmpty
        $stripped = $withApprovals | ConvertTo-Json -Depth 20 | ConvertFrom-Json
        $stripped.PSObject.Properties.Remove('approvals')
        (Get-TestSha256Hex -Bytes (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $stripped))) | Should -BeExactly ([string]$script:Vectors.planCore.planSha256)
    }
}

Describe 'Resolve-CtsScenarioPlan: schema v2 accept rows' -Tag 'SchemaV2', 'SchemaV2Translator' {
    BeforeAll { if ($script:HasTranslator) { $script:Base = Invoke-TestTranslate } }

    It 'plans the base scenario and returns exactly one plan' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $script:Base.Threw | Should -BeFalse -Because (($script:Base.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        $script:Base.Outputs | Should -Be 1
    }

    It 'binds identity.scenarioSha256 to the SHA-256 of the exact scenario bytes' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $tree = ConvertTo-TestPlanTree $script:Base.Plan
        ([string]$tree.identity.scenarioSha256).ToLowerInvariant() | Should -BeExactly (Get-TestSha256Hex -Bytes $script:BaseBytes)
    }

    It '<Name>: is accepted and the plan shows the accepted value' -ForEach $script:AcceptCases {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $row = $Row
        $bytes = New-TestScenarioBytes -BaseText $script:BaseText -Row $row
        $r = Invoke-TestTranslate -ScenarioBytes $bytes -Override (ConvertTo-TestOverride $row.inputs)
        $r.Threw | Should -BeFalse -Because (($r.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        $tree = ConvertTo-TestPlanTree $r.Plan
        $canon = ConvertTo-TestCanonJson $tree
        foreach ($needle in (Get-TestItems $row.planContains)) { $canon.Contains([string]$needle) | Should -BeTrue -Because "the plan must contain $needle" }
        if ($row.PSObject.Properties['thresholdsVerbatim']) {
            $submitted = ([Text.UTF8Encoding]::new($false).GetString($bytes) | ConvertFrom-Json).thresholds
            $submitted | Should -Not -BeNullOrEmpty -Because 'the accept row must actually submit thresholds'
            $expected = ConvertTo-TestCanonJson $submitted
            $verdict = ConvertTo-TestCanonJson (Get-TestNode -Tree $tree -Pointer '/verdictInputs')
            $verdict.Contains($expected) | Should -BeTrue -Because 'thresholds are opaque and are emitted verbatim in verdictInputs'
        }
    }
}

Describe 'Resolve-CtsScenarioPlan: negative table (exact code + path, all errors reported, no partial plan)' -Tag 'SchemaV2', 'SchemaV2Translator' {
    It '<Name>: is rejected with the table''s code and path' -ForEach $script:NegativeCases {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $row = $Row
        $r = Invoke-TestTranslate -ScenarioBytes (New-TestScenarioBytes -BaseText $script:BaseText -Row $row) -Override (ConvertTo-TestOverride $row.inputs)
        $r.Threw | Should -BeTrue -Because 'the input must be refused'
        $r.Outputs | Should -Be 0 -Because 'a refusal must not emit a partial plan'
        if ($row.PSObject.Properties['expectThrow'] -and $row.expectThrow -and -not $row.PSObject.Properties['expect']) { return }
        $r.ErrorRecord.Exception.GetType().Name | Should -Match 'CtsScenarioPlanException' -Because 'refusals are CtsScenarioPlanException with an errors[] list'
        $r.Errors | Should -Not -BeNullOrEmpty -Because 'the exception must carry errors[]'
        foreach ($e in @($r.Errors)) {
            [string]$e.code | Should -Match '^SCN-[A-Z0-9-]+$'
            [string]$e.message | Should -Not -BeNullOrEmpty
        }
        $missing = @()
        foreach ($expect in (Get-TestItems $row.expect)) {
            $hit = @($r.Errors | Where-Object { Test-TestErrorMatch -TranslatorError $_ -Expect $expect })
            if ($hit.Count -eq 0) { $missing += ($expect | ConvertTo-Json -Compress -Depth 4) }
        }
        $actual = (@($r.Errors | ForEach-Object { "$($_.code)@$($_.path)" }) -join '; ')
        $missing | Should -BeNullOrEmpty -Because "missing expectation(s) $($missing -join ' | '); actual errors: $actual"
        if ($row.PSObject.Properties['exactCount'] -and $row.exactCount) { @($r.Errors).Count | Should -Be (Get-TestItems $row.expect).Count -Because "actual errors: $actual" }
    }
}

Describe 'Resolve-CtsScenarioPlan: field-effect manifest' -Tag 'SchemaV2', 'SchemaV2Translator' {
    BeforeAll { if ($script:HasTranslator) { $script:BaseTreePlan = ConvertTo-TestPlanTree (Invoke-TestTranslate).Plan } }

    It '<Id> (<Row.kind>): the plan reacts exactly as the manifest says' -ForEach $script:ManifestEditRows {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $row = $Row
        $bytes = Edit-TestJson -Json $script:BaseText -Edits $row.edits
        $r = Invoke-TestTranslate -ScenarioBytes $bytes
        $r.Threw | Should -BeFalse -Because (($r.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        $tree = ConvertTo-TestPlanTree $r.Plan
        $all = Get-TestChangedPointers -BaseTree $script:BaseTreePlan -OtherTree $tree
        $all | Should -Contain '/identity/scenarioSha256' -Because 'any byte change of the scenario changes its hash'
        if ($row.kind -eq 'ambiguous') { return }
        $changed = @($all | Where-Object { -not (Test-TestAlwaysAllowedPointer -Pointer $_ -Manifest $script:Manifest) })
        $text = "changed pointers: $($changed -join ', ')"
        if ($row.kind -eq 'neutral') { $changed | Should -BeNullOrEmpty -Because "a plan-neutral field must change nothing else; $text"; return }
        if ($row.kind -eq 'effect') { $changed.Count | Should -BeGreaterThan 0 -Because 'an effect field must change the plan' }
        foreach ($prefix in (Get-TestItems $row.must)) {
            @($changed | Where-Object { Test-TestPointerUnder $_ ([string]$prefix) }).Count | Should -BeGreaterThan 0 -Because "'$prefix' must change; $text"
        }
        if ((Get-TestItems $row.mustAny).Count -gt 0) {
            @($changed | Where-Object { Test-TestUnderAny $_ $row.mustAny }).Count | Should -BeGreaterThan 0 -Because "one of $((Get-TestItems $row.mustAny) -join ', ') must change; $text"
        }
        if ($row.PSObject.Properties['allowed']) {
            foreach ($pointer in $changed) { Test-TestUnderAny $pointer $row.allowed | Should -BeTrue -Because "'$pointer' is outside the allowed set $((Get-TestItems $row.allowed) -join ', ')" }
        }
        foreach ($pointer in $changed) { Test-TestUnderAny $pointer $row.forbidden | Should -BeFalse -Because "'$pointer' must not change for this field" }
    }
}

Describe 'Resolve-CtsScenarioPlan: determinism, parity and 3-VM subset' -Tag 'SchemaV2', 'SchemaV2Translator' {
    BeforeAll {
        if ($script:HasTranslator) {
            $script:Plan1 = Invoke-TestTranslate
            $script:Plan2 = Invoke-TestTranslate
        }
    }

    It 'is deterministic: identical inputs give byte-identical canonical plans' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $script:Plan1.Threw | Should -BeFalse
        (ConvertTo-TestCanonJson (ConvertTo-TestPlanTree $script:Plan1.Plan)) | Should -BeExactly (ConvertTo-TestCanonJson (ConvertTo-TestPlanTree $script:Plan2.Plan))
        if ($script:Plan1.Plan -is [string]) { $script:Plan1.Plan | Should -BeExactly $script:Plan2.Plan }
    }

    It 'a different runId changes identity.runId and never the topology or addresses' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $other = Invoke-TestTranslate -Override @{ runId = 'run-0002' }
        $other.Threw | Should -BeFalse
        $changed = Get-TestChangedPointers -BaseTree (ConvertTo-TestPlanTree $script:Plan1.Plan) -OtherTree (ConvertTo-TestPlanTree $other.Plan)
        $changed | Should -Contain '/identity/runId'
        @($changed | Where-Object { (Test-TestPointerUnder $_ '/topology') -or (Test-TestPointerUnder $_ '/addresses') }) | Should -BeNullOrEmpty
    }

    It 'amd64 vs arm64: the plans differ only at the pin 12 pointers (binary sha256 and scenario hash are NOT exempt)' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $arm = Invoke-TestTranslate -Override @{ architecture = 'arm64'; binaryArchitecture = 'arm64'; snapshotArchitecture = 'arm64' }
        $arm.Threw | Should -BeFalse -Because (($arm.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        $a = ConvertTo-TestPlanTree $script:Plan1.Plan
        $b = ConvertTo-TestPlanTree $arm.Plan
        $diffs = @(Compare-TestPlan -Before $a -After $b)
        $pointers = @($diffs | ForEach-Object { $_.Pointer })
        foreach ($required in '/identity/architecture', '/identity/binary/architecture', '/identity/snapshotSha256', '/planSha256') { $pointers | Should -Contain $required }
        # plan-reconciled.md pin 12: arm64 vs amd64 may differ only here; nothing else is exempt.
        $pin12 = @('^/identity/architecture$', '^/identity/binary/architecture$', '^/identity/snapshotSha256$', '^/topology/vms/[0-9]+/architecture$',
            '^/planSha256$', '^/approvals/required/[0-9]+/(subjectDigest|approvalSha256)$')
        $unexpected = @($pointers | Where-Object { $p = $_; -not (@($pin12 | Where-Object { $p -cmatch $_ }).Count -gt 0) })
        $unexpected | Should -BeNullOrEmpty -Because "undeclared architecture differences: $($unexpected -join ', ')"
        $pointers | Should -Not -Contain '/identity/binary/sha256'
        $pointers | Should -Not -Contain '/identity/scenarioSha256'
    }

    It 'amd64 vs arm64 parity control: a different binary sha256 IS flagged by the comparison, so the parity test above would catch a leak' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $other = Invoke-TestTranslate -Override @{ binarySha256 = ('b' * 64) }
        $other.Threw | Should -BeFalse -Because (($other.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        $pointers = @(Compare-TestPlan -Before (ConvertTo-TestPlanTree $script:Plan1.Plan) -After (ConvertTo-TestPlanTree $other.Plan) | ForEach-Object { $_.Pointer })
        $pointers | Should -Contain '/identity/binary/sha256'
    }

    It 'the plan comparison is ordinal: a member renamed only by case is reported as removed and added' {
        $before = '{"identity":{"runId":"r"}}' | ConvertFrom-Json
        $after = '{"identity":{"RunId":"r"}}' | ConvertFrom-Json
        $pointers = @(Compare-TestPlan -Before $before -After $after | ForEach-Object { $_.Pointer })
        $pointers.Count | Should -Be 2
        $pointers -ccontains '/identity/runId' | Should -BeTrue
        $pointers -ccontains '/identity/RunId' | Should -BeTrue
    }

    It '3-VM lab: the same G1B scenario plans C as a non-participant and leaves run and collect equal to the 2-VM plan' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $two = Invoke-TestTranslate -VmCount 2
        $two.Threw | Should -BeFalse -Because (($two.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        $three = ConvertTo-TestPlanTree $script:Plan1.Plan
        $twoTree = ConvertTo-TestPlanTree $two.Plan
        (ConvertTo-TestCanonJson (Get-TestNode -Tree $three -Pointer '/topology/nonParticipants')) | Should -BeExactly '["C"]'
        (ConvertTo-TestCanonJson (Get-TestNode -Tree $twoTree -Pointer '/topology/nonParticipants')) | Should -BeExactly '[]'
        (ConvertTo-TestCanonJson (Get-TestNode -Tree $three -Pointer '/run')) | Should -BeExactly (ConvertTo-TestCanonJson (Get-TestNode -Tree $twoTree -Pointer '/run'))
        (ConvertTo-TestCanonJson (Get-TestNode -Tree $three -Pointer '/collect')) | Should -BeExactly (ConvertTo-TestCanonJson (Get-TestNode -Tree $twoTree -Pointer '/collect'))
        $text = ConvertTo-TestCanonJson $three
        foreach ($foreign in '192.168.2.', '192.168.3.', 'fd00:2:', 'fd00:3:') {
            $text.Contains($foreign) | Should -BeFalse -Because "no address of the AC/BC links ($foreign) may leak into an AB-only plan"
        }
    }
}

Describe 'Resolve-CtsScenarioPlan: approvals and hash binding' -Tag 'SchemaV2', 'SchemaV2Translator' {
    BeforeAll {
        if ($script:HasTranslator) {
            $script:ApprBase = Invoke-TestTranslate
            $script:ApprTree = ConvertTo-TestPlanTree $script:ApprBase.Plan
            $script:ApprDigests = Get-TestSubjectDigests $script:ApprTree
        }
    }

    It 'lists the four approval subjects, each with a 64-hex approvalSha256' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $script:ApprBase.Threw | Should -BeFalse
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binary') {
            $script:ApprDigests.Keys | Should -Contain $subject
            $script:ApprDigests[$subject] | Should -Match '^[0-9a-fA-F]{64}$'
        }
        @($script:ApprDigests.Values | Select-Object -Unique).Count | Should -Be 4 -Because 'the subject is part of every preimage'
    }

    It 'the digests are identical for identical inputs' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $again = Get-TestSubjectDigests (ConvertTo-TestPlanTree (Invoke-TestTranslate).Plan)
        foreach ($subject in $script:ApprDigests.Keys) { $again[$subject] | Should -BeExactly $script:ApprDigests[$subject] }
    }

    It 'changing <Name> changes every subject digest' -ForEach $script:FlipCases {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $made = & $Make
        $scenario = if ($made.ContainsKey('Scenario')) { $made.Scenario } else { $script:BaseBytes }
        $override = if ($made.ContainsKey('Override')) { $made.Override } else { @{} }
        $r = Invoke-TestTranslate -ScenarioBytes $scenario -Override $override
        $r.Threw | Should -BeFalse -Because (($r.Errors | ForEach-Object { "$($_.code) $($_.path)" }) -join '; ')
        $digests = Get-TestSubjectDigests (ConvertTo-TestPlanTree $r.Plan)
        @($script:ApprDigests.Keys).Count | Should -Be 4
        foreach ($subject in $script:ApprDigests.Keys) {
            $digests[$subject] | Should -Match '^[0-9a-fA-F]{64}$' -Because "the '$subject' digest must exist after changing $Name"
            $digests[$subject] | Should -Not -BeExactly $script:ApprDigests[$subject] -Because "$Name is bound by the '$subject' approval"
        }
    }

    It 'planSha256 is the SHA-256 of the canonical plan without approvals' {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $stored = Get-TestNode -Tree $script:ApprTree -Pointer '/approvals/planSha256'
        if ($null -eq $stored) { $stored = Get-TestNode -Tree $script:ApprTree -Pointer '/planSha256' }
        $stored | Should -Not -BeNullOrEmpty -Because 'the translator must emit planSha256 at /approvals/planSha256 or /planSha256 (the translator is present, so this is a hard assertion)'
        $core = $script:ApprTree | ConvertTo-Json -Depth 50 | ConvertFrom-Json
        $core.PSObject.Properties.Remove('approvals')
        $core.PSObject.Properties.Remove('planSha256')
        $hashes = Get-TestCanonHashes (ConvertTo-TestCanonJson $core)
        ([string]$stored).ToLowerInvariant() | Should -BeIn @($hashes.Plain, $hashes.Newline)
    }

    It '<Subject>: approvalSha256 recomputes from the plan fields via the section 6 preimage' -ForEach @(
        @{ Subject = 'run' }, @{ Subject = 'networkApply' }, @{ Subject = 'firewall' }, @{ Subject = 'binary' }) {
        if (-not $script:HasTranslator) { Set-ItResult -Skipped -Because $script:SkipReason; return }
        $entry = @(Get-TestApprovalEntries $script:ApprTree | Where-Object { $_.subject -eq $Subject })[0]
        $entry | Should -Not -BeNullOrEmpty -Because "approvals.required[] must list the '$Subject' subject"
        $planSha = Get-TestNode -Tree $script:ApprTree -Pointer '/approvals/planSha256'
        if ($null -eq $planSha) { $planSha = Get-TestNode -Tree $script:ApprTree -Pointer '/planSha256' }
        $watchdog = Get-TestNode -Tree $script:ApprTree -Pointer '/run/watchdog/watchdogMs'
        if ($null -eq $watchdog) { $watchdog = Get-TestNode -Tree $script:ApprTree -Pointer '/run/watchdogMs' }
        $subjectDigest = $entry.PSObject.Properties['subjectDigest'].Value
        if ($null -eq $subjectDigest -and $Subject -eq 'firewall') { $subjectDigest = Get-TestNode -Tree $script:ApprTree -Pointer '/setup/firewall/ruleSetSha256' }
        $planSha | Should -Not -BeNullOrEmpty -Because 'the translator is present, so planSha256 must be locatable at /approvals/planSha256 or /planSha256'
        $watchdog | Should -Not -BeNullOrEmpty -Because 'the translator is present, so watchdogMs must be locatable at /run/watchdog/watchdogMs or /run/watchdogMs'
        $subjectDigest | Should -Not -BeNullOrEmpty -Because "the '$Subject' approval must carry a subjectDigest (firewall: or /setup/firewall/ruleSetSha256)"
        $id = $script:ApprTree.identity
        $preimage = [ordered]@{
            approvalSchemaVersion = 1; subject = $Subject; scenarioId = $id.scenarioId; scenarioVersion = $id.scenarioVersion
            scenarioSha256 = $id.scenarioSha256; labSha256 = $id.labSha256; addressPlanSha256 = $id.addressPlanSha256
            snapshotSha256 = $id.snapshotSha256; architecture = $id.architecture
            binary = [ordered]@{ sha256 = $id.binary.sha256; architecture = $id.binary.architecture }
            runId = $id.runId; planSha256 = $planSha; watchdogMs = $watchdog; subjectDigest = $subjectDigest
        }
        $hashes = Get-TestCanonHashes (ConvertTo-TestCanonJson $preimage)
        ([string]$entry.approvalSha256).ToLowerInvariant() | Should -BeIn @($hashes.Plain, $hashes.Newline)
    }
}

Describe 'Resolve-CtsScenarioPlan: availability guard' -Tag 'SchemaV2', 'SchemaV2Translator' {
    It 'reports a skip with a reason, not a pass, while the translator is absent' {
        if ($script:HasTranslator) {
            (& $script:Module { (Get-Command Resolve-CtsScenarioPlan).Parameters.Keys }) | Should -Contain 'ScenarioBytes'
            (& $script:Module { (Get-Command Resolve-CtsScenarioPlan).Parameters.Keys }) | Should -Not -Contain 'Mode'
            return
        }
        Set-ItResult -Skipped -Because $script:SkipReason
    }
}
