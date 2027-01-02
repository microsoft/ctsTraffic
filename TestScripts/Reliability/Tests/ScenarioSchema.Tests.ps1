#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
.SYNOPSIS
    Pester 5 tests for the schemaVersion 2 scenario schema function (slice S3), written from the reconciled spec only.

.DESCRIPTION
    Purpose:
        Pins the behaviour of the module-internal Test-CtsScenarioSchema (S3 only, not the S4 translator):
        every negative-table row is rejected with its exact SCN-* code and JSON-pointer path, every accept row
        gives zero errors, schemaVersion 1 is exactly one SCN-SCHEMA-LEGACY at /schemaVersion, removed members are
        SCN-UNKNOWN-MEMBER, all independent faults are reported (sorted, no duplicates), lab-dependent checks run
        only when a lab definition is supplied, the object form agrees with the bytes form, thresholds are an opaque
        pass-through that is never evaluated, and the function never throws for content problems.
        Rows come from Fixtures\SchemaV2\negative-table.json (S2, with the loose expectations tightened by
        Fixtures\SchemaV2\s3-schema-table.json "tighten") plus the S3 rows in that second file. The same file's
        interface (a [byte[]] ScenarioBytes set, an object Scenario set and an optional lab Definition, returning
        { code; path; message } items) is the forge's published S3 interface; the spec pins only the codes.
        A dot-sourced helper library is not involved beyond SchemaV2.Support.ps1 and CtsTestLab.Fixture.ps1.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ with Pester 5.
        - SchemaV2.Support.ps1, CtsTestLab.Fixture.ps1 and the Fixtures\SchemaV2 files next to this script.
        - Imports CtsReliability.psm1 (the schema function is module-internal and is called through module scope).

    Post-conditions:
        - Nothing is written outside Pester's $TestDrive. No host, VM or network state is touched, and the lab
          definitions are built in memory (lab.local.json is never read).
#>

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    function New-TestEdit([string]$Op, [string]$Path, $Value) { [pscustomobject]@{ op = $Op; path = $Path; value = $Value } }
    $fixtureDir = Join-Path $PSScriptRoot 'Fixtures\SchemaV2'
    $s2 = Get-Content -LiteralPath (Join-Path $fixtureDir 'negative-table.json') -Raw | ConvertFrom-Json
    $s3 = Get-Content -LiteralPath (Join-Path $fixtureDir 's3-schema-table.json') -Raw | ConvertFrom-Json
    $manifest = Get-Content -LiteralPath (Join-Path $fixtureDir 'field-effect-manifest.json') -Raw | ConvertFrom-Json
    $exclude = @($s3.excludeS2Ids | ForEach-Object { [string]$_ })

    $negative = New-Object System.Collections.Generic.List[object]
    foreach ($row in $s2.rows) {
        if ($exclude -contains [string]$row.id) { continue }
        if ($row.PSObject.Properties['inputs'] -or $row.PSObject.Properties['expectThrow']) { continue }
        $tight = $s3.tighten.PSObject.Properties[[string]$row.id]
        if ($tight) {
            $copy = [ordered]@{}
            foreach ($p in $row.PSObject.Properties) { $copy[$p.Name] = $p.Value }
            $copy['expect'] = $tight.Value.expect
            $row = [pscustomobject]$copy
        }
        $negative.Add($row)
    }
    foreach ($row in $s3.rows) { $negative.Add($row) }
    $script:SchemaNegative = @(Expand-TestRows -Rows $negative.ToArray())

    $accept = New-Object System.Collections.Generic.List[object]
    foreach ($row in $s2.acceptRows) { $accept.Add($row) }
    foreach ($row in $s3.acceptRows) { $accept.Add($row) }
    $script:SchemaAccept = @(Expand-TestRows -Rows $accept.ToArray())

    $script:SchemaManifestRows = @($manifest.rows | Where-Object { $_.kind -in 'effect', 'neutral', 'deferred', 'ambiguous' } | ForEach-Object { @{ Id = [string]$_.id; Row = $_ } })
    $script:TightenIds = @($s3.tighten.PSObject.Properties | ForEach-Object { @{ Id = $_.Name } })
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:FixtureDir = Join-Path $PSScriptRoot 'Fixtures\SchemaV2'
    $script:Module = Get-Module CtsReliability
    $script:Utf8 = [Text.UTF8Encoding]::new($false)
    $script:BaseBytes = [IO.File]::ReadAllBytes((Join-Path $script:FixtureDir 'base.scenario.json'))
    $script:BaseText = $script:Utf8.GetString($script:BaseBytes)
    $script:S2Table = Get-Content -LiteralPath (Join-Path $script:FixtureDir 'negative-table.json') -Raw | ConvertFrom-Json
    $script:LegacyDir = Join-Path $PSScriptRoot 'Fixtures\LegacyG1b'

    # 3-VM lab, one address per family (the cap), the 2-VM lab, and an in-memory multi-address lab that bypasses the cap.
    $script:Lab3 = New-CtsTestLab -VmCount 3
    $script:Lab2 = New-CtsTestLab -VmCount 2
    $script:LabMulti = New-CtsTestLab -VmCount 3 -Ipv4Count 2 -Ipv6Count 2

    function Invoke-TestSchema {
        # Returns @{ Threw; Exception; Errors }. A throw is rethrown unless -AllowThrow, because an empty Errors
        # from a failed call would satisfy "no errors" and "no error of code X" assertions.
        param([byte[]]$Bytes, $Object, $Definition, [switch]$UseObject, [switch]$AllowThrow)
        $result = @{ Threw = $false; Exception = $null; Errors = @() }
        try {
            $result.Errors = @(& $script:Module {
                    param($Bytes, $Object, $Definition, $UseObject, $HasDefinition)
                    $splat = @{}
                    if ($HasDefinition) { $splat['Definition'] = $Definition }
                    if ($UseObject) { Test-CtsScenarioSchema -Scenario $Object @splat } else { Test-CtsScenarioSchema -ScenarioBytes $Bytes @splat }
                } $Bytes $Object $Definition $UseObject.IsPresent ($null -ne $Definition))
        } catch {
            if (-not $AllowThrow) { throw }
            $result.Threw = $true
            $result.Exception = $_
        }
        return $result
    }

    function Format-TestErrors($Errors) {
        $lines = @($Errors | ForEach-Object { '{0} {1}' -f $_.code, $_.path })
        if ($lines.Count -eq 0) { return '<no errors>' }
        return ($lines -join '; ')
    }

    function Assert-TestSchemaShape($Result) {
        $Result.Threw | Should -BeFalse -Because "the schema function never throws for content problems ($($Result.Exception))"
        foreach ($e in $Result.Errors) {
            (@($e.PSObject.Properties.Name | Sort-Object) -join ',') | Should -BeExactly 'code,message,path'
            ([string]$e.code) | Should -MatchExactly '^SCN-[A-Z0-9-]+$'
            ($e.path -is [string]) | Should -BeTrue
            ($e.path -eq '' -or $e.path.StartsWith('/')) | Should -BeTrue -Because "path '$($e.path)' must be an RFC 6901 pointer"
            ([string]$e.message) | Should -Not -BeNullOrEmpty
        }
    }

    function Assert-TestExpectations($Result, $Row) {
        $dump = Format-TestErrors $Result.Errors
        foreach ($expect in @($Row.expect)) {
            $hits = @($Result.Errors | Where-Object { Test-TestErrorMatch -TranslatorError $_ -Expect $expect })
            $hits.Count | Should -BeGreaterThan 0 -Because "expected $($expect | ConvertTo-Json -Compress -Depth 5) in: $dump"
        }
        if ($Row.PSObject.Properties['exactCount'] -and $Row.exactCount) {
            $Result.Errors.Count | Should -Be @($Row.expect).Count -Because "independent faults only; got: $dump"
        }
    }

    function ConvertTo-TestHashtable($Node) {
        # Parsed-JSON tree to nested ordered hashtables and object[] (what ConvertFrom-Json -AsHashtable gives on PS 6+).
        if ($null -eq $Node -or $Node -is [string] -or $Node -is [ValueType]) { return $Node }
        if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [System.Collections.IDictionary] -and $Node -isnot [pscustomobject]) {
            $list = New-Object System.Collections.Generic.List[object]
            foreach ($item in $Node) { $list.Add((ConvertTo-TestHashtable $item)) }
            return , $list.ToArray()
        }
        $table = [ordered]@{}
        foreach ($p in $Node.PSObject.Properties) { $table[$p.Name] = ConvertTo-TestHashtable $p.Value }
        return $table
    }

    function Get-TestPairs($Errors) { @($Errors | ForEach-Object { '{0}|{1}' -f $_.code, $_.path } | Sort-Object) }

    function Edit-TestBase {
        param([object[]]$Edits)
        return , (Edit-TestJson -Json $script:BaseText -Edits $Edits)
    }
    function New-TestEdit([string]$Op, [string]$Path, $Value) { [pscustomobject]@{ op = $Op; path = $Path; value = $Value } }
}

Describe 'Test-CtsScenarioSchema: interface and result shape' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'exists inside the module and is not exported' {
        ($script:Module.ExportedFunctions.Keys -contains 'Test-CtsScenarioSchema') | Should -BeFalse
        $present = & $script:Module { [bool](Get-Command -Name Test-CtsScenarioSchema -CommandType Function -ErrorAction SilentlyContinue) }
        $present | Should -BeTrue
    }

    It 'has a Bytes set (ScenarioBytes) and an Object set (Scenario), an optional Definition, and no mode or snapshot input' {
        $command = & $script:Module { Get-Command -Name Test-CtsScenarioSchema -CommandType Function }
        @($command.ParameterSets.Name | Sort-Object) | Should -Be @('Bytes', 'Object')
        $command.Parameters.ContainsKey('ScenarioBytes') | Should -BeTrue
        $command.Parameters.ContainsKey('Scenario') | Should -BeTrue
        $command.Parameters.ContainsKey('Definition') | Should -BeTrue
        $command.Parameters['Definition'].Attributes.Where({ $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should -Not -Contain $true
        foreach ($removed in 'Mode', 'Snapshot', 'SnapshotBytes', 'Architecture') { $command.Parameters.ContainsKey($removed) | Should -BeFalse -Because "$removed belongs to the translator (S4), not the schema" }
    }

    It 'the dispatching and migrating helpers of the old design do not exist' {
        $names = & $script:Module { @('ConvertTo-CtsScenarioV2', 'Test-CtsScenarioV2', 'ConvertTo-CtsScenarioVersion') | Where-Object { Get-Command -Name $_ -ErrorAction SilentlyContinue } }
        @($names).Count | Should -Be 0
    }

    It 'throws for a null or empty argument (and only for those)' {
        { & $script:Module { Test-CtsScenarioSchema -ScenarioBytes $null } } | Should -Throw
        # Empty bytes: the forge's stated interface throws, the implementation reports SCN-JSON-INVALID; both are non-silent.
        $empty = Invoke-TestSchema -Bytes ([byte[]]@()) -AllowThrow
        if (-not $empty.Threw) { @($empty.Errors).Count | Should -BeGreaterThan 0 }
        { & $script:Module { Test-CtsScenarioSchema -Scenario $null } } | Should -Throw
    }

    It 'accepts the base scenario: bytes with a lab, bytes without a lab, and the parsed object, returning an empty result' {
        foreach ($lab in $script:Lab3, $script:Lab2, $null) {
            $r = Invoke-TestSchema -Bytes $script:BaseBytes -Definition $lab
            $r.Threw | Should -BeFalse
            $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
        }
        $object = $script:BaseText | ConvertFrom-Json
        $r = Invoke-TestSchema -Object $object -Definition $script:Lab3 -UseObject
        $r.Threw | Should -BeFalse
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'every error has exactly the lower-case members code, path, message with an SCN-* code and a JSON pointer' {
        $bytes = Edit-TestBase @(
            (New-TestEdit 'add' '/bogus' 1), (New-TestEdit 'replace' '/instances/0/port' 445), (New-TestEdit 'replace' '/watchdog/watchdogMs' 1000))
        $r = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        $r.Errors.Count | Should -BeGreaterThan 0
        Assert-TestSchemaShape $r
    }

    It 'the module version of the function is the only schema authority: Test-CtsScenario has no -Mode parameter' {
        (Get-Command Test-CtsScenario).Parameters.ContainsKey('Mode') | Should -BeFalse
    }
}

Describe 'Test-CtsScenarioSchema: schemaVersion 1 is legacy' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'the base scenario edited to schemaVersion 1 returns exactly one SCN-SCHEMA-LEGACY at /schemaVersion' {
        $bytes = Edit-TestBase @(New-TestEdit 'replace' '/schemaVersion' 1)
        foreach ($lab in $script:Lab3, $null) {
            $r = Invoke-TestSchema -Bytes $bytes -Definition $lab
            Assert-TestSchemaShape $r
            $r.Errors.Count | Should -Be 1 -Because (Format-TestErrors $r.Errors)
            $r.Errors[0].code | Should -BeExactly 'SCN-SCHEMA-LEGACY'
            $r.Errors[0].path | Should -BeExactly '/schemaVersion'
        }
    }

    It '<File> (a real legacy preset) returns exactly one SCN-SCHEMA-LEGACY at /schemaVersion, from bytes and from the parsed object' -ForEach @(
        @{ File = 'g1b-clean-baseline.v1.json' }, @{ File = 'g1b-clean-baseline.v2.json' }) {
        $path = Join-Path $script:LegacyDir $File
        Test-Path -LiteralPath $path | Should -BeTrue -Because 'the legacy fixtures live in Tests\Fixtures\LegacyG1b'
        $bytes = [IO.File]::ReadAllBytes($path)
        $viaBytes = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        $viaObject = Invoke-TestSchema -Object ((Get-Content -LiteralPath $path -Raw) | ConvertFrom-Json) -Definition $script:Lab3 -UseObject
        foreach ($r in $viaBytes, $viaObject) {
            $r.Threw | Should -BeFalse
            $r.Errors.Count | Should -Be 1 -Because (Format-TestErrors $r.Errors)
            $r.Errors[0].code | Should -BeExactly 'SCN-SCHEMA-LEGACY'
            $r.Errors[0].path | Should -BeExactly '/schemaVersion'
        }
    }
}

Describe 'Test-CtsScenarioSchema: negative table (exact code and JSON pointer, all faults reported)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'every tighten id names a real S2 row (a typo would silently loosen a row)' -ForEach $script:TightenIds {
        @($script:S2Table.rows | Where-Object { [string]$_.id -eq $Id }).Count | Should -Be 1
    }

    It '<Name>: is rejected with the table''s code and path' -ForEach $script:SchemaNegative {
        $bytes = New-TestScenarioBytes -BaseText $script:BaseText -Row $Row
        $r = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3 -AllowThrow:($bytes.Length -eq 0)
        if ($bytes.Length -eq 0) {
            # An empty document is either an argument error or SCN-JSON-INVALID; the spec does not choose.
            ($r.Threw -or @($r.Errors | Where-Object { $_.code -cmatch '^SCN-[A-Z0-9-]+$' }).Count -gt 0) | Should -BeTrue
            return
        }
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -BeGreaterThan 0 -Because 'the row must be rejected'
        Assert-TestExpectations $r $Row
    }

    It '<Name>: the same rejection without a lab definition when the fault is lab-independent' -ForEach @(
        @{ Name = 'unknown member'; Edits = @((New-TestEdit 'add' '/bogus' 1)); Code = 'SCN-UNKNOWN-MEMBER'; Path = '/bogus' }
        @{ Name = 'listen malformed'; Edits = @((New-TestEdit 'replace' '/instances/0/listen' 'ANY')); Code = 'SCN-LISTEN-MALFORMED'; Path = '/instances/0/listen' }
        @{ Name = 'listen unspecified'; Edits = @((New-TestEdit 'remove' '/instances/0/listen')); Code = 'SCN-LISTEN-UNSPECIFIED'; Path = '/instances/0/listen' }
        @{ Name = 'port reserved'; Edits = @((New-TestEdit 'replace' '/instances/0/port' 3389)); Code = 'SCN-PORT-RESERVED'; Path = '/instances/0/port' }
        @{ Name = 'port invalid'; Edits = @((New-TestEdit 'replace' '/instances/0/port' 1023)); Code = 'SCN-PORT-INVALID'; Path = '/instances/0/port' }
        @{ Name = 'required missing'; Edits = @((New-TestEdit 'remove' '/watchdog')); Code = 'SCN-REQUIRED-MISSING'; Path = '/watchdog' }
        @{ Name = 'peer dangling'; Edits = @((New-TestEdit 'replace' '/instances/1/peer' ([pscustomobject]@{ instance = 'nope' }))); Code = 'SCN-PEER-UNRESOLVED'; Path = $null }
        @{ Name = 'watchdog low'; Edits = @((New-TestEdit 'replace' '/watchdog/watchdogMs' 1000)); Code = 'SCN-WATCHDOG-LOW'; Path = $null }
    ) {
        $r = Invoke-TestSchema -Bytes (Edit-TestBase $Edits) -Definition $null
        Assert-TestSchemaShape $r
        @($r.Errors | Where-Object { $_.code -ceq $Code -and ($null -eq $Path -or $_.path -ceq $Path) }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: accept table (zero errors)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It '<Name>: is accepted with no errors' -ForEach $script:SchemaAccept {
        $bytes = New-TestScenarioBytes -BaseText $script:BaseText -Row $Row
        $r = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        $r.Threw | Should -BeFalse
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'field-effect manifest <Id> (<Row.kind>): its edit is a schema-valid scenario' -ForEach $script:SchemaManifestRows {
        $bytes = Edit-TestJson -Json $script:BaseText -Edits $Row.edits
        $r = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        $r.Threw | Should -BeFalse
        # A changed iteration count legitimately moves the derived watchdog budget; every other fault is a defect.
        $others = @($r.Errors | Where-Object { $_.code -cne 'SCN-WATCHDOG-LOW' })
        $others.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: workload.stopAfterIterations' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'accepts <Value>' -ForEach @(@{ Value = 1 }, @{ Value = 100 }) {
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' '/workload/stopAfterIterations' $Value)) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'rejects <Name> at /workload/stopAfterIterations' -ForEach @(
        @{ Name = '0'; Value = 0 }, @{ Name = '101'; Value = 101 }, @{ Name = '-1'; Value = -1 }
        @{ Name = 'a string'; Value = '5' }, @{ Name = 'a fraction'; Value = 1.5 }, @{ Name = 'null'; Value = $null }
    ) {
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' '/workload/stopAfterIterations' $Value)) -Definition $script:Lab3
        Assert-TestSchemaShape $r
        @($r.Errors | ForEach-Object { $_.path }) | Should -Be @('/workload/stopAfterIterations') -Because (Format-TestErrors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: removed members are unknown members' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It '<Member> at <Path> is SCN-UNKNOWN-MEMBER' -ForEach @(
        @{ Member = 'architecture'; Path = '/architecture'; Value = 'amd64' }
        @{ Member = 'scope'; Path = '/scope'; Value = ([pscustomobject]@{ architecture = 'amd64' }) }
        @{ Member = 'topology'; Path = '/topology'; Value = ([pscustomobject]@{ vmCount = 2 }) }
        @{ Member = 'addressPlan'; Path = '/addressPlan'; Value = ([pscustomobject]@{ ipv4Count = 1 }) }
        @{ Member = 'leakSnapshots'; Path = '/leakSnapshots'; Value = @('S0') }
        @{ Member = 'baseline'; Path = '/baseline'; Value = ([pscustomobject]@{ id = 'g1b' }) }
        @{ Member = 'mode'; Path = '/mode'; Value = 'acceptance' }
        @{ Member = 'safety'; Path = '/safety'; Value = ([pscustomobject]@{}) }
        @{ Member = 'instrumentation.architecture'; Path = '/instrumentation/architecture'; Value = 'amd64' }
        @{ Member = 'workload.serverArguments'; Path = '/workload/serverArguments'; Value = @('-Listen:*') }
        @{ Member = 'workload.clientArguments'; Path = '/workload/clientArguments'; Value = @('-Target:x') }
    ) {
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' $Path $Value)) -Definition $script:Lab3
        Assert-TestSchemaShape $r
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-UNKNOWN-MEMBER' -and ($_.path -ceq $Path -or $_.path.StartsWith($Path + '/')) }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $r.Errors)
        $r.Errors.Count | Should -BeGreaterThan 0
    }

    It 'a bad schemaVersion returns only that error, never the unknown members beside it' -ForEach @(3, 0, 'x') {
        $bytes = Edit-TestBase @((New-TestEdit 'replace' '/schemaVersion' $_), (New-TestEdit 'add' '/bogus' 1), (New-TestEdit 'remove' '/watchdog'))
        $r = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -Be 1 -Because (Format-TestErrors $r.Errors)
        $r.Errors[0].path | Should -BeExactly '/schemaVersion'
    }
}

Describe 'Test-CtsScenarioSchema: all independent faults are reported, sorted by path then code' -Tag 'SchemaV2', 'SchemaV2Schema' {
    BeforeAll {
        $script:MixedBytes = Edit-TestBase @(
            (New-TestEdit 'add' '/bogus' 1),
            (New-TestEdit 'replace' '/instances/0/port' 3389),
            (New-TestEdit 'replace' '/watchdog/watchdogMs' 1000),
            (New-TestEdit 'add' '/workload/extraArguments' @([pscustomobject]@{ name = '-Listen'; value = 'x' })),
            (New-TestEdit 'replace' '/instances/1/peer' ([pscustomobject]@{ instance = 'nope' })))
    }

    It 'reports every one of five independent faults in a single call, and nothing else' {
        $r = Invoke-TestSchema -Bytes $script:MixedBytes -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $pairs = Get-TestPairs $r.Errors
        $pairs | Should -Contain 'SCN-UNKNOWN-MEMBER|/bogus'
        $pairs | Should -Contain 'SCN-PORT-RESERVED|/instances/0/port'
        $pairs | Should -Contain 'SCN-WATCHDOG-LOW|/watchdog/watchdogMs'
        $pairs | Should -Contain 'SCN-ARGS-FORBIDDEN|/workload/extraArguments/0/name'
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-PEER-UNRESOLVED' }).Count | Should -Be 1
        $r.Errors.Count | Should -Be 5 -Because (Format-TestErrors $r.Errors)
    }

    It 'is sorted by path then code (ordinal) and has no duplicate (code, path) pair' {
        $r = Invoke-TestSchema -Bytes $script:MixedBytes -Definition $script:Lab3
        $keys = @($r.Errors | ForEach-Object { , @([string]$_.path, [string]$_.code) })
        for ($i = 1; $i -lt $keys.Count; $i++) {
            $byPath = [string]::CompareOrdinal($keys[$i - 1][0], $keys[$i][0])
            if ($byPath -eq 0) { [string]::CompareOrdinal($keys[$i - 1][1], $keys[$i][1]) | Should -BeLessThan 0 -Because 'same path: code ascending, and never the same pair twice' }
            else { $byPath | Should -BeLessThan 0 -Because "path '$($keys[$i - 1][0])' must sort before '$($keys[$i][0])'" }
        }
    }

    It 'is deterministic: the same bytes give the same errors in the same order' {
        $a = Format-TestErrors (Invoke-TestSchema -Bytes $script:MixedBytes -Definition $script:Lab3).Errors
        $b = Format-TestErrors (Invoke-TestSchema -Bytes $script:MixedBytes -Definition $script:Lab3).Errors
        $a | Should -BeExactly $b
    }

    It 'does not stop at the first fault inside one instance (a malformed listen and a reserved port are both reported)' {
        $bytes = Edit-TestBase @((New-TestEdit 'replace' '/instances/0/listen' 'ANY'), (New-TestEdit 'replace' '/instances/0/port' 3389))
        $pairs = Get-TestPairs (Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3).Errors
        $pairs | Should -Contain 'SCN-LISTEN-MALFORMED|/instances/0/listen'
        $pairs | Should -Contain 'SCN-PORT-RESERVED|/instances/0/port'
    }
}

Describe 'Test-CtsScenarioSchema: lab-dependent checks need a lab definition' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'a participant VM outside the lab is SCN-PARTICIPANT-VM only when a lab is supplied' {
        $bytes = Edit-TestBase @(New-TestEdit 'replace' '/participants/1/vm' 'E')
        $withLab = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        (Get-TestPairs $withLab.Errors) | Should -Contain 'SCN-PARTICIPANT-VM|/participants/1/vm'
        $without = Invoke-TestSchema -Bytes $bytes -Definition $null
        $without.Threw | Should -BeFalse
        @($without.Errors | Where-Object { $_.code -ceq 'SCN-PARTICIPANT-VM' }).Count | Should -Be 0
    }

    It 'requires beyond the lab is SCN-ADDR-REQUIRES only when a lab is supplied' {
        $bytes = Edit-TestBase @(New-TestEdit 'replace' '/requires/ipv4Min' 2)
        (Get-TestPairs (Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3).Errors) | Should -Contain 'SCN-ADDR-REQUIRES|/requires/ipv4Min'
        @((Invoke-TestSchema -Bytes $bytes -Definition $null).Errors | Where-Object { $_.code -ceq 'SCN-ADDR-REQUIRES' }).Count | Should -Be 0
    }

    It 'a bind index beyond the lab is SCN-BIND-INVALID only when a lab is supplied' {
        $bytes = Edit-TestBase @(New-TestEdit 'replace' '/instances/0/bind/indices' @(3))
        $withLab = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        @($withLab.Errors | Where-Object { $_.code -ceq 'SCN-BIND-INVALID' -and $_.path.StartsWith('/instances/0/bind') }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $withLab.Errors)
        @((Invoke-TestSchema -Bytes $bytes -Definition $null).Errors | Where-Object { $_.code -ceq 'SCN-BIND-INVALID' }).Count | Should -Be 0
    }

    It 'a link that is not a lab link is rejected only when a lab is supplied' {
        $bytes = Edit-TestBase @(New-TestEdit 'replace' '/links/0' ([pscustomobject]@{ linkId = 'AD'; vms = @('A', 'D') }))
        (Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3).Errors.Count | Should -BeGreaterThan 0
        # Without a lab the participant-based link check still runs; only the lab-dependent PARTICIPANT-VM check is skipped.
        @((Invoke-TestSchema -Bytes $bytes -Definition $null).Errors | Where-Object { $_.code -ceq 'SCN-PARTICIPANT-VM' }).Count | Should -Be 0
    }

    It 'the 2-VM lab accepts the base scenario but a participant on VM C is a participant outside that lab' {
        $bytes = Edit-TestBase @(New-TestEdit 'replace' '/participants/1/vm' 'C')
        (Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3).Errors | Where-Object { $_.code -ceq 'SCN-PARTICIPANT-VM' } | Should -BeNullOrEmpty
        (Get-TestPairs (Invoke-TestSchema -Bytes $bytes -Definition $script:Lab2).Errors) | Should -Contain 'SCN-PARTICIPANT-VM|/participants/1/vm'
    }
}

Describe 'Test-CtsScenarioSchema: multi-address lab (counts come from the lab, never from the scenario)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'requires ipv4Min 2 and ipv6Min 2 are met by a two-address lab and unmet by the one-address lab' {
        $bytes = Edit-TestBase @((New-TestEdit 'replace' '/requires/ipv4Min' 2), (New-TestEdit 'replace' '/requires/ipv6Min' 2))
        $multi = Invoke-TestSchema -Bytes $bytes -Definition $script:LabMulti
        $multi.Errors.Count | Should -Be 0 -Because (Format-TestErrors $multi.Errors)
        $pairs = Get-TestPairs (Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3).Errors
        $pairs | Should -Contain 'SCN-ADDR-REQUIRES|/requires/ipv4Min'
        $pairs | Should -Contain 'SCN-ADDR-REQUIRES|/requires/ipv6Min'
    }

    It 'requires one above the lab is SCN-ADDR-REQUIRES at its own member' {
        $bytes = Edit-TestBase @(New-TestEdit 'replace' '/requires/ipv4Min' 3)
        (Get-TestPairs (Invoke-TestSchema -Bytes $bytes -Definition $script:LabMulti).Errors) | Should -Contain 'SCN-ADDR-REQUIRES|/requires/ipv4Min'
    }

    It 'bind indices [0, 1] and "all" are valid with two addresses and index 2 is SCN-BIND-INVALID' {
        foreach ($indices in @(0, 1), @(1), 'all') {
            $bytes = Edit-TestBase @((New-TestEdit 'replace' '/instances/0/bind/indices' $indices))
            $r = Invoke-TestSchema -Bytes $bytes -Definition $script:LabMulti
            $r.Errors.Count | Should -Be 0 -Because "indices $indices : $(Format-TestErrors $r.Errors)"
        }
        $bad = Edit-TestBase @(New-TestEdit 'replace' '/instances/0/bind/indices' @(2))
        $r = Invoke-TestSchema -Bytes $bad -Definition $script:LabMulti
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-BIND-INVALID' -and $_.path.StartsWith('/instances/0/bind') }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'index 1 does not exist in the one-address lab' {
        $bytes = Edit-TestBase @(New-TestEdit 'replace' '/instances/0/bind/indices' @(1))
        $r = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-BIND-INVALID' }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'IPv6 binds are bounded by the IPv6 count, not the IPv4 count' {
        $edits = @((New-TestEdit 'replace' '/requires/ipv6Min' 1), (New-TestEdit 'replace' '/instances/0/bind/family' 'ipv6'), (New-TestEdit 'replace' '/instances/0/bind/indices' @(0, 1)), (New-TestEdit 'replace' '/instances/1/bind/family' 'ipv6'))
        # Different counts per family, so a bound taken from the wrong family changes the verdict in both labs.
        $moreV6 = Invoke-TestSchema -Bytes (Edit-TestBase $edits) -Definition (New-CtsTestLab -VmCount 3 -Ipv4Count 1 -Ipv6Count 2)
        $moreV6.Errors.Count | Should -Be 0 -Because (Format-TestErrors $moreV6.Errors)
        $moreV4 = Invoke-TestSchema -Bytes (Edit-TestBase $edits) -Definition (New-CtsTestLab -VmCount 3 -Ipv4Count 2 -Ipv6Count 1)
        @($moreV4.Errors | Where-Object { $_.code -ceq 'SCN-BIND-INVALID' }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $moreV4.Errors)
    }

    It 'the same port on different addresses of one VM is not a conflict, on the same address it is' {
        $second = [pscustomobject]@{ id = 'server-a2'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(1) }; port = 41234; persistent = $false; listen = 'bind' }
        $ok = Edit-TestBase @((New-TestEdit 'replace' '/instances/0/port' 41234), (New-TestEdit 'add' '/instances/-' $second))
        $r = Invoke-TestSchema -Bytes $ok -Definition $script:LabMulti
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
        $clash = [pscustomobject]@{ id = 'server-a2'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0, 1) }; port = 41234; persistent = $false; listen = 'bind' }
        $bad = Edit-TestBase @((New-TestEdit 'replace' '/instances/0/port' 41234), (New-TestEdit 'add' '/instances/-' $clash))
        $r = Invoke-TestSchema -Bytes $bad -Definition $script:LabMulti
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: listen, bind, peer and port rules (pins 4-6)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'a wildcard listen is accepted only as the literal <Listen>, with no bind selector and an explicit port' -ForEach @(
        @{ Listen = 'any' }, @{ Listen = '0.0.0.0' }, @{ Listen = '::' }) {
        $edits = @((New-TestEdit 'remove' '/instances/0/bind'), (New-TestEdit 'replace' '/instances/0/listen' $Listen), (New-TestEdit 'replace' '/instances/0/port' 41234))
        $r = Invoke-TestSchema -Bytes (Edit-TestBase $edits) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'a wildcard server needs a specific port: "*", "any" and 0 are PORT-INVALID, never a wildcard port' {
        foreach ($port in '*', 'any', 0) {
            $edits = @((New-TestEdit 'remove' '/instances/0/bind'), (New-TestEdit 'replace' '/instances/0/listen' 'any'), (New-TestEdit 'replace' '/instances/0/port' $port))
            $r = Invoke-TestSchema -Bytes (Edit-TestBase $edits) -Definition $script:Lab3
            (Get-TestPairs $r.Errors) | Should -Contain 'SCN-PORT-INVALID|/instances/0/port' -Because "port '$port' must be rejected"
        }
    }

    It 'listen "bind" without a bind selector is rejected (bind or REQUIRED-MISSING at the instance)' {
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'remove' '/instances/0/bind')) -Definition $script:Lab3
        @($r.Errors | Where-Object { $_.code -cin 'SCN-BIND-INVALID', 'SCN-REQUIRED-MISSING' -and $_.path.StartsWith('/instances/0') }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'a wildcard literal is never a client peer target and a client names a server instance' -ForEach @('any', '0.0.0.0', '::', '*') {
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'replace' '/instances/1/peer' ([pscustomobject]@{ instance = $_ }))) -Definition $script:Lab3
        @($r.Errors | Where-Object { $_.code -cin 'SCN-PEER-WILDCARD', 'SCN-PEER-UNRESOLVED' -and $_.path.StartsWith('/instances/1/peer') }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'instance.role must name a participants[].role' {
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'replace' '/instances/0/role' 'ghost')) -Definition $script:Lab3
        $r.Errors.Count | Should -BeGreaterThan 0
        @($r.Errors | Where-Object { $_.path.StartsWith('/instances/0') }).Count | Should -BeGreaterThan 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'explicit ports 1024 and 65535 and the string "auto" are accepted, boundaries 1023 and 65536 are PORT-INVALID, the six reserved ports are PORT-RESERVED' {
        foreach ($port in 1024, 65535, 'auto') {
            (Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'replace' '/instances/0/port' $port)) -Definition $script:Lab3).Errors.Count | Should -Be 0 -Because "port $port"
        }
        foreach ($port in 1023, 65536) {
            (Get-TestPairs (Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'replace' '/instances/0/port' $port)) -Definition $script:Lab3).Errors) | Should -Contain 'SCN-PORT-INVALID|/instances/0/port'
        }
        foreach ($port in 3389, 5985, 5986) {
            (Get-TestPairs (Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'replace' '/instances/0/port' $port)) -Definition $script:Lab3).Errors) | Should -Contain 'SCN-PORT-RESERVED|/instances/0/port'
        }
        foreach ($port in 22, 135, 445) {
            # Ports below 1024 are outside 1024..65535 and reserved; pin 3's list order puts PORT-INVALID first, so either single code is accepted.
            $errs = (Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'replace' '/instances/0/port' $port)) -Definition $script:Lab3).Errors
            @($errs).Count | Should -Be 1 -Because (Format-TestErrors $errs)
            @(Get-TestPairs $errs)[0] | Should -BeIn @('SCN-PORT-RESERVED|/instances/0/port', 'SCN-PORT-INVALID|/instances/0/port')
        }
    }

    It 'two "auto" servers never conflict (auto ports are allocated, not compared)' {
        $second = [pscustomobject]@{ id = 'server-a2'; role = 'server'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 'auto'; persistent = $false; listen = 'bind' }
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' '/instances/-' $second)) -Definition $script:Lab3
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'the 0.0.0.0 and :: wildcards of one VM and port do not overlap, but each overlaps "any"' {
        $v4 = [pscustomobject]@{ id = 's4'; role = 'server'; mode = 'server'; port = 41234; persistent = $false; listen = '0.0.0.0' }
        $v6 = [pscustomobject]@{ id = 's6'; role = 'server'; mode = 'server'; port = 41234; persistent = $false; listen = '::' }
        $anyAll = [pscustomobject]@{ id = 'sa'; role = 'server'; mode = 'server'; port = 41234; persistent = $false; listen = 'any' }
        $none = Edit-TestBase @((New-TestEdit 'remove' '/instances/0/bind'), (New-TestEdit 'replace' '/instances/0/listen' '0.0.0.0'), (New-TestEdit 'replace' '/instances/0/port' 41234), (New-TestEdit 'add' '/instances/-' $v6))
        @((Invoke-TestSchema -Bytes $none -Definition $script:Lab3).Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count | Should -Be 0
        $clash = Edit-TestBase @((New-TestEdit 'remove' '/instances/0/bind'), (New-TestEdit 'replace' '/instances/0/listen' '0.0.0.0'), (New-TestEdit 'replace' '/instances/0/port' 41234), (New-TestEdit 'add' '/instances/-' $anyAll))
        @((Invoke-TestSchema -Bytes $clash -Definition $script:Lab3).Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count | Should -BeGreaterThan 0
        $v4Only = Edit-TestBase @((New-TestEdit 'remove' '/instances/0/bind'), (New-TestEdit 'replace' '/instances/0/listen' '0.0.0.0'), (New-TestEdit 'replace' '/instances/0/port' 41234), (New-TestEdit 'add' '/instances/-' $v4))
        @((Invoke-TestSchema -Bytes $v4Only -Definition $script:Lab3).Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count | Should -BeGreaterThan 0
    }

    It 'a server with a peer, a client with port or listen, and a server with connections are unknown members of that instance shape' {
        $cases = @(
            @{ At = 0; Name = 'peer'; Value = ([pscustomobject]@{ instance = 'client-b' }) }
            @{ At = 1; Name = 'port'; Value = 41234 }
            @{ At = 1; Name = 'listen'; Value = 'bind' }
            @{ At = 1; Name = 'persistent'; Value = $false }
            @{ At = 0; Name = 'connections'; Value = 4 })
        foreach ($c in $cases) {
            $path = '/instances/{0}/{1}' -f $c.At, $c.Name
            $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' $path $c.Value)) -Definition $script:Lab3
            (Get-TestPairs $r.Errors) | Should -Contain "SCN-UNKNOWN-MEMBER|$path"
        }
    }
}

Describe 'Test-CtsScenarioSchema: thresholds are an opaque pass-through, never evaluated' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'accepts any canonical object whatever it says, including values that contradict the scenario' {
        $thresholds = [pscustomobject]@{ 'workload.connections' = -1; minThroughput = 'abc'; maxLeakBytes = [pscustomobject]@{ op = '<'; value = '0' }; watchdogMs = @(); iterations = [pscustomobject]@{ measured = 0 } }
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' '/thresholds' $thresholds)) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'the only faults in thresholds are non-canonical numbers/strings (NONCANON) or a non-object (TYPE)' {
        foreach ($value in @(1.5), 'x', 5, $true) {
            $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' '/thresholds' $value)) -Definition $script:Lab3
            (Get-TestPairs $r.Errors) | Should -Contain 'SCN-TYPE|/thresholds'
        }
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' '/thresholds' ([pscustomobject]@{ a = 0.25 }))) -Definition $script:Lab3
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-THRESH-NONCANON' }).Count | Should -BeGreaterThan 0
        $r.Errors.Count | Should -Be 1
    }

    It 'a decimal given as a string is canonical, so the spec''s decimals-as-strings rule has a valid spelling' {
        $r = Invoke-TestSchema -Bytes (Edit-TestBase @(New-TestEdit 'add' '/thresholds' ([pscustomobject]@{ a = '0.25' }))) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'the parsed-object form passes thresholds through verbatim too (object form skips the raw number-form scan)' {
        $object = ($script:BaseText | ConvertFrom-Json)
        $object | Add-Member -NotePropertyName thresholds -NotePropertyValue ([pscustomobject]@{ anything = [pscustomobject]@{ nested = @(1, 2) } })
        $r = Invoke-TestSchema -Object $object -Definition $script:Lab3 -UseObject
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }


}

Describe 'Test-CtsScenarioSchema: the parsed-object form agrees with the bytes form' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It '<Name>: the object form reports the same code and path set as the bytes form' -ForEach @(
        @{ Name = 'base'; Edits = @() }
        @{ Name = 'unknown member'; Edits = @((New-TestEdit 'add' '/instances/0/bogus' 1)) }
        @{ Name = 'listen malformed'; Edits = @((New-TestEdit 'replace' '/instances/0/listen' 'banana')) }
        @{ Name = 'port reserved'; Edits = @((New-TestEdit 'replace' '/instances/0/port' 3389)) }
        @{ Name = 'required missing'; Edits = @((New-TestEdit 'remove' '/collect')) }
        @{ Name = 'peer dangling'; Edits = @((New-TestEdit 'replace' '/instances/1/peer' ([pscustomobject]@{ instance = 'nope' }))) }
        @{ Name = 'participant vm not in lab'; Edits = @((New-TestEdit 'replace' '/participants/1/vm' 'E')) }
        @{ Name = 'leak without warmup'; Edits = @((New-TestEdit 'replace' '/iterations/warmup' 0)) }
        @{ Name = 'schema v1'; Edits = @((New-TestEdit 'replace' '/schemaVersion' 1)) }
    ) {
        $bytes = if ($Edits.Count -gt 0) { Edit-TestBase $Edits } else { $script:BaseBytes }
        $viaBytes = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        $parsed = $script:Utf8.GetString($bytes) | ConvertFrom-Json
        $viaObject = Invoke-TestSchema -Object $parsed -Definition $script:Lab3 -UseObject
        $viaObject.Threw | Should -BeFalse
        (Get-TestPairs $viaObject.Errors) | Should -Be (Get-TestPairs $viaBytes.Errors)
    }

    It 'an IDictionary (nested hashtables) is accepted as the object form and gives the same result as the bytes form' {
        $table = ConvertTo-TestHashtable ($script:BaseText | ConvertFrom-Json)
        $ok = Invoke-TestSchema -Object $table -Definition $script:Lab3 -UseObject
        $ok.Threw | Should -BeFalse -Because "$($ok.Exception)"
        $ok.Errors.Count | Should -Be 0 -Because (Format-TestErrors $ok.Errors)
        $table['instances'][0]['port'] = 3389
        $bad = Invoke-TestSchema -Object $table -Definition $script:Lab3 -UseObject
        (Get-TestPairs $bad.Errors) | Should -Contain 'SCN-PORT-RESERVED|/instances/0/port'
    }
}

Describe 'Test-CtsScenarioSchema: raw-document limits and never throwing' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'a document of exactly 1 MiB is accepted and one byte more is too large' {
        $description = 'Provisional G1B-shaped schemaVersion 2 scenario used only as the mutation base of the SchemaV2 tests.'
        $emptyLength = $script:Utf8.GetBytes($script:BaseText.Replace($description, '')).Length
        $atLimit = $script:Utf8.GetBytes($script:BaseText.Replace($description, 'a' * (1048576 - $emptyLength)))
        $atLimit.Length | Should -Be 1048576
        $r = Invoke-TestSchema -Bytes $atLimit -Definition $script:Lab3
        $r.Threw | Should -BeFalse
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
        $over = $script:Utf8.GetBytes($script:BaseText.Replace($description, 'a' * (1048577 - $emptyLength)))
        $over.Length | Should -Be 1048577
        $r = Invoke-TestSchema -Bytes $over -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -BeGreaterThan 0
    }

    It 'a thresholds tree nested 10 levels is accepted and 20 levels is rejected as too deep' {
        $anchor = '"reachability": "diagonal",'
        $shallow = $script:Utf8.GetBytes($script:BaseText.Replace($anchor, $anchor + ' "thresholds": ' + (('{"a":' * 10) + '1' + ('}' * 10)) + ','))
        $r = Invoke-TestSchema -Bytes $shallow -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
        $deep = $script:Utf8.GetBytes($script:BaseText.Replace($anchor, $anchor + ' "thresholds": ' + (('{"a":' * 20) + '1' + ('}' * 20)) + ','))
        $r = Invoke-TestSchema -Bytes $deep -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -BeGreaterThan 0
    }

    It 'a duplicate key is rejected anywhere (nested object, inside an instance) not just at the root' {
        $text = $script:BaseText.Replace('"persistent": false,', '"persistent": false, "persistent": true,')
        $r = Invoke-TestSchema -Bytes ($script:Utf8.GetBytes($text)) -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -BeGreaterThan 0
    }

    It 'keys that differ only by case are different keys, not duplicates (the unknown member is reported, not a duplicate-key error)' {
        $text = $script:BaseText.Replace('"goal": "1B",', '"goal": "1B", "Goal": "x",')
        $r = Invoke-TestSchema -Bytes ($script:Utf8.GetBytes($text)) -Definition $script:Lab3
        Assert-TestSchemaShape $r
        @($r.Errors | Where-Object { $_.code -cmatch 'DUPLICATE' }).Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
        (Get-TestPairs $r.Errors) | Should -Contain 'SCN-UNKNOWN-MEMBER|/Goal'
    }

    It 'a $ref member is rejected at any level' -ForEach @(
        @{ At = '/instances/0'; Text = '"persistent": false,' }
        @{ At = '/workload'; Text = '"protocol": "tcp",' }) {
        $text = $script:BaseText.Replace($Text, $Text + ' "$ref": "#/x",')
        $r = Invoke-TestSchema -Bytes ($script:Utf8.GetBytes($text)) -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -BeGreaterThan 0
    }

    It 'never throws for hostile byte arrays: <Name>' -ForEach @(
        @{ Name = 'lone 0xFF'; Bytes = [byte[]](0xFF) }
        @{ Name = 'invalid UTF-8 inside a string'; Bytes = [byte[]](0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0xC3, 0x28, 0x22, 0x7D) }
        @{ Name = 'UTF-8 BOM then object'; Bytes = [byte[]](0xEF, 0xBB, 0xBF, 0x7B, 0x7D) }
        @{ Name = 'UTF-16 text'; Bytes = [Text.Encoding]::Unicode.GetBytes('{"a":1}') }
        @{ Name = 'NUL bytes'; Bytes = [byte[]](0, 0, 0) }
        @{ Name = 'truncated document'; Bytes = [Text.Encoding]::UTF8.GetBytes('{"schemaVersion": 2, "instances": [') }
        @{ Name = 'bare scalar'; Bytes = [Text.Encoding]::UTF8.GetBytes('42') }
        @{ Name = 'JSON null'; Bytes = [Text.Encoding]::UTF8.GetBytes('null') }
        @{ Name = 'JSON array'; Bytes = [Text.Encoding]::UTF8.GetBytes('[1,2]') }
        @{ Name = 'huge integer'; Bytes = [Text.Encoding]::UTF8.GetBytes('{"schemaVersion": 99999999999999999999999999}') }
    ) {
        $r = Invoke-TestSchema -Bytes $Bytes -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -BeGreaterThan 0 -Because 'a document that is not a valid scenario is never silently accepted'
    }

    It 'bytes that are not valid UTF-8 are exactly one SCN-JSON-INVALID at the root saying so: <Name>' -ForEach @(
        @{ Name = 'lone 0xFF'; Bytes = [byte[]](0xFF) }
        @{ Name = 'invalid continuation inside a string'; Bytes = [byte[]](0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0xC3, 0x28, 0x22, 0x7D) }
        @{ Name = 'invalid continuation inside a member name'; Bytes = [byte[]](0x7B, 0x22, 0xC3, 0x28, 0x22, 0x3A, 0x31, 0x7D) }
        @{ Name = 'overlong encoding'; Bytes = [byte[]](0x7B, 0x22, 0xC0, 0x80, 0x22, 0x3A, 0x31, 0x7D) }
        @{ Name = 'encoded surrogate U+D800'; Bytes = [byte[]](0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0xED, 0xA0, 0x80, 0x22, 0x7D) }
        @{ Name = 'truncated multi-byte sequence'; Bytes = [byte[]](0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0xE2, 0x82) }
        @{ Name = 'lead byte 0xF5'; Bytes = [byte[]](0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0xF5, 0x80, 0x80, 0x80, 0x22, 0x7D) }
        @{ Name = 'code point above U+10FFFF'; Bytes = [byte[]](0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0xF4, 0x90, 0x80, 0x80, 0x22, 0x7D) }
        @{ Name = 'stray continuation byte'; Bytes = [byte[]](0x7B, 0x22, 0x61, 0x22, 0x3A, 0x22, 0x80, 0x22, 0x7D) }
        @{ Name = 'UTF-16 with a byte-order mark'; Bytes = [byte[]](0xFF, 0xFE, 0x7B, 0x00, 0x7D, 0x00) }
    ) {
        $r = Invoke-TestSchema -Bytes $Bytes -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -Be 1 -Because (Format-TestErrors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-INVALID'
        $r.Errors[0].path | Should -BeExactly ''
        $r.Errors[0].message | Should -BeLike '*not valid UTF-8*'
    }

    It 'a valid scenario with one bad byte in the middle is the same single UTF-8 fault' {
        $bytes = $script:Utf8.GetBytes($script:BaseText)
        $bytes[[Array]::IndexOf($bytes, [byte]71)] = 0xFF
        $r = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        $r.Errors.Count | Should -Be 1 -Because (Format-TestErrors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-INVALID'
        $r.Errors[0].message | Should -BeLike '*not valid UTF-8*'
    }

    It 'invalid JSON that is valid UTF-8 is not reported as a UTF-8 fault: <Name>' -ForEach @(
        @{ Name = 'UTF-16 text without a byte-order mark'; Bytes = [Text.Encoding]::Unicode.GetBytes('{"a":1}') }
        @{ Name = 'NUL bytes'; Bytes = [byte[]](0, 0, 0) }
        @{ Name = 'truncated document'; Bytes = [Text.Encoding]::UTF8.GetBytes('{"schemaVersion": 2, "instances": [') }
    ) {
        $r = Invoke-TestSchema -Bytes $Bytes -Definition $script:Lab3
        $r.Errors.Count | Should -Be 1 -Because (Format-TestErrors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-INVALID'
        $r.Errors[0].message | Should -Not -BeLike '*UTF-8*'
    }

    It 'a UTF-8 byte-order mark before a valid document is tolerated (current behaviour): the BOM alone is not a fault' {
        $withBom = [byte[]](@(0xEF, 0xBB, 0xBF) + [byte[]]$script:Utf8.GetBytes($script:BaseText))
        $r = Invoke-TestSchema -Bytes $withBom -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-TestErrors $r.Errors)
    }

    It 'never throws for odd member types: <Name>' -ForEach @(
        @{ Name = 'instances is a string'; Edits = @((New-TestEdit 'replace' '/instances' 'x')) }
        @{ Name = 'instances items are numbers'; Edits = @((New-TestEdit 'replace' '/instances' @(1, 2))) }
        @{ Name = 'participants is a number'; Edits = @((New-TestEdit 'replace' '/participants' 5)) }
        @{ Name = 'participants items are null'; Edits = @((New-TestEdit 'replace' '/participants' @($null, $null))) }
        @{ Name = 'links is null'; Edits = @((New-TestEdit 'replace' '/links' $null)) }
        @{ Name = 'bind is an array'; Edits = @((New-TestEdit 'replace' '/instances/0/bind' @(1))) }
        @{ Name = 'bind.indices is an object'; Edits = @((New-TestEdit 'replace' '/instances/0/bind/indices' ([pscustomobject]@{ a = 1 }))) }
        @{ Name = 'peer is an array'; Edits = @((New-TestEdit 'replace' '/instances/1/peer' @('server-a'))) }
        @{ Name = 'workload.extraArguments items are numbers'; Edits = @((New-TestEdit 'add' '/workload/extraArguments' @(1, 2))) }
        @{ Name = 'collect.metrics is an object'; Edits = @((New-TestEdit 'replace' '/collect/metrics' ([pscustomobject]@{ a = 1 }))) }
        @{ Name = 'requires members are strings'; Edits = @((New-TestEdit 'replace' '/requires' ([pscustomobject]@{ ipv4Min = 'x'; ipv6Min = 'y'; linkLocal = 5 }))) }
        @{ Name = 'every top-level member is null'; Edits = @() }
    ) {
        $bytes = if ($Edits.Count -gt 0) { Edit-TestBase $Edits } else {
            $o = [ordered]@{}; foreach ($p in ($script:BaseText | ConvertFrom-Json).PSObject.Properties) { $o[$p.Name] = $null }; $o['schemaVersion'] = 2
            $script:Utf8.GetBytes((ConvertTo-Json -InputObject $o))
        }
        $r = Invoke-TestSchema -Bytes $bytes -Definition $script:Lab3
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -BeGreaterThan 0
    }

    It 'never throws for odd object-form input: <Name>' -ForEach @(
        @{ Name = 'empty object'; Value = [pscustomobject]@{} }
        @{ Name = 'empty hashtable'; Value = @{} }
        @{ Name = 'a string'; Value = 'text' }
        @{ Name = 'a number'; Value = 42 }
        @{ Name = 'an array'; Value = @(1, 2) }
        @{ Name = 'schemaVersion only'; Value = [pscustomobject]@{ schemaVersion = 2 } }
    ) {
        $r = Invoke-TestSchema -Object $Value -Definition $script:Lab3 -UseObject
        Assert-TestSchemaShape $r
        $r.Errors.Count | Should -BeGreaterThan 0
    }
}
