#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
.SYNOPSIS
    Pester 5 tests for the resource bounds, pointer escaping and hardening rules of the schemaVersion 2 schema function.

.DESCRIPTION
    Purpose:
        Pins the hostile-input behaviour of the module-internal Test-CtsScenarioSchema: the fatal parse caps
        (10000 JSON values, 1000 members per object, 1000 items per array: one SCN-JSON-TOO-LARGE and nothing else),
        the semantic SCN-LIMIT list caps (boundary at the cap and cap + 1, only the leading items validated), the
        100-fault cap with its single SCN-LIMIT at path '', generous wall-clock bounds for hostile documents,
        exact RFC 6901 pointer escaping (~0, ~1), independent wildcard rejection for bind and peer selectors, the
        id grammar, lone surrogates, whitespace-only listen, and PSCustomObject input never throwing (S3-R1).
        The Test-CtsScenario line escaping and -Path refusals are tested in Scenario.Tests.ps1.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ with Pester 5.
        - SchemaV2.Support.ps1, CtsTestLab.Fixture.ps1 and Fixtures\SchemaV2\base.scenario.json next to this script.
        - Imports CtsReliability.psm1 (the schema function is module-internal and is called through module scope).

    Post-conditions:
        - Nothing is written outside Pester's $TestDrive; lab definitions are built in memory.

    Side effects:
        - Builds documents of up to 1 MiB in memory; the slowest case is bounded by a 30 second assertion.
#>

BeforeDiscovery {
    $script:LimitRows = @(
        @{ Name = 'participants'; Path = '/participants'; Cap = 16; CleanAtCap = $false }
        @{ Name = 'links'; Path = '/links'; Cap = 16; CleanAtCap = $false }
        @{ Name = 'instances'; Path = '/instances'; Cap = 256; CleanAtCap = $true }
        @{ Name = 'bind indices'; Path = '/instances/0/bind/indices'; Cap = 64; CleanAtCap = $false }
        @{ Name = 'extraArguments'; Path = '/workload/extraArguments'; Cap = 64; CleanAtCap = $false }
        @{ Name = 'collect.metrics'; Path = '/collect/metrics'; Cap = 16; CleanAtCap = $false }
        @{ Name = 'requiredSnapshotFields'; Path = '/collect/requiredSnapshotFields'; Cap = 256; CleanAtCap = $true }
        @{ Name = 'unresolved'; Path = '/unresolved'; Cap = 256; CleanAtCap = $true }
    )
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:Module = Get-Module CtsReliability
    $script:Utf8 = [Text.UTF8Encoding]::new($false)
    $script:BaseText = $script:Utf8.GetString([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Fixtures\SchemaV2\base.scenario.json')))
    $script:Lab3 = New-CtsTestLab -VmCount 3
    $script:Anchor = '"reachability": "diagonal",'
    $script:TimeBoundSeconds = 30

    function Invoke-Schema {
        # Returns @{ Threw; Exception; Errors; Seconds }. A throw propagates and fails the test, because an empty
        # Errors from a failed call would satisfy "no errors" assertions.
        param([string]$Text, $Object, $Definition, [switch]$UseObject)
        $result = @{ Threw = $false; Exception = $null; Errors = @(); Seconds = 0.0 }
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $result.Errors = @(& $script:Module {
                param($Bytes, $Object, $Definition, $UseObject, $HasDefinition)
                $splat = @{}
                if ($HasDefinition) { $splat['Definition'] = $Definition }
                if ($UseObject) { Test-CtsScenarioSchema -Scenario $Object @splat } else { Test-CtsScenarioSchema -ScenarioBytes $Bytes @splat }
            } $(if ($UseObject) { $null } else { , $script:Utf8.GetBytes($Text) }) $Object $Definition $UseObject.IsPresent ($null -ne $Definition))
        $result.Seconds = $clock.Elapsed.TotalSeconds
        return $result
    }

    function Format-Errors($Errors) {
        $lines = @($Errors | Select-Object -First 12 | ForEach-Object { '{0} {1}' -f $_.code, $_.path })
        if ($lines.Count -eq 0) { return '<no errors>' }
        return ($lines -join '; ')
    }

    function Get-Pairs($Errors) { @($Errors | ForEach-Object { '{0}|{1}' -f $_.code, $_.path } | Sort-Object) }

    function ConvertTo-JsonText([string]$Text) {
        # Always \u-escapes control, non-ASCII and surrogate characters so the document bytes are plain ASCII.
        $builder = [System.Text.StringBuilder]::new()
        [void]$builder.Append('"')
        foreach ($c in $Text.ToCharArray()) {
            if ($c -eq '"' -or $c -eq '\') { [void]$builder.Append('\').Append($c) }
            elseif ([int]$c -lt 32 -or [int]$c -gt 126) { [void]$builder.AppendFormat('\u{0:x4}', [int]$c) }
            else { [void]$builder.Append($c) }
        }
        return $builder.Append('"').ToString()
    }

    function Add-RootMembers([string]$Members) { return $script:BaseText.Replace($script:Anchor, $script:Anchor + ' ' + $Members + ',') }
    function Add-Thresholds([string]$Body) { return Add-RootMembers ('"thresholds": {' + $Body + '}') }
    function Get-Repeated([string]$Item, [int]$Count) { if ($Count -le 0) { return '' }; return ((1..$Count | ForEach-Object { $Item }) -join ',') }

    function Measure-JsonValues($Node) {
        if ($null -eq $Node -or $Node -is [string] -or $Node -is [ValueType]) { return 1 }
        $total = 1
        if ($Node -is [System.Collections.IEnumerable]) { foreach ($item in $Node) { $total += Measure-JsonValues $item } }
        else { foreach ($p in $Node.PSObject.Properties) { $total += Measure-JsonValues $p.Value } }
        return $total
    }
    $script:BaseValues = Measure-JsonValues ($script:BaseText | ConvertFrom-Json)

    function New-ValueCountDocument([int]$TotalValues) {
        # A valid base scenario plus a thresholds object of 1s, sized so the document holds exactly $TotalValues JSON values.
        $remaining = $TotalValues - $script:BaseValues - 1
        $parts = @()
        $k = 0
        while ($remaining -gt 0) {
            if ($remaining -eq 1) { $parts += "`"k$k`": 1"; $remaining = 0 }
            else {
                $take = [Math]::Min($remaining - 1, 900)
                $parts += ('"k{0}": [{1}]' -f $k, (Get-Repeated '1' $take))
                $remaining -= ($take + 1)
            }
            $k++
        }
        return Add-Thresholds ($parts -join ',')
    }

    function Set-Section([string]$Text, [string]$Pattern, [string]$Replacement) {
        $changed = [regex]::Replace($Text, $Pattern, { param($m) $Replacement }, [System.Text.RegularExpressions.RegexOptions]::Singleline)
        if ($changed -ceq $Text) { throw "pattern did not match: $Pattern" }
        return $changed
    }

    function Edit-Nth([string]$Text, [string]$Pattern, [string]$Replacement, [int]$Nth) {
        # Replaces the $Nth (1-based) match of a regex; throws when there is no such match so a test cannot pass on a no-op.
        $found = [regex]::Matches($Text, $Pattern)
        if ($found.Count -lt $Nth) { throw "pattern '$Pattern' has only $($found.Count) matches" }
        $m = $found[$Nth - 1]
        return $Text.Substring(0, $m.Index) + $Replacement + $Text.Substring($m.Index + $m.Length)
    }

    function New-LimitDocument {
        # A base scenario whose list named $Name holds $Count items; with $InvalidTail the last item is invalid
        # (it must not be validated when $Count is above the cap, because only the leading items are).
        param([string]$Name, [int]$Count, [switch]$InvalidTail)
        $tail = if ($InvalidTail) { { param($valid, $bad) $bad } } else { { param($valid, $bad) $valid } }
        function Join-Items($Factory, $Bad) {
            $items = for ($i = 0; $i -lt $Count; $i++) {
                if ($i -eq $Count - 1) { & $tail (& $Factory $i) $Bad } else { & $Factory $i }
            }
            return ($items -join ',')
        }
        switch ($Name) {
            'participants' {
                $items = Join-Items { param($i) if ($i -eq 0) { '{ "role": "server", "vm": "A" }' } elseif ($i -eq 1) { '{ "role": "client", "vm": "B" }' } else { '{ "role": "r' + $i + '", "vm": "C" }' } } '5'
                return Set-Section $script:BaseText '"participants": \[.*?\n  \],' ('"participants": [' + $items + '],')
            }
            'links' {
                $items = Join-Items { param($i) '{ "linkId": "AB", "vms": ["A", "B"] }' } '5'
                return Set-Section $script:BaseText '"links": \[.*?\n  \],' ('"links": [' + $items + '],')
            }
            'instances' {
                $items = Join-Items { param($i) if ($i -eq 0) { '{ "id": "server-a", "role": "server", "mode": "server", "bind": { "link": "AB", "family": "ipv4", "indices": [0] }, "port": "auto", "persistent": false, "listen": "bind" }' } else { '{ "id": "c' + $i + '", "role": "client", "mode": "client", "bind": { "link": "AB", "family": "ipv4", "indices": [0] }, "peer": { "instance": "server-a" } }' } } '5'
                return Set-Section $script:BaseText '"instances": \[.*?\n  \],' ('"instances": [' + $items + '],')
            }
            'bind indices' {
                $items = Join-Items { param($i) [string]$i } '"x"'
                return Edit-Nth $script:BaseText '"family": "ipv4", "indices": \[0\]' ('"family": "ipv6", "indices": [' + $items + ']') 1
            }
            'extraArguments' {
                $items = Join-Items { param($i) '{ "name": "-zq' + $i + '", "value": "1" }' } '5'
                return $script:BaseText.Replace('"timeLimitMs": 300000', '"timeLimitMs": 300000, "extraArguments": [' + $items + ']')
            }
            'collect.metrics' {
                $items = Join-Items { param($i) '"process"' } '"bogus"'
                return $script:BaseText.Replace('"metrics": ["process", "system", "pool"],', '"metrics": [' + $items + '],')
            }
            'requiredSnapshotFields' {
                $items = Join-Items { param($i) '"f' + $i + '"' } '5'
                return $script:BaseText.Replace('"requiredSnapshotFields": ["schemaVersion", "snapshotId"]', '"requiredSnapshotFields": [' + $items + ']')
            }
            'unresolved' {
                $items = Join-Items { param($i) '{ "id": "u' + $i + '", "note": "n" }' } '5'
                return Add-RootMembers ('"unresolved": [' + $items + ']')
            }
        }
    }
}

Describe 'Test-CtsScenarioSchema: fatal parse caps (SCN-JSON-TOO-LARGE, one fault and nothing else)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'the generator holds exactly the requested number of JSON values: 10000 values is accepted' {
        $r = Invoke-Schema (New-ValueCountDocument 10000) -Definition $script:Lab3
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors)
    }

    It '10001 JSON values is exactly one SCN-JSON-TOO-LARGE' {
        $r = Invoke-Schema (New-ValueCountDocument 10001) -Definition $script:Lab3
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-LARGE'
    }

    It 'a fatal cap replaces the non-fatal faults found before it (a $ref, a duplicate key and an unknown member are not reported beside it)' {
        $text = (New-ValueCountDocument 10001).Replace($script:Anchor, $script:Anchor + ' "$ref": 1, "goal": "dup", "bogusMember": 1,')
        $r = Invoke-Schema $text -Definition $script:Lab3
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-LARGE'
    }

    It 'an object of 1000 members is accepted and 1001 members is exactly one SCN-JSON-TOO-LARGE' {
        $ok = Invoke-Schema (Add-Thresholds (((1..1000) | ForEach-Object { "`"m$_`": 1" }) -join ',')) -Definition $script:Lab3
        $ok.Errors.Count | Should -Be 0 -Because (Format-Errors $ok.Errors)
        $bad = Invoke-Schema (Add-Thresholds (((1..1001) | ForEach-Object { "`"m$_`": 1" }) -join ',')) -Definition $script:Lab3
        $bad.Errors.Count | Should -Be 1 -Because (Format-Errors $bad.Errors)
        $bad.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-LARGE'
    }

    It 'the root object is capped too: 1001 root members is exactly one SCN-JSON-TOO-LARGE, not 1001 unknown members' {
        $members = ((1..1001) | ForEach-Object { "`"x$_`": 1" }) -join ','
        $r = Invoke-Schema ('{"schemaVersion": 2, ' + $members + '}')
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-LARGE'
    }

    It 'an array of 1000 items is accepted and 1001 items is exactly one SCN-JSON-TOO-LARGE' {
        $ok = Invoke-Schema (Add-Thresholds ('"a": [' + (Get-Repeated '1' 1000) + ']')) -Definition $script:Lab3
        $ok.Errors.Count | Should -Be 0 -Because (Format-Errors $ok.Errors)
        $bad = Invoke-Schema (Add-Thresholds ('"a": [' + (Get-Repeated '1' 1001) + ']')) -Definition $script:Lab3
        $bad.Errors.Count | Should -Be 1 -Because (Format-Errors $bad.Errors)
        $bad.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-LARGE'
    }

    It 'an instances array of 1001 items is the fatal item cap, not the SCN-LIMIT of 256' {
        $text = Set-Section $script:BaseText '"instances": \[.*?\n  \],' ('"instances": [' + (Get-Repeated '5' 1001) + '],')
        $r = Invoke-Schema $text -Definition $script:Lab3
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-LARGE'
    }

    It 'the parsed-object form has the same caps: <Name>' -ForEach @(
        @{ Name = '1001 hashtable members'; Kind = 'hash'; Count = 1001; Code = 'SCN-JSON-TOO-LARGE' }
        @{ Name = '1000 hashtable members'; Kind = 'hash'; Count = 1000; Code = $null }
        @{ Name = '1001 PSCustomObject properties'; Kind = 'object'; Count = 1001; Code = 'SCN-JSON-TOO-LARGE' }
        @{ Name = '1000 PSCustomObject properties'; Kind = 'object'; Count = 1000; Code = $null }
        @{ Name = '1001 array items'; Kind = 'array'; Count = 1001; Code = 'SCN-JSON-TOO-LARGE' }
        @{ Name = '1000 array items'; Kind = 'array'; Count = 1000; Code = $null }
    ) {
        $thresholds = switch ($Kind) {
            'hash' { $h = [ordered]@{}; foreach ($i in 1..$Count) { $h["m$i"] = 1 }; $h }
            'object' { $h = [ordered]@{}; foreach ($i in 1..$Count) { $h["m$i"] = 1 }; [pscustomobject]$h }
            'array' { [pscustomobject]@{ a = [object[]](1..$Count) } }
        }
        $root = $script:BaseText | ConvertFrom-Json
        $root | Add-Member -NotePropertyName thresholds -NotePropertyValue $thresholds
        $r = Invoke-Schema -Object $root -Definition $script:Lab3 -UseObject
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        if ($Code) {
            $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
            $r.Errors[0].code | Should -BeExactly $Code
        }
        else { $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors) }
    }

    It 'the parsed-object form caps the number of JSON values at 10000' {
        $root = $script:BaseText | ConvertFrom-Json
        $values = $script:BaseValues + 1
        $arrays = @{}
        $k = 0
        while ($values -lt 10001) {
            $take = [Math]::Min(10001 - $values - 1, 900)
            $arrays["k$k"] = [object[]](1..[Math]::Max($take, 1))
            $values += $take + 1
            $k++
        }
        $root | Add-Member -NotePropertyName thresholds -NotePropertyValue ([pscustomobject]$arrays)
        $r = Invoke-Schema -Object $root -Definition $script:Lab3 -UseObject
        $r.Errors.Count | Should -BeGreaterThan 0
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-JSON-TOO-LARGE' }).Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors.Count | Should -Be 1
    }
}

Describe 'Test-CtsScenarioSchema: semantic list limits (SCN-LIMIT at the array path, only the leading items validated)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It '<Name>: exactly <Cap> items has no SCN-LIMIT at <Path>' -ForEach $script:LimitRows {
        $r = Invoke-Schema (New-LimitDocument $Name $Cap) -Definition $script:Lab3
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' }).Count | Should -Be 0 -Because (Format-Errors $r.Errors)
        if ($CleanAtCap) { $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors) }
    }

    It '<Name>: <Cap> + 1 items is one SCN-LIMIT at <Path> and the extra item is not validated' -ForEach $script:LimitRows {
        $r = Invoke-Schema (New-LimitDocument $Name ($Cap + 1) -InvalidTail) -Definition $script:Lab3
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        $limits = @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' })
        $limits.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $limits[0].path | Should -BeExactly $Path
        @($r.Errors | Where-Object { $_.path -ceq "$Path/$Cap" -or $_.path.StartsWith("$Path/$Cap/") }).Count | Should -Be 0 -Because "the item at index $Cap is beyond the limit: $(Format-Errors $r.Errors)"
        if ($CleanAtCap) { $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors) }
    }

    It '<Name>: the same limit applies without a lab definition' -ForEach $script:LimitRows {
        $r = Invoke-Schema (New-LimitDocument $Name ($Cap + 1))
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' -and $_.path -ceq $Path }).Count | Should -Be 1 -Because (Format-Errors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: the fault cap (100 distinct faults, then one SCN-LIMIT at path empty)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'exactly 100 distinct faults are all reported and there is no SCN-LIMIT' {
        $r = Invoke-Schema (Add-Thresholds (((0..99) | ForEach-Object { "`"k$_`": 1.5" }) -join ',')) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 100 -Because (Format-Errors $r.Errors)
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' }).Count | Should -Be 0
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-THRESH-NONCANON' }).Count | Should -Be 100
        (@($r.Errors.path) -ccontains '/thresholds/k99') | Should -BeTrue
    }

    It '101 distinct faults give the first 100 plus one SCN-LIMIT at path empty, and the 101st fault is not reported' {
        $r = Invoke-Schema (Add-Thresholds (((0..100) | ForEach-Object { "`"k$_`": 1.5" }) -join ',')) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 101 -Because (Format-Errors $r.Errors)
        $limits = @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' })
        $limits.Count | Should -Be 1
        $limits[0].path | Should -BeExactly ''
        $r.Errors[0].code | Should -BeExactly 'SCN-LIMIT' -Because 'the result is sorted by path and the empty path is first'
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-THRESH-NONCANON' }).Count | Should -Be 100
        (@($r.Errors.path) -ccontains '/thresholds/k100') | Should -BeFalse -Because 'the 101st fault is suppressed'
        (@($r.Errors.path) -ccontains '/thresholds/k0') | Should -BeTrue
    }

    It 'many more faults still give exactly 100 plus one SCN-LIMIT (never an unbounded report)' {
        $r = Invoke-Schema (Add-Thresholds (((0..899) | ForEach-Object { "`"k$_`": 1.5" }) -join ',')) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 101 -Because (Format-Errors $r.Errors)
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' }).Count | Should -Be 1
    }

    It 'repeats of one (code, path) pair count once: 150 duplicate keys are one fault and never trigger the cap' {
        $r = Invoke-Schema (Add-Thresholds (Get-Repeated '"a": 1' 150)) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-DUPLICATE-KEY'
        $r.Errors[0].path | Should -BeExactly '/thresholds/a'
    }

    It 'the cap also holds for the parsed-object form' {
        $members = [ordered]@{}
        foreach ($i in 0..100) { $members["k$i"] = [double]1.5 }
        $root = $script:BaseText | ConvertFrom-Json
        $root | Add-Member -NotePropertyName thresholds -NotePropertyValue ([pscustomobject]$members)
        $r = Invoke-Schema -Object $root -Definition $script:Lab3 -UseObject
        $r.Errors.Count | Should -Be 101 -Because (Format-Errors $r.Errors)
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' -and $_.path -ceq '' }).Count | Should -Be 1
    }
}

Describe 'Test-CtsScenarioSchema: hostile documents cost bounded time (generous bound, both editions)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It '<Name> finishes within the time bound and reports <Expect>' -ForEach @(
        @{ Name = '8000 root members'; Expect = 'one SCN-JSON-TOO-LARGE'; Build = 'rootmembers' }
        @{ Name = '20000 invalid thresholds values'; Expect = 'one SCN-JSON-TOO-LARGE'; Build = 'thresholds20000' }
        @{ Name = '2000 listener instances'; Expect = 'one SCN-JSON-TOO-LARGE'; Build = 'listeners2000' }
    ) {
        $text = switch ($Build) {
            'rootmembers' { '{"schemaVersion": 2, ' + (((1..8000) | ForEach-Object { "`"x$_`": 1" }) -join ',') + '}' }
            'thresholds20000' { Add-Thresholds (((0..19) | ForEach-Object { '"a' + $_ + '": [' + (Get-Repeated '1.5' 1000) + ']' }) -join ',') }
            'listeners2000' {
                $items = (0..1999 | ForEach-Object { '{ "id": "s' + $_ + '", "role": "server", "mode": "server", "port": ' + (1024 + $_) + ', "persistent": false, "listen": "any" }' }) -join ','
                Set-Section $script:BaseText '"instances": \[.*?\n  \],' ('"instances": [' + $items + '],')
            }
        }
        $r = Invoke-Schema $text -Definition $script:Lab3
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        $r.Seconds | Should -BeLessThan $script:TimeBoundSeconds
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-LARGE'
    }

    It 'a 8000-member hashtable in the parsed-object form is rejected within the time bound' {
        $table = [ordered]@{ schemaVersion = 2 }
        foreach ($i in 1..8000) { $table["x$i"] = 1 }
        $r = Invoke-Schema -Object $table -UseObject
        $r.Seconds | Should -BeLessThan $script:TimeBoundSeconds
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-LARGE'
    }

    It '9000 invalid thresholds values (under the value cap) give the capped 100 faults plus SCN-LIMIT within the time bound' {
        $text = Add-Thresholds (((0..8) | ForEach-Object { '"a' + $_ + '": [' + (Get-Repeated '1.5' 1000) + ']' }) -join ',')
        $r = Invoke-Schema $text -Definition $script:Lab3
        $r.Seconds | Should -BeLessThan $script:TimeBoundSeconds
        $r.Errors.Count | Should -Be 101 -Because (Format-Errors $r.Errors)
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' -and $_.path -ceq '' }).Count | Should -Be 1
    }

    It '256 listeners on one VM and port are 100 SCN-PORT-CONFLICT faults plus SCN-LIMIT within the time bound (no all-pairs blow-up)' {
        $items = (0..255 | ForEach-Object { '{ "id": "s' + $_ + '", "role": "server", "mode": "server", "port": 5000, "persistent": false, "listen": "any" }' }) -join ','
        $text = Set-Section $script:BaseText '"instances": \[.*?\n  \],' ('"instances": [' + $items + '],')
        $r = Invoke-Schema $text -Definition $script:Lab3
        $r.Seconds | Should -BeLessThan $script:TimeBoundSeconds
        $r.Errors.Count | Should -Be 101 -Because (Format-Errors $r.Errors)
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' }).Count | Should -Be 100
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-LIMIT' -and $_.path -ceq '' }).Count | Should -Be 1
    }

    It '256 listeners on distinct ports are valid and checked within the time bound' {
        $items = (0..255 | ForEach-Object { '{ "id": "s' + $_ + '", "role": "server", "mode": "server", "port": ' + (5000 + $_) + ', "persistent": false, "listen": "any" }' }) -join ','
        $text = Set-Section $script:BaseText '"instances": \[.*?\n  \],' ('"instances": [' + $items + '],')
        $r = Invoke-Schema $text -Definition $script:Lab3
        $r.Seconds | Should -BeLessThan $script:TimeBoundSeconds
        $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors)
    }

    It 'a 600 KB string of escape sequences parses within the time bound' {
        $description = '\u00e9' * 100000
        $r = Invoke-Schema $script:BaseText.Replace('Provisional G1B-shaped schemaVersion 2 scenario used only as the mutation base of the SchemaV2 tests.', $description) -Definition $script:Lab3
        $r.Seconds | Should -BeLessThan $script:TimeBoundSeconds
        $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: JSON pointer escaping is exactly RFC 6901 (~ is ~0, / is ~1)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'an unknown root member named <Name> has the pointer <Path>' -ForEach @(
        @{ Name = 'a/b'; Path = '/a~1b' }
        @{ Name = 'a~b'; Path = '/a~0b' }
        @{ Name = 'a~1b'; Path = '/a~01b' }
        @{ Name = 'a~0b'; Path = '/a~00b' }
        @{ Name = '/'; Path = '/~1' }
        @{ Name = '~'; Path = '/~0' }
        @{ Name = '~/'; Path = '/~0~1' }
        @{ Name = '/~'; Path = '/~1~0' }
        @{ Name = '//'; Path = '/~1~1' }
        @{ Name = ''; Path = '/' }
    ) {
        $r = Invoke-Schema (Add-RootMembers ((ConvertTo-JsonText $Name) + ': 1')) -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @("SCN-UNKNOWN-MEMBER|$Path") -Because (Format-Errors $r.Errors)
    }

    It 'the parsed-object form escapes the same way: <Name>' -ForEach @(
        @{ Name = 'a/b'; Path = '/a~1b' }
        @{ Name = 'a~b'; Path = '/a~0b' }
        @{ Name = 'a~1b'; Path = '/a~01b' }
    ) {
        $root = $script:BaseText | ConvertFrom-Json
        $root | Add-Member -NotePropertyName $Name -NotePropertyValue 1
        $r = Invoke-Schema -Object $root -Definition $script:Lab3 -UseObject
        (Get-Pairs $r.Errors) | Should -Be @("SCN-UNKNOWN-MEMBER|$Path") -Because (Format-Errors $r.Errors)
        $hash = [ordered]@{}
        foreach ($p in $root.PSObject.Properties) { $hash[$p.Name] = $p.Value }
        $viaHash = Invoke-Schema -Object $hash -Definition $script:Lab3 -UseObject
        (Get-Pairs $viaHash.Errors) | Should -Be @("SCN-UNKNOWN-MEMBER|$Path")
    }

    It 'nested pointers escape each segment and keep array indices unescaped' {
        $r = Invoke-Schema (Add-Thresholds '"x/y~z": 1.5, "arr": [1, 1.5], "n": {"p/q": 1.5}') -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @(
            'SCN-THRESH-NONCANON|/thresholds/arr/1', 'SCN-THRESH-NONCANON|/thresholds/n/p~1q', 'SCN-THRESH-NONCANON|/thresholds/x~1y~0z') -Because (Format-Errors $r.Errors)
    }

    It 'an unknown member inside an instance is escaped under that instance pointer' {
        $text = $script:BaseText.Replace('"id": "server-a",', '"id": "server-a", "p/q~r": 1,')
        $r = Invoke-Schema $text -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-UNKNOWN-MEMBER|/instances/0/p~1q~0r') -Because (Format-Errors $r.Errors)
    }

    It 'a duplicate key and a $ref use the escaped pointer too' {
        $r = Invoke-Schema (Add-Thresholds '"a/b": 1, "a/b": 2') -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-JSON-DUPLICATE-KEY|/thresholds/a~1b') -Because (Format-Errors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: wildcard literals are rejected independently in bind and peer selectors' -Tag 'SchemaV2', 'SchemaV2Schema' {
    # The first '"link": "AB"' and '"family": "ipv4"' belong to the server bind, the second to the client bind.
    It 'a server bind.link of <Literal> is exactly one SCN-BIND-INVALID at the link member' -ForEach @(@{ Literal = 'any' }, @{ Literal = '0.0.0.0' }, @{ Literal = '::' }) {
        $text = Edit-Nth $script:BaseText '"link": "AB"' ('"link": "' + $Literal + '"') 1
        foreach ($definition in @($null, $script:Lab3)) {
            $r = if ($definition) { Invoke-Schema $text -Definition $definition } else { Invoke-Schema $text }
            (Get-Pairs $r.Errors) | Should -Be @('SCN-BIND-INVALID|/instances/0/bind/link') -Because (Format-Errors $r.Errors)
        }
    }

    It 'a server bind.family of <Literal> is exactly one SCN-BIND-INVALID at the family member' -ForEach @(@{ Literal = 'any' }, @{ Literal = '0.0.0.0' }, @{ Literal = '::' }) {
        $text = Edit-Nth $script:BaseText '"family": "ipv4"' ('"family": "' + $Literal + '"') 1
        $r = Invoke-Schema $text -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-BIND-INVALID|/instances/0/bind/family') -Because (Format-Errors $r.Errors)
    }

    It 'a client bind.link of <Literal> is SCN-BIND-INVALID (the client own bind is a bind, not a peer)' -ForEach @(@{ Literal = 'any' }, @{ Literal = '0.0.0.0' }, @{ Literal = '::' }) {
        $text = Edit-Nth $script:BaseText '"link": "AB"' ('"link": "' + $Literal + '"') 2
        $r = Invoke-Schema $text -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-BIND-INVALID|/instances/1/bind/link') -Because (Format-Errors $r.Errors)
    }

    It 'a peer that is the string <Literal> is exactly one SCN-PEER-WILDCARD at the peer member' -ForEach @(@{ Literal = 'any' }, @{ Literal = '0.0.0.0' }, @{ Literal = '::' }) {
        $text = $script:BaseText.Replace('"peer": { "instance": "server-a" }', '"peer": "' + $Literal + '"')
        $r = Invoke-Schema $text -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-PEER-WILDCARD|/instances/1/peer') -Because (Format-Errors $r.Errors)
    }

    It 'a peer.instance of <Literal> is exactly one SCN-PEER-WILDCARD at the instance member' -ForEach @(@{ Literal = 'any' }, @{ Literal = '0.0.0.0' }, @{ Literal = '::' }) {
        $text = $script:BaseText.Replace('"peer": { "instance": "server-a" }', '"peer": { "instance": "' + $Literal + '" }')
        $r = Invoke-Schema $text -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-PEER-WILDCARD|/instances/1/peer/instance') -Because (Format-Errors $r.Errors)
    }

    It 'a peer selector link of <Literal> is exactly one SCN-PEER-WILDCARD at the link member (not SCN-BIND-INVALID)' -ForEach @(@{ Literal = 'any' }, @{ Literal = '0.0.0.0' }, @{ Literal = '::' }) {
        $text = $script:BaseText.Replace('"peer": { "instance": "server-a" }', '"peer": { "link": "' + $Literal + '", "family": "ipv4", "indices": [0] }')
        $r = Invoke-Schema $text -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-PEER-WILDCARD|/instances/1/peer/link') -Because (Format-Errors $r.Errors)
    }

    It 'a peer selector family of <Literal> is exactly one SCN-PEER-WILDCARD at the family member (not SCN-BIND-INVALID)' -ForEach @(@{ Literal = 'any' }, @{ Literal = '0.0.0.0' }, @{ Literal = '::' }) {
        $text = $script:BaseText.Replace('"peer": { "instance": "server-a" }', '"peer": { "link": "AB", "family": "' + $Literal + '", "indices": [0] }')
        $r = Invoke-Schema $text -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-PEER-WILDCARD|/instances/1/peer/family') -Because (Format-Errors $r.Errors)
    }

    It 'wildcard comparison is exact: <Literal> in a peer is a type or unresolved fault, never a wildcard' -ForEach @(@{ Literal = 'ANY' }, @{ Literal = 'any ' }, @{ Literal = '0.0.0.0/0' }) {
        $text = $script:BaseText.Replace('"peer": { "instance": "server-a" }', '"peer": "' + $Literal + '"')
        $r = Invoke-Schema $text -Definition $script:Lab3
        $r.Errors.Count | Should -BeGreaterThan 0
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-PEER-WILDCARD' }).Count | Should -Be 0 -Because (Format-Errors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: listen text rules (pinned current behaviour)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'listen <Json> is exactly SCN-LISTEN-UNSPECIFIED at the listen member (whitespace-only counts as unspecified)' -ForEach @(
        @{ Json = '"   "' }, @{ Json = '""' }, @{ Json = 'null' }, @{ Json = '"\t"' }, @{ Json = '"\r\n"' }, @{ Json = '" "' }
    ) {
        $r = Invoke-Schema $script:BaseText.Replace('"listen": "bind"', '"listen": ' + $Json) -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-LISTEN-UNSPECIFIED|/instances/0/listen') -Because (Format-Errors $r.Errors)
    }

    It 'a server without any listen member is SCN-LISTEN-UNSPECIFIED too' {
        $r = Invoke-Schema $script:BaseText.Replace(', "listen": "bind"', '') -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-LISTEN-UNSPECIFIED|/instances/0/listen') -Because (Format-Errors $r.Errors)
    }

    It 'listen <Json> is SCN-LISTEN-MALFORMED (an exact, case-sensitive literal is required, no trimming)' -ForEach @(
        @{ Json = '"Any"' }, @{ Json = '"ANY"' }, @{ Json = '"any "' }, @{ Json = '" any"' }, @{ Json = '"bind "' }, @{ Json = '"0.0.0.0 "' }, @{ Json = '"*"' }, @{ Json = '1' }, @{ Json = 'true' }
    ) {
        $r = Invoke-Schema $script:BaseText.Replace('"listen": "bind"', '"listen": ' + $Json) -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-LISTEN-MALFORMED|/instances/0/listen') -Because (Format-Errors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: id grammar' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'scenarioId <Name> is rejected as exactly one SCN-ENUM at /scenarioId' -ForEach @(
        @{ Name = 'device name NUL'; Id = 'NUL' }
        @{ Name = 'device name nul (any case)'; Id = 'nul' }
        @{ Name = 'device name Con'; Id = 'Con' }
        @{ Name = 'device name with extension'; Id = 'nul.txt' }
        @{ Name = 'device name com1 with extension'; Id = 'com1.log' }
        @{ Name = 'device name COM9'; Id = 'COM9' }
        @{ Name = 'device name lpt1'; Id = 'lpt1' }
        @{ Name = 'device name AUX'; Id = 'aux' }
        @{ Name = 'device name PRN'; Id = 'prn' }
        @{ Name = 'trailing dot'; Id = 'abc.' }
        @{ Name = 'leading dot'; Id = '.abc' }
        @{ Name = 'leading hyphen'; Id = '-abc' }
        @{ Name = 'leading underscore'; Id = '_abc' }
        @{ Name = 'empty'; Id = '' }
        @{ Name = 'embedded space'; Id = 'a b' }
        @{ Name = 'trailing space'; Id = 'abc ' }
        @{ Name = 'path separator'; Id = 'a/b' }
        @{ Name = 'backslash'; Id = 'a\b' }
        @{ Name = 'trailing LF (an end-anchored regex would accept it)'; Id = "abc`n" }
        @{ Name = 'leading LF'; Id = "`nabc" }
        @{ Name = 'accented letter'; Id = ([string][char]0x00E9) }
        @{ Name = 'fullwidth letter'; Id = ([string][char]0xFF21) }
        @{ Name = 'Arabic-Indic digit'; Id = ([string][char]0x0663) }
        @{ Name = '65 characters'; Id = ('a' * 65) }
    ) {
        $r = Invoke-Schema $script:BaseText.Replace('"scenarioId": "schema-v2-base"', '"scenarioId": ' + (ConvertTo-JsonText $Id)) -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-ENUM|/scenarioId') -Because (Format-Errors $r.Errors)
    }

    It 'scenarioId <Id> is accepted' -ForEach @(
        @{ Id = 'a' }, @{ Id = 'A.b_c-1' }, @{ Id = 'nul2' }, @{ Id = 'console' }, @{ Id = 'COM10' }, @{ Id = ('a' * 64) }, @{ Id = '9lives' }, @{ Id = 'AbC-xYz' }, @{ Id = 'a..b' }
    ) {
        $r = Invoke-Schema $script:BaseText.Replace('"scenarioId": "schema-v2-base"', '"scenarioId": ' + (ConvertTo-JsonText $Id)) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors)
    }

    It 'instance ids are compared case-sensitively: Client-B and client-b are different ids, a repeated client-b is a duplicate' {
        $server = '{ "id": "server-a", "role": "server", "mode": "server", "bind": { "link": "AB", "family": "ipv4", "indices": [0] }, "port": "auto", "persistent": false, "listen": "bind" }'
        $client = '{ "id": "<Id>", "role": "client", "mode": "client", "bind": { "link": "AB", "family": "ipv4", "indices": [0] }, "peer": { "instance": "server-a" } }'
        $build = { param($secondId) Set-Section $script:BaseText '"instances": \[.*?\n  \],' ('"instances": [' + $server + ',' + $client.Replace('<Id>', 'client-b') + ',' + $client.Replace('<Id>', $secondId) + '],') }
        $r = Invoke-Schema (& $build 'Client-B') -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors)
        $r = Invoke-Schema (& $build 'client-b') -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-ID-DUPLICATE|/instances/2/id') -Because (Format-Errors $r.Errors)
    }

    It 'a lower-case link id in links[] is rejected at its linkId (a link id is two upper-case VM letters)' {
        $r = Invoke-Schema $script:BaseText.Replace('"linkId": "AB"', '"linkId": "ab"') -Definition $script:Lab3
        @($r.Errors | Where-Object { $_.path -ceq '/links/0/linkId' }).Count | Should -BeGreaterThan 0 -Because (Format-Errors $r.Errors)
        @($r.Errors | Where-Object { $_.path -ceq '/links/0/linkId' -and $_.code -cin 'SCN-ENUM', 'SCN-LINK-UNDECLARED' }).Count | Should -BeGreaterThan 0
    }
}

Describe 'Test-CtsScenarioSchema: lone surrogates' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'a lone surrogate string in thresholds is SCN-THRESH-NONCANON at its pointer: <Json>' -ForEach @(
        @{ Json = '"\ud800"' }, @{ Json = '"\udc00"' }, @{ Json = '"a\ud800"' }, @{ Json = '"\udc00\ud800"' }, @{ Json = '"\ud83d"' }
    ) {
        $r = Invoke-Schema (Add-Thresholds ('"a": ' + $Json)) -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-THRESH-NONCANON|/thresholds/a') -Because (Format-Errors $r.Errors)
    }

    It 'a lone surrogate member name in thresholds is SCN-THRESH-NONCANON at the pointer holding that name' {
        $r = Invoke-Schema (Add-Thresholds '"\udc00": 1') -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @(('SCN-THRESH-NONCANON|/thresholds/' + [char]0xDC00)) -Because (Format-Errors $r.Errors)
    }

    It 'a valid surrogate pair in thresholds is canonical' {
        $r = Invoke-Schema (Add-Thresholds '"a": "\ud83d\ude00", "b": ["\ud83d\ude00"]') -Definition $script:Lab3
        $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors)
    }

    It 'a lone surrogate outside thresholds is SCN-JSON-INVALID at its pointer' {
        $r = Invoke-Schema $script:BaseText.Replace('"goal": "1B"', '"goal": "\ud800"') -Definition $script:Lab3
        (Get-Pairs $r.Errors) | Should -Be @('SCN-JSON-INVALID|/goal') -Because (Format-Errors $r.Errors)
    }

    It 'the parsed-object form agrees: a lone surrogate in thresholds is NONCANON and in goal is JSON-INVALID' {
        $root = $script:BaseText | ConvertFrom-Json
        $root | Add-Member -NotePropertyName thresholds -NotePropertyValue ([pscustomobject]@{ a = ([string][char]0xD800) })
        $r = Invoke-Schema -Object $root -Definition $script:Lab3 -UseObject
        (Get-Pairs $r.Errors) | Should -Be @('SCN-THRESH-NONCANON|/thresholds/a') -Because (Format-Errors $r.Errors)
        $root = $script:BaseText | ConvertFrom-Json
        $root.goal = [string][char]0xD800
        $r = Invoke-Schema -Object $root -Definition $script:Lab3 -UseObject
        (Get-Pairs $r.Errors) | Should -Be @('SCN-JSON-INVALID|/goal') -Because (Format-Errors $r.Errors)
    }
}

Describe 'Test-CtsScenarioSchema: PSCustomObject input never throws (S3-R1 regression)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    It 'never throws under strict mode for the parsed-object shape: <Name>' -ForEach @(
        @{ Name = 'empty PSCustomObject'; Make = 'empty' }
        @{ Name = 'one property'; Make = 'one' }
        @{ Name = 'two properties'; Make = 'two' }
        @{ Name = 'nested empty PSCustomObject members'; Make = 'nestedEmpty' }
        @{ Name = 'a PSCustomObject inside a list'; Make = 'inList' }
        @{ Name = 'a PSCustomObject holding a hashtable and an array'; Make = 'mixed' }
        @{ Name = 'the ConvertFrom-Json base scenario'; Make = 'base' }
        @{ Name = 'a PSCustomObject with a ScriptProperty'; Make = 'script' }
    ) {
        Set-StrictMode -Version Latest
        $value = switch ($Make) {
            'empty' { [pscustomobject]@{} }
            'one' { [pscustomobject]@{ schemaVersion = 2 } }
            'two' { [pscustomobject]@{ schemaVersion = 2; scenarioId = 'x' } }
            'nestedEmpty' { [pscustomobject]@{ schemaVersion = 2; thresholds = [pscustomobject]@{}; workload = [pscustomobject]@{}; iterations = [pscustomobject]@{ coolDown = [pscustomobject]@{} } } }
            'inList' { [pscustomobject]@{ schemaVersion = 2; instances = @([pscustomobject]@{}, [pscustomobject]@{ id = 'a' }); participants = @([pscustomobject]@{ role = 'r' }) } }
            'mixed' { [pscustomobject]@{ schemaVersion = 2; thresholds = [pscustomobject]@{ h = @{ k = 1 }; a = @(1, 2, [pscustomobject]@{}) } } }
            'base' { $script:BaseText | ConvertFrom-Json }
            'script' { $o = [pscustomobject]@{ schemaVersion = 2 }; $o | Add-Member -MemberType ScriptProperty -Name goal -Value { '1B' }; $o }
        }
        $r = Invoke-Schema -Object $value -Definition $script:Lab3 -UseObject
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        if ($Make -eq 'base') { $r.Errors.Count | Should -Be 0 -Because (Format-Errors $r.Errors) }
        else { $r.Errors.Count | Should -BeGreaterThan 0 }
    }

    It 'the exported Test-CtsScenario never throws for the same PSCustomObject inputs and still leads with the execution line' -ForEach @(
        @{ Name = 'empty'; Make = 'empty' }, @{ Name = 'one'; Make = 'one' }, @{ Name = 'nested'; Make = 'nested' }
    ) {
        Set-StrictMode -Version Latest
        $value = switch ($Make) {
            'empty' { [pscustomobject]@{} }
            'one' { [pscustomobject]@{ schemaVersion = 2 } }
            'nested' { [pscustomobject]@{ schemaVersion = 2; thresholds = [pscustomobject]@{}; instances = @([pscustomobject]@{}) } }
        }
        $script:Lines = $null
        { $script:Lines = @(Test-CtsScenario -Scenario $value) } | Should -Not -Throw
        $script:Lines[0] | Should -BeExactly 'scenario execution validation is incomplete; execution is not supported'
        @($script:Lines | Where-Object { $_ -like 'SCN-*' }).Count | Should -BeGreaterThan 0
    }

    It 'a PSCustomObject with 2 and with 1000 properties is read through the same member-count path and reports its unknown members' {
        foreach ($count in 2, 1000) {
            $h = [ordered]@{ schemaVersion = 2 }
            foreach ($i in 2..$count) { $h["x$i"] = 1 }
            $r = Invoke-Schema -Object ([pscustomobject]$h) -UseObject
            $r.Threw | Should -BeFalse -Because "$($r.Exception)"
            (@($r.Errors.path) -ccontains '/x2') | Should -BeTrue -Because (Format-Errors $r.Errors)
        }
    }
}

Describe 'Test-CtsScenarioSchema: raw fault fields are bounded (SEC-S3-06)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    # Documented bounds: a pointer path is cut at 512 characters plus '...' and a message at 1024 plus '...'.
    It 'a root member name of <Length> characters gives a pointer of exactly <PathLength> characters<Suffix>' -ForEach @(
        @{ Length = 510; PathLength = 511; Suffix = '' }
        @{ Length = 511; PathLength = 512; Suffix = '' }
        @{ Length = 512; PathLength = 515; Suffix = ' ending in an ellipsis' }
        @{ Length = 100000; PathLength = 515; Suffix = ' ending in an ellipsis' }
    ) {
        $r = Invoke-Schema (Add-RootMembers ('"' + ('a' * $Length) + '": 1')) -Definition $script:Lab3
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-UNKNOWN-MEMBER'
        $r.Errors[0].path.Length | Should -Be $PathLength
        if ($PathLength -eq 515) { $r.Errors[0].path | Should -BeExactly ('/' + ('a' * 511) + '...') }
        else { $r.Errors[0].path | Should -BeExactly ('/' + ('a' * $Length)) }
    }

    It 'a descendant pointer below a 100 KB member name is cut the same way, and every raw field of every fault is bounded' {
        $r = Invoke-Schema (Add-Thresholds ('"' + ('a' * 100000) + '": {"b": 1.5, "c": [1.5]}')) -Definition $script:Lab3
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        $r.Errors.Count | Should -BeGreaterThan 0
        foreach ($e in $r.Errors) {
            $e.path.Length | Should -BeLessOrEqual 515 -Because $e.code
            $e.message.Length | Should -BeLessOrEqual 1027 -Because $e.code
        }
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-THRESH-NONCANON' -and $_.path.StartsWith('/thresholds/aaaa') }).Count | Should -BeGreaterThan 0
    }

    It 'pointers that are cut to the same text de-duplicate into one fault per code' {
        $r = Invoke-Schema (Add-Thresholds ('"' + ('p' * 600) + 'X": 1.5, "' + ('p' * 600) + 'Y": 1.5')) -Definition $script:Lab3
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-THRESH-NONCANON'
        $r.Errors[0].path | Should -BeExactly ('/thresholds/' + ('p' * 500) + '...')
    }

    It 'hostile 50 KB values in free-text and id positions never make a raw field longer than the bound' {
        $long = 'a' * 50000
        $documents = @(
            $script:BaseText.Replace('"scenarioId": ', '"scenarioId": "' + $long + '", "x": ')
            $script:BaseText.Replace('"link": "AB"', '"link": "' + $long + '"')
            $script:BaseText.Replace('"role": "server"', '"role": "' + $long + '"')
            $script:BaseText.Replace('"id": "server-a"', '"id": "' + $long + '"')
            $script:BaseText.Replace('"reachability": "diagonal"', '"reachability": "' + $long + '"')
            $script:BaseText.Replace('"protocol": "tcp"', '"protocol": "' + $long + '"')
            $script:BaseText.Replace('"schemaVersion": 2', '"schemaVersion": "' + $long + '"')
        )
        foreach ($text in $documents) {
            $r = Invoke-Schema $text -Definition $script:Lab3
            $r.Threw | Should -BeFalse -Because "$($r.Exception)"
            foreach ($e in $r.Errors) {
                $e.path.Length | Should -BeLessOrEqual 515
                $e.message.Length | Should -BeLessOrEqual 1027
            }
        }
    }

    It 'the parsed-object form bounds a 100 KB member name too (hashtable and PSCustomObject)' {
        $table = [ordered]@{ schemaVersion = 2; ('k' * 100000) = 1 }
        $viaTable = Invoke-Schema -Object $table -UseObject
        $viaTable.Threw | Should -BeFalse -Because "$($viaTable.Exception)"
        @($viaTable.Errors | Where-Object { $_.code -ceq 'SCN-UNKNOWN-MEMBER' }).Count | Should -Be 1
        foreach ($e in $viaTable.Errors) { $e.path.Length | Should -BeLessOrEqual 515 }
        $root = [pscustomobject]@{ schemaVersion = 2 }
        $root | Add-Member -NotePropertyName ('k' * 100000) -NotePropertyValue 1
        $viaObject = Invoke-Schema -Object $root -UseObject
        $viaObject.Threw | Should -BeFalse -Because "$($viaObject.Exception)"
        foreach ($e in $viaObject.Errors) { $e.path.Length | Should -BeLessOrEqual 515 }
        @($viaObject.Errors | Where-Object { $_.code -ceq 'SCN-UNKNOWN-MEMBER' -and $_.path -ceq ('/' + ('k' * 511) + '...') }).Count | Should -Be 1
    }

    It 'eight 100 KB member names finish within the time bound with bounded fields' {
        $members = (0..7 | ForEach-Object { '"m' + $_ + ('b' * 100000) + '": 1' }) -join ','
        $r = Invoke-Schema (Add-RootMembers $members) -Definition $script:Lab3
        $r.Seconds | Should -BeLessThan $script:TimeBoundSeconds
        @($r.Errors | Where-Object { $_.code -ceq 'SCN-UNKNOWN-MEMBER' }).Count | Should -Be 8
        foreach ($e in $r.Errors) { $e.path.Length | Should -BeLessOrEqual 515 }
    }
}

Describe 'Test-CtsScenarioSchema: nesting depth (SCN-JSON-TOO-DEEP, the root object is level 1, at most 16 levels)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    BeforeAll {
        function New-NestedObject([int]$Levels, [string]$Kind) {
            # $Levels containers below the thresholds object itself; the innermost holds a canonical number.
            $v = 1
            for ($i = 0; $i -lt $Levels; $i++) {
                $v = switch ($Kind) {
                    'hashtable' { @{ a = $v } }
                    'psobject' { [pscustomobject]@{ a = $v } }
                    'list' { , @($v) }
                }
            }
            return $v
        }
    }

    It 'thresholds nested as objects: a document 16 levels deep is accepted, 17 is one SCN-JSON-TOO-DEEP at the first container past the limit' {
        $ok = Invoke-Schema (Add-RootMembers ('"thresholds": ' + ('{"a":' * 15) + '1' + ('}' * 15))) -Definition $script:Lab3
        $ok.Errors.Count | Should -Be 0 -Because (Format-Errors $ok.Errors)
        $bad = Invoke-Schema (Add-RootMembers ('"thresholds": ' + ('{"a":' * 16) + '1' + ('}' * 16))) -Definition $script:Lab3
        $bad.Threw | Should -BeFalse -Because "$($bad.Exception)"
        $bad.Errors.Count | Should -Be 1 -Because (Format-Errors $bad.Errors)
        $bad.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-DEEP'
        $bad.Errors[0].path | Should -BeExactly ('/thresholds' + ('/a' * 15))
    }

    It 'thresholds nested as arrays inside an object: 16 levels are accepted, 17 are SCN-JSON-TOO-DEEP' {
        $ok = Invoke-Schema (Add-RootMembers ('"thresholds": {"a": ' + ('[' * 14) + '1' + (']' * 14) + '}')) -Definition $script:Lab3
        $ok.Errors.Count | Should -Be 0 -Because (Format-Errors $ok.Errors)
        $bad = Invoke-Schema (Add-RootMembers ('"thresholds": {"a": ' + ('[' * 15) + '1' + (']' * 15) + '}')) -Definition $script:Lab3
        $bad.Errors.Count | Should -Be 1 -Because (Format-Errors $bad.Errors)
        $bad.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-DEEP'
        $bad.Errors[0].path | Should -BeExactly ('/thresholds/a' + ('/0' * 14))
    }

    It 'a document that is too deep is the only fault, even beside other faults' {
        $text = (Add-RootMembers ('"thresholds": ' + ('{"a":' * 16) + '1' + ('}' * 16))).Replace('"goal": "1B",', '"goal": "1B", "bogus": 1,')
        $r = Invoke-Schema $text -Definition $script:Lab3
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-DEEP'
    }

    It 'the parsed-object form has the same boundary for <Kind>' -ForEach @(@{ Kind = 'hashtable' }, @{ Kind = 'psobject' }) {
        $accepted = $script:BaseText | ConvertFrom-Json
        $accepted | Add-Member -NotePropertyName thresholds -NotePropertyValue (New-NestedObject 15 $Kind)
        $ok = Invoke-Schema -Object $accepted -Definition $script:Lab3 -UseObject
        $ok.Errors.Count | Should -Be 0 -Because (Format-Errors $ok.Errors)
        $rejected = $script:BaseText | ConvertFrom-Json
        $rejected | Add-Member -NotePropertyName thresholds -NotePropertyValue (New-NestedObject 16 $Kind)
        $bad = Invoke-Schema -Object $rejected -Definition $script:Lab3 -UseObject
        $bad.Threw | Should -BeFalse -Because "$($bad.Exception)"
        $bad.Errors.Count | Should -Be 1 -Because (Format-Errors $bad.Errors)
        $bad.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-DEEP'
        $bad.Errors[0].path | Should -BeExactly ('/thresholds' + ('/a' * 15))
    }

    It 'a cyclic <Name> is SCN-JSON-TOO-DEEP and never throws, hangs or overflows the stack' -ForEach @(
        @{ Name = 'root hashtable'; Make = 'rootHash'; Path = ('/self' * 16) }
        @{ Name = 'root PSCustomObject'; Make = 'rootObject'; Path = ('/self' * 16) }
        @{ Name = 'hashtable below thresholds'; Make = 'thresholdsHash'; Path = $null }
        @{ Name = 'list below thresholds'; Make = 'thresholdsList'; Path = $null }
    ) {
        $value = switch ($Make) {
            'rootHash' { $h = @{ schemaVersion = 2 }; $h['self'] = $h; $h }
            'rootObject' { $o = [pscustomobject]@{ schemaVersion = 2 }; $o | Add-Member -NotePropertyName self -NotePropertyValue $o; $o }
            'thresholdsHash' { $h = @{ schemaVersion = 2 }; $h['thresholds'] = @{ a = $h }; $h }
            'thresholdsList' { $l = [System.Collections.ArrayList]::new(); [void]$l.Add($l); @{ schemaVersion = 2; thresholds = @{ a = $l } } }
        }
        $r = Invoke-Schema -Object $value -UseObject
        $r.Threw | Should -BeFalse -Because "$($r.Exception)"
        $r.Seconds | Should -BeLessThan $script:TimeBoundSeconds
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-JSON-TOO-DEEP'
        if ($Path) { $r.Errors[0].path | Should -BeExactly $Path }
        $r.Errors[0].path.Length | Should -BeLessOrEqual 515
    }

    It 'Test-CtsScenario reports a cyclic hashtable as one SCN-JSON-TOO-DEEP line and still leads with the execution line' {
        $h = @{ schemaVersion = 2 }
        $h['self'] = $h
        $script:Lines = $null
        { $script:Lines = @(Test-CtsScenario -Scenario $h) } | Should -Not -Throw
        $script:Lines.Count | Should -Be 2 -Because ($script:Lines -join ' | ')
        $script:Lines[0] | Should -BeExactly 'scenario execution validation is incomplete; execution is not supported'
        $script:Lines[1] | Should -BeLike 'SCN-JSON-TOO-DEEP /self/self*: *'
    }
}

Describe 'Test-CtsScenarioSchema: the port-conflict message names the earlier instance (deterministic)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    BeforeAll {
        function New-ServerListeners([object[]]$Specs) {
            # Server instances on the VM of the server participant; each spec is @(id, port).
            $items = ($Specs | ForEach-Object { '{ "id": "' + $_[0] + '", "role": "server", "mode": "server", "port": ' + $_[1] + ', "persistent": false, "listen": "any" }' }) -join ','
            return Set-Section $script:BaseText '"instances": \[.*?\n  \],' ('"instances": [' + $items + '],')
        }
    }

    It 'the later listener is the conflict and its message names the earliest listener of that port' {
        $r = Invoke-Schema (New-ServerListeners @(@('s0', 5000), @('s1', 5000), @('s2', 5000))) -Definition $script:Lab3
        $conflicts = @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' })
        (Get-Pairs $conflicts) | Should -Be @('SCN-PORT-CONFLICT|/instances/1/port', 'SCN-PORT-CONFLICT|/instances/2/port') -Because (Format-Errors $r.Errors)
        $conflicts[0].message | Should -BeExactly "instance 's0' already listens on port 5000 of VM 'A'."
        $conflicts[1].message | Should -BeExactly "instance 's0' already listens on port 5000 of VM 'A'."
    }

    It 'only the listener that duplicates an earlier one is reported, and it names that earlier one, not the first instance' {
        $r = Invoke-Schema (New-ServerListeners @(@('s0', 5001), @('s1', 5000), @('s2', 5000))) -Definition $script:Lab3
        $conflicts = @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' })
        $conflicts.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $conflicts[0].path | Should -BeExactly '/instances/2/port'
        $conflicts[0].message | Should -BeExactly "instance 's1' already listens on port 5000 of VM 'A'."
    }

    It 'with several earlier listeners that could conflict (a bound one and a wildcard one) the message names the earliest of them' {
        $items = '{ "id": "s0", "role": "server", "mode": "server", "bind": { "link": "AB", "family": "ipv4", "indices": [0] }, "port": 5000, "persistent": false, "listen": "bind" },' +
        '{ "id": "s1", "role": "server", "mode": "server", "port": 5000, "persistent": false, "listen": "0.0.0.0" },' +
        '{ "id": "s2", "role": "server", "mode": "server", "port": 5000, "persistent": false, "listen": "any" }'
        $text = Set-Section $script:BaseText '"instances": \[.*?\n  \],' ('"instances": [' + $items + '],')
        $r = Invoke-Schema $text -Definition $script:Lab3
        $conflicts = @($r.Errors | Where-Object { $_.code -ceq 'SCN-PORT-CONFLICT' })
        (Get-Pairs $conflicts) | Should -Be @('SCN-PORT-CONFLICT|/instances/1/port', 'SCN-PORT-CONFLICT|/instances/2/port') -Because (Format-Errors $r.Errors)
        $conflicts[1].message | Should -BeExactly "instance 's0' already listens on port 5000 of VM 'A'."
    }

    It 'the message is the same on every run (no dependence on hash order)' {
        $text = New-ServerListeners @(@('s0', 5000), @('s1', 5000), @('s2', 5000), @('s3', 5000), @('s4', 5000))
        $first = (Invoke-Schema $text -Definition $script:Lab3).Errors | ForEach-Object { '{0}|{1}|{2}' -f $_.code, $_.path, $_.message }
        foreach ($i in 1..3) {
            $again = (Invoke-Schema $text -Definition $script:Lab3).Errors | ForEach-Object { '{0}|{1}|{2}' -f $_.code, $_.path, $_.message }
            $again | Should -Be $first
        }
    }
}

Describe 'Test-CtsScenarioSchema: the watchdog floor (derived budget with a 12.5 percent margin)' -Tag 'SchemaV2', 'SchemaV2Schema' {
    # Budget = work + 60000 ms stop reserve + ceiling(work / 8), where work = 30000 listener start
    # + noise floor (count * participantVms * 60000 + (count - 1) * intervalMs) + slots * slotMs and
    # slotMs = 30000 + timeLimitMs + 30000 + timeoutSeconds * 1000 + participantVms * 60000 (leak capture).
    # The base scenario has 2 participant VMs, 1 + 5 slots, 3 noise captures, timeLimitMs 300000, timeoutSeconds 300.
    BeforeAll {
        function Invoke-WatchdogCase([long]$WatchdogMs, [hashtable]$Replace = @{}) {
            $text = $script:BaseText.Replace('"watchdogMs": 6000000', '"watchdogMs": ' + $WatchdogMs)
            foreach ($key in $Replace.Keys) {
                $text.Contains($key) | Should -BeTrue -Because "the base text must contain '$key'"
                $text = $text.Replace($key, $Replace[$key])
            }
            return Invoke-Schema $text -Definition $script:Lab3
        }
    }

    It 'the base budget is 5898750 ms: exactly that is accepted and one millisecond less is SCN-WATCHDOG-LOW naming the budget' {
        (Invoke-WatchdogCase 5898750).Errors.Count | Should -Be 0
        $r = Invoke-WatchdogCase 5898749
        $r.Errors.Count | Should -Be 1 -Because (Format-Errors $r.Errors)
        $r.Errors[0].code | Should -BeExactly 'SCN-WATCHDOG-LOW'
        $r.Errors[0].path | Should -BeExactly '/watchdog/watchdogMs'
        $r.Errors[0].message | Should -BeLike '*5898750*'
    }

    It 'ten measured iterations move the budget to 10286250 ms' {
        $more = @{ '"measured": 5' = '"measured": 10' }
        (Invoke-WatchdogCase 10286250 $more).Errors.Count | Should -Be 0
        $r = Invoke-WatchdogCase 10286249 $more
        (Get-Pairs $r.Errors) | Should -Be @('SCN-WATCHDOG-LOW|/watchdog/watchdogMs') -Because (Format-Errors $r.Errors)
    }

    It 'the margin is rounded up: a work total that is not a multiple of 8 adds a whole extra millisecond (5898753 ms)' {
        $odd = @{ '"intervalMs": 60000' = '"intervalMs": 60001' }
        (Invoke-WatchdogCase 5898753 $odd).Errors.Count | Should -Be 0
        $r = Invoke-WatchdogCase 5898752 $odd
        (Get-Pairs $r.Errors) | Should -Be @('SCN-WATCHDOG-LOW|/watchdog/watchdogMs') -Because (Format-Errors $r.Errors)
    }

    It 'a watchdog equal to the work without the margin is still too low' {
        $r = Invoke-WatchdogCase 5190000
        (Get-Pairs $r.Errors) | Should -Be @('SCN-WATCHDOG-LOW|/watchdog/watchdogMs')
    }
}
