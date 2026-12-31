#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
.SYNOPSIS
    Pester 5 tests for ordinal comparison of scenario text in the schemaVersion 2 validator (SEC-S5-03).

.DESCRIPTION
    Purpose:
        PowerShell -eq, -in, -contains and switch are culture-aware and ignore zero-width and soft-hyphen characters
        ('t<U+200B>cp' -ceq 'tcp' is true on PowerShell 7, 'ser<U+00AD>ver' -ceq 'server' is true on 5.1), so a hostile
        value could validate yet differ byte-wise from the canonical one. Every enum, mode, family, listen, port,
        id, VM letter, link, peer, instrumentation and member name comparison of Test-CtsScenarioSchema and
        Test-CtsScenario must be ordinal. Each row below takes the valid base scenario, replaces one canonical value
        with that value carrying U+200B, U+00AD or U+2060 (inside the value and as a trailing character), and pins
        the exact set of SCN-* codes and JSON pointers. The unmodified value is the control: it keeps its own
        verdict, so the vectors cannot pass on a validator that rejects everything.

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ with Pester 5.
        - SchemaV2.Support.ps1, CtsTestLab.Fixture.ps1 and Fixtures\SchemaV2\base.scenario.json next to this script.

    Post-conditions:
        - Writes only below Pester's $TestDrive.

    Side effects:
        - None on the host; no VM, network or lab.local.json access.
#>

BeforeDiscovery {
    $script:HostileChars = @(
        @{ Name = 'ZWSP'; Char = [string][char]0x200B; Escape = '\u200b' }
        @{ Name = 'SHY'; Char = [string][char]0x00AD; Escape = '\u00ad' }
        @{ Name = 'WJ'; Char = [string][char]0x2060; Escape = '\u2060' }
    )

    $enum = 'SCN-ENUM'
    $rows = @(
        @{ Name = 'workload.protocol'; Find = '"protocol": "tcp"'; Template = '"protocol": "{0}"'; Value = 'tcp'; Expected = @("$enum|/workload/protocol") }
        @{ Name = 'workload.io'; Find = '"io": "iocp"'; Template = '"io": "{0}"'; Value = 'iocp'; Expected = @("$enum|/workload/io") }
        @{ Name = 'workload.pattern'; Find = '"pattern": "duplex"'; Template = '"pattern": "{0}"'; Value = 'duplex'; Expected = @("$enum|/workload/pattern") }
        @{ Name = 'workload.verify data'; Find = '"verify": "data"'; Template = '"verify": "{0}"'; Value = 'data'; Expected = @("$enum|/workload/verify") }
        @{ Name = 'workload.verify connection'; Find = '"verify": "data"'; Template = '"verify": "{0}"'; Value = 'connection'; Expected = @("$enum|/workload/verify"); Control = @('SCN-REQUIRED-MISSING|/workload/verifyReason') }
        @{ Name = 'reachability'; Find = '"reachability": "diagonal"'; Template = '"reachability": "{0}"'; Value = 'diagonal'; Expected = @("$enum|/reachability") }
        @{ Name = 'requires.linkLocal'; Find = '"linkLocal": "none"'; Template = '"linkLocal": "{0}"'; Value = 'none'; Expected = @("$enum|/requires/linkLocal") }
        @{ Name = 'instance mode server'; Find = '"mode": "server"'; Template = '"mode": "{0}"'; Value = 'server'; Expected = @("$enum|/instances/0/mode", 'SCN-PEER-UNRESOLVED|/instances/1/peer/instance') }
        @{ Name = 'instance mode client'; Find = '"mode": "client"'; Template = '"mode": "{0}"'; Value = 'client'; Expected = @("$enum|/instances/1/mode") }
        @{ Name = 'bind.family ipv4'; Find = '"family": "ipv4"'; Template = '"family": "{0}"'; Value = 'ipv4'; Expected = @("$enum|/instances/0/bind/family", "$enum|/instances/1/bind/family") }
        @{ Name = 'bind.family linklocal'; Find = '"family": "ipv4"'; Template = '"family": "{0}"'; Value = 'linklocal'; NoLab = $true; Expected = @("$enum|/instances/0/bind/family", "$enum|/instances/1/bind/family") }
        @{ Name = 'bind.scope linkLocal'; Find = '"family": "ipv4"'; Template = '"family": "ipv6", "scope": "{0}"'; Value = 'linkLocal'; NoLab = $true; Expected = @("$enum|/instances/0/bind/scope", "$enum|/instances/1/bind/scope") }
        @{ Name = 'bind.indices all'; Find = '"indices": [0]'; Template = '"indices": "{0}"'; Value = 'all'; Expected = @("$enum|/instances/0/bind/indices", "$enum|/instances/1/bind/indices") }
        @{ Name = 'instrumentation.applicationVerifier disabled'; Find = '"applicationVerifier": "disabled"'; Template = '"applicationVerifier": "{0}"'; Value = 'disabled'; Expected = @("$enum|/instrumentation/applicationVerifier") }
        @{ Name = 'instrumentation.applicationVerifier enabled'; Find = '"applicationVerifier": "disabled"'; Template = '"applicationVerifier": "{0}"'; Value = 'enabled'; Expected = @("$enum|/instrumentation/applicationVerifier"); Control = @('SCN-INSTRUMENTATION-CONFLICT|/instrumentation/applicationVerifier') }
        @{ Name = 'instrumentation.driverVerifier'; Find = '"driverVerifier": "disabled"'; Template = '"driverVerifier": "{0}"'; Value = 'disabled'; Expected = @("$enum|/instrumentation/driverVerifier") }
        @{ Name = 'instrumentation.faultInjection'; Find = '"faultInjection": "none"'; Template = '"faultInjection": "{0}"'; Value = 'none'; Expected = @("$enum|/instrumentation/faultInjection") }
        @{ Name = 'listen bind'; Find = '"listen": "bind"'; Template = '"listen": "{0}"'; Value = 'bind'; Expected = @('SCN-LISTEN-MALFORMED|/instances/0/listen') }
        @{ Name = 'listen any'; Find = '"listen": "bind"'; Template = '"listen": "{0}"'; Value = 'any'; NoBind = $true; Expected = @('SCN-LISTEN-MALFORMED|/instances/0/listen') }
        @{ Name = 'listen 0.0.0.0'; Find = '"listen": "bind"'; Template = '"listen": "{0}"'; Value = '0.0.0.0'; NoBind = $true; Expected = @('SCN-LISTEN-MALFORMED|/instances/0/listen') }
        @{ Name = 'listen ::'; Find = '"listen": "bind"'; Template = '"listen": "{0}"'; Value = '::'; NoBind = $true; Expected = @('SCN-LISTEN-MALFORMED|/instances/0/listen') }
        @{ Name = 'port auto'; Find = '"port": "auto"'; Template = '"port": "{0}"'; Value = 'auto'; Expected = @('SCN-PORT-INVALID|/instances/0/port') }
        @{ Name = 'server instance id'; Find = '"id": "server-a"'; Template = '"id": "{0}"'; Value = 'server-a'; Expected = @("$enum|/instances/0/id", 'SCN-PEER-UNRESOLVED|/instances/1/peer/instance') }
        @{ Name = 'client instance id'; Find = '"id": "client-b"'; Template = '"id": "{0}"'; Value = 'client-b'; Expected = @("$enum|/instances/1/id") }
        @{ Name = 'peer target'; Find = '"instance": "server-a"'; Template = '"instance": "{0}"'; Value = 'server-a'; Expected = @('SCN-PEER-UNRESOLVED|/instances/1/peer/instance') }
        @{ Name = 'peer wildcard any'; Find = '"instance": "server-a"'; Template = '"instance": "{0}"'; Value = 'any'; Expected = @('SCN-PEER-UNRESOLVED|/instances/1/peer/instance'); Control = @('SCN-PEER-WILDCARD|/instances/1/peer/instance') }
        @{ Name = 'peer wildcard 0.0.0.0'; Find = '"instance": "server-a"'; Template = '"instance": "{0}"'; Value = '0.0.0.0'; Expected = @('SCN-PEER-UNRESOLVED|/instances/1/peer/instance'); Control = @('SCN-PEER-WILDCARD|/instances/1/peer/instance') }
        @{ Name = 'peer wildcard ::'; Find = '"instance": "server-a"'; Template = '"instance": "{0}"'; Value = '::'; Expected = @('SCN-PEER-UNRESOLVED|/instances/1/peer/instance'); Control = @('SCN-PEER-WILDCARD|/instances/1/peer/instance') }
        @{ Name = 'participant vm A'; Find = '{ "role": "server", "vm": "A" }'; Template = '{ "role": "server", "vm": "{0}" }'; Value = 'A'; Expected = @("$enum|/participants/0/vm", 'SCN-LINK-NOT-ATTACHED|/links/0/vms/0') }
        @{ Name = 'participant vm B'; Find = '{ "role": "client", "vm": "B" }'; Template = '{ "role": "client", "vm": "{0}" }'; Value = 'B'; Expected = @("$enum|/participants/1/vm", 'SCN-LINK-NOT-ATTACHED|/links/0/vms/1') }
        @{ Name = 'link vms first'; Find = '"vms": ["A", "B"]'; Template = '"vms": ["{0}", "B"]'; Value = 'A'; Expected = @("$enum|/links/0/vms/0", 'SCN-LINK-UNDECLARED|/instances/0/bind/link', 'SCN-LINK-UNDECLARED|/instances/1/bind/link') }
        @{ Name = 'link vms second'; Find = '"vms": ["A", "B"]'; Template = '"vms": ["A", "{0}"]'; Value = 'B'; Expected = @("$enum|/links/0/vms/1", 'SCN-LINK-UNDECLARED|/instances/0/bind/link', 'SCN-LINK-UNDECLARED|/instances/1/bind/link') }
        @{ Name = 'link id'; Find = '{ "linkId": "AB"'; Template = '{ "linkId": "{0}"'; Value = 'AB'; Expected = @("$enum|/links/0/linkId", 'SCN-LINK-UNDECLARED|/instances/0/bind/link', 'SCN-LINK-UNDECLARED|/instances/1/bind/link') }
        @{ Name = 'bind link'; Find = '"link": "AB"'; Template = '"link": "{0}"'; Value = 'AB'; Expected = @('SCN-LINK-UNDECLARED|/instances/0/bind/link', 'SCN-LINK-UNDECLARED|/instances/1/bind/link') }
        @{ Name = 'bind link wildcard any'; Find = '"link": "AB"'; Template = '"link": "{0}"'; Value = 'any'; Expected = @('SCN-LINK-UNDECLARED|/instances/0/bind/link', 'SCN-LINK-UNDECLARED|/instances/1/bind/link'); Control = @('SCN-BIND-INVALID|/instances/0/bind/link', 'SCN-BIND-INVALID|/instances/1/bind/link') }
        @{ Name = 'bind link wildcard 0.0.0.0'; Find = '"link": "AB"'; Template = '"link": "{0}"'; Value = '0.0.0.0'; Expected = @('SCN-LINK-UNDECLARED|/instances/0/bind/link', 'SCN-LINK-UNDECLARED|/instances/1/bind/link'); Control = @('SCN-BIND-INVALID|/instances/0/bind/link', 'SCN-BIND-INVALID|/instances/1/bind/link') }
        @{ Name = 'bind link wildcard ::'; Find = '"link": "AB"'; Template = '"link": "{0}"'; Value = '::'; Expected = @('SCN-LINK-UNDECLARED|/instances/0/bind/link', 'SCN-LINK-UNDECLARED|/instances/1/bind/link'); Control = @('SCN-BIND-INVALID|/instances/0/bind/link', 'SCN-BIND-INVALID|/instances/1/bind/link') }
        @{ Name = 'member goal'; Find = '"goal"'; Template = '"{0}"'; Value = 'goal'; Expected = @('SCN-UNKNOWN-MEMBER|/{v}') }
        @{ Name = 'member schemaVersion'; Find = '"schemaVersion"'; Template = '"{0}"'; Value = 'schemaVersion'; Expected = @('SCN-REQUIRED-MISSING|/schemaVersion') }
        @{ Name = 'member workload.protocol'; Find = '"protocol"'; Template = '"{0}"'; Value = 'protocol'; Expected = @('SCN-REQUIRED-MISSING|/workload/protocol', 'SCN-UNKNOWN-MEMBER|/workload/{v}') }
        @{ Name = 'member $ref'; Find = '"reachability": "diagonal",'; Template = '"reachability": "diagonal", "{0}": "x",'; Value = '$ref'; Expected = @('SCN-UNKNOWN-MEMBER|/{v}'); Control = @('SCN-JSON-REF|/$ref') }
    )

    $script:Cases = foreach ($row in $rows) {
        foreach ($hostile in $script:HostileChars) {
            foreach ($position in 'inside', 'trailing') {
                $value = if ($position -eq 'inside') { $row.Value.Substring(0, 1) + $hostile.Char + $row.Value.Substring(1) } else { $row.Value + $hostile.Char }
                @{
                    Label    = '{0} with {1} {2}' -f $row.Name, $hostile.Name, $position
                    Row      = $row.Name
                    Find     = $row.Find
                    Template = $row.Template
                    Value    = $value
                    Json     = $value.Replace($hostile.Char, $hostile.Escape)
                    NoBind   = [bool]$row.NoBind
                    NoLab    = [bool]$row.NoLab
                    Expected = @($row.Expected | ForEach-Object { $_.Replace('{v}', $value) })
                }
            }
        }
    }
    $script:Controls = foreach ($row in $rows) {
        @{
            Label    = $row.Name
            Find     = $row.Find
            Template = $row.Template
            Value    = $row.Value
            NoBind   = [bool]$row.NoBind
            NoLab    = [bool]$row.NoLab
            Expected = @($row.Control | Where-Object { $_ })
        }
    }
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:Module = Get-Module CtsReliability
    $script:Utf8 = [Text.UTF8Encoding]::new($false)
    $script:BaseText = $script:Utf8.GetString([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Fixtures\SchemaV2\base.scenario.json')))
    $script:Lab3 = New-CtsTestLab -VmCount 3
    $script:ExecLine = 'scenario execution validation is incomplete; execution is not supported'
    $script:BindRemoval = [regex]::new('"bind": \{[^}]*\},(\s*"port": "auto")')

    function New-OrdinalText($Case, [string]$JsonValue) {
        $text = $script:BaseText
        if ($Case.NoBind) {
            $stripped = $script:BindRemoval.Replace($text, '$1', 1)
            if ($stripped -ceq $text) { throw 'the first bind object was not removed' }
            $text = $stripped
        }
        if (-not $text.Contains($Case.Find)) { throw "base scenario does not contain: $($Case.Find)" }
        return $text.Replace($Case.Find, $Case.Template.Replace('{0}', $JsonValue))
    }

    function Invoke-OrdinalSchema([string]$Text, $Definition, [switch]$UseObject) {
        return @(& $script:Module {
                param($Bytes, $Object, $Definition, $UseObject)
                $splat = @{}
                if ($null -ne $Definition) { $splat['Definition'] = $Definition }
                if ($UseObject) { Test-CtsScenarioSchema -Scenario $Object @splat } else { Test-CtsScenarioSchema -ScenarioBytes $Bytes @splat }
            } $script:Utf8.GetBytes($Text) $(if ($UseObject) { $Text | ConvertFrom-Json } else { $null }) $Definition $UseObject.IsPresent)
    }

    function ConvertTo-OrdinalPairs($Errors) {
        $pairs = [string[]]@(foreach ($e in @($Errors)) { if ($null -ne $e) { '{0}|{1}' -f $e.code, $e.path } })
        [Array]::Sort($pairs, [StringComparer]::Ordinal)
        return $pairs
    }

    function Sort-OrdinalText($Items) {
        $sorted = [string[]]@($Items)
        [Array]::Sort($sorted, [StringComparer]::Ordinal)
        return $sorted
    }

    function Format-OrdinalPairs($Pairs) { if (@($Pairs).Count -eq 0) { '<none>' } else { (@($Pairs) | ForEach-Object { $_ -replace '[^\x20-\x7e]', '?' }) -join '; ' } }
}

Describe 'schemaVersion 2 text comparisons are ordinal (SEC-S5-03)' -Tag 'SchemaV2' {
    Context 'the canonical values keep their own verdict (controls)' {
        It '<Label>: the unmodified base scenario is valid' -ForEach @(@{ Label = 'base'; Dummy = 1 }) {
            Invoke-OrdinalSchema $script:BaseText $script:Lab3 | Should -BeNullOrEmpty
            Invoke-OrdinalSchema $script:BaseText $null | Should -BeNullOrEmpty
        }

        It '<Label>: the canonical value gives exactly the expected faults (none unless listed)' -ForEach $script:Controls {
            $definition = if ($NoLab) { $null } else { $script:Lab3 }
            $text = New-OrdinalText $_ $Value
            $actual = ConvertTo-OrdinalPairs (Invoke-OrdinalSchema $text $definition)
            $wanted = Sort-OrdinalText $Expected
            Format-OrdinalPairs $actual | Should -BeExactly (Format-OrdinalPairs $wanted)
            Format-OrdinalPairs (ConvertTo-OrdinalPairs (Invoke-OrdinalSchema $text $definition -UseObject)) | Should -BeExactly (Format-OrdinalPairs $wanted)
        }
    }

    Context 'values carrying zero-width and soft-hyphen characters are never equal to the canonical value' {
        It '<Label>: the document is not valid and has exactly the expected codes and pointers' -ForEach $script:Cases {
            $definition = if ($NoLab) { $null } else { $script:Lab3 }
            $text = New-OrdinalText $_ $Json
            $wanted = Sort-OrdinalText $Expected
            $actual = ConvertTo-OrdinalPairs (Invoke-OrdinalSchema $text $definition)
            $actual.Count | Should -BeGreaterThan 0
            $actual | Should -BeExactly $wanted
            $withoutLab = ConvertTo-OrdinalPairs (Invoke-OrdinalSchema $text $null)
            $withoutLab | Should -BeExactly $wanted
        }

        It '<Label>: the parsed-object form gives the same faults' -ForEach $script:Cases {
            $definition = if ($NoLab) { $null } else { $script:Lab3 }
            $text = New-OrdinalText $_ $Json
            $actual = ConvertTo-OrdinalPairs (Invoke-OrdinalSchema $text $definition -UseObject)
            $actual | Should -BeExactly (Sort-OrdinalText $Expected)
        }

        It '<Label>: Test-CtsScenario keeps the execution line and reports the same codes' -ForEach $script:Cases {
            $path = Join-Path $TestDrive ('ordinal-{0}.json' -f [guid]::NewGuid().ToString('N'))
            [IO.File]::WriteAllBytes($path, $script:Utf8.GetBytes((New-OrdinalText $_ $Json)))
            $lines = @(Test-CtsScenario -Path $path)
            $lines[0] | Should -BeExactly $script:ExecLine
            $codes = Sort-OrdinalText @($lines | Select-Object -Skip 1 | ForEach-Object { $_.Split(' ')[0] })
            $wantedCodes = Sort-OrdinalText @($Expected | ForEach-Object { $_.Split('|')[0] })
            $codes | Should -BeExactly $wantedCodes
        }
    }
}
