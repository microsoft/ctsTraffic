#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Tests for per-address snapshot behaviour (slice S7): interfaceIndex capture per address, schema versions 1 and 2,
# one address SUBTREE per added or removed address in Compare-CtsSnapshot, order independence, distinct keys for
# one address on two aliases, and the 'Planned test NIC addresses' and 'Captured addresses' report tables.
# Unit tests use synthetic snapshots; the inventory test mocks Get-NetIPAddress and Get-NetAdapter.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:Definition = New-CtsTestLab -VmCount 2

    function New-Section([object]$Data) {
        [ordered]@{ status = 'ok'; source = 'synthetic'; capturedUtc = '2026-01-01T00:00:00.0000000Z'; data = $Data }
    }

    # One ipAddresses item, shaped like the schema 2 inventory section (interfaceIndex on every address).
    function New-Addr([string]$Alias, [string]$Ip, [int]$IfIndex, [string]$Family = 'IPv4', [int]$Prefix = 24) {
        [ordered]@{
            interfaceAlias = $Alias; interfaceIndex = $IfIndex; addressFamily = $Family; ipAddress = $Ip
            prefixLength = $Prefix; prefixOrigin = 'Manual'; suffixOrigin = 'Manual'; addressState = 'Preferred'
        }
    }

    # The address list every test starts from: one IPv4 address on NIC-AB and one on NIC-AC.
    function Get-BaseAddresses {
        @(
            (New-Addr 'NIC-AB' '192.168.1.1' 11)
            (New-Addr 'NIC-AC' '192.168.2.1' 12)
        )
    }

    # Valid snapshot (round-tripped through JSON, like one read from disk); the guest CTSREL-A carries
    # $Addresses in its ipAddresses section and $Mutate may edit the ordered-dictionary form.
    function New-AddrSnapshot {
        param([object[]]$Addresses = (Get-BaseAddresses), [scriptblock]$Mutate, [object]$Definition = $script:Definition, [int]$SchemaVersion = 2)
        if ($SchemaVersion -eq 1) {
            # A schema 1 capture predates interfaceIndex.
            $Addresses = @($Addresses | ForEach-Object { $copy = [ordered]@{}; foreach ($k in $_.Keys) { if ($k -ne 'interfaceIndex') { $copy[$k] = $_[$k] } }; $copy })
        }
        $topology = Get-CtsLabTopology -Definition $Definition -VmCount 2
        $hostSections = [ordered]@{
            identity = New-Section ([ordered]@{ computerName = 'HOST1' })
            hyperV   = New-Section ([ordered]@{ missingVms = @() })
        }
        $devices = @([ordered]@{ deviceId = 'HOST1'; role = 'host'; vmName = $null; channel = 'local'; status = 'complete'; reason = $null
                inventory = [ordered]@{ schema = 'ctsReliability.deviceInventory/1'; sections = $hostSections } })
        foreach ($vm in $topology.Vms) {
            $sections = [ordered]@{ identity = New-Section ([ordered]@{ computerName = $vm.ComputerName }) }
            if ($vm.ComputerName -eq 'CTSREL-A') { $sections['ipAddresses'] = New-Section @($Addresses) }
            $devices += [ordered]@{ deviceId = $vm.ComputerName; role = 'guest'; vmName = $vm.Name; channel = 'Direct'; status = 'complete'; reason = $null
                inventory = [ordered]@{ schema = 'ctsReliability.deviceInventory/1'; sections = $sections } }
        }
        $snapshot = [ordered]@{
            schemaVersion = $SchemaVersion; snapshotId = 'snap-20260101T000000Z-HOST1'; labId = 'ctsrel-v1'
            captureStartUtc = '2026-01-01T00:00:00.0000000Z'; captureEndUtc = '2026-01-01T00:01:00.0000000Z'
            hostOnly = $false; complete = $true; topology = $topology; devices = $devices; errors = @()
        }
        if ($Mutate) { & $Mutate $snapshot }
        return ($snapshot | ConvertTo-Json -Depth 30 | ConvertFrom-Json)
    }

    # Splits drift paths under the ipAddresses section into the address key and the property.
    function Get-AddrDrift([object[]]$Drift) {
        foreach ($d in @($Drift)) {
            $m = [regex]::Match([string]$d.Path, '^(?<dev>[^.]+)\.sections\.ipAddresses\.data(?<key>\[[^\]]+\](?:#\d+)?)(?:\.(?<prop>.+))?$')
            [pscustomobject]@{ Matched = $m.Success; Key = $m.Groups['key'].Value; Prop = $m.Groups['prop'].Value; Change = $d.Change; DeviceId = $d.DeviceId; Path = $d.Path; Reference = $d.Reference; Difference = $d.Difference }
        }
    }

    # Data rows of the first markdown table under the heading whose text is $Title (null when the heading is absent).
    function Get-ReportTableRows([string]$Report, [string]$Title) {
        $lines = @($Report -split '\r?\n')
        $start = -1
        for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match ('^#+\s+' + [regex]::Escape($Title) + '\s*$')) { $start = $i; break } }
        if ($start -lt 0) { return }
        $table = @()
        for ($i = $start + 1; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '^#') { break }
            if ($lines[$i] -match '^\s*\|') { $table += $lines[$i] }
        }
        # Drop the header and the separator row.
        $table | Select-Object -Skip 2
    }

    # Addresses of the given family found on a report line, matched as whole tokens.
    function Get-LineAddresses([string]$Line, [string[]]$Candidates) {
        @($Candidates | Where-Object { $Line -match ('(?<![\w.:])' + [regex]::Escape($_) + '(?![\w.:])') })
    }

    # Occurrences of $Char that Markdown reads as live: not preceded by an odd number of backslashes. A run of
    # backslashes escapes pairwise, so '\\|' is an escaped backslash followed by a live pipe, while '\\\|' is a
    # literal backslash and a literal pipe.
    function Get-UnescapedCount([string]$Line, [string]$Char) { ([regex]::Matches($Line, '(?<!\\)(?:\\\\)*' + [regex]::Escape($Char))).Count }
    function Get-UnescapedPipes([string]$Line) { Get-UnescapedCount $Line '|' }

    # Everything that makes Markdown structure or markup out of text, counted per line outside backslash escapes.
    $script:LiveMarkup = '|', '`', '<', '&', '['
    function Get-MarkupCounts([string]$Line) { ($script:LiveMarkup | ForEach-Object { Get-UnescapedCount $Line $_ }) -join ',' }
}

Describe 'Compare-CtsSnapshot: one address subtree per address' {
    It 'reports no drift between identical snapshots that carry several addresses' {
        $addresses = @((Get-BaseAddresses) + (New-Addr 'NIC-AB' 'fd00:1::1' 11 'IPv6' 64))
        @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -Addresses $addresses) -Difference (New-AddrSnapshot -Addresses $addresses)) | Should -BeNullOrEmpty
    }

    It 'adds exactly one address subtree when one address is added to a NIC, with every property under that key' {
        $extra = New-Addr 'NIC-AB' '192.168.1.11' 11
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot -Addresses @((Get-BaseAddresses) + $extra)))
        $rows = @(Get-AddrDrift $drift)
        $rows.Count | Should -Be $drift.Count -Because 'there must be no drift outside the ipAddresses section'
        @($rows | Where-Object { -not $_.Matched }) | Should -BeNullOrEmpty
        @($rows.Key | Sort-Object -Unique) | Should -Be @('[NIC-AB|192.168.1.11]')
        @($rows | Where-Object Change -ne 'added') | Should -BeNullOrEmpty
        @($rows.DeviceId | Sort-Object -Unique) | Should -Be @('CTSREL-A')
        @($rows.Prop | Sort-Object) | Should -Be @($extra.Keys | Sort-Object) -Because 'every captured property of the address, including interfaceIndex, is a diff under the one key'
    }

    It 'removes exactly one address subtree symmetrically' {
        $extra = New-Addr 'NIC-AB' '192.168.1.11' 11
        $with = New-AddrSnapshot -Addresses @((Get-BaseAddresses) + $extra)
        $without = New-AddrSnapshot
        $added = @(Get-AddrDrift @(Compare-CtsSnapshot -Reference $without -Difference $with))
        $removed = @(Get-AddrDrift @(Compare-CtsSnapshot -Reference $with -Difference $without))
        $removed.Count | Should -BeGreaterThan 0
        @($removed | Where-Object Change -ne 'removed') | Should -BeNullOrEmpty
        @($removed.Key | Sort-Object -Unique) | Should -Be @('[NIC-AB|192.168.1.11]')
        @($removed.Path | Sort-Object) | Should -Be @($added.Path | Sort-Object)
        @($removed | Where-Object { $_.Prop -eq 'interfaceIndex' }).Reference | Should -Be '11'
    }

    It 'reports no drift when the same addresses are listed in a different order' {
        $addresses = @(
            (New-Addr 'NIC-AB' '192.168.1.1' 11)
            (New-Addr 'NIC-AB' '192.168.1.11' 11)
            (New-Addr 'NIC-AB' 'fd00:1::1' 11 'IPv6' 64)
            (New-Addr 'NIC-AC' '192.168.2.1' 12)
        )
        $reversed = @($addresses[3], $addresses[1], $addresses[2], $addresses[0])
        @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -Addresses $addresses) -Difference (New-AddrSnapshot -Addresses $reversed)) | Should -BeNullOrEmpty
    }

    It 'adds one subtree per address when two addresses are added at the front of the list' {
        $a = New-Addr 'NIC-AB' '192.168.1.11' 11
        $b = New-Addr 'NIC-AB' '192.168.1.12' 11
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot -Addresses (@($a, $b) + (Get-BaseAddresses))))
        $rows = @(Get-AddrDrift $drift)
        $rows.Count | Should -Be $drift.Count
        @($rows.Key | Sort-Object -Unique) | Should -Be @('[NIC-AB|192.168.1.11]', '[NIC-AB|192.168.1.12]')
        @($rows | Where-Object Change -ne 'added') | Should -BeNullOrEmpty
    }

    It 'adds exactly one subtree for an IPv6 address on a NIC that already has an IPv4 address' {
        $v6 = New-Addr 'NIC-AB' 'fd00:1::1' 11 'IPv6' 64
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot -Addresses @((Get-BaseAddresses) + $v6)))
        $rows = @(Get-AddrDrift $drift)
        $rows.Count | Should -Be $drift.Count
        @($rows.Key | Sort-Object -Unique) | Should -Be @('[NIC-AB|fd00:1::1]')
        ($rows | Where-Object Prop -eq 'addressFamily').Difference | Should -Be 'IPv6'
    }

    It 'adds one subtree per family when an IPv4 and an IPv6 address are added together' {
        $extra = @((New-Addr 'NIC-AB' '192.168.1.11' 11), (New-Addr 'NIC-AB' 'fd00:1::1' 11 'IPv6' 64))
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot -Addresses @((Get-BaseAddresses) + $extra)))
        $rows = @(Get-AddrDrift $drift)
        $rows.Count | Should -Be $drift.Count
        @($rows.Key | Sort-Object -Unique) | Should -Be @('[NIC-AB|192.168.1.11]', '[NIC-AB|fd00:1::1]')
    }

    It 'keeps distinct keys for the same address on two aliases' {
        $one = @(New-Addr 'NIC-AB' 'fd00:9::1' 11 'IPv6' 64)
        $two = @((New-Addr 'NIC-AB' 'fd00:9::1' 11 'IPv6' 64), (New-Addr 'NIC-AC' 'fd00:9::1' 12 'IPv6' 64))
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -Addresses $one) -Difference (New-AddrSnapshot -Addresses $two))
        $rows = @(Get-AddrDrift $drift)
        $rows.Count | Should -Be $drift.Count
        @($rows.Key | Sort-Object -Unique) | Should -Be @('[NIC-AC|fd00:9::1]') -Because 'the second alias is its own subtree, not a #n suffix of the first'
        @($rows | Where-Object Change -ne 'added') | Should -BeNullOrEmpty
    }

    It 'attributes a change to the alias that changed when two aliases carry the same address' {
        $before = @((New-Addr 'NIC-AB' 'fd00:9::1' 11 'IPv6' 64), (New-Addr 'NIC-AC' 'fd00:9::1' 12 'IPv6' 64))
        $after = @((New-Addr 'NIC-AB' 'fd00:9::1' 11 'IPv6' 64), (New-Addr 'NIC-AC' 'fd00:9::1' 12 'IPv6' 96))
        $rows = @(Get-AddrDrift @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -Addresses $before) -Difference (New-AddrSnapshot -Addresses $after)))
        $rows.Count | Should -Be 1
        $rows[0].Key | Should -Be '[NIC-AC|fd00:9::1]'
        $rows[0].Prop | Should -Be 'prefixLength'
        $rows[0].Change | Should -Be 'changed'
    }

    It 'keeps both aliases when the same address is listed in a different order' {
        $before = @((New-Addr 'NIC-AB' 'fd00:9::1' 11 'IPv6' 64), (New-Addr 'NIC-AC' 'fd00:9::1' 12 'IPv6' 96))
        $after = @($before[1], $before[0])
        @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -Addresses $before) -Difference (New-AddrSnapshot -Addresses $after)) | Should -BeNullOrEmpty
    }

    It 'reports a changed interfaceIndex between two schema 2 snapshots as one changed property, without a warning' {
        $moved = @((New-Addr 'NIC-AB' '192.168.1.1' 25), (New-Addr 'NIC-AC' '192.168.2.1' 12))
        $rows = @(Get-AddrDrift @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot -Addresses $moved) -WarningVariable warned -WarningAction SilentlyContinue))
        @($warned).Count | Should -Be 0
        $rows.Count | Should -Be 1
        $rows[0].Key | Should -Be '[NIC-AB|192.168.1.1]'
        $rows[0].Prop | Should -Be 'interfaceIndex'
        $rows[0].Change | Should -Be 'changed'
        $rows[0].Reference | Should -Be '11'
        $rows[0].Difference | Should -Be '25'
    }

    It 'does not let an address added on one guest drift another guest' {
        $withExtra = New-AddrSnapshot -Addresses @((Get-BaseAddresses) + (New-Addr 'NIC-AB' '192.168.1.11' 11))
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference $withExtra)
        @($drift | Where-Object DeviceId -ne 'CTSREL-A') | Should -BeNullOrEmpty
    }

    It 'numbers an identical duplicate address entry #2 and reports it as its own subtree, leaving the first entry alone' {
        $duplicate = New-Addr 'NIC-AB' '192.168.1.1' 11
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot -Addresses @((Get-BaseAddresses) + $duplicate)))
        $rows = @(Get-AddrDrift $drift)
        $rows.Count | Should -Be $drift.Count
        @($rows | Where-Object { -not $_.Matched }) | Should -BeNullOrEmpty
        @($rows.Key | Sort-Object -Unique) | Should -Be @('[NIC-AB|192.168.1.1]#2')
        @($rows | Where-Object Change -ne 'added') | Should -BeNullOrEmpty
        @($rows.Prop | Sort-Object) | Should -Be @($duplicate.Keys | Sort-Object)
    }

    It 'numbers a third identical entry #3 and removes duplicates symmetrically' {
        $one = @(Get-BaseAddresses)
        $three = @($one + (New-Addr 'NIC-AB' '192.168.1.1' 11) + (New-Addr 'NIC-AB' '192.168.1.1' 11))
        $added = @(Get-AddrDrift @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -Addresses $one) -Difference (New-AddrSnapshot -Addresses $three)))
        $removed = @(Get-AddrDrift @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -Addresses $three) -Difference (New-AddrSnapshot -Addresses $one)))
        @($added.Key | Sort-Object -Unique) | Should -Be @('[NIC-AB|192.168.1.1]#2', '[NIC-AB|192.168.1.1]#3')
        @($removed | Where-Object Change -ne 'removed') | Should -BeNullOrEmpty
        @($removed.Path | Sort-Object) | Should -Be @($added.Path | Sort-Object)
    }

    It 'reports no drift for the same duplicate entries, and keeps #n paths distinct from the unnumbered key' {
        $dup = @((Get-BaseAddresses) + (New-Addr 'NIC-AB' '192.168.1.1' 11))
        @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -Addresses $dup) -Difference (New-AddrSnapshot -Addresses $dup)) | Should -BeNullOrEmpty
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot -Addresses $dup))
        @($drift | Where-Object { $_.Path -notlike '*#2.*' }) | Should -BeNullOrEmpty -Because 'no path may land on the first entry key'
    }
}

Describe 'ConvertTo-CtsSnapshotReport: hostile strings are neutralised in tables' {
    BeforeAll {
        $script:Esc = [string][char]0x1B
        $script:Rlo = [string][char]0x202E
        $script:Lsep = [string][char]0x2028
        $script:ManyDef = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2

        # One snapshot whose guest/host-controlled strings in the Planned, Captured and Devices tables carry $Text.
        function New-ReportSnapshot([string]$Text) {
            $addresses = @(
                (New-Addr "NIC-AB$Text" "10.9.9.1$Text" 11)
                (New-Addr 'NIC-AB' '10.9.9.2' 11)
                (New-Addr 'NIC-AB' 'fd00:9::1' 11 'IPv6' 64)
                (New-Addr 'NIC-AC' '10.9.8.1' 12)
            )
            $addresses[0].addressState = "Preferred$Text"
            $snapshot = New-AddrSnapshot -Definition $script:ManyDef -Addresses $addresses -Mutate {
                param($s)
                $s.devices[1].deviceId = "CTSREL-A$Text"
                $s.devices[1].reason = "note$Text"
                $s.devices[1].channel = "Direct$Text"
            }
            $nic = $snapshot.topology.Vms[0].TestNics[0]
            $nic.Addresses[1].Address = "192.168.1.11$Text"
            $nic.Addresses[1].Source = "Derived$Text"
            $snapshot
        }
        $script:Tables = @('Planned test NIC addresses', 'Captured addresses', 'Devices')
        $script:BenignReport = ConvertTo-CtsSnapshotReport -Snapshot (New-ReportSnapshot '')
        $script:BenignLines = @($script:BenignReport -split '\r?\n')
    }

    It 'counts live pipes, backticks and brackets outside backslash escapes pairwise (helper self-check)' -ForEach @(
        @{ Line = '| a | b |'; Char = '|'; Expected = 3 }
        @{ Line = 'a\|b'; Char = '|'; Expected = 0 }
        @{ Line = 'a\\|b'; Char = '|'; Expected = 1 }
        @{ Line = 'a\\\|b'; Char = '|'; Expected = 0 }
        @{ Line = 'a\\\\|b'; Char = '|'; Expected = 1 }
        @{ Line = 'x\\u001b`y\`'; Char = '`'; Expected = 1 }
        @{ Line = '\[a](b)[c]'; Char = '['; Expected = 1 }
    ) {
        Get-UnescapedCount $Line $Char | Should -Be $Expected -Because $Line
    }

    It 'keeps the benign report structurally sound (control)' {
        foreach ($title in $script:Tables) { @(Get-ReportTableRows $script:BenignReport $title).Count | Should -BeGreaterThan 0 -Because $title }
        @(Get-ReportTableRows $script:BenignReport 'Planned test NIC addresses').Count | Should -Be 8
        @(Get-ReportTableRows $script:BenignReport 'Captured addresses').Count | Should -Be 4
        @(Get-ReportTableRows $script:BenignReport 'Devices').Count | Should -Be 3
    }

    It 'neutralises <Name> in every table: same rows, lines and headings as a benign report, no raw control characters, links, HTML or backticks' -ForEach @(
        @{ Name = 'a newline followed by a forged row'; Text = "`n| forged | row | x | y | z | w | v | u |" }
        @{ Name = 'a CRLF and a forged heading'; Text = "`r`n# Forged heading`r`n" }
        @{ Name = 'ESC (0x1B)'; Text = "x$([char]0x1B)[31mred"; Code = 'u001b' }
        @{ Name = 'U+202E (right-to-left override)'; Text = "x$([char]0x202E)gnp.exe"; Code = 'u202e' }
        @{ Name = 'U+2028 (line separator)'; Text = "x$([char]0x2028)y"; Code = 'u2028' }
        @{ Name = 'a markdown link'; Text = 'x [link](http://x) y' }
        @{ Name = 'an HTML tag'; Text = 'x <img src=x> y' }
        @{ Name = 'a backtick'; Text = 'x `code` y' }
        @{ Name = 'a raw pipe'; Text = 'x | y' }
        @{ Name = 'a backslash before a pipe (one cell, not two)'; Text = 'x\|y'; Expect = 'x\\\|y' }
        @{ Name = 'a double backslash before a pipe'; Text = 'x\\|y'; Expect = 'x\\\\\|y' }
        @{ Name = 'a trailing backslash and an entity'; Text = 'x\ &amp; &#60; &lt;b&gt;'; Expect = 'x\\ \&amp; \&#60; \&lt;b\&gt;' }
        @{ Name = 'all of them at once'; Text = "a`n| b | c`n# h [link](http://x) <img src=x> ``t$([char]0x1B)$([char]0x202E)$([char]0x2028)"; Code = 'u001b' }
    ) {
        $report = ConvertTo-CtsSnapshotReport -Snapshot (New-ReportSnapshot $Text)
        $lines = @($report -split '\r?\n')

        $lines.Count | Should -Be $script:BenignLines.Count -Because 'a hostile value must not add or remove lines'
        @($lines | Where-Object { $_ -match '^#' }) | Should -Be @($script:BenignLines | Where-Object { $_ -match '^#' }) -Because 'no forged heading'
        foreach ($title in $script:Tables) {
            $rows = @(Get-ReportTableRows $report $title)
            $benignRows = @(Get-ReportTableRows $script:BenignReport $title)
            $rows.Count | Should -Be $benignRows.Count -Because "$title keeps exactly its rows"
            for ($i = 0; $i -lt $rows.Count; $i++) {
                (Get-UnescapedPipes $rows[$i]) | Should -Be (Get-UnescapedPipes $benignRows[$i]) -Because "$title row $($i + 1) keeps its column count: $($rows[$i])"
            }
            @($rows | Where-Object { (Get-UnescapedCount $_ '`') -gt 0 }) | Should -BeNullOrEmpty -Because "$title has no unescaped backtick"
            @($rows | Where-Object { (Get-UnescapedCount $_ '&') -gt 0 }) | Should -BeNullOrEmpty -Because "$title has no live entity"
            @($rows | Where-Object { $_ -match '(?<!\\)(?:\\\\)*<\s*[A-Za-z/!]' }) | Should -BeNullOrEmpty -Because "$title has no raw HTML tag"
            @($rows | Where-Object { $_.Contains('[link](http://x)') }) | Should -BeNullOrEmpty -Because "$title has no live markdown link"
        }
        $withoutBreaks = $report -replace "\r|\n", ''
        [regex]::IsMatch($withoutBreaks, '[\p{Cc}\p{Cf}\u2028\u2029]') | Should -BeFalse -Because 'no raw control, format or line-separator character may remain'
        if (Get-Variable -Name Code -ErrorAction SilentlyContinue) { $report | Should -Match ('(?i)\\' + $Code) -Because 'the character is shown as its \uXXXX escape' }
        if (Get-Variable -Name Expect -ErrorAction SilentlyContinue) { $report.Contains($Expect) | Should -BeTrue -Because "the value is rendered as exactly '$Expect'" }
    }

    It 'still renders benign values readably in the Planned, Captured and Devices tables' {
        $addresses = @(
            (New-Addr 'vEthernet (ctsRel-Mgmt)' '192.168.250.1' 7)
            (New-Addr 'NIC-AB' 'fd00:1::1' 11 'IPv6' 64)
            (New-Addr 'NIC-AB' 'fe80::1%12' 11 'IPv6' 64)
        )
        $snapshot = New-AddrSnapshot -Definition $script:ManyDef -Addresses $addresses
        $report = ConvertTo-CtsSnapshotReport -Snapshot $snapshot
        $captured = @(Get-ReportTableRows $report 'Captured addresses')
        $captured.Count | Should -Be 3
        ($captured | Where-Object { $_ -like '*192.168.250.1*' }) | Should -BeLike '*vEthernet (ctsRel-Mgmt)*'
        ($captured | Where-Object { $_ -like '*fd00:1::1*' }) | Should -BeLike '*| NIC-AB |*' -Because 'alias is its own cell, unmangled'
        @($captured | Where-Object { (Get-LineAddresses $_ @('fe80::1%12')).Count -eq 1 }).Count | Should -Be 1 -Because 'a zone id is kept verbatim'
        $devices = @(Get-ReportTableRows $report 'Devices')
        $devices.Count | Should -Be 3
        ($devices -join "`n") | Should -BeLike '*CTSREL-A*'
        ($devices -join "`n") | Should -BeLike '*ctsRel-B*'
        $planned = @(Get-ReportTableRows $report 'Planned test NIC addresses')
        ($planned -join "`n") | Should -BeLike '*ctsRel-A*'
        ($planned -join "`n") | Should -BeLike '*fd00:1::1:1*'
    }
}

Describe 'ConvertTo-CtsMarkdownCell: exact escaping' {
    It 'renders <Label> as <Out>' -ForEach @(
        @{ Label = 'backslash then pipe'; In = 'x\|y'; Out = 'x\\\|y' }
        @{ Label = 'a Windows path with a trailing backslash'; In = 'C:\Lab\'; Out = 'C:\\Lab\\' }
        @{ Label = 'a backtick'; In = 'a`b'; Out = 'a\`b' }
        @{ Label = 'HTML and an entity'; In = '<b>&amp;'; Out = '\<b\>\&amp;' }
        @{ Label = 'a link'; In = '[t](http://x)'; Out = '\[t\](http://x)' }
        @{ Label = 'three pipes (one backslash each, no more)'; In = '|||'; Out = '\|\|\|' }
        @{ Label = 'an ESC character'; In = "x$([char]0x1B)y"; Out = 'x\\u001by' }
        @{ Label = 'a newline'; In = "a`nb"; Out = 'a\\u000ab' }
        @{ Label = 'a right-to-left override'; In = "a$([char]0x202E)b"; Out = 'a\\u202eb' }
        @{ Label = 'null'; In = $null; Out = '' }
    ) {
        InModuleScope CtsReliability -Parameters @{ In = $In; Out = $Out } { param($In, $Out) ConvertTo-CtsMarkdownCell -Value $In | Should -BeExactly $Out }
    }

    It 'leaves benign value <In> unchanged' -ForEach @(
        @{ In = 'vEthernet (ctsRel-Mgmt)' }
        @{ In = 'fe80::1%12' }
        @{ In = 'fd00:1::1' }
        @{ In = '192.168.250.1/24' }
        @{ In = 'ctsRel-A' }
        @{ In = 'Manual/Manual' }
        @{ In = 'Hyper-V Virtual Ethernet Adapter #2, "quoted"; 100% ok' }
    ) {
        InModuleScope CtsReliability -Parameters @{ In = $In } { param($In) ConvertTo-CtsMarkdownCell -Value $In | Should -BeExactly $In }
    }

    It 'cuts a value at 512 characters plus an ellipsis, counting characters before escaping: <Length> characters' -ForEach @(
        @{ Length = 511 }
        @{ Length = 512 }
        @{ Length = 513 }
    ) {
        $expected = if ($Length -gt 512) { ('a' * 512) + '...' } else { 'a' * $Length }
        InModuleScope CtsReliability -Parameters @{ Text = 'a' * $Length; Expected = $expected } { param($Text, $Expected) ConvertTo-CtsMarkdownCell -Value $Text | Should -BeExactly $Expected }
        $pipes = if ($Length -gt 512) { ('\|' * 512) + '...' } else { '\|' * $Length }
        InModuleScope CtsReliability -Parameters @{ Text = '|' * $Length; Expected = $pipes } { param($Text, $Expected) ConvertTo-CtsMarkdownCell -Value $Text | Should -BeExactly $Expected }
    }

    It 'applies the 512 character cut to an alias in the Captured addresses table: <Length> characters' -ForEach @(
        @{ Length = 511 }
        @{ Length = 512 }
        @{ Length = 513 }
    ) {
        $alias = 'n' * $Length
        $snapshot = New-AddrSnapshot -Addresses @((New-Addr $alias '10.9.9.1' 11))
        $rows = @(Get-ReportTableRows (ConvertTo-CtsSnapshotReport -Snapshot $snapshot) 'Captured addresses')
        $rows.Count | Should -Be 1
        $cell = ($rows[0] -split ' \| ')[1]
        $expected = if ($Length -gt 512) { ('n' * 512) + '...' } else { $alias }
        $cell | Should -BeExactly $expected
    }
}

Describe 'ConvertTo-CtsSnapshotReport: hostile strings in every section' {
    BeforeAll {
        $script:WideDef = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2
        $script:WideVariants = 'hyperVOk', 'hyperVUnavailable', 'legacyPlanned'

        # A snapshot with $Text appended to every string the report prints: header, Devices, Expected topology,
        # Planned (legacy scalar addresses in the 'legacyPlanned' variant), Captured, Hyper-V (or its unavailable
        # reason), unavailable section names and reasons, and the errors list.
        function New-WideSnapshot([string]$Text, [string]$Variant) {
            $addresses = @(
                (New-Addr "NIC-AB$Text" "10.9.9.1$Text" 11)
                (New-Addr 'NIC-AC' '10.9.8.1' 12 'IPv6' 64)
            )
            foreach ($a in $addresses) { $a.addressFamily += $Text; $a.prefixOrigin += $Text; $a.suffixOrigin += $Text; $a.addressState += $Text }
            $snapshot = New-AddrSnapshot -Definition $script:WideDef -Addresses $addresses -Mutate {
                param($s)
                $s.snapshotId += $Text; $s.labId += $Text; $s.captureStartUtc += $Text; $s.captureEndUtc += $Text; $s.complete = "False$Text"
                $s.devices[0].deviceId += $Text
                $s.devices[2].status = "failed$Text"; $s.devices[2].reason = "device reason$Text"; $s.devices[2].channel += $Text
                $when = '2026-01-01T00:00:00.0000000Z'
                $hostSections = $s.devices[0].inventory.sections
                $hostSections['hostsec'] = [ordered]@{ status = 'unavailable'; source = 's'; capturedUtc = $when; reason = "host reason$Text" }
                $s.devices[1].inventory.sections["sec$Text"] = [ordered]@{ status = 'unavailable'; source = 's'; capturedUtc = $when; reason = "guest reason$Text" }
                if ($Variant -eq 'hyperVUnavailable') {
                    $hostSections['hyperV'] = [ordered]@{ status = 'unavailable'; source = 's'; capturedUtc = $when; reason = "no hyper-v$Text" }
                }
                else {
                    $hostSections['hyperV'] = New-Section ([ordered]@{
                            switches   = @([ordered]@{ name = "sw$Text"; switchType = "Private$Text"; physicalAdapterBound = $true; netAdapterInterfaceDescription = "adapter$Text"; enabledExtensions = @("ext$Text", 'ext2') })
                            vms        = @([ordered]@{ name = "vm$Text"; state = "Running$Text"; generation = 2; processorCount = 2; memoryStartupBytes = 2147483648; dynamicMemoryEnabled = $false; automaticCheckpointsEnabled = $false
                                    networkAdapters = @([ordered]@{ name = "nic$Text"; switchName = "sw$Text" }); checkpoints = @() })
                            missingVms = @("missing$Text", 'vm3')
                        })
                }
                $s.errors = @("ctsRel-A: failed (System.Exception: boom$Text)", "host: partial (hostsec: $Text)")
            }
            foreach ($vm in $snapshot.topology.Vms) {
                $vm.Name += $Text
                foreach ($p in 'Name', 'SwitchName', 'IPv4Address', 'MacAddress') { $vm.MgmtNic.$p += $Text }
                foreach ($n in $vm.TestNics) {
                    foreach ($p in 'Name', 'SwitchName', 'PeerVm', 'IPv4Address', 'IPv6Address', 'MacAddress') { $n.$p += $Text }
                    if ($Variant -eq 'legacyPlanned') { $n.Addresses = $null }
                    else { foreach ($a in @($n.Addresses)) { $a.Family += $Text; $a.Address += $Text; $a.Source += $Text } }
                }
            }
            $snapshot
        }
        $script:WideBenign = @{}
        foreach ($v in $script:WideVariants) { $script:WideBenign[$v] = ConvertTo-CtsSnapshotReport -Snapshot (New-WideSnapshot '' $v) }
    }

    It 'prints the benign twin of <Variant> with every section present (control)' -ForEach @(
        @{ Variant = 'hyperVOk' }, @{ Variant = 'hyperVUnavailable' }, @{ Variant = 'legacyPlanned' }
    ) {
        $report = $script:WideBenign[$Variant]
        @(Get-ReportTableRows $report 'Captured addresses').Count | Should -Be 2
        @(Get-ReportTableRows $report 'Devices').Count | Should -Be 3
        @(Get-ReportTableRows $report 'Expected topology').Count | Should -Be 4
        $planned = @(Get-ReportTableRows $report 'Planned test NIC addresses').Count
        $planned | Should -Be $(if ($Variant -eq 'legacyPlanned') { 4 } else { 8 }) -Because 'legacy topologies print one row per family per NIC'
        @($report -split '\r?\n' | Where-Object { $_ -match '^# ' }).Count | Should -Be 1
        $afterHeading = @($report -split '\r?\n' | Where-Object { $_ -like '- *' }).Count - 3
        $afterHeading | Should -Be $(if ($Variant -eq 'hyperVUnavailable') { 5 } else { 4 }) -Because 'the unavailable sections (guest, host, and Hyper-V when unavailable) plus two errors; the header has three list lines'
        if ($Variant -eq 'hyperVUnavailable') { $report | Should -BeLike '*Unavailable: no hyper-v*' }
        else { $report | Should -BeLike '*Not provisioned: missing, vm3*' }
    }

    It 'keeps the layout of the benign report when every field carries <Name> (<Variant>)' -ForEach @(
        foreach ($variant in 'hyperVOk', 'hyperVUnavailable', 'legacyPlanned') {
            @{ Variant = $variant; Name = 'a forged row, heading and list item'; Text = "`n| f | f |`n# Forged`n- forged item`n## Forged2" }
            @{ Variant = $variant; Name = 'a CRLF and a code fence'; Text = "`r`n``````code`r`n" }
            @{ Variant = $variant; Name = 'a backslash before a pipe'; Text = 'x\|y'; Expect = 'x\\\|y' }
            @{ Variant = $variant; Name = 'a backslash before a newline and a forged row'; Text = "x\`n| forged |" }
            @{ Variant = $variant; Name = 'pipe, backtick and a trailing backslash'; Text = 'a|b`c\'; Expect = 'a\|b\`c\\' }
            @{ Variant = $variant; Name = 'control, bidi, separator and zero-width characters'; Text = "x$([char]0x1B)$([char]0x202E)$([char]0x2028)$([char]0x2029)$([char]0x85)$([char]0xFEFF)y"; Expect = 'x\\u001b\\u202e\\u2028\\u2029\\u0085\\ufeffy' }
            @{ Variant = $variant; Name = 'HTML, a link and entities'; Text = 'x <img src=x onerror=1> [l](http://x) &amp; &#60; &lt;b&gt;'; Expect = 'x \<img src=x onerror=1\> \[l\](http://x) \&amp; \&#60; \&lt;b\&gt;' }
        }
    ) {
        $benign = $script:WideBenign[$Variant]
        $report = ConvertTo-CtsSnapshotReport -Snapshot (New-WideSnapshot $Text $Variant)
        $lines = @($report -split '\r?\n')
        $benignLines = @($benign -split '\r?\n')

        $lines.Count | Should -Be $benignLines.Count -Because 'a hostile value must not add or remove lines'
        @($lines | Where-Object { $_ -match '^## ' }) | Should -Be @($benignLines | Where-Object { $_ -match '^## ' }) -Because 'no forged heading'
        @($lines | Where-Object { $_ -match '^# ' }).Count | Should -Be 1 -Because 'no forged title'
        @($lines | Where-Object { $_ -match '^\s*[-*+]\s' }).Count | Should -Be @($benignLines | Where-Object { $_ -match '^\s*[-*+]\s' }).Count -Because 'no forged list item'
        for ($i = 0; $i -lt [Math]::Min($lines.Count, $benignLines.Count); $i++) {
            (Get-MarkupCounts $lines[$i]) | Should -Be (Get-MarkupCounts $benignLines[$i]) -Because "line $($i + 1) has the same live pipes, backticks, '<', '&' and '[' as the benign report: $($lines[$i])"
        }
        [regex]::IsMatch(($report -replace "\r|\n", ''), '[\p{Cc}\p{Cf}\u2028\u2029]') | Should -BeFalse -Because 'no raw control, format or line-separator character may remain'
        if (Get-Variable -Name Expect -ErrorAction SilentlyContinue) { $report.Contains($Expect) | Should -BeTrue -Because "the value is rendered as exactly '$Expect'" }
    }

    It 'neutralises the text in <Where> wherever the report prints it (<Variant>)' -ForEach @(
        foreach ($variant in 'hyperVOk', 'hyperVUnavailable', 'legacyPlanned') {
            @{ Variant = $variant; Where = 'the unavailable-section and errors lists'; Pattern = '^- ' }
            @{ Variant = $variant; Where = 'the header lines'; Pattern = '^- (Lab|Captured|Complete)|^# System snapshot' }
        }
    ) {
        $text = "q`n# forged`n| a | b |"
        $report = ConvertTo-CtsSnapshotReport -Snapshot (New-WideSnapshot $text $Variant)
        $matched = @($report -split '\r?\n' | Where-Object { $_ -match $Pattern })
        $matched.Count | Should -BeGreaterThan 0
        foreach ($line in $matched) {
            $line | Should -Not -Match '[\r\n]'
            (Get-UnescapedPipes $line) | Should -Be 0 -Because "no live pipe in: $line"
            $line | Should -Not -Match '^#\s*forged'
        }
        $report | Should -Not -Match '(?m)^# forged'
        $report | Should -Not -Match '(?m)^\| a \| b \|'
    }
}

Describe 'New-CtsSnapshot: schema version stamp (offline)' {
    BeforeAll {
        $hostInventory = [ordered]@{ schema = 'ctsReliability.deviceInventory/1'; sections = [ordered]@{ identity = New-Section ([ordered]@{ computerName = 'HOST1' }) } }
        $hyperV = New-Section ([ordered]@{ missingVms = @(); switches = @(); vms = @() })
        Mock -ModuleName CtsReliability Get-CtsDeviceInventory { $hostInventory }.GetNewClosure()
        Mock -ModuleName CtsReliability Get-CtsHyperVInventory { $hyperV }.GetNewClosure()
        $script:Captured = New-CtsSnapshot -Definition $script:Definition -HostOnly -OutputRoot (Join-Path $TestDrive 'snaps')
    }

    It 'stamps schemaVersion 2 on the returned snapshot as an integer' {
        $script:Captured.Snapshot.schemaVersion | Should -Be 2
        ($script:Captured.Snapshot.schemaVersion -is [int] -or $script:Captured.Snapshot.schemaVersion -is [long]) | Should -BeTrue
    }

    It 'writes schemaVersion 2 as a JSON number in snapshot.json' {
        $raw = Get-Content -LiteralPath (Join-Path $script:Captured.Path 'snapshot.json') -Raw
        $raw | Should -Match '"schemaVersion":\s*2\s*,'
        (ConvertFrom-Json $raw).schemaVersion | Should -Be 2
    }

    It 'produces a snapshot and directory that validate, with the manifest' {
        @($script:Captured.ValidationErrors) | Should -BeNullOrEmpty
        @(Test-CtsSnapshot -Path $script:Captured.Path) | Should -BeNullOrEmpty
        Test-Path -LiteralPath (Join-Path $script:Captured.Path 'report.md') | Should -BeTrue
    }

    It 'compares against a schema 1 snapshot as a mixed-version pair and against itself as a same-version pair' {
        $v1 = New-AddrSnapshot -SchemaVersion 1
        $null = Compare-CtsSnapshot -Reference $v1 -Difference $script:Captured.Snapshot -NotesVariable mixedNotes -WarningAction SilentlyContinue
        @($mixedNotes).Count | Should -Be 1
        $null = Compare-CtsSnapshot -Reference $script:Captured.Snapshot -Difference $script:Captured.Snapshot -NotesVariable sameNotes
        @($sameNotes).Count | Should -Be 0
    }
}

Describe 'schemaVersion text in messages is escaped and truncated' {
    It 'cuts the schemaVersion in the unsupported message at 80 characters: <Length> characters' -ForEach @(
        @{ Length = 79 }, @{ Length = 80 }, @{ Length = 81 }
    ) {
        $snapshot = New-AddrSnapshot
        $snapshot.schemaVersion = 'a' * $Length
        $shown = if ($Length -gt 80) { ('a' * 80) + '...' } else { 'a' * $Length }
        @(Test-CtsSnapshot -Snapshot $snapshot) | Should -Contain "unsupported schemaVersion '$shown'"
    }

    It 'shows control, bidi and line-separator characters of a schemaVersion as \uXXXX in the unsupported message' {
        $snapshot = New-AddrSnapshot
        $snapshot.schemaVersion = "9`n# forged$([char]0x1B)[31m$([char]0x202E)$([char]0x2028)"
        $message = @(Test-CtsSnapshot -Snapshot $snapshot) | Where-Object { $_ -like 'unsupported schemaVersion*' }
        $message | Should -BeExactly "unsupported schemaVersion '9\u000a# forged\u001b[31m\u202e\u2028'"
    }

    It 'counts characters before escaping, so 100 ESC characters show 80 escapes and an ellipsis' {
        $snapshot = New-AddrSnapshot
        $snapshot.schemaVersion = [string][char]0x1B * 100
        @(Test-CtsSnapshot -Snapshot $snapshot) | Should -Contain ("unsupported schemaVersion '" + ('\u001b' * 80) + "...'")
    }

    It 'does not over-escape: plain text and a literal backslash are shown as typed in the message' {
        $snapshot = New-AddrSnapshot
        $snapshot.schemaVersion = 'v2 (beta) C:\x|y'
        @(Test-CtsSnapshot -Snapshot $snapshot) | Should -Contain "unsupported schemaVersion 'v2 (beta) C:\x|y'"
    }

    It 'shows the same escapes and cut in the compare warning and note' {
        $hostile = "1`n# forged$([char]0x1B)$([char]0x202E)"
        $reference = New-AddrSnapshot
        $reference.schemaVersion = $hostile
        $null = Compare-CtsSnapshot -Reference $reference -Difference (New-AddrSnapshot) -NotesVariable notes -WarningVariable warned -WarningAction SilentlyContinue
        @($notes) | Should -Be @('interfaceIndex comparison skipped: v1\u000a# forged\u001b\u202e vs v2')
        @($warned).Count | Should -Be 1
        [string]$warned[0] | Should -BeLike "*schemaVersion '1\u000a# forged\u001b\u202e' (reference) with '2' (difference)*"
        [string]$warned[0] | Should -Not -Match '[\p{Cc}\p{Cf}\u2028\u2029]'
    }

    It 'cuts a long schemaVersion in the compare warning and note at 80 characters: <Length> characters' -ForEach @(
        @{ Length = 80 }, @{ Length = 81 }
    ) {
        $reference = New-AddrSnapshot
        $reference.schemaVersion = 'z' * $Length
        $shown = if ($Length -gt 80) { ('z' * 80) + '...' } else { 'z' * $Length }
        $null = Compare-CtsSnapshot -Reference $reference -Difference (New-AddrSnapshot) -NotesVariable notes -WarningVariable warned -WarningAction SilentlyContinue
        @($notes) | Should -Be @("interfaceIndex comparison skipped: v$shown vs v2")
        [string]$warned[0] | Should -BeLike "*schemaVersion '$shown' (reference)*"
    }

    It 'shows a hostile difference schemaVersion escaped in the compare warning and note' {
        $hostile = "3`n# forged$([char]0x1B)$([char]0x202E)|x"
        $difference = New-AddrSnapshot
        $difference.schemaVersion = $hostile
        $null = Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference $difference -NotesVariable notes -WarningVariable warned -WarningAction SilentlyContinue
        @($notes) | Should -Be @('interfaceIndex comparison skipped: v2 vs v3\u000a# forged\u001b\u202e|x')
        @($warned).Count | Should -Be 1
        [string]$warned[0] | Should -BeLike "*schemaVersion '2' (reference) with '3\u000a# forged\u001b\u202e|x' (difference)*"
        [string]$warned[0] | Should -Not -Match '[\p{Cc}\p{Cf}\u2028\u2029]'
    }

    It 'cuts a long difference schemaVersion in the compare warning and note at 80 characters: <Length> characters' -ForEach @(
        @{ Length = 80 }, @{ Length = 81 }
    ) {
        $difference = New-AddrSnapshot
        $difference.schemaVersion = 'z' * $Length
        $shown = if ($Length -gt 80) { ('z' * 80) + '...' } else { 'z' * $Length }
        $null = Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference $difference -NotesVariable notes -WarningVariable warned -WarningAction SilentlyContinue
        @($notes) | Should -Be @("interfaceIndex comparison skipped: v2 vs v$shown")
        [string]$warned[0] | Should -BeLike "*with '$shown' (difference)*"
    }

    It 'shows a benign schemaVersion pair unchanged in the note and warning' {
        $null = Compare-CtsSnapshot -Reference (New-AddrSnapshot -SchemaVersion 1) -Difference (New-AddrSnapshot) -NotesVariable notes -WarningVariable warned -WarningAction SilentlyContinue
        @($notes) | Should -Be @('interfaceIndex comparison skipped: v1 vs v2')
        [string]$warned[0] | Should -BeLike "*schemaVersion '1' (reference) with '2' (difference)*"
    }
}

Describe 'ConvertTo-CtsSnapshotReport: address tables' {
    BeforeAll {
        $script:CapturedAddresses = @(
            (New-Addr 'NIC-AB' '10.9.9.1' 11)
            (New-Addr 'NIC-AB' '10.9.9.2' 11)
            (New-Addr 'NIC-AB' 'fd00:9::1' 11 'IPv6' 64)
            (New-Addr 'NIC-AC' '10.9.8.1' 12)
        )
        $script:ManyDefinition = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2
    }

    It 'renders a Captured addresses row per address with its alias and interface index' {
        $report = ConvertTo-CtsSnapshotReport -Snapshot (New-AddrSnapshot -Addresses $script:CapturedAddresses)
        $rows = @(Get-ReportTableRows $report 'Captured addresses')
        $rows | Should -Not -BeNullOrEmpty -Because "the report needs a 'Captured addresses' table"
        $rows.Count | Should -Be $script:CapturedAddresses.Count
        foreach ($address in $script:CapturedAddresses) {
            $hits = @($rows | Where-Object { (Get-LineAddresses $_ @($address.ipAddress)).Count -eq 1 })
            $hits.Count | Should -Be 1 -Because "address $($address.ipAddress) is on exactly one row"
            $hits[0] | Should -BeLike "*$($address.interfaceAlias)*"
            $hits[0] | Should -Match ('\|\s*' + $address.interfaceIndex + '\s*\|') -Because 'the interface index is its own cell'
        }
        $all = @($script:CapturedAddresses | ForEach-Object { $_.ipAddress })
        @($rows | Where-Object { (Get-LineAddresses $_ $all).Count -gt 1 }) | Should -BeNullOrEmpty -Because 'no row carries two addresses'
    }

    It 'renders a Captured addresses row per address for a schema 1 snapshot that has no interface index' {
        $report = ConvertTo-CtsSnapshotReport -Snapshot (New-AddrSnapshot -SchemaVersion 1 -Addresses $script:CapturedAddresses)
        $rows = @(Get-ReportTableRows $report 'Captured addresses')
        $rows | Should -Not -BeNullOrEmpty
        $rows.Count | Should -Be $script:CapturedAddresses.Count
    }

    It 'renders a Planned test NIC addresses row per planned address, with its VM and NIC' {
        $snapshot = New-AddrSnapshot -Definition $script:ManyDefinition
        $planned = @(foreach ($vm in $snapshot.topology.Vms) { foreach ($nic in $vm.TestNics) { foreach ($a in $nic.Addresses) { [pscustomobject]@{ Vm = $vm.Name; Nic = $nic.Name; Address = $a.Address } } } })
        $planned.Count | Should -Be 8 -Because '2 VMs x 2 IPv4 + 2 IPv6 on one test NIC each'
        $rows = @(Get-ReportTableRows (ConvertTo-CtsSnapshotReport -Snapshot $snapshot) 'Planned test NIC addresses')
        $rows | Should -Not -BeNullOrEmpty -Because "the report needs a 'Planned test NIC addresses' table"
        $rows.Count | Should -Be $planned.Count
        foreach ($p in $planned) {
            $hits = @($rows | Where-Object { (Get-LineAddresses $_ @($p.Address)).Count -eq 1 })
            $hits.Count | Should -Be 1 -Because "planned address $($p.Address) is on exactly one row"
            $hits[0] | Should -BeLike "*$($p.Vm)*"
            $hits[0] | Should -BeLike "*$($p.Nic)*"
        }
        $all = @($planned.Address)
        @($rows | Where-Object { (Get-LineAddresses $_ $all).Count -gt 1 }) | Should -BeNullOrEmpty -Because 'no row carries two addresses'
    }

    It 'falls back to one planned row per family for a topology recorded before the address plan' {
        $snapshot = New-AddrSnapshot
        $nicCount = 0
        foreach ($vm in $snapshot.topology.Vms) { foreach ($nic in $vm.TestNics) { $null = $nic.PSObject.Properties.Remove('Addresses'); $nicCount++ } }
        $nicCount | Should -BeGreaterThan 0
        $rows = @(Get-ReportTableRows (ConvertTo-CtsSnapshotReport -Snapshot $snapshot) 'Planned test NIC addresses')
        $rows | Should -Not -BeNullOrEmpty
        $rows.Count | Should -Be (2 * $nicCount) -Because 'one IPv4 row and one IPv6 row per test NIC'
        $all = @(foreach ($vm in $snapshot.topology.Vms) { foreach ($nic in $vm.TestNics) { $nic.IPv4Address; $nic.IPv6Address } })
        foreach ($address in $all) {
            @($rows | Where-Object { (Get-LineAddresses $_ @($address)).Count -eq 1 }).Count | Should -Be 1 -Because "legacy address $address is on exactly one row"
        }
        @($rows | Where-Object { (Get-LineAddresses $_ $all).Count -gt 1 }) | Should -BeNullOrEmpty -Because 'families are not packed into one row'
    }
}

Describe 'Snapshot schema versions' {
    It 'accepts schemaVersion <Version>' -ForEach @(@{ Version = 1 }, @{ Version = 2 }) {
        @(Test-CtsSnapshot -Snapshot (New-AddrSnapshot -SchemaVersion $Version)) | Should -BeNullOrEmpty
    }

    It 'rejects schemaVersion 3 as unsupported' {
        $errors = @(Test-CtsSnapshot -Snapshot (New-AddrSnapshot -SchemaVersion 3))
        @($errors | Where-Object { $_ -like 'unsupported schemaVersion*' }) | Should -Not -BeNullOrEmpty -Because ($errors -join ' | ')
    }

    It 'accepts only the integer <Label> as schemaVersion' -ForEach @(
        @{ Label = '1 (Int32)'; Value = [int]1 }
        @{ Label = '2 (Int32)'; Value = [int]2 }
        @{ Label = '2 (Int64, as ConvertFrom-Json can return)'; Value = [long]2 }
    ) {
        $snapshot = New-AddrSnapshot
        $snapshot.schemaVersion = $Value
        @(Test-CtsSnapshot -Snapshot $snapshot) | Should -BeNullOrEmpty
    }

    It 'rejects a schemaVersion that is only coercible to 2: <Label>' -ForEach @(
        @{ Label = 'boolean true'; Value = $true }
        @{ Label = "string '2'"; Value = '2' }
        @{ Label = "string '2 ' with a trailing space"; Value = '2 ' }
        @{ Label = "string '1'"; Value = '1' }
        @{ Label = 'double 2.0'; Value = [double]2.0 }
        @{ Label = 'decimal 2'; Value = [decimal]2 }
        @{ Label = 'null'; Value = $null }
    ) {
        $snapshot = New-AddrSnapshot
        $snapshot.schemaVersion = $Value
        $errors = @(Test-CtsSnapshot -Snapshot $snapshot)
        @($errors | Where-Object { $_ -like '*schemaVersion*' }) | Should -Not -BeNullOrEmpty -Because "a schemaVersion of $Label must not validate; got: $($errors -join ' | ')"
    }

    It 'drops the interfaceIndex paths and warns once when a schema 1 snapshot is compared with a schema 2 snapshot (<Order>)' -ForEach @(
        @{ Order = 'v1 reference'; RefVersion = 1; DifVersion = 2 }
        @{ Order = 'v2 reference'; RefVersion = 2; DifVersion = 1 }
    ) {
        $reference = New-AddrSnapshot -SchemaVersion $RefVersion
        $difference = New-AddrSnapshot -SchemaVersion $DifVersion
        $drift = @(Compare-CtsSnapshot -Reference $reference -Difference $difference -WarningVariable warned -WarningAction SilentlyContinue)
        $drift | Should -BeNullOrEmpty -Because 'otherwise identical addresses differ only by the v2-only interfaceIndex, which is dropped'
        @($warned).Count | Should -Be 1
        [string]$warned[0] | Should -BeLike '*interfaceIndex*'
    }

    It 'still reports real drift, minus interfaceIndex, across schema versions' {
        $extra = New-Addr 'NIC-AB' '192.168.1.11' 11
        $reference = New-AddrSnapshot -SchemaVersion 1
        $difference = New-AddrSnapshot -SchemaVersion 2 -Addresses @((Get-BaseAddresses) + $extra)
        $drift = @(Compare-CtsSnapshot -Reference $reference -Difference $difference -WarningVariable warned -WarningAction SilentlyContinue)
        $rows = @(Get-AddrDrift $drift)
        @($rows | Where-Object Prop -eq 'interfaceIndex') | Should -BeNullOrEmpty
        @($rows.Key | Sort-Object -Unique) | Should -Be @('[NIC-AB|192.168.1.11]')
        @($rows.Prop | Sort-Object) | Should -Be @($extra.Keys | Where-Object { $_ -ne 'interfaceIndex' } | Sort-Object)
        @($warned).Count | Should -Be 1
    }

    It 'does not warn when both snapshots are schema 1' {
        $null = Compare-CtsSnapshot -Reference (New-AddrSnapshot -SchemaVersion 1) -Difference (New-AddrSnapshot -SchemaVersion 1) -WarningVariable warned -WarningAction SilentlyContinue
        @($warned).Count | Should -Be 0
    }

    It 'does not warn when both snapshots are schema 2' {
        $null = Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot) -WarningVariable warned -WarningAction SilentlyContinue
        @($warned).Count | Should -Be 0
    }

    It 'records a structured note that the interfaceIndex comparison was skipped, even when there is no drift (<Order>)' -ForEach @(
        @{ Order = 'v1 reference'; RefVersion = 1; DifVersion = 2 }
        @{ Order = 'v2 reference'; RefVersion = 2; DifVersion = 1 }
    ) {
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -SchemaVersion $RefVersion) -Difference (New-AddrSnapshot -SchemaVersion $DifVersion) -NotesVariable notes -WarningAction SilentlyContinue)
        $drift | Should -BeNullOrEmpty
        @($notes).Count | Should -Be 1
        $notes[0] | Should -BeLike '*interfaceIndex comparison skipped*'
    }

    It 'puts the skipped-comparison note on every drift object of a mixed compare, and still warns' {
        $difference = New-AddrSnapshot -SchemaVersion 2 -Addresses @((Get-BaseAddresses) + (New-Addr 'NIC-AB' '192.168.1.11' 11))
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot -SchemaVersion 1) -Difference $difference -NotesVariable notes -WarningVariable warned -WarningAction SilentlyContinue)
        $drift.Count | Should -BeGreaterThan 0
        foreach ($d in $drift) {
            @($d.PSObject.Properties.Name) | Should -Contain 'Notes' -Because $d.Path
            @($d.Notes).Count | Should -Be 1 -Because $d.Path
            @($d.Notes)[0] | Should -BeLike '*interfaceIndex comparison skipped*' -Because $d.Path
        }
        @($notes) | Should -Be @($drift[0].Notes)
        @($warned).Count | Should -Be 1
    }

    It 'records no note between two schema 2 snapshots, with or without drift' {
        $moved = @((New-Addr 'NIC-AB' '192.168.1.1' 25), (New-Addr 'NIC-AC' '192.168.2.1' 12))
        $null = Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot) -NotesVariable cleanNotes
        @($cleanNotes).Count | Should -Be 0
        $drift = @(Compare-CtsSnapshot -Reference (New-AddrSnapshot) -Difference (New-AddrSnapshot -Addresses $moved) -NotesVariable driftNotes)
        $drift.Count | Should -Be 1
        @($driftNotes).Count | Should -Be 0
        @($drift[0].Notes).Count | Should -Be 0
    }

    It 'records no note between two schema 1 snapshots' {
        $null = Compare-CtsSnapshot -Reference (New-AddrSnapshot -SchemaVersion 1) -Difference (New-AddrSnapshot -SchemaVersion 1) -NotesVariable notes
        @($notes).Count | Should -Be 0
    }
}

Describe 'Get-CtsDeviceInventory: interface index per address and adapter' {
    BeforeAll {
        function New-FakeIp([string]$Alias, [int]$Index, [string]$Family, [string]$Ip, [int]$Prefix) {
            [pscustomobject]@{
                InterfaceAlias = $Alias; InterfaceIndex = $Index; AddressFamily = $Family; IPAddress = $Ip
                PrefixLength = $Prefix; PrefixOrigin = 'Manual'; SuffixOrigin = 'Manual'; AddressState = 'Preferred'
            }
        }
        $script:FakeIps = @(
            (New-FakeIp 'NIC-AB' 11 'IPv4' '192.168.1.1' 24)
            (New-FakeIp 'NIC-AB' 11 'IPv4' '192.168.1.11' 24)
            (New-FakeIp 'NIC-AB' 11 'IPv6' 'fd00:1::1' 64)
            (New-FakeIp 'NIC-AC' 12 'IPv4' '192.168.2.1' 24)
            (New-FakeIp 'Loopback Pseudo-Interface 1' 1 'IPv4' '127.0.0.1' 8)
        )
        $script:FakeAdapters = @(
            [pscustomobject]@{ Name = 'NIC-AB'; InterfaceDescription = 'Hyper-V NIC'; ifIndex = 11; MacAddress = '00-15-5D-CE-01-01'; Status = 'Up'; LinkSpeed = '10 Gbps'; MtuSize = 1500; DriverVersion = '1.0' }
            [pscustomobject]@{ Name = 'NIC-AC'; InterfaceDescription = 'Hyper-V NIC #2'; ifIndex = 12; MacAddress = '00-15-5D-CE-02-01'; Status = 'Up'; LinkSpeed = '10 Gbps'; MtuSize = 1500; DriverVersion = '1.0' }
        )
    }

    It 'records the interface index of every address and adapter' {
        $ips = $script:FakeIps; $nics = $script:FakeAdapters; Mock -ModuleName CtsReliability Get-NetIPAddress { $ips }.GetNewClosure()
        Mock -ModuleName CtsReliability Get-NetAdapter { $nics }.GetNewClosure()
        $inventory = Get-CtsDeviceInventory -RootPath (Join-Path $TestDrive 'root')

        $inventory.sections.ipAddresses.status | Should -Be 'ok' -Because $inventory.sections.ipAddresses.reason
        $items = @($inventory.sections.ipAddresses.data)
        $items.Count | Should -Be 4 -Because 'loopback is excluded'
        foreach ($item in $items) { $item.Contains('interfaceIndex') | Should -BeTrue -Because "address $($item.ipAddress) needs an interfaceIndex" }
        @($items | Where-Object { $_.interfaceAlias -eq 'NIC-AB' } | ForEach-Object { [int]$_.interfaceIndex } | Sort-Object -Unique) | Should -Be @(11)
        @($items | Where-Object { $_.interfaceAlias -eq 'NIC-AC' } | ForEach-Object { [int]$_.interfaceIndex } | Sort-Object -Unique) | Should -Be @(12)

        $adapters = @($inventory.sections.adapters.data)
        @($adapters | Where-Object { $_.name -eq 'NIC-AB' }).ifIndex | Should -Be 11
        @($adapters | Where-Object { $_.name -eq 'NIC-AC' }).ifIndex | Should -Be 12
    }
}
