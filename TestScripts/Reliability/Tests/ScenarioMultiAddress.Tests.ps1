#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Independent Pester tests for slice S9b: the multi-address scenario fixture (three VMs, three links, N > 1 addresses
    per link and family) through Resolve-CtsScenarioPlan and the S5/S6 firewall and address plan outputs.

.DESCRIPTION
    Purpose:
        One scenario fixture (Fixtures\SchemaV2\multi-address.scenario.json: a ring where A serves B over AB, B serves C
        over BC and C serves A over AC, one server and one client per link and family) is translated against in-memory
        3-VM labs with 3 IPv4 + 3 IPv6 addresses per link and, as the boundary rows, 24 IPv4 + 64 IPv6. Every layout is a
        table-driven mutation of that ONE file (listen "any" / "0.0.0.0" / "::", mesh, subset and unsorted index lists,
        explicit ports); there is no variant file.

        Expected values are derived here from the documented lab address scheme (IPv4 192.168.<link>.<vm + 10k>, IPv6
        fd00:<link>::<vm> and fd00:<link>::<k hex>:<vm>), the port rules (auto = lab base + ordinal over the servers
        sorted by vm, link, family, first index; explicit ports are skipped), the diagonal k<->k pairing and the S5 rule
        grammar, written out by an independent model in this file, never copied from translator output. The hash
        constants are pinned only after the model reproduced them; the model is the oracle and the constant guards
        against a silent change of the canonical form.

        Contract statement under test ("collected, complete, no verdict"): the plan carries no thresholds evaluation and
        no verdict of any kind; thresholds are opaque pass-through data.

    Preconditions:
        - PowerShell 7 or Windows PowerShell 5.1 with Pester 5 or later; ..\CtsReliability.psm1,
          Tests\CtsTestLab.Fixture.ps1, Tests\SchemaV2.Support.ps1 and Tests\Fixtures\SchemaV2\multi-address.scenario.json present.
        - This file is ASCII only (Windows PowerShell 5.1 reads a BOM-less file as ANSI).
        - lab.local.json is never read.

    Post-conditions:
        - Nothing is written outside Pester's $TestDrive. No host, VM, firewall, registry or network state is touched; every
          lab, snapshot and scenario is built in memory. Lab and snapshot bytes are canonical JSON so the pinned hashes are
          identical in both editions.
        #>

BeforeAll {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    $script:Module = Get-Module CtsReliability
    $script:FixtureText = ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Fixtures\SchemaV2\multi-address.scenario.json')) -replace "`r`n", "`n")
    $script:FixtureBytes = [Text.UTF8Encoding]::new($false).GetBytes($script:FixtureText)
    $script:LabCache = @{}
    $script:LinkNo = @{ AB = 1; AC = 2; BC = 3 }
    $script:VmNo = @{ A = 1; B = 2; C = 3 }
    # The ring in fixture declaration order; the ports are the hand-derived auto ports (vm, link, family order).
    $script:Ring = @(
        @{ Server = 'srv-ab-v4'; Client = 'cli-ab-v4'; SVm = 'A'; CVm = 'B'; Link = 'AB'; Family = 'ipv4'; Port = 4444 }
        @{ Server = 'srv-ab-v6'; Client = 'cli-ab-v6'; SVm = 'A'; CVm = 'B'; Link = 'AB'; Family = 'ipv6'; Port = 4445 }
        @{ Server = 'srv-bc-v4'; Client = 'cli-bc-v4'; SVm = 'B'; CVm = 'C'; Link = 'BC'; Family = 'ipv4'; Port = 4446 }
        @{ Server = 'srv-bc-v6'; Client = 'cli-bc-v6'; SVm = 'B'; CVm = 'C'; Link = 'BC'; Family = 'ipv6'; Port = 4447 }
        @{ Server = 'srv-ac-v4'; Client = 'cli-ac-v4'; SVm = 'C'; CVm = 'A'; Link = 'AC'; Family = 'ipv4'; Port = 4448 }
        @{ Server = 'srv-ac-v6'; Client = 'cli-ac-v6'; SVm = 'C'; CVm = 'A'; Link = 'AC'; Family = 'ipv6'; Port = 4449 }
    )
    $script:VmLinks = @{ A = @('AB', 'AC'); B = @('AB', 'BC'); C = @('AC', 'BC') }

    function Get-S9bAddress([string]$Family, [string]$Link, [string]$Vm, [int]$K) {
        $l = $script:LinkNo[$Link]; $v = $script:VmNo[$Vm]
        if ($Family -ceq 'ipv4') { return ('192.168.{0}.{1}' -f $l, ($v + (10 * $K))) }
        if ($K -eq 0) { return ('fd00:{0}::{1}' -f $l, $v) }
        return ('fd00:{0}::{1:x}:{2}' -f $l, $K, $v)
    }

    function Get-S9bLab([int]$V4, [int]$V6) {
        $key = "$V4/$V6"
        if (-not $script:LabCache.ContainsKey($key)) {
            $definition = New-CtsTestLab -VmCount 3 -Ipv4Count $V4 -Ipv6Count $V6
            $script:LabCache[$key] = @{
                Definition = $definition
                LabBytes = (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $definition))
                SnapshotBytes = (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson (New-CtsTestSnapshot -Definition $definition)))
            }
        }
        return $script:LabCache[$key]
    }

    function New-S9bScenario {
        # The fixture with edits applied. An edit is @(op, pointer, value) (replace / add / remove).
        param([object[]]$Edits = @())
        if ($Edits.Count -eq 0) { return , $script:FixtureBytes }
        $objects = foreach ($e in $Edits) {
            # A lone edit written as (, @(...)) arrives wrapped in one more array.
            if ($e.Count -eq 1 -and $e[0] -is [object[]]) { $e = $e[0] }
            if ($e[0] -ceq 'remove') { [pscustomobject]@{ op = 'remove'; path = $e[1] } }
            else { [pscustomobject]@{ op = $e[0]; path = $e[1]; value = $e[2] } }
        }
        $raw = Edit-TestJson -Json $script:FixtureText -Edits @($objects)
        # Canonical bytes keep scenarioSha256 and planSha256 identical on pwsh and 5.1; a non-canonical edit (a float) stays raw.
        try { return , (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson ([Text.Encoding]::UTF8.GetString($raw) | ConvertFrom-Json))) }
        catch { return , $raw }
    }

    function Invoke-S9bTranslate {
        # Never throws: @{ Threw; Plan; Tree; Errors; ErrorRecord }.
        param([object[]]$Edits = @(), [int]$V4 = 3, [int]$V6 = 3, [byte[]]$LabBytes, [byte[]]$SnapshotBytes)
        $lab = Get-S9bLab $V4 $V6
        $splat = @{
            ScenarioBytes = (New-S9bScenario $Edits)
            LabBytes = $(if ($LabBytes) { $LabBytes } else { $lab.LabBytes })
            SnapshotBytes = $(if ($SnapshotBytes) { $SnapshotBytes } else { $lab.SnapshotBytes })
            Architecture = 'amd64'; BinarySha256 = ('a' * 64); BinaryArchitecture = 'amd64'; RunId = 'run-0001'; HostLabRoot = 'C:\ctsReliability'
        }
        try {
            $plan = @(& $script:Module { param($p) Resolve-CtsScenarioPlan @p } $splat)[0]
            return @{ Threw = $false; Plan = $plan; Tree = (ConvertTo-TestPlanTree $plan); Errors = @(); ErrorRecord = $null }
        }
        catch {
            return @{ Threw = $true; Plan = $null; Tree = $null; Errors = @(Get-TestScenarioErrors -ErrorRecord $_ | Where-Object { $null -ne $_ }); ErrorRecord = $_ }
        }
    }

    function Get-S9bErrorKeys($Result) { @($Result.Errors | ForEach-Object { '{0} {1}' -f $_.code, $_.path }) }

    function Get-S9bSha([string]$CanonText) { Get-TestSha256Hex (ConvertTo-TestUtf8 $CanonText) }

    function Get-S9bTail([long]$TimeLimitMs) {
        return @('-Protocol:tcp', '-IO:iocp', '-Pattern:duplex', '-Verify:data', '-Transfer:1073741824', "-TimeLimit:$TimeLimitMs", '-StatusUpdate:5000')
    }

    function Get-S9bExpectedInstances {
        # Expected "id|vm|mode|argv" lines, servers then clients in ring order.
        #   ServerIdx / ClientIdx: per-family index lists in declared order (the k-th client bind pairs with the k-th server index).
        #   Listen: server id -> wildcard literal ('*', '0.0.0.0', '::'); the target of a wildcard server is the client's own index.
        param([hashtable]$ServerIdx, [hashtable]$ClientIdx, [hashtable]$Listen = @{}, [switch]$Mesh, [hashtable]$Ports = @{})
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($r in $script:Ring) {
            $s = @($ServerIdx[$r.Family])
            $port = $(if ($Ports.ContainsKey($r.Server)) { $Ports[$r.Server] } else { $r.Port })
            $argv = @()
            if ($Listen.ContainsKey($r.Server)) { $argv += "-Listen:$($Listen[$r.Server])" }
            else { foreach ($k in $s) { $argv += ('-Listen:' + (Get-S9bAddress $r.Family $r.Link $r.SVm $k)) } }
            $argv += "-Port:$port"
            $argv += Get-S9bTail 7000000
            $lines.Add(('{0}|{1}|server|{2}' -f $r.Server, $r.SVm, ($argv -join ' ')))
        }
        foreach ($r in $script:Ring) {
            $c = @($ClientIdx[$r.Family])
            $s = @($ServerIdx[$r.Family])
            $wild = $Listen.ContainsKey($r.Server)
            $port = $(if ($Ports.ContainsKey($r.Server)) { $Ports[$r.Server] } else { $r.Port })
            $targetIdx = $(if ($wild) { $c } else { $s })
            if ($Mesh) {
                $argv = @("-Port:$port", '-Connections:8')
                foreach ($k in $targetIdx) { $argv += ('-Target:' + (Get-S9bAddress $r.Family $r.Link $r.SVm $k)) }
                foreach ($k in $c) { $argv += ('-Bind:' + (Get-S9bAddress $r.Family $r.Link $r.CVm $k)) }
                $argv += Get-S9bTail 300000
                $lines.Add(('{0}|{1}|client|{2}' -f $r.Client, $r.CVm, ($argv -join ' ')))
                continue
            }
            for ($p = 0; $p -lt $c.Count; $p++) {
                $argv = @("-Port:$port", '-Connections:8', ('-Target:' + (Get-S9bAddress $r.Family $r.Link $r.SVm $targetIdx[$p])), ('-Bind:' + (Get-S9bAddress $r.Family $r.Link $r.CVm $c[$p])))
                $argv += Get-S9bTail 300000
                $id = $(if ($c.Count -gt 1) { '{0}-p{1}' -f $r.Client, $p } else { $r.Client })
                $lines.Add(('{0}|{1}|client|{2}' -f $id, $r.CVm, ($argv -join ' ')))
            }
        }
        return , $lines.ToArray()
    }

    function Get-S9bActualInstances($Tree) {
        $lines = foreach ($i in @($Tree.run.instances)) { '{0}|{1}|{2}|{3}' -f $i.id, $i.vm, $i.mode, (@($i.argv) -join ' ') }
        return , @($lines)
    }

    function Sort-S9bOrdinal([string[]]$Values) {
        $copy = @($Values)
        [Array]::Sort($copy, [StringComparer]::Ordinal)
        return , $copy
    }

    function Get-S9bExpectedRules {
        # The S5 rule set written out by hand: per VM, per NIC on a scenario link, ICMP echo for both families and one rule
        # per (protocol, port) of that VM's listeners; local = every planned address of that NIC, remote = the link prefixes.
        param([hashtable]$Counts = @{ ipv4 = 3; ipv6 = 3 }, [hashtable]$PortsByVm, [hashtable]$LinkLocalPortsByVm = @{}, [bool]$LinkLocalIcmp = $false)
        if (-not $PortsByVm) { $PortsByVm = @{ A = @(4444, 4445); B = @(4446, 4447); C = @(4448, 4449) } }
        $all = New-Object System.Collections.Generic.List[object]
        foreach ($vm in 'A', 'B', 'C') {
            $items = New-Object System.Collections.Generic.List[object]
            foreach ($link in $script:VmLinks[$vm]) {
                $v4 = @(0..($Counts.ipv4 - 1) | ForEach-Object { Get-S9bAddress 'ipv4' $link $vm $_ })
                $v6 = @(0..($Counts.ipv6 - 1) | ForEach-Object { Get-S9bAddress 'ipv6' $link $vm $_ })
                $l = $script:LinkNo[$link]
                $p4 = '192.168.{0}.0/24' -f $l; $p6 = 'fd00:{0}::/64' -f $l
                $items.Add([ordered]@{ vm = $vm; name = "ctsRel-ICMPv4-Echo-$link"; displayName = "ICMPv4 echo ($link)"; group = 'ctsTraffic Reliability'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'; protocol = 'ICMPv4'; icmpType = '8'; localAddress = (Sort-S9bOrdinal $v4); remoteAddress = @($p4) })
                $items.Add([ordered]@{ vm = $vm; name = "ctsRel-ICMPv6-Echo-$link"; displayName = "ICMPv6 echo ($link)"; group = 'ctsTraffic Reliability'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'; protocol = 'ICMPv6'; icmpType = '128'; localAddress = (Sort-S9bOrdinal $v6); remoteAddress = @($p6) })
                foreach ($port in @($PortsByVm[$vm] | Sort-Object -Unique)) {
                    $items.Add([ordered]@{ vm = $vm; name = "ctsRel-ctsTraffic-TCP-$port-$link"; displayName = "ctsTraffic TCP $port ($link)"; group = 'ctsTraffic Reliability'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'; protocol = 'TCP'; localPort = [string]$port; localAddress = (Sort-S9bOrdinal ($v4 + $v6)); remoteAddress = (Sort-S9bOrdinal @($p4, $p6)) })
                }
            }
            if ($LinkLocalIcmp) {
                $items.Add([ordered]@{ vm = $vm; name = 'ctsRel-ICMPv6-Echo-LL'; displayName = 'ICMPv6 echo (link-local)'; group = 'ctsTraffic Reliability'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'; protocol = 'ICMPv6'; icmpType = '128'; localAddress = @('fe80::/64'); remoteAddress = @('fe80::/64') })
            }
            foreach ($port in @($LinkLocalPortsByVm[$vm])) {
                if ($null -eq $port) { continue }
                $items.Add([ordered]@{ vm = $vm; name = "ctsRel-ctsTraffic-TCP-$port-LL"; displayName = "ctsTraffic TCP $port (link-local)"; group = 'ctsTraffic Reliability'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'; protocol = 'TCP'; localPort = [string]$port; localAddress = @('fe80::/64'); remoteAddress = @('fe80::/64') })
            }
            $keys = @($items | ForEach-Object { $_.name })
            $arr = $items.ToArray()
            [Array]::Sort($keys, $arr, [StringComparer]::Ordinal)
            foreach ($rule in $arr) { $all.Add($rule) }
            $all.Add([ordered]@{ vm = $vm; name = 'ctsRel-WinRM-HTTP'; displayName = 'WinRM HTTP (management)'; group = 'ctsTraffic Reliability'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'; protocol = 'TCP'; localPort = '5985'; localAddress = @("192.168.250.$($script:VmNo[$vm])"); remoteAddress = @('192.168.250.0/24') })
        }
        return , $all.ToArray()
    }

    function Get-S9bExpectedAddresses {
        param([hashtable]$Counts = @{ ipv4 = 3; ipv6 = 3 })
        $records = foreach ($vm in 'A', 'B', 'C') {
            foreach ($link in $script:VmLinks[$vm]) {
                $v4 = foreach ($k in 0..($Counts.ipv4 - 1)) { [ordered]@{ index = $k; address = (Get-S9bAddress 'ipv4' $link $vm $k); prefixLength = 24 } }
                $v6 = foreach ($k in 0..($Counts.ipv6 - 1)) { [ordered]@{ index = $k; address = (Get-S9bAddress 'ipv6' $link $vm $k); prefixLength = 64 } }
                [ordered]@{ vm = $vm; linkId = $link; ipv4 = @($v4); ipv6 = @($v6) }
            }
        }
        return , @($records)
    }

    function Get-S9bPlanHash($Tree) {
        $core = $Tree | ConvertTo-Json -Depth 60 | ConvertFrom-Json
        $core.PSObject.Properties.Remove('approvals')
        $core.PSObject.Properties.Remove('planSha256')
        return (Get-S9bSha (ConvertTo-TestCanonJson $core))
    }

    function Get-S9bPreimageHash($Tree, [string]$Subject, [string]$SubjectDigest) {
        $id = $Tree.identity
        $preimage = [ordered]@{
            approvalSchemaVersion = 1; subject = $Subject; scenarioId = $id.scenarioId; scenarioVersion = $id.scenarioVersion
            scenarioSha256 = $id.scenarioSha256; labSha256 = $id.labSha256; addressPlanSha256 = $id.addressPlanSha256
            snapshotSha256 = $id.snapshotSha256; architecture = $id.architecture
            binary = [ordered]@{ sha256 = $id.binary.sha256; architecture = $id.binary.architecture }
            runId = $id.runId; planSha256 = $Tree.planSha256; watchdogMs = $Tree.run.watchdog.watchdogMs; subjectDigest = $SubjectDigest
        }
        return (Get-S9bSha (ConvertTo-TestCanonJson $preimage))
    }

    function Get-S9bExpectedBudgetMs {
        # Hand arithmetic of the derived watchdog budget: listener start, noise-floor captures, one slot per iteration
        # (start, time limit, stop, quiescence timeout, capture), a 60 s reserve and a 12.5 percent margin.
        param([int]$Warmup, [int]$Measured, [long]$TimeLimitMs, [long]$QuiescenceTimeoutSeconds, [int]$NoiseCount, [long]$NoiseIntervalMs, [int]$Devices)
        $capture = [long]$Devices * 60000
        [long]$work = 30000
        for ($i = 0; $i -lt $NoiseCount; $i++) {
            if ($i -gt 0) { $work += $NoiseIntervalMs }
            $work += $capture
        }
        for ($s = 0; $s -lt ($Warmup + $Measured); $s++) {
            $work += 30000 + $TimeLimitMs + 30000 + ($QuiescenceTimeoutSeconds * 1000) + $capture
        }
        return ($work + 60000 + [long][Math]::Ceiling($work * 0.125))
    }

    function Get-S9bFamilyIdx([int[]]$V4, [int[]]$V6) { return @{ ipv4 = $V4; ipv6 = $V6 } }

    # Pinned after the independent model above reproduced them (see the tests that compare against the model).
    $script:GoldenRuleSet33 = 'd1d191c3a043f2f010d8cfc3ebaa63da5bcd8e90ed720e58fe2368ab596328e4'
    $script:GoldenPlan33 = '09e97ea5f932e2d556d891b0e01b6e7b349dddab9e341dbf21d957745d5dd6a3'
    $script:GoldenAddressPlan33 = '58536e8956934c30c2c796d26621f59b73db1b485b4c385cec30f0fc5dc7b04a'
    $script:Idx3 = Get-S9bFamilyIdx @(0, 1, 2) @(0, 1, 2)
    $script:Default = Invoke-S9bTranslate
}

Describe 'S9b default layout: 3 VMs, 3 links, 3 IPv4 + 3 IPv6 addresses per link, diagonal pairing' -Tag 'S9b' {
    It 'translates with no error and no blockers into 6 servers and 18 clients' {
        $script:Default.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $script:Default)
        @($script:Default.Tree.blockers).Count | Should -Be 0
        @($script:Default.Tree.run.instances | Where-Object { $_.mode -ceq 'server' }).Count | Should -Be 6
        @($script:Default.Tree.run.instances | Where-Object { $_.mode -ceq 'client' }).Count | Should -Be 18
    }

    It 'plans the hand-built address records: one per (participant vm, link), indices 0..2, /24 and /64' {
        ConvertTo-TestCanonJson $script:Default.Tree.addresses | Should -BeExactly (ConvertTo-TestCanonJson (Get-S9bExpectedAddresses))
        @($script:Default.Tree.addresses).Count | Should -Be 6
        (Get-S9bAddress 'ipv4' 'AC' 'C' 2) | Should -BeExactly '192.168.2.23'
        (Get-S9bAddress 'ipv6' 'BC' 'B' 2) | Should -BeExactly 'fd00:3::2:2'
    }

    It 'carries the same addresses in the network apply step, one nic record per (vm, link)' {
        $nics = @($script:Default.Tree.setup.network.params.nics)
        $nics.Count | Should -Be 6
        $expected = @(Get-S9bExpectedAddresses | ForEach-Object { $_ })
        for ($i = 0; $i -lt 6; $i++) {
            $nics[$i].vm | Should -BeExactly $expected[$i].vm
            $nics[$i].linkId | Should -BeExactly $expected[$i].linkId
            ConvertTo-TestCanonJson $nics[$i].ipv4 | Should -BeExactly (ConvertTo-TestCanonJson $expected[$i].ipv4)
            ConvertTo-TestCanonJson $nics[$i].ipv6 | Should -BeExactly (ConvertTo-TestCanonJson $expected[$i].ipv6)
        }
    }

    It 'expands every instance into exactly the hand-derived argv (listen, port, k-to-k target and bind, workload tokens)' {
        $expected = Get-S9bExpectedInstances -ServerIdx $script:Idx3 -ClientIdx $script:Idx3
        $expected.Count | Should -Be 24
        (Get-S9bActualInstances $script:Default.Tree) -join "`n" | Should -BeExactly ($expected -join "`n")
    }

    It 'assigns auto ports 4444..4449 per server instance (not per address), ordered by vm, link, family' {
        @($script:Default.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { '{0}={1}' -f $_.id, $_.port }) -join ',' |
            Should -BeExactly 'srv-ab-v4=4444,srv-ab-v6=4445,srv-bc-v4=4446,srv-bc-v6=4447,srv-ac-v4=4448,srv-ac-v6=4449'
    }

    It 'resolves each client to its server listener: same port, instance and listenerEndpointId' {
        foreach ($r in $script:Ring) {
            $server = @($script:Default.Tree.run.instances | Where-Object { $_.id -ceq $r.Server })[0]
            $clients = @($script:Default.Tree.run.instances | Where-Object { $_.id -clike "$($r.Client)-p*" })
            $clients.Count | Should -Be 3
            foreach ($c in $clients) {
                $c.target.instance | Should -BeExactly $r.Server
                $c.target.port | Should -Be $r.Port
                $c.target.listenerEndpointId | Should -BeExactly $server.listenerEndpointId
            }
        }
        $ids = @($script:Default.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.listenerEndpointId })
        $ids -join ',' | Should -BeExactly 'A-AB-ipv4-i0.1.2-p4444,A-AB-ipv6-i0.1.2-p4445,B-BC-ipv4-i0.1.2-p4446,B-BC-ipv6-i0.1.2-p4447,C-AC-ipv4-i0.1.2-p4448,C-AC-ipv6-i0.1.2-p4449'
    }

    It 'starts servers (declaration order) then clients and stops clients then servers, one pair per index' {
        $servers = @($script:Ring | ForEach-Object { $_.Server })
        $clients = @($script:Ring | ForEach-Object { $r = $_; 0..2 | ForEach-Object { '{0}-p{1}' -f $r.Client, $_ } })
        @($script:Default.Tree.run.schedule.startOrder) -join ',' | Should -BeExactly (($servers + $clients) -join ',')
        @($script:Default.Tree.run.schedule.stopOrder) -join ',' | Should -BeExactly (($clients + $servers) -join ',')
    }

    It 'derives the firewall rule set per port and per link: equal to the hand-built set, 9 rules per vm, hash pinned' {
        $expected = Get-S9bExpectedRules
        $expected.Count | Should -Be 27
        ConvertTo-TestCanonJson $script:Default.Tree.setup.firewall.rules | Should -BeExactly (ConvertTo-TestCanonJson $expected)
        $independent = Get-S9bSha (ConvertTo-TestCanonJson $expected)
        $independent | Should -BeExactly $script:GoldenRuleSet33
        $script:Default.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly $independent
    }

    It 'never widens a rule: every remote scope is a link prefix, every local scope is the planned addresses of that nic' {
        foreach ($rule in @($script:Default.Tree.setup.firewall.rules | Where-Object { $_.name -cne 'ctsRel-WinRM-HTTP' })) {
            foreach ($remote in @($rule.remoteAddress)) { $remote | Should -Match '^(192\.168\.[123]\.0/24|fd00:[123]::/64)$' }
            @($rule.localAddress).Count | Should -BeIn @(3, 6)
        }
    }

    It 'names the port rules per (port, link) on the listening vm only' {
        $namesA = @($script:Default.Tree.setup.firewall.rules | Where-Object { $_.vm -ceq 'A' -and $_.name -clike 'ctsRel-ctsTraffic-*' } | ForEach-Object { $_.name })
        $namesA -join ',' | Should -BeExactly 'ctsRel-ctsTraffic-TCP-4444-AB,ctsRel-ctsTraffic-TCP-4444-AC,ctsRel-ctsTraffic-TCP-4445-AB,ctsRel-ctsTraffic-TCP-4445-AC'
        $namesB = @($script:Default.Tree.setup.firewall.rules | Where-Object { $_.vm -ceq 'B' -and $_.name -clike 'ctsRel-ctsTraffic-*' } | ForEach-Object { $_.name })
        $namesB -join ',' | Should -BeExactly 'ctsRel-ctsTraffic-TCP-4446-AB,ctsRel-ctsTraffic-TCP-4446-BC,ctsRel-ctsTraffic-TCP-4447-AB,ctsRel-ctsTraffic-TCP-4447-BC'
    }

    It 'pins the address plan hash, and the plan hash equals the independent recomputation and the pinned constant' {
        $script:Default.Tree.identity.addressPlanSha256 | Should -BeExactly $script:GoldenAddressPlan33
        Get-S9bPlanHash $script:Default.Tree | Should -BeExactly $script:Default.Tree.planSha256
        $script:Default.Tree.planSha256 | Should -BeExactly $script:GoldenPlan33
    }

    It 'lists the four approvals in order with section 6 preimages and subject digests' {
        $tree = $script:Default.Tree
        @($tree.approvals.required | ForEach-Object { $_.subject }) -join ',' | Should -BeExactly 'run,networkApply,firewall,binary'
        $digests = @{
            run = (Get-S9bSha (ConvertTo-TestCanonJson $tree.run))
            networkApply = (Get-S9bSha (ConvertTo-TestCanonJson $tree.setup.network))
            firewall = $script:GoldenRuleSet33
            binary = (Get-S9bSha (ConvertTo-TestCanonJson $tree.identity.binary))
        }
        foreach ($entry in @($tree.approvals.required)) {
            $entry.subjectDigest | Should -BeExactly $digests[$entry.subject]
            $entry.approvalSha256 | Should -BeExactly (Get-S9bPreimageHash $tree $entry.subject $digests[$entry.subject])
        }
    }

    It 'reports the hand-derived timing budget for 3 devices and keeps the declared watchdog' {
        $expected = Get-S9bExpectedBudgetMs -Warmup 1 -Measured 5 -TimeLimitMs 300000 -QuiescenceTimeoutSeconds 300 -NoiseCount 3 -NoiseIntervalMs 60000 -Devices 3
        $expected | Should -Be 6506250
        $script:Default.Tree.run.timingBudgetMs | Should -Be $expected
        $script:Default.Tree.run.watchdog.watchdogMs | Should -Be 7000000
    }

    It 'is deterministic: a second translation is identical, including every hash' {
        $again = Invoke-S9bTranslate
        $again.Threw | Should -BeFalse
        ConvertTo-TestCanonJson $again.Tree | Should -BeExactly (ConvertTo-TestCanonJson $script:Default.Tree)
    }
}

Describe 'S9b collected, complete, no verdict' -Tag 'S9b' {
    BeforeAll {
        $script:Thresholds = [pscustomobject]@{ maxHandleGrowth = 100; name = 'opaque'; nested = [pscustomobject]@{ limit = 7; unit = 'MB' } }
        $script:WithThresholds = Invoke-S9bTranslate -Edits @(, @('add', '/thresholds', $script:Thresholds))
        function Get-S9bPropertyNames($Node) {
            if ($null -eq $Node -or $Node -is [string] -or $Node -is [ValueType]) { return }
            if ($Node -is [System.Collections.IEnumerable] -and $Node -isnot [System.Collections.IDictionary] -and $Node -isnot [pscustomobject]) {
                foreach ($item in $Node) { Get-S9bPropertyNames $item }
                return
            }
            foreach ($p in $Node.PSObject.Properties) { $p.Name; Get-S9bPropertyNames $p.Value }
        }
    }

    It 'without thresholds the verdict inputs are an empty object' {
        ConvertTo-TestCanonJson $script:Default.Tree.verdictInputs | Should -BeExactly '{}'
    }

    It 'carries thresholds verbatim and opaque into verdictInputs and changes nothing else that runs' {
        $script:WithThresholds.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $script:WithThresholds)
        ConvertTo-TestCanonJson $script:WithThresholds.Tree.verdictInputs.thresholds | Should -BeExactly '{"maxHandleGrowth":100,"name":"opaque","nested":{"limit":7,"unit":"MB"}}'
        ConvertTo-TestCanonJson $script:WithThresholds.Tree.run | Should -BeExactly (ConvertTo-TestCanonJson $script:Default.Tree.run)
        $script:WithThresholds.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly $script:GoldenRuleSet33
        $script:WithThresholds.Tree.planSha256 | Should -Not -BeExactly $script:Default.Tree.planSha256
    }

    It 'never grows a verdict: no verdict-like property name anywhere in either plan, and no threshold value reaches an argv' {
        foreach ($tree in @($script:Default.Tree, $script:WithThresholds.Tree)) {
            $names = @(Get-S9bPropertyNames $tree)
            $names.Count | Should -BeGreaterThan 100
            @($names | Where-Object { $_ -match '^(verdict|verdicts|pass|passed|fail|failed|result|results|outcome|status|evaluated|evaluation)$' }) | Should -BeNullOrEmpty
        }
        (@($script:WithThresholds.Tree.run.instances | ForEach-Object { $_.argv }) -join ' ') | Should -Not -Match 'maxHandleGrowth|opaque'
    }

    It 'collects with completeness rules (present Complete, missing or partial Incomplete) and one leak capture per slot' {
        $collect = $script:Default.Tree.collect
        ConvertTo-TestCanonJson $collect.completenessRules | Should -BeExactly '{"missing":"Incomplete","partial":"Incomplete","present":"Complete"}'
        @($collect.leak.captures) -join ',' | Should -BeExactly 'S0,S1,S2,S3,S4,S5'
        @($script:Default.Tree.run.schedule.slots).Count | Should -Be 6
    }

    It 'refuses a non-canonical (float) threshold instead of interpreting it' {
        $r = Invoke-S9bTranslate -Edits @(, @('add', '/thresholds', ([pscustomobject]@{ ratio = 1.5 })))
        $r.Threw | Should -BeTrue
        @(Get-S9bErrorKeys $r | Where-Object { $_ -clike 'SCN-THRESH-NONCANON *' }).Count | Should -BeGreaterThan 0
    }
}

Describe 'S9b mesh opt-in: one client instance per link and family carries every target and every bind' -Tag 'S9b' {
    BeforeAll { $script:Mesh = Invoke-S9bTranslate -Edits @(, @('replace', '/reachability', 'mesh')) }

    It 'expands to 6 servers and 6 mesh clients with the hand-derived argv (all -Target then all -Bind)' {
        $script:Mesh.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $script:Mesh)
        $expected = Get-S9bExpectedInstances -ServerIdx $script:Idx3 -ClientIdx $script:Idx3 -Mesh
        $expected.Count | Should -Be 12
        (Get-S9bActualInstances $script:Mesh.Tree) -join "`n" | Should -BeExactly ($expected -join "`n")
        $script:Mesh.Tree.topology.reachability | Should -BeExactly 'mesh'
    }

    It 'differs from diagonal in the plan only, not in the firewall rule set or the ports' {
        $script:Mesh.Tree.planSha256 | Should -Not -BeExactly $script:Default.Tree.planSha256
        $script:Mesh.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly $script:GoldenRuleSet33
        @($script:Mesh.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.port }) -join ',' | Should -BeExactly '4444,4445,4446,4447,4448,4449'
    }

    It 'the default reachability is diagonal' {
        $script:Default.Tree.topology.reachability | Should -BeExactly 'diagonal'
    }
}

Describe 'S9b listen layouts: table-driven mutations of the one fixture' -Tag 'S9b' {
    It '<Name>: server argv follows the layout, targets stay explicit, the firewall is identical to the specific layout' -ForEach @(
        @{ Name = 'any on all six servers'; Map = @{ 'srv-ab-v4' = 'any'; 'srv-ab-v6' = 'any'; 'srv-bc-v4' = 'any'; 'srv-bc-v6' = 'any'; 'srv-ac-v4' = 'any'; 'srv-ac-v6' = 'any' }; Mesh = $false }
        @{ Name = '0.0.0.0 on the IPv4 servers'; Map = @{ 'srv-ab-v4' = '0.0.0.0'; 'srv-bc-v4' = '0.0.0.0'; 'srv-ac-v4' = '0.0.0.0' }; Mesh = $false }
        @{ Name = ':: on the IPv6 servers'; Map = @{ 'srv-ab-v6' = '::'; 'srv-bc-v6' = '::'; 'srv-ac-v6' = '::' }; Mesh = $false; Ports = @{ 'srv-ab-v6' = 4444; 'srv-ab-v4' = 4445; 'srv-bc-v6' = 4446; 'srv-bc-v4' = 4447; 'srv-ac-v6' = 4448; 'srv-ac-v4' = 4449 } }
        @{ Name = 'one wildcard per link, mixed literals'; Map = @{ 'srv-ab-v4' = 'any'; 'srv-bc-v6' = '::'; 'srv-ac-v4' = '0.0.0.0' }; Mesh = $false; Ports = @{ 'srv-bc-v6' = 4446; 'srv-bc-v4' = 4447 } }
        @{ Name = 'any on all six servers with mesh'; Map = @{ 'srv-ab-v4' = 'any'; 'srv-ab-v6' = 'any'; 'srv-bc-v4' = 'any'; 'srv-bc-v6' = 'any'; 'srv-ac-v4' = 'any'; 'srv-ac-v6' = 'any' }; Mesh = $true }
    ) {
        $edits = @()
        $listen = @{}
        foreach ($id in $Map.Keys) {
            $index = [array]::IndexOf(@('srv-ab-v4', 'srv-ab-v6', 'srv-bc-v4', 'srv-bc-v6', 'srv-ac-v4', 'srv-ac-v6'), $id)
            $edits += , @('replace', "/instances/$index/listen", $Map[$id])
            $edits += , @('remove', "/instances/$index/bind")
            $listen[$id] = $(if ($Map[$id] -ceq 'any') { '*' } else { $Map[$id] })
        }
        if ($Mesh) { $edits += , @('replace', '/reachability', 'mesh') }
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        $expectedPorts = $(if ($Ports) { $Ports } else { @{} })
        $expected = Get-S9bExpectedInstances -ServerIdx $script:Idx3 -ClientIdx $script:Idx3 -Listen $listen -Mesh:$Mesh -Ports $expectedPorts
        (Get-S9bActualInstances $r.Tree) -join "`n" | Should -BeExactly ($expected -join "`n")
        foreach ($id in $Map.Keys) {
            $server = @($r.Tree.run.instances | Where-Object { $_.id -ceq $id })[0]
            $server.listen.kind | Should -BeExactly 'wildcard'
        }
        ConvertTo-TestCanonJson $r.Tree.setup.firewall.rules | Should -BeExactly (ConvertTo-TestCanonJson (Get-S9bExpectedRules))
        $r.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly $script:GoldenRuleSet33
        $r.Tree.planSha256 | Should -Not -BeExactly $script:Default.Tree.planSha256
    }

    It 'a wildcard server pairs the k-th client bind with the k-th index (subset and unsorted client lists)' -ForEach @(
        @{ Name = 'subset 1,2'; Client = @(1, 2) }
        @{ Name = 'unsorted 2,0,1'; Client = @(2, 0, 1) }
        @{ Name = 'single 2'; Client = @(2) }
    ) {
        $edits = @(, @('replace', '/instances/0/listen', 'any'))
        $edits += , @('remove', '/instances/0/bind')
        $edits += , @('replace', '/instances/6/bind/indices', $Client)
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        $lines = Get-S9bActualInstances $r.Tree
        $prefix = 'cli-ab-v4'
        $mine = @($lines | Where-Object { $_ -clike "$prefix*" })
        $mine.Count | Should -Be $Client.Count
        for ($p = 0; $p -lt $Client.Count; $p++) {
            $id = $(if ($Client.Count -gt 1) { '{0}-p{1}' -f $prefix, $p } else { $prefix })
            $target = '-Target:' + (Get-S9bAddress 'ipv4' 'AB' 'A' $Client[$p])
            $bind = '-Bind:' + (Get-S9bAddress 'ipv4' 'AB' 'B' $Client[$p])
            $mine[$p] | Should -BeExactly ('{0}|B|client|-Port:4444 -Connections:8 {1} {2} {3}' -f $id, $target, $bind, ((Get-S9bTail 300000) -join ' '))
        }
        $r.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly $script:GoldenRuleSet33
    }
}

Describe 'S9b index selection: declared order is the pairing order, the firewall is nic scoped' -Tag 'S9b' {
    It '<Name>: the k-th client bind pairs with the k-th server index; rules and ports do not change' -ForEach @(
        @{ Name = 'server 2,0,1 client 0,1,2'; Server = @(2, 0, 1); Client = @(0, 1, 2) }
        @{ Name = 'server 0,1,2 client 2,0,1'; Server = @(0, 1, 2); Client = @(2, 0, 1) }
        @{ Name = 'server 1,2 client 0,1'; Server = @(1, 2); Client = @(0, 1) }
        @{ Name = 'server 1,2 client 1,2'; Server = @(1, 2); Client = @(1, 2) }
        @{ Name = 'server 2 client 0'; Server = @(2); Client = @(0) }
    ) {
        $edits = @()
        foreach ($i in 0..5) { $edits += , @('replace', "/instances/$i/bind/indices", $Server) }
        foreach ($i in 6..11) { $edits += , @('replace', "/instances/$i/bind/indices", $Client) }
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        $idx = Get-S9bFamilyIdx $Server $Server
        $cidx = Get-S9bFamilyIdx $Client $Client
        $expected = Get-S9bExpectedInstances -ServerIdx $idx -ClientIdx $cidx
        (Get-S9bActualInstances $r.Tree) -join "`n" | Should -BeExactly ($expected -join "`n")
        $r.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly $script:GoldenRuleSet33
    }

    It 'the listener endpoint id lists the declared server indices' {
        $edits = @()
        foreach ($i in 0..5) { $edits += , @('replace', "/instances/$i/bind/indices", @(1, 2)) }
        foreach ($i in 6..11) { $edits += , @('replace', "/instances/$i/bind/indices", @(1, 2)) }
        $r = Invoke-S9bTranslate -Edits $edits
        @($r.Tree.run.instances | Where-Object { $_.id -ceq 'srv-ab-v4' })[0].listenerEndpointId | Should -BeExactly 'A-AB-ipv4-i1.2-p4444'
    }

    It 'the peer selector form {link, family, indices} resolves exactly like {instance}' {
        $sel = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0, 1, 2) }
        $r = Invoke-S9bTranslate -Edits @(, @('replace', '/instances/6/peer', $sel))
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        ConvertTo-TestCanonJson $r.Tree.run | Should -BeExactly (ConvertTo-TestCanonJson $script:Default.Tree.run)
    }

    It 'a per-instance connections value beats the workload value on every pair' {
        $r = Invoke-S9bTranslate -Edits @(, @('add', '/instances/6/connections', 4))
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        foreach ($p in 0..2) {
            @($r.Tree.run.instances | Where-Object { $_.id -ceq "cli-ab-v4-p$p" })[0].argv[1] | Should -BeExactly '-Connections:4'
        }
        @($r.Tree.run.instances | Where-Object { $_.id -ceq 'cli-ab-v6-p0' })[0].argv[1] | Should -BeExactly '-Connections:8'
    }
}

Describe 'S9b ports: auto ordinal, explicit ports, reuse and conflicts' -Tag 'S9b' {
    It 'an explicit port is skipped by the auto allocation (explicit 4444 on srv-bc-v4)' {
        $r = Invoke-S9bTranslate -Edits @(, @('replace', '/instances/2/port', 4444))
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        @($r.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.port }) -join ',' | Should -BeExactly '4445,4446,4444,4447,4448,4449'
    }

    It 'an explicit port on the first server shifts the auto ordinal (explicit 4445 on srv-ab-v4)' {
        $r = Invoke-S9bTranslate -Edits @(, @('replace', '/instances/0/port', 4445))
        @($r.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.port }) -join ',' | Should -BeExactly '4445,4444,4446,4447,4448,4449'
    }

    It 'the same explicit port on servers of different vms is allowed and produces one rule set per vm' {
        $r = Invoke-S9bTranslate -Edits @((, @('replace', '/instances/0/port', 5000)), @('replace', '/instances/2/port', 5000))
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        @($r.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.port }) -join ',' | Should -BeExactly '5000,4444,5000,4445,4446,4447'
        $ports = @{ A = @(5000, 4444); B = @(5000, 4445); C = @(4446, 4447) }
        ConvertTo-TestCanonJson $r.Tree.setup.firewall.rules | Should -BeExactly (ConvertTo-TestCanonJson (Get-S9bExpectedRules -PortsByVm $ports))
    }

    It 'two servers of one vm on disjoint addresses may share a port and the rule is emitted once per link' {
        $extra = [pscustomobject]@{ id = 'srv-extra'; role = 'node-a'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(2) }; port = 5000; persistent = $false; listen = 'bind' }
        $edits = @((, @('replace', '/instances/0/bind/indices', @(0, 1))), @('replace', '/instances/0/port', 5000), @('add', '/instances/-', $extra), @('replace', '/instances/6/bind/indices', @(0, 1)))
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        @($r.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.port }) -join ',' | Should -BeExactly '5000,4444,4445,4446,4447,4448,5000'
        $ports = @{ A = @(5000, 4444); B = @(4445, 4446); C = @(4447, 4448) }
        ConvertTo-TestCanonJson $r.Tree.setup.firewall.rules | Should -BeExactly (ConvertTo-TestCanonJson (Get-S9bExpectedRules -PortsByVm $ports))
        @($r.Tree.setup.firewall.rules | Where-Object { $_.name -ceq 'ctsRel-ctsTraffic-TCP-5000-AB' }).Count | Should -Be 1
    }

    It 'auto ports of servers sharing vm, link and family are ordered by first bound index, then declaration' {
        $extra = [pscustomobject]@{ id = 'srv-first0'; role = 'node-a'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 'auto'; persistent = $false; listen = 'bind' }
        $edits = @((, @('replace', '/instances/0/bind/indices', @(1, 2))), @('replace', '/instances/6/bind/indices', @(1, 2)), @('add', '/instances/-', $extra))
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        $port = @{}
        foreach ($i in @($r.Tree.run.instances | Where-Object { $_.mode -ceq 'server' })) { $port[$i.id] = $i.port }
        # Declared last, but its first index 0 sorts before the first index 1 of srv-ab-v4.
        ('{0},{1},{2},{3},{4},{5},{6}' -f $port['srv-first0'], $port['srv-ab-v4'], $port['srv-ab-v6'], $port['srv-bc-v4'], $port['srv-bc-v6'], $port['srv-ac-v4'], $port['srv-ac-v6']) |
            Should -BeExactly '4444,4445,4446,4447,4448,4449,4450'
    }

    It 'auto ports order servers by the FIRST DECLARED index, not the lowest: indices 2,0 sort after indices 1' {
        $extra = [pscustomobject]@{ id = 'srv-first1'; role = 'node-a'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(1) }; port = 'auto'; persistent = $false; listen = 'bind' }
        $edits = @((, @('replace', '/instances/0/bind/indices', @(2, 0))), @('replace', '/instances/6/bind/indices', @(2, 0)), @('add', '/instances/-', $extra))
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        $port = @{}
        foreach ($i in @($r.Tree.run.instances | Where-Object { $_.mode -ceq 'server' })) { $port[$i.id] = $i.port }
        # First declared index 2 of srv-ab-v4 is greater than 1 of srv-first1 although its lowest index 0 is smaller.
        ('{0},{1},{2}' -f $port['srv-first1'], $port['srv-ab-v4'], $port['srv-ab-v6']) | Should -BeExactly '4444,4445,4446'
    }

    It 'a shared port keeps its link-local rule: <Name>' -ForEach @(
        @{ Name = 'link-local listener declared last'; LlFirst = $false }
        @{ Name = 'link-local listener declared first'; LlFirst = $true }
    ) {
        $llBind = [pscustomobject]@{ link = 'AB'; family = 'linklocal'; indices = @(0) }
        $listener = [pscustomobject]@{ id = 'srv-ll'; role = 'node-a'; mode = 'server'; bind = $llBind; port = 5000; persistent = $false; listen = 'bind' }
        $client = [pscustomobject]@{ id = 'cli-ll'; role = 'node-b'; mode = 'client'; bind = $llBind; peer = [pscustomobject]@{ instance = 'srv-ll' } }
        $edits = @((, @('replace', '/requires/linkLocal', 'verify')), @('replace', '/instances/0/port', 5000))
        if ($LlFirst) { $edits += , @('replace', '/instances/0/bind', $llBind) }
        else { $edits += , @('add', '/instances/-', $listener); $edits += , @('add', '/instances/-', $client) }
        if ($LlFirst) {
            # srv-ab-v4 itself becomes the link-local listener on 5000; the specific IPv4 listener moves to the end on 5000.
            $v4 = [pscustomobject]@{ id = 'srv-v4-late'; role = 'node-a'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0, 1, 2) }; port = 5000; persistent = $false; listen = 'bind' }
            $edits += , @('replace', '/instances/6/bind', $llBind)
            $edits += , @('add', '/instances/-', $v4)
        }
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        $ports = @{ A = @(5000, 4444); B = @(4445, 4446); C = @(4447, 4448) }
        $expected = Get-S9bExpectedRules -PortsByVm $ports -LinkLocalPortsByVm @{ A = @(5000) } -LinkLocalIcmp $true
        ConvertTo-TestCanonJson $r.Tree.setup.firewall.rules | Should -BeExactly (ConvertTo-TestCanonJson $expected)
        @($r.Tree.setup.firewall.rules | Where-Object { $_.name -ceq 'ctsRel-ctsTraffic-TCP-5000-LL' }).Count | Should -Be 1
    }

    It 'the cap is 64 distinct ports: 64 are accepted (rules hand-counted) and 65 fail with SCN-LIMIT /instances' {
        $make = {
            param([int]$Count)
            $edits = @()
            foreach ($n in 1..$Count) {
                $extra = [pscustomobject]@{ id = ('x{0:d2}' -f $n); role = 'node-a'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(0) }; port = 'auto'; persistent = $false; listen = 'bind' }
                $edits += , @('add', '/instances/-', $extra)
            }
            return , $edits
        }
        $ok = Invoke-S9bTranslate -Edits (& $make 58)
        $ok.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $ok)
        $serverPorts = @($ok.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.port })
        $serverPorts.Count | Should -Be 64
        @($serverPorts | Sort-Object -Unique).Count | Should -Be 64
        # srv-ab-v4 and the 58 extras (all vm A, link AB, first index 0, declaration order) take 4444..4502, then srv-ab-v6 4503.
        $serverPorts[0] | Should -Be 4444
        @($ok.Tree.run.instances | Where-Object { $_.id -ceq 'x58' })[0].port | Should -Be 4502
        @($ok.Tree.run.instances | Where-Object { $_.id -ceq 'srv-ab-v6' })[0].port | Should -Be 4503
        @($ok.Tree.run.instances | Where-Object { $_.id -ceq 'srv-ac-v6' })[0].port | Should -Be 4507
        # vm A: 60 ports x 2 links + 4 ICMP + WinRM = 125; B and C: 9 each.
        @($ok.Tree.setup.firewall.rules).Count | Should -Be 143
        @($ok.Tree.setup.firewall.rules | Where-Object { $_.vm -ceq 'A' }).Count | Should -Be 125
        $over = Invoke-S9bTranslate -Edits (& $make 59)
        $over.Threw | Should -BeTrue
        Get-S9bErrorKeys $over | Should -Be @('SCN-LIMIT /instances')
    }
}

Describe 'S9b link-local: -LL rules scoped to fe80::/64, ICMPv6 echo on every vm' -Tag 'S9b' {
    BeforeAll {
        $script:LlBind = [pscustomobject]@{ link = 'AB'; family = 'linklocal'; indices = @(0) }
        $script:LlEdits = @((, @('replace', '/requires/linkLocal', 'verify')), @('replace', '/instances/0/bind', $script:LlBind), @('replace', '/instances/6/bind', $script:LlBind))
        $script:Ll = Invoke-S9bTranslate -Edits $script:LlEdits
        $script:LlOnly = Invoke-S9bTranslate -Edits @(, @('replace', '/requires/linkLocal', 'verify'))
    }

    It 'the link-local pair plans symbolic bindings and one -LL port rule on the listening vm only' {
        $script:Ll.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $script:Ll)
        $client = @($script:Ll.Tree.run.instances | Where-Object { $_.id -ceq 'cli-ab-v4' })[0]
        @($client.argv)[0..3] -join ' ' | Should -BeExactly '-Port:4445 -Connections:8 -Target:{ll:A:AB} -Bind:{ll:B:AB}'
        $ll = @($script:Ll.Tree.setup.firewall.rules | Where-Object { $_.name -clike '*-LL' })
        @($ll | ForEach-Object { '{0}:{1}' -f $_.vm, $_.name }) -join ',' | Should -BeExactly 'A:ctsRel-ICMPv6-Echo-LL,A:ctsRel-ctsTraffic-TCP-4445-LL,B:ctsRel-ICMPv6-Echo-LL,C:ctsRel-ICMPv6-Echo-LL'
        foreach ($rule in $ll) {
            @($rule.localAddress) -join ',' | Should -BeExactly 'fe80::/64'
            @($rule.remoteAddress) -join ',' | Should -BeExactly 'fe80::/64'
        }
        @($ll | Where-Object { $_.name -ceq 'ctsRel-ctsTraffic-TCP-4445-LL' })[0].localPort | Should -BeExactly '4445'
    }

    It 'the link-local ports follow the auto order (linklocal sorts after ipv6): srv-ab-v6 4444, link-local server 4445' {
        @($script:Ll.Tree.run.instances | Where-Object { $_.mode -ceq 'server' } | ForEach-Object { $_.port }) -join ',' | Should -BeExactly '4445,4444,4446,4447,4448,4449'
    }

    It 'requires.linkLocal verify alone adds ICMPv6 echo -LL on each of the 3 vms and no -LL port rule' {
        $names = @($script:LlOnly.Tree.setup.firewall.rules | Where-Object { $_.name -clike '*-LL' } | ForEach-Object { '{0}:{1}' -f $_.vm, $_.name })
        $names -join ',' | Should -BeExactly 'A:ctsRel-ICMPv6-Echo-LL,B:ctsRel-ICMPv6-Echo-LL,C:ctsRel-ICMPv6-Echo-LL'
        ConvertTo-TestCanonJson $script:LlOnly.Tree.setup.firewall.rules | Should -BeExactly (ConvertTo-TestCanonJson (Get-S9bExpectedRules -LinkLocalIcmp $true))
        @($script:LlOnly.Tree.setup.firewall.rules).Count | Should -Be 30
    }

    It 'a link-local bind alone (requires.linkLocal none) still adds ICMPv6 echo -LL on every vm and the -LL port rule on the listener' {
        $edits = @((, @('replace', '/instances/0/bind', $script:LlBind)), @('replace', '/instances/6/bind', $script:LlBind))
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        $names = @($r.Tree.setup.firewall.rules | Where-Object { $_.name -clike '*-LL' } | ForEach-Object { '{0}:{1}' -f $_.vm, $_.name })
        $names -join ',' | Should -BeExactly 'A:ctsRel-ICMPv6-Echo-LL,A:ctsRel-ctsTraffic-TCP-4445-LL,B:ctsRel-ICMPv6-Echo-LL,C:ctsRel-ICMPv6-Echo-LL'
        $expected = Get-S9bExpectedRules -PortsByVm @{ A = @(4444, 4445); B = @(4446, 4447); C = @(4448, 4449) } -LinkLocalPortsByVm @{ A = @(4445) } -LinkLocalIcmp $true
        ConvertTo-TestCanonJson $r.Tree.setup.firewall.rules | Should -BeExactly (ConvertTo-TestCanonJson $expected)
    }

    It 'link-local with mesh reachability still plans a single symbolic pair' {
        $r = Invoke-S9bTranslate -Edits ($script:LlEdits + @(, @('replace', '/reachability', 'mesh')))
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        @($r.Tree.run.instances | Where-Object { $_.id -ceq 'cli-ab-v4' })[0].argv[2] | Should -BeExactly '-Target:{ll:A:AB}'
    }

    It 'a wildcard server never serves a link-local client (<Listen>): SCN-PEER-UNRESOLVED' -ForEach @(
        @{ Listen = 'any' }, @{ Listen = '::' }, @{ Listen = '0.0.0.0' }
    ) {
        $edits = @((, @('replace', '/requires/linkLocal', 'verify')), @('replace', '/instances/0/listen', $Listen), @('remove', '/instances/0/bind'), @('replace', '/instances/6/bind', $script:LlBind))
        $r = Invoke-S9bTranslate -Edits $edits
        $r.Threw | Should -BeTrue
        Get-S9bErrorKeys $r | Should -Be @('SCN-PEER-UNRESOLVED /instances/6/peer')
    }
}

Describe 'S9b participant reduction: a scenario on two of the three lab vms plans nothing for the third' -Tag 'S9b' {
    BeforeAll {
        $fixture = $script:FixtureText | ConvertFrom-Json
        $abIds = 'srv-ab-v4', 'srv-ab-v6', 'cli-ab-v4', 'cli-ab-v6'
        $script:Two = Invoke-S9bTranslate -Edits @(
            (, @('replace', '/participants', @($fixture.participants | Where-Object { $_.vm -cne 'C' }))),
            @('replace', '/links', @($fixture.links | Where-Object { $_.linkId -ceq 'AB' })),
            @('replace', '/instances', @($fixture.instances | Where-Object { $abIds -ccontains $_.id }))
        )
    }

    It 'plans only the A and B listeners and clients on link AB' {
        $script:Two.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $script:Two)
        @($script:Two.Tree.run.instances | ForEach-Object { $_.id }) -join ',' | Should -BeExactly 'srv-ab-v4,srv-ab-v6,cli-ab-v4-p0,cli-ab-v4-p1,cli-ab-v4-p2,cli-ab-v6-p0,cli-ab-v6-p1,cli-ab-v6-p2'
        @($script:Two.Tree.run.instances | ForEach-Object { $_.vm } | Select-Object -Unique) -join ',' | Should -BeExactly 'A,B'
    }

    It 'emits rules for A and B on the AB nics only: no AC or BC rule, no rule for vm C' {
        $rules = @($script:Two.Tree.setup.firewall.rules)
        @($rules | ForEach-Object { $_.vm } | Select-Object -Unique) -join ',' | Should -BeExactly 'A,B'
        @($rules | Where-Object { $_.name -clike '*-AC' -or $_.name -clike '*-BC' }).Count | Should -Be 0
        $expected = @(Get-S9bExpectedRules -PortsByVm @{ A = @(4444, 4445); B = @(); C = @() } | ForEach-Object { $_ } | Where-Object {
                $_.vm -cne 'C' -and ($_.name -clike '*-AB' -or $_.name -ceq 'ctsRel-WinRM-HTTP') })
        $expected.Count | Should -Be 8
        ConvertTo-TestCanonJson $rules | Should -BeExactly (ConvertTo-TestCanonJson $expected)
    }

    It 'binds only the AB addresses: no AC or BC nic record and no address of vm C' {
        $tree = $script:Two.Tree
        $text = ConvertTo-TestCanonJson $tree
        $text | Should -Not -Match 'fd00:2:'
        $text | Should -Not -Match 'fd00:3:'
        $text | Should -Not -Match '192\.168\.[23]\.'
    }
}

Describe 'S9b boundary: in-memory 3-VM lab with 24 IPv4 and 64 IPv6 addresses per link' -Tag 'S9b' {
    BeforeAll {
        $allEdits = @(foreach ($i in 0..11) { , @('replace', "/instances/$i/bind/indices", 'all') })
        $allEdits += , @('replace', '/requires/ipv4Min', 24)
        $allEdits += , @('replace', '/requires/ipv6Min', 64)
        $script:Cap = Invoke-S9bTranslate -Edits $allEdits -V4 24 -V6 64
        $script:CapIdx = Get-S9bFamilyIdx @(0..23) @(0..63)
        $script:CapCounts = @{ ipv4 = 24; ipv6 = 64 }
    }

    It 'plans every address at the cap: 6 servers + 3 x (24 + 64) client pairs = 270 instances, hand-derived argv' {
        $script:Cap.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $script:Cap)
        $expected = Get-S9bExpectedInstances -ServerIdx $script:CapIdx -ClientIdx $script:CapIdx
        $expected.Count | Should -Be 270
        $actual = Get-S9bActualInstances $script:Cap.Tree
        $actual.Count | Should -Be 270
        $actual -join "`n" | Should -BeExactly ($expected -join "`n")
    }

    It 'the last addresses are index 23 (192.168.1.232 for vm B on AB) and index 63 (fd00:1::3f:2)' {
        (Get-S9bAddress 'ipv4' 'AB' 'B' 23) | Should -BeExactly '192.168.1.232'
        (Get-S9bAddress 'ipv6' 'AB' 'B' 63) | Should -BeExactly 'fd00:1::3f:2'
        $last = @($script:Cap.Tree.run.instances | Where-Object { $_.id -ceq 'cli-ab-v4-p23' })[0]
        $last.argv -join ' ' | Should -Match '-Target:192\.168\.1\.231 -Bind:192\.168\.1\.232 '
        $lastV6 = @($script:Cap.Tree.run.instances | Where-Object { $_.id -ceq 'cli-ab-v6-p63' })[0]
        $lastV6.argv -join ' ' | Should -Match '-Target:fd00:1::3f:1 -Bind:fd00:1::3f:2 '
    }

    It 'plans the 88 addresses of each nic and the matching firewall rules (local 88 per port rule)' {
        ConvertTo-TestCanonJson $script:Cap.Tree.addresses | Should -BeExactly (ConvertTo-TestCanonJson (Get-S9bExpectedAddresses -Counts $script:CapCounts))
        $expected = Get-S9bExpectedRules -Counts $script:CapCounts
        ConvertTo-TestCanonJson $script:Cap.Tree.setup.firewall.rules | Should -BeExactly (ConvertTo-TestCanonJson $expected)
        @($script:Cap.Tree.setup.firewall.rules | Where-Object { $_.name -ceq 'ctsRel-ctsTraffic-TCP-4444-AB' })[0].localAddress.Count | Should -Be 88
        $script:Cap.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly (Get-S9bSha (ConvertTo-TestCanonJson $expected))
    }

    It 'pins the capped rule set and plan hashes' {
        $script:Cap.Tree.setup.firewall.ruleSetSha256 | Should -BeExactly 'c89bbe6e5c71c6bd5c201204fde3fe418a6bf5fbf2fd2efa46574c2f2a1e0fc8'
        $script:Cap.Tree.identity.addressPlanSha256 | Should -BeExactly '30abb849405cab40fcf832cfc16fc4d2defad3e60947f2529dec800b6d5fd4cc'
        Get-S9bPlanHash $script:Cap.Tree | Should -BeExactly $script:Cap.Tree.planSha256
        $script:Cap.Tree.planSha256 | Should -BeExactly 'ecca2ca9c501e59688ab2b19f251f2e00aee2df2757b461ac5535612a89fe311'
    }

    It 'an index one past the cap is SCN-LIMIT: IPv4 index 24 and IPv6 index 64' {
        $r = Invoke-S9bTranslate -V4 24 -V6 64 -Edits @(
            (, @('replace', '/instances/0/bind/indices', @(0, 24))), @('replace', '/instances/6/bind/indices', @(0, 24)),
            @('replace', '/instances/1/bind/indices', @(0, 64)), @('replace', '/instances/7/bind/indices', @(0, 64)))
        $r.Threw | Should -BeTrue
        Get-S9bErrorKeys $r | Should -Be @('SCN-LIMIT /instances/0/bind/indices/1', 'SCN-LIMIT /instances/1/bind/indices/1', 'SCN-LIMIT /instances/6/bind/indices/1', 'SCN-LIMIT /instances/7/bind/indices/1')
    }

    It 'the last valid indices (23 and 63) are accepted' {
        $r = Invoke-S9bTranslate -V4 24 -V6 64 -Edits @(
            (, @('replace', '/instances/0/bind/indices', @(0, 23))), @('replace', '/instances/6/bind/indices', @(0, 23)),
            @('replace', '/instances/1/bind/indices', @(0, 63)), @('replace', '/instances/7/bind/indices', @(0, 63)))
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        @($r.Tree.run.instances | Where-Object { $_.id -ceq 'srv-ab-v4' })[0].listenerEndpointId | Should -BeExactly 'A-AB-ipv4-i0.23-p4444'
        @($r.Tree.run.instances | Where-Object { $_.id -ceq 'srv-ab-v6' })[0].listenerEndpointId | Should -BeExactly 'A-AB-ipv6-i0.63-p4445'
    }

    It 'requires above the cap is SCN-LIMIT: ipv4Min 25 and ipv6Min 65' -ForEach @(
        @{ Pointer = '/requires/ipv4Min'; Value = 25 }
        @{ Pointer = '/requires/ipv6Min'; Value = 65 }
    ) {
        $r = Invoke-S9bTranslate -V4 24 -V6 64 -Edits @(, @('replace', $Pointer, $Value))
        $r.Threw | Should -BeTrue
        Get-S9bErrorKeys $r | Should -Be @("SCN-LIMIT $Pointer")
    }

    It 'a lab that declares 25 IPv4 or 65 IPv6 addresses per link is refused with LAB-ADDR-COUNT-RANGE' -ForEach @(
        @{ Family = 'ipv4Count'; Value = 25 }
        @{ Family = 'ipv6Count'; Value = 65 }
    ) {
        $good = Get-S9bLab 24 64
        $copy = ConvertTo-TestCanonJson $good.Definition | ConvertFrom-Json
        $copy.test.addresses.$Family = $Value
        $r = Invoke-S9bTranslate -V4 24 -V6 64 -LabBytes (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $copy))
        $r.Threw | Should -BeTrue
        $r.ErrorRecord.Exception.Message | Should -Match 'LAB-ADDR-COUNT-RANGE'
    }

    It 'requires at the lab size is satisfied and above the lab size is SCN-ADDR-REQUIRES on the 3-address lab' -ForEach @(
        @{ Pointer = '/requires/ipv4Min'; Code = 'SCN-ADDR-REQUIRES /requires/ipv4Min' }
        @{ Pointer = '/requires/ipv6Min'; Code = 'SCN-ADDR-REQUIRES /requires/ipv6Min' }
    ) {
        (Invoke-S9bTranslate -Edits @(, @('replace', $Pointer, 3))).Threw | Should -BeFalse
        $r = Invoke-S9bTranslate -Edits @(, @('replace', $Pointer, 4))
        $r.Threw | Should -BeTrue
        Get-S9bErrorKeys $r | Should -Be @($Code)
    }
}

Describe 'S9b negative rows: S4 error codes on the multi-address fixture' -Tag 'S9b' {
    It '<Name>' -ForEach @(
        @{ Name = 'server binds 2 addresses, client 3: peer unresolved'; Edits = @(, @('replace', '/instances/0/bind/indices', @(0, 1))); Expect = @('SCN-PEER-UNRESOLVED /instances/6/peer') }
        @{ Name = 'client binds 2 addresses, server 3: peer unresolved'; Edits = @(, @('replace', '/instances/6/bind/indices', @(0, 1))); Expect = @('SCN-PEER-UNRESOLVED /instances/6/peer') }
        @{ Name = 'IPv4 client against an IPv6 server: family mismatch'; Edits = @(, @('replace', '/instances/6/bind/family', 'ipv6')); Expect = @('SCN-PEER-UNRESOLVED /instances/6/peer') }
        @{ Name = '0.0.0.0 server with an IPv6 client'; Edits = @((, @('replace', '/instances/0/listen', '0.0.0.0')), @('remove', '/instances/0/bind'), @('replace', '/instances/6/bind/family', 'ipv6')); Expect = @('SCN-PEER-UNRESOLVED /instances/6/peer') }
        @{ Name = ':: server with an IPv4 client'; Edits = @((, @('replace', '/instances/0/listen', '::')), @('remove', '/instances/0/bind')); Expect = @('SCN-PEER-UNRESOLVED /instances/6/peer') }
        @{ Name = 'peer names an unknown instance'; Edits = @(, @('replace', '/instances/6/peer/instance', 'nope')); Expect = @('SCN-PEER-UNRESOLVED /instances/6/peer/instance') }
        @{ Name = 'peer names a client instance'; Edits = @(, @('replace', '/instances/6/peer/instance', 'cli-ab-v6')); Expect = @('SCN-PEER-UNRESOLVED /instances/6/peer/instance') }
        @{ Name = 'a wildcard literal as the peer'; Edits = @(, @('replace', '/instances/6/peer', 'any')); Expect = @('SCN-PEER-WILDCARD /instances/6/peer') }
        @{ Name = 'listen any together with a bind selector'; Edits = @(, @('replace', '/instances/0/listen', 'any')); Expect = @('SCN-BIND-WILDCARD /instances/0/bind') }
        @{ Name = 'listen absent'; Edits = @(, @('remove', '/instances/0/listen')); Expect = @('SCN-LISTEN-UNSPECIFIED /instances/0/listen') }
        @{ Name = 'listen blank'; Edits = @(, @('replace', '/instances/0/listen', ' ')); Expect = @('SCN-LISTEN-UNSPECIFIED /instances/0/listen') }
        @{ Name = 'listen junk'; Edits = @(, @('replace', '/instances/0/listen', 'everywhere')); Expect = @('SCN-LISTEN-MALFORMED /instances/0/listen') }
        @{ Name = 'client bound to a link its vm is not on'; Edits = @(, @('replace', '/instances/8/bind/link', 'AB')); Expect = @('SCN-LINK-NOT-ATTACHED /instances/8/bind/link') }
        @{ Name = 'client bound to a link the scenario does not declare'; Edits = @(, @('replace', '/instances/6/bind/link', 'XY')); Expect = @('SCN-LINK-UNDECLARED /instances/6/bind/link') }
        @{ Name = 'client index 3 on a lab with 3 addresses'; Edits = @(, @('replace', '/instances/6/bind/indices', @(0, 1, 3))); Expect = @('SCN-BIND-INVALID /instances/6/bind/indices/2') }
        @{ Name = 'duplicate client index'; Edits = @(, @('replace', '/instances/6/bind/indices', @(0, 0, 1))); Expect = @('SCN-BIND-INVALID /instances/6/bind/indices/1') }
        @{ Name = 'reserved explicit port 445'; Edits = @(, @('replace', '/instances/0/port', 445)); Expect = @('SCN-PORT-INVALID /instances/0/port') }
        @{ Name = 'privileged explicit port 80'; Edits = @(, @('replace', '/instances/0/port', 80)); Expect = @('SCN-PORT-INVALID /instances/0/port') }
        @{ Name = 'same port on an overlapping address of the same vm'; Edits = @((, @('replace', '/instances/0/port', 5000)), @('add', '/instances/-', ([pscustomobject]@{ id = 'srv-extra'; role = 'node-a'; mode = 'server'; bind = [pscustomobject]@{ link = 'AB'; family = 'ipv4'; indices = @(2) }; port = 5000; persistent = $false; listen = 'bind' }))); Expect = @('SCN-PORT-CONFLICT /instances/12/port') }
        @{ Name = 'two wildcard servers on one vm with the same explicit port'; Edits = @((, @('replace', '/instances/0/listen', 'any')), @('remove', '/instances/0/bind'), @('replace', '/instances/0/port', 5000), @('replace', '/instances/1/listen', 'any'), @('remove', '/instances/1/bind'), @('replace', '/instances/1/port', 5000)); Expect = @('SCN-PORT-CONFLICT /instances/1/port') }
        @{ Name = 'requires.ipv4Min above the lab'; Edits = @(, @('replace', '/requires/ipv4Min', 4)); Expect = @('SCN-ADDR-REQUIRES /requires/ipv4Min') }
        @{ Name = 'requires.ipv6Min above the lab'; Edits = @(, @('replace', '/requires/ipv6Min', 4)); Expect = @('SCN-ADDR-REQUIRES /requires/ipv6Min') }
    ) {
        $r = Invoke-S9bTranslate -Edits $Edits
        $r.Threw | Should -BeTrue
        $r.Plan | Should -BeNullOrEmpty
        Get-S9bErrorKeys $r | Should -Be $Expect
    }

    It 'UDP is not launchable: the multi-address plan keeps its rules and carries the blocker with no approvals' {
        $r = Invoke-S9bTranslate -Edits @(, @('replace', '/workload/protocol', 'udp'))
        $r.Threw | Should -BeFalse -Because (Get-S9bErrorKeys $r)
        @($r.Tree.blockers | ForEach-Object { $_.id }) -join ',' | Should -BeExactly 'UDP-NOT-LAUNCHABLE'
        @($r.Tree.approvals.required).Count | Should -Be 0
        @($r.Tree.run.instances).Count | Should -Be 24
    }
}
