#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Every guest call is faked; no VM, network or ping is used.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2)
    $script:Endpoint = Resolve-CtsTestEndpoint -Topology $topology -ServerVmName 'ctsRel-A' -ClientVmName 'ctsRel-B' `
        -AddressFamily IPv6 -Scope LinkLocal

    function New-Section([object[]]$Data = @()) { [pscustomobject]@{ Ok = $true; Data = @($Data) } }
    function New-FailedSection { [pscustomobject]@{ Ok = $false; Data = @(); ErrorType = 'System.Exception'; HResult = 1 } }

    function Reset-Fake {
        $key = { param($m) ($m -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() }
        $script:Guests = @{
            Server = @{ Role = 'Server'; Mac = (& $key $script:Endpoint.ServerMac); Index = 7; Address = 'fe80::a' }
            Client = @{ Role = 'Client'; Mac = (& $key $script:Endpoint.ClientMac); Index = 12; Address = 'fe80::b' }
        }
        $script:Guests.Server.Peer = $script:Guests.Client
        $script:Guests.Client.Peer = $script:Guests.Server
        $script:Sessions = @{
            'ctsRel-A' = [pscustomobject]@{ Target = 'Server' }
            'ctsRel-B' = [pscustomobject]@{ Target = 'Client' }
        }
        $script:Calls = New-Object System.Collections.Generic.List[object]
        $script:Now = 0.0
        $script:Cost = @{}
        $script:Edit = $null
        $script:ProbesNeeded = @{ Server = 0; Client = 0 }
        $script:ProbesSeen = @{ Server = 0; Client = 0 }
        $script:NeighborState = 'Reachable'
    }

    function New-Observation($Guest, [object[]]$Argument) {
        $mode, $ownMac = $Argument[0], $Argument[1]
        $index = $Guest.Index
        $peer = $Guest.Peer
        switch ($mode) {
            'Local' {
                # Like the real guest script, an adapter is reported only for a matching MAC.
                if ($ownMac -cne $Guest.Mac) {
                    return [pscustomobject]@{ Mode = $mode; Adapter = (New-Section); Addresses = (New-Section); Routes = (New-Section) }
                }
                [pscustomobject]@{
                    Mode      = $mode
                    Adapter   = New-Section ([pscustomobject]@{ Name = 'test'; ifIndex = $index; Status = 'Up' })
                    Addresses = New-Section ([pscustomobject]@{ InterfaceIndex = $index; IPAddress = "$($Guest.Address)%$index"; AddressState = 'Preferred' })
                    Routes    = New-Section @(
                        [pscustomobject]@{ InterfaceIndex = $index; DestinationPrefix = 'fe80::/64'; NextHop = '::' }
                        [pscustomobject]@{ InterfaceIndex = $index; DestinationPrefix = "$($Guest.Address)/128"; NextHop = '::' }
                        [pscustomobject]@{ InterfaceIndex = $index; DestinationPrefix = 'ff00::/8'; NextHop = '::' })
                }
            }
            'Neighbor' {
                $data = @()
                if ($script:ProbesSeen[$Guest.Role] -ge $script:ProbesNeeded[$Guest.Role]) {
                    $data = @([pscustomobject]@{ InterfaceIndex = $index; IPAddress = $peer.Address
                            LinkLayerAddress = ($peer.Mac -replace '(..)(?!$)', '$1-'); State = $script:NeighborState })
                }
                [pscustomobject]@{ Mode = $mode; Neighbor = (New-Section $data) }
            }
            'Route' {
                [pscustomobject]@{ Mode = $mode; Route = New-Section @(
                        [pscustomobject]@{ Kind = 'Source'; InterfaceIndex = $index; IPAddress = "$($Guest.Address)%$index" }
                        [pscustomobject]@{ Kind = 'Route'; InterfaceIndex = $index; DestinationPrefix = 'fe80::/64'; NextHop = '::' })
                }
            }
            'Probe' {
                $script:ProbesSeen[$Guest.Role]++
                [pscustomobject]@{ Mode = $mode; Sent = $true }
            }
        }
    }

    function Invoke-Resolve([hashtable]$Extra = @{}, $Endpoint = $script:Endpoint) {
        & (Get-Module CtsReliability) {
            param($e, $s, $x) Resolve-CtsLinkLocalEndpoint -Endpoint $e -Sessions $s @x
        } $Endpoint $script:Sessions $Extra
    }
    function Get-Calls([string]$Mode) { @($script:Calls | Where-Object { $_.Mode -ceq $Mode }) }
}

Describe 'link-local endpoint resolution' {
    BeforeEach {
        Reset-Fake
        Mock -ModuleName CtsReliability Get-CtsLinkLocalElapsedSeconds { $script:Now }
        Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest {
            $guest = $script:Guests[$GuestSession.Target]
            $mode = $ArgumentList[0]
            $script:Calls.Add([pscustomobject]@{ Role = $guest.Role; Mode = $mode; Argument = @($ArgumentList); Timeout = $TimeoutSeconds; Start = $script:Now })
            $script:Now += [double]$script:Cost[$mode]
            $observation = New-Observation $guest $ArgumentList
            if ($script:Edit -and $script:Edit.Mode -ceq $mode -and $script:Edit.Role -ceq $guest.Role) {
                & $script:Edit.Change $observation $guest
            }
            $observation
        }
    }

    It 'returns each literal zoned with the interface of the guest that uses it, without probing a warm cache' {
        $result = Invoke-Resolve
        $result.ServerListen | Should -BeExactly 'fe80::a%7'
        $result.ClientBind | Should -BeExactly 'fe80::b%12'
        $result.ClientTarget | Should -BeExactly 'fe80::a%12'
        $result.ServerInterfaceIndex | Should -Be 7
        $result.ClientInterfaceIndex | Should -Be 12
        $result.Evidence.Server.Probes | Should -Be 0
        (Get-Calls Probe).Count | Should -Be 0
        $route = @(Get-Calls Route | Where-Object Role -eq 'Client')[0]
        # Mode, OwnMac, InterfaceIndex, OwnAddress, PeerAddress, PingTimeoutMs
        $route.Argument[2..4] | Should -Be @(12, 'fe80::b', 'fe80::a')
    }

    It 'accepts a <State> neighbor entry' -ForEach @(@{ State = 'Stale' }, @{ State = 'Delay' }) {
        $script:NeighborState = $State
        (Invoke-Resolve).ClientTarget | Should -BeExactly 'fe80::a%12'
        (Get-Calls Probe).Count | Should -Be 0
    }

    It 'probes a cold cache from the zoned source and then succeeds' {
        $script:ProbesNeeded = @{ Server = 2; Client = 1 }
        $result = Invoke-Resolve
        $result.Evidence.Server.Probes | Should -Be 2
        $result.Evidence.Client.Probes | Should -Be 1
        $probe = @(Get-Calls Probe | Where-Object Role -eq 'Client')[0]
        $probe.Argument[2..4] | Should -Be @(12, 'fe80::b', 'fe80::a')
        $probe.Argument[5] | Should -BeGreaterThan 0
        $probe.Argument[5] | Should -BeLessOrEqual 2000
    }

    It 'stops after three probes and blocks a neighbor that never resolves' {
        $script:ProbesNeeded.Server = 99
        { Invoke-Resolve } | Should -Throw 'Link-local resolution blocked:*after 3 probes*'
        (Get-Calls Probe).Count | Should -Be 3
        (Get-Calls Neighbor).Count | Should -Be 4
        (Get-Calls Route).Count | Should -Be 0
    }

    It 'stops probing inside the probe budget when probes are slow' {
        $script:ProbesNeeded.Server = 99
        $script:Cost = @{ Probe = 2 }
        { Invoke-Resolve } | Should -Throw '*no usable neighbor entry*'
        (Get-Calls Probe).Count | Should -Be 2
        # The first neighbor read precedes the probe window; every later call is inside it.
        foreach ($call in @($script:Calls | Where-Object { $_.Mode -in 'Probe', 'Neighbor' } | Select-Object -Skip 1)) {
            ($call.Start + $call.Timeout) | Should -BeLessOrEqual 5
        }
        foreach ($call in Get-Calls Probe) { $call.Argument[5] | Should -BeLessThan ($call.Timeout * 1000) }
    }

    It 'bounds every remoting call by one deadline and stops when it expires' {
        $script:Cost = @{ Local = 3; Neighbor = 3; Route = 3 }
        { Invoke-Resolve @{ TimeoutSeconds = 10 } } | Should -Throw '*deadline expired*'
        @($script:Calls.Timeout) | Should -Be @(10, 7, 4, 1)
    }

    It 'keeps probe and re-read calls inside the overall deadline' {
        $script:ProbesNeeded = @{ Server = 2; Client = 2 }
        $script:Cost = @{ Local = 1; Neighbor = 0.5; Probe = 1; Route = 0.5 }
        $null = Invoke-Resolve @{ TimeoutSeconds = 20 }
        (Get-Calls Probe).Count | Should -Be 4
        foreach ($call in $script:Calls) { ($call.Start + $call.Timeout) | Should -BeLessOrEqual 20 }
    }

    It 'blocks when a guest call fails or times out' {
        $script:Edit = @{ Role = 'Client'; Mode = 'Route'; Change = { throw 'did not complete within 1 seconds' } }
        { Invoke-Resolve } | Should -Throw 'Link-local resolution blocked:*did not complete*'
    }

    It 'blocks swapped guest sessions' {
        $a = $script:Sessions['ctsRel-A']
        $script:Sessions['ctsRel-A'] = $script:Sessions['ctsRel-B']
        $script:Sessions['ctsRel-B'] = $a
        { Invoke-Resolve } | Should -Throw '*exactly one adapter*found 0*'
        (Get-Calls Route).Count | Should -Be 0
    }

    It 'blocks equal link-local addresses on the two guests' {
        $script:Guests.Client.Address = 'fe80::a'
        { Invoke-Resolve } | Should -Throw '*addresses are the same*'
    }

    It 'blocks <Name> before any guest call' -ForEach @(
        @{ Name = 'a routable endpoint'; Edit = { param($e, $s) $e.Scope = 'Routable' } }
        @{ Name = 'equal MACs'; Edit = { param($e, $s) $e.ClientMac = $e.ServerMac } }
        @{ Name = 'a missing MAC'; Edit = { param($e, $s) $e.ClientMac = '' } }
        @{ Name = 'a missing session'; Edit = { param($e, $s) $s.Remove('ctsRel-B') } }
        @{ Name = 'a null session'; Edit = { param($e, $s) $s['ctsRel-B'] = $null } }
    ) {
        $endpoint = $script:Endpoint.PSObject.Copy()
        & $Edit $endpoint $script:Sessions
        { Invoke-Resolve -Endpoint $endpoint } | Should -Throw 'Link-local resolution blocked:*'
        $script:Calls.Count | Should -Be 0
    }

    It 'blocks on either guest: <Name>' -ForEach @(
        @{ Mode = 'Local'; Name = 'no adapter'; Like = '*found 0*'; Change = { param($o, $g) $o.Adapter = New-Section } }
        @{ Mode = 'Local'; Name = 'hidden second adapter with the MAC'; Like = '*found 2*'; Change = { param($o, $g) $o.Adapter.Data += [pscustomobject]@{ Name = 'hidden'; ifIndex = 99; Status = 'Up' } } }
        @{ Mode = 'Local'; Name = 'adapter down'; Like = '*is not Up*'; Change = { param($o, $g) $o.Adapter.Data[0].Status = 'Disabled' } }
        @{ Mode = 'Local'; Name = 'zero ifIndex'; Like = '*valid interface index*'; Change = { param($o, $g) $o.Adapter.Data[0].ifIndex = 0 } }
        @{ Mode = 'Local'; Name = 'non-integer ifIndex'; Like = '*valid interface index*'; Change = { param($o, $g) $o.Adapter.Data[0].ifIndex = 'x' } }
        @{ Mode = 'Local'; Name = 'failed adapter section'; Like = '*Adapter observation failed*'; Change = { param($o, $g) $o.Adapter = New-FailedSection } }
        @{ Mode = 'Local'; Name = 'empty addresses'; Like = '*Addresses observation is empty*'; Change = { param($o, $g) $o.Addresses = New-Section } }
        @{ Mode = 'Local'; Name = 'failed addresses'; Like = '*Addresses observation failed*'; Change = { param($o, $g) $o.Addresses = New-FailedSection } }
        @{ Mode = 'Local'; Name = 'only a routable address'; Like = '*found 0*'; Change = { param($o, $g) $o.Addresses.Data[0].IPAddress = 'fd00::1' } }
        @{ Mode = 'Local'; Name = 'two link-local addresses'; Like = '*found 2*'; Change = { param($o, $g) $o.Addresses.Data += [pscustomobject]@{ InterfaceIndex = $g.Index; IPAddress = 'fe80::c'; AddressState = 'Preferred' } } }
        @{ Mode = 'Local'; Name = 'tentative address'; Like = '*not Preferred*'; Change = { param($o, $g) $o.Addresses.Data[0].AddressState = 'Tentative' } }
        @{ Mode = 'Local'; Name = 'address on another index'; Like = '*zone disagrees*'; Change = { param($o, $g) $o.Addresses.Data[0].InterfaceIndex = 99 } }
        @{ Mode = 'Local'; Name = 'foreign address zone'; Like = '*zone disagrees*'; Change = { param($o, $g) $o.Addresses.Data[0].IPAddress = "$($g.Address)%99" } }
        @{ Mode = 'Local'; Name = 'empty routes'; Like = '*Routes observation is empty*'; Change = { param($o, $g) $o.Routes = New-Section } }
        @{ Mode = 'Local'; Name = 'failed routes'; Like = '*Routes observation failed*'; Change = { param($o, $g) $o.Routes = New-FailedSection } }
        @{ Mode = 'Local'; Name = 'missing routes section'; Like = '*Routes observation failed*'; Change = { param($o, $g) $o.PSObject.Properties.Remove('Routes') } }
        @{ Mode = 'Local'; Name = 'no on-link /64'; Like = '*No on-link*'; Change = { param($o, $g) $o.Routes.Data = @($o.Routes.Data | Where-Object DestinationPrefix -ne 'fe80::/64') } }
        @{ Mode = 'Local'; Name = '/64 with a next hop'; Like = '*has a next hop*'; Change = { param($o, $g) $o.Routes.Data[0].NextHop = 'fe80::1' } }
        @{ Mode = 'Local'; Name = 'more-specific route with a next hop'; Like = '*has a next hop*'; Change = { param($o, $g) $o.Routes.Data += [pscustomobject]@{ InterfaceIndex = $g.Index; DestinationPrefix = "$($g.Peer.Address)/128"; NextHop = 'fe80::1' } } }
        @{ Mode = 'Local'; Name = 'fe80::/10 with a next hop'; Like = '*has a next hop*'; Change = { param($o, $g) $o.Routes.Data += [pscustomobject]@{ InterfaceIndex = $g.Index; DestinationPrefix = 'fe80::/10'; NextHop = 'fe80::1' } } }
        @{ Mode = 'Local'; Name = 'route of another interface'; Like = '*another interface*'; Change = { param($o, $g) $o.Routes.Data[0].InterfaceIndex = 99 } }
        @{ Mode = 'Local'; Name = 'unreadable prefix'; Like = '*valid destination prefix*'; Change = { param($o, $g) $o.Routes.Data[0].DestinationPrefix = 'fe80::' } }
        @{ Mode = 'Neighbor'; Name = 'forged neighbor MAC'; Like = '*lab-definition MAC*'; Change = { param($o, $g) $o.Neighbor.Data[0].LinkLayerAddress = '00-11-22-33-44-55' } }
        @{ Mode = 'Neighbor'; Name = 'permanent entry'; Like = '*not accepted*'; Change = { param($o, $g) $o.Neighbor.Data[0].State = 'Permanent' } }
        @{ Mode = 'Neighbor'; Name = 'incomplete entry'; Like = '*no usable neighbor*'; Change = { param($o, $g) $o.Neighbor.Data[0].State = 'Incomplete' } }
        @{ Mode = 'Neighbor'; Name = 'probe-state entry'; Like = '*no usable neighbor*'; Change = { param($o, $g) $o.Neighbor.Data[0].State = 'Probe' } }
        @{ Mode = 'Neighbor'; Name = 'unreachable entry'; Like = '*no usable neighbor*'; Change = { param($o, $g) $o.Neighbor.Data[0].State = 'Unreachable' } }
        @{ Mode = 'Neighbor'; Name = 'peer only on another ifIndex'; Like = '*not for the peer*'; Change = { param($o, $g) $o.Neighbor.Data[0].InterfaceIndex = 99 } }
        @{ Mode = 'Neighbor'; Name = 'another address'; Like = '*not for the peer*'; Change = { param($o, $g) $o.Neighbor.Data[0].IPAddress = 'fe80::c' } }
        @{ Mode = 'Neighbor'; Name = 'two entries'; Like = '*More than one neighbor*'; Change = { param($o, $g) $o.Neighbor.Data += $o.Neighbor.Data[0] } }
        @{ Mode = 'Neighbor'; Name = 'failed neighbor section'; Like = '*Neighbor observation failed*'; Change = { param($o, $g) $o.Neighbor = New-FailedSection } }
        @{ Mode = 'Route'; Name = 'empty route lookup'; Like = '*Route observation is empty*'; Change = { param($o, $g) $o.Route = New-Section } }
        @{ Mode = 'Route'; Name = 'failed route lookup'; Like = '*Route observation failed*'; Change = { param($o, $g) $o.Route = New-FailedSection } }
        @{ Mode = 'Route'; Name = 'selected route has a next hop'; Like = '*selected route*'; Change = { param($o, $g) $o.Route.Data[1].NextHop = 'fe80::1' } }
        @{ Mode = 'Route'; Name = 'conflicting more-specific route selected'; Like = '*selected route*'; Change = { param($o, $g) $o.Route.Data[1].DestinationPrefix = "$($g.Peer.Address)/128" } }
        @{ Mode = 'Route'; Name = 'selected route on another interface'; Like = '*selected route*'; Change = { param($o, $g) $o.Route.Data[1].InterfaceIndex = 99 } }
        @{ Mode = 'Route'; Name = 'two selected routes'; Like = '*one route and one source*'; Change = { param($o, $g) $o.Route.Data += $o.Route.Data[1] } }
        @{ Mode = 'Route'; Name = 'no selected source'; Like = '*one route and one source*'; Change = { param($o, $g) $o.Route.Data = @($o.Route.Data[1]) } }
        @{ Mode = 'Route'; Name = 'source on another interface'; Like = '*selected source*'; Change = { param($o, $g) $o.Route.Data[0].InterfaceIndex = 99 } }
        @{ Mode = 'Route'; Name = 'source is another address'; Like = '*selected source*'; Change = { param($o, $g) $o.Route.Data[0].IPAddress = 'fe80::c' } }
        @{ Mode = 'Route'; Name = 'source has a foreign zone'; Like = '*selected source*'; Change = { param($o, $g) $o.Route.Data[0].IPAddress = "$($g.Address)%99" } }
    ) {
        foreach ($role in 'Server', 'Client') {
            Reset-Fake
            $script:Edit = @{ Role = $role; Mode = $Mode; Change = $Change }
            { Invoke-Resolve } | Should -Throw "Link-local resolution blocked:$Like" -Because "the $role guest is bad"
        }
    }
}

Describe 'link-local before/after comparison' {
    BeforeAll {
        $script:Before = [pscustomobject]@{
            ServerListen = 'fe80::a%7'; ClientBind = 'fe80::b%12'; ClientTarget = 'fe80::a%12'
            ServerInterfaceIndex = 7; ClientInterfaceIndex = 12; ServerMac = '00155DCE0201'; ClientMac = '00155DCE0202'
        }
        function Test-Unchanged($Before, $After) {
            & (Get-Module CtsReliability) { param($b, $a) Test-CtsLinkLocalUnchanged -Before $b -After $a } $Before $After
        }
    }

    It 'passes an equal resolution' {
        Test-Unchanged $script:Before $script:Before.PSObject.Copy() | Should -BeTrue
    }

    It 'fails a changed or missing <Name>' -ForEach @(
        'ServerListen', 'ClientBind', 'ClientTarget', 'ServerInterfaceIndex', 'ClientInterfaceIndex', 'ServerMac', 'ClientMac' |
            ForEach-Object { @{ Name = $_ } }
    ) {
        $after = $script:Before.PSObject.Copy()
        $after.$Name = 'changed'
        Test-Unchanged $script:Before $after | Should -BeFalse
        $after.$Name = $null
        Test-Unchanged $script:Before $after | Should -BeFalse
        Test-Unchanged $after $after | Should -BeFalse
    }

    It 'fails when there is no post-run resolution' {
        Test-Unchanged $script:Before $null | Should -BeFalse
    }
}

Describe 'link-local guest script' {
    It 'contains no command that changes the guest network' {
        $ast = & (Get-Module CtsReliability) { $script:CtsLinkLocalGuestScript.Ast }
        $names = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true) |
                ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        $names | Should -Contain 'Get-NetNeighbor'
        @($names | Where-Object { $_ -match '^(Set|New|Remove|Add|Enable|Disable|Restart|Clear)-Net|^netsh' }) | Should -BeNullOrEmpty
        @($names | Where-Object { $_ -like 'Set-*' -and $_ -ne 'Set-StrictMode' }) | Should -BeNullOrEmpty
    }

    It 'probes with the zoned source and target and ignores the ping result' {
        # Join-Path is replaced for every call, so PING.EXE itself can never be reached.
        Mock -ModuleName CtsReliability Join-Path { 'Invoke-CtsFakePing' }
        $result = InModuleScope CtsReliability {
            function Invoke-CtsFakePing { $script:FakePingArgs = @($args); $global:LASTEXITCODE = 1; 'General failure.' }
            $value = & $script:CtsLinkLocalGuestScript 'Probe' '' 12 'fe80::b' 'fe80::a' 750
            [pscustomobject]@{ Result = $value; Argument = $script:FakePingArgs }
        }
        $result.Result.Sent | Should -BeTrue
        ($result.Argument -join ' ') | Should -Be '-6 -n 1 -w 750 -S fe80::b%12 fe80::a%12'
    }

    It 'rejects a <Name> probe address' -ForEach @(
        @{ Name = 'routable'; Peer = 'fd00::1' }, @{ Name = 'pre-zoned'; Peer = 'fe80::a%3' }, @{ Name = 'hostname'; Peer = 'peer.example' }
    ) {
        Mock -ModuleName CtsReliability Join-Path { 'Invoke-CtsFakePing' }
        InModuleScope CtsReliability -Parameters @{ Peer = $Peer } {
            param($Peer)
            { & $script:CtsLinkLocalGuestScript 'Probe' '' 12 'fe80::b' $Peer 750 } | Should -Throw '*link-local*'
        }
    }

    It 'scopes the route lookup by interface and zoned source, and tags route and source' {
        Mock -ModuleName CtsReliability Find-NetRoute {
            [pscustomobject]@{ InterfaceIndex = 12; IPAddress = 'fe80::b%12' }
            [pscustomobject]@{ InterfaceIndex = 12; DestinationPrefix = 'fe80::/64'; NextHop = '::' }
        }
        $result = InModuleScope CtsReliability { & $script:CtsLinkLocalGuestScript 'Route' '' 12 'fe80::b' 'fe80::a' 0 }
        $result.Route.Ok | Should -BeTrue
        @($result.Route.Data.Kind) | Should -Be @('Source', 'Route')
        Should -Invoke -ModuleName CtsReliability Find-NetRoute -Times 1 -Exactly -ParameterFilter {
            "$InterfaceIndex" -eq '12' -and "$LocalIPAddress" -eq 'fe80::b%12' -and "$RemoteIPAddress" -eq 'fe80::a%12'
        }
    }

    It 'selects the local adapter by MAC including hidden ones' {
        Mock -ModuleName CtsReliability Get-NetAdapter {
            [pscustomobject]@{ Name = 'mgmt'; MacAddress = '00-15-5D-CE-00-01'; ifIndex = 4; Status = 'Up' }
            [pscustomobject]@{ Name = 'test'; MacAddress = '00-15-5D-CE-02-01'; ifIndex = 12; Status = 'Up' }
        }
        Mock -ModuleName CtsReliability Get-NetIPAddress { [pscustomobject]@{ InterfaceIndex = 12; IPAddress = 'fe80::b%12'; AddressState = 'Preferred' } }
        Mock -ModuleName CtsReliability Get-NetRoute { [pscustomobject]@{ InterfaceIndex = 12; DestinationPrefix = 'fe80::/64'; NextHop = '::' } }
        $result = InModuleScope CtsReliability { & $script:CtsLinkLocalGuestScript 'Local' '00155DCE0201' 0 '' '' 0 }
        @($result.Adapter.Data.ifIndex) | Should -Be @(12)
        @($result.Addresses.Data).Count | Should -Be 1
        @($result.Routes.Data).Count | Should -Be 1
        Should -Invoke -ModuleName CtsReliability Get-NetAdapter -ParameterFilter { $IncludeHidden }
        Should -Invoke -ModuleName CtsReliability Get-NetIPAddress -ParameterFilter { "$InterfaceIndex" -eq '12' }
        Should -Invoke -ModuleName CtsReliability Get-NetRoute -ParameterFilter { "$InterfaceIndex" -eq '12' -and "$PolicyStore" -eq 'ActiveStore' }
    }

    It 'returns only the peer neighbor entry of the given interface' {
        Mock -ModuleName CtsReliability Get-NetNeighbor {
            [pscustomobject]@{ InterfaceIndex = 12; IPAddress = 'fe80::c'; LinkLayerAddress = 'x'; State = 'Reachable' }
            [pscustomobject]@{ InterfaceIndex = 12; IPAddress = 'fe80::a'; LinkLayerAddress = 'y'; State = 'Stale' }
        }
        $result = InModuleScope CtsReliability { & $script:CtsLinkLocalGuestScript 'Neighbor' '' 12 'fe80::b' 'fe80::a' 0 }
        $result.Neighbor.Ok | Should -BeTrue
        @($result.Neighbor.Data.IPAddress) | Should -Be @('fe80::a')
        Should -Invoke -ModuleName CtsReliability Get-NetNeighbor -ParameterFilter { "$InterfaceIndex" -eq '12' }
    }
}
