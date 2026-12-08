#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    # The module's own reviewed patterns, captured before any test replaces them.
    $script:ShippedNoRoutePatterns = & (Get-Module CtsReliability) { @($script:CtsNoRoutePatterns) }
    $script:Definition = Get-CtsLabDefinition
    $secure = New-Object System.Security.SecureString
    foreach ($ch in 'unused-Pw1'.ToCharArray()) { $secure.AppendChar($ch) }
    $script:Credential = New-Object System.Management.Automation.PSCredential('ctsadmin', $secure)

    # A stand-in for a reviewed L0 Find-NetRoute "no match" capture. Tests that need a recognized no-route
    # outcome install this one in place of the shipped patterns; the module is re-imported for each file.
    $script:L0Fixture = [pscustomobject]@{
        Completed = $false; ErrorType = 'Microsoft.Management.Infrastructure.CimException'
        HResult = -2146233088; NativeErrorCode = 'NotFound'; CategoryReason = 'CimException'
    }

    function Set-NoRoutePatterns([object[]]$Patterns) {
        & (Get-Module CtsReliability) { param($p) $script:CtsNoRoutePatterns = @($p | Where-Object { $_ }) } $Patterns
    }
    function Get-Prefix([string]$Address, [int]$Length) { & (Get-Module CtsReliability) { param($a, $l) Get-CtsNetworkPrefix $a $l } $Address $Length }
    function Get-VmGuid([string]$Name) { [guid]"00000000-0000-0000-0000-00000000000$($Name[-1])" }
    function New-Section([object[]]$Data = @()) { [pscustomobject]@{ Ok = $true; Data = @($Data) } }
    function New-FailedSection { [pscustomobject]@{ Ok = $false; Data = @(); ErrorType = 'System.UnauthorizedAccessException'; HResult = -2147024891; CategoryReason = 'UnauthorizedAccessException' } }
    function Add-SectionItem($Section, $Item) { $Section.Data = @($Section.Data) + @($Item) }
    function Remove-SectionItem($Section, [scriptblock]$Where) { $Section.Data = @($Section.Data | Where-Object { -not (& $Where $_) }) }
    function Get-GuestData($Fixture, [string]$VmName) { @($Fixture.Guests | Where-Object VmName -eq $VmName)[0].Data }
    function Get-Rules($Result) { @($Result.Findings | ForEach-Object Rule | Sort-Object -Unique) }

    function New-NoRouteProbe([string]$Destination) {
        [pscustomobject]@{
            Destination = $Destination; Completed = $false; Routes = @(); ErrorType = $script:L0Fixture.ErrorType
            HResult = $script:L0Fixture.HResult; NativeErrorCode = $script:L0Fixture.NativeErrorCode; CategoryReason = $script:L0Fixture.CategoryReason
        }
    }
    function New-IpInterface([int]$Index, [string]$Alias, [string]$Family) {
        [pscustomobject]@{
            InterfaceIndex = $Index; InterfaceAlias = $Alias; AddressFamily = $Family; Forwarding = 'Disabled'; Advertising = 'Disabled'
            RouterDiscovery = 'Disabled'; Dhcp = 'Disabled'; ManagedAddressConfiguration = 'Disabled'; OtherStatefulConfiguration = 'Disabled'; ConnectionState = 'Connected'
        }
    }
    function New-Address([int]$Index, [string]$Alias, [string]$Address, [int]$Length, [string]$PrefixOrigin = 'Manual', [string]$SuffixOrigin = 'Manual', [string]$State = 'Preferred') {
        $family = if ($Address.Contains(':')) { 'IPv6' } else { 'IPv4' }
        [pscustomobject]@{
            InterfaceIndex = $Index; InterfaceAlias = $Alias; AddressFamily = $family; IPAddress = $Address; PrefixLength = $Length
            PrefixOrigin = $PrefixOrigin; SuffixOrigin = $SuffixOrigin; AddressState = $State
        }
    }
    function New-Route([int]$Index, [string]$Alias, [string]$Prefix, [string]$NextHop = '', [string]$Store = 'ActiveStore', [string]$Protocol = 'Local') {
        $family = if ($Prefix.Contains(':')) { 'IPv6' } else { 'IPv4' }
        if (-not $NextHop) { $NextHop = if ($family -eq 'IPv6') { '::' } else { '0.0.0.0' } }
        [pscustomobject]@{
            Store = $Store; InterfaceIndex = $Index; InterfaceAlias = $Alias; AddressFamily = $family
            DestinationPrefix = $Prefix; NextHop = $NextHop; Protocol = $Protocol; Publish = 'No'
        }
    }
    function New-Svc([string]$Name, [string]$Status, [int]$Start, [int]$Delayed = 0, [int]$Depth = 0) {
        [pscustomobject]@{ Name = $Name; Status = $Status; Start = $Start; DelayedAutostart = $Delayed; Depth = $Depth }
    }

    # A clean Observe-mode guest record: management NIC (ifIndex 10, IPv4 only, IPv6 unbound) and test NICs
    # (ifIndex 11, 12, ...) with the declared addresses for the requested families, on-link routes only.
    function New-GuestData($Vm, [string[]]$Families) {
        $loop = 'Loopback Pseudo-Interface 1'
        $adapters = @(); $bindings = @()
        $ifs = @((New-IpInterface 1 $loop 'IPv4'), (New-IpInterface 1 $loop 'IPv6'))
        $addresses = @((New-Address 1 $loop '127.0.0.1' 8 'WellKnown' 'WellKnown'), (New-Address 1 $loop '::1' 128 'WellKnown' 'WellKnown'))
        $routes = @((New-Route 1 $loop '127.0.0.0/8'), (New-Route 1 $loop '::1/128'))
        $index = 10
        foreach ($nic in @($Vm.MgmtNic) + @($Vm.TestNics)) {
            $mgmt = $index -eq 10
            $adapters += [pscustomobject]@{ Name = $nic.Name; Description = 'Microsoft Hyper-V Network Adapter'; ifIndex = $index; MacAddress = $nic.MacAddress; Status = 'Up'; InterfaceType = 6; Hidden = $false }
            $bindings += [pscustomobject]@{ Name = $nic.Name; Enabled = -not $mgmt }
            $ifs += New-IpInterface $index $nic.Name 'IPv4'
            $routes += New-Route $index $nic.Name '224.0.0.0/4'
            $pairs = @()
            if ($mgmt -or $Families -contains 'IPv4') { $pairs += , @([string]$nic.IPv4Address, [int]$nic.IPv4Prefix) }
            if (-not $mgmt) {
                $ifs += New-IpInterface $index $nic.Name 'IPv6'
                $addresses += New-Address $index $nic.Name "fe80::$index" 64 'WellKnown' 'Link'
                $routes += New-Route $index $nic.Name 'fe80::/64'
                $routes += New-Route $index $nic.Name 'ff00::/8'
                if ($Families -contains 'IPv6') { $pairs += , @([string]$nic.IPv6Address, [int]$nic.IPv6Prefix) }
            }
            foreach ($pair in $pairs) {
                $addresses += New-Address $index $nic.Name $pair[0] $pair[1]
                $routes += New-Route $index $nic.Name (Get-Prefix $pair[0] $pair[1])
                $hostLength = if ($pair[0].Contains(':')) { 128 } else { 32 }
                $routes += New-Route $index $nic.Name "$($pair[0])/$hostLength"
            }
            $index++
        }
        [pscustomobject]@{
            ComputerName = $Vm.ComputerName; CapturedUtc = '2026-01-01T00:00:00.0000000Z'; Mode = 'Observe'
            Adapters = New-Section $adapters; IpInterfaces = New-Section $ifs; Addresses = New-Section $addresses; Routes = New-Section $routes
            Dns = New-Section @(); Ipv6Bindings = New-Section $bindings
            NdRules = New-Section @([pscustomobject]@{ Name = 'CoreNet-ICMP6-NDA-In'; Enabled = 'True' }, [pscustomobject]@{ Name = 'CoreNet-ICMP6-NDS-In'; Enabled = 'True' })
            Firewall = New-Section @([pscustomobject]@{ Item = 'Firewall'; Status = 'Compliant' })
            Probes = @((New-NoRouteProbe '192.0.2.1'), (New-NoRouteProbe '2001:db8::1'))
            RemoteAccess = New-Section @([pscustomobject]@{ Present = $true; Services = @(New-Svc 'RemoteAccess' 'Stopped' 4) })
            Loopback = New-Section @([pscustomobject]@{ IPv4 = 1; IPv6 = 1 })
        }
    }
    function New-HostData($Topology) {
        $mgmt = $Topology.Management.SwitchName
        $alias = "vEthernet ($mgmt)"
        $switches = @([pscustomobject]@{ Name = $mgmt; SwitchType = 'Internal'; NetAdapterInterfaceDescription = '' }) +
        @($Topology.Links | ForEach-Object { [pscustomobject]@{ Name = $_.SwitchName; SwitchType = 'Private'; NetAdapterInterfaceDescription = '' } })
        $vmAdapters = @([pscustomobject]@{ VMName = ''; VMId = ''; IsManagementOs = $true; SwitchName = $mgmt; MacAddress = '00155D000001'; Name = $mgmt })
        foreach ($vm in $Topology.Vms) {
            foreach ($nic in @($vm.MgmtNic) + @($vm.TestNics)) {
                $vmAdapters += [pscustomobject]@{ VMName = $vm.Name; VMId = [string](Get-VmGuid $vm.Name); IsManagementOs = $false; SwitchName = $nic.SwitchName; MacAddress = $nic.MacAddress; Name = 'Network Adapter' }
            }
        }
        [pscustomobject]@{
            HostName = $env:COMPUTERNAME; CapturedUtc = '2026-01-01T00:00:00.0000000Z'; MgmtAlias = $alias
            Switches = New-Section $switches; VmAdapters = New-Section $vmAdapters
            Vms = New-Section @($Topology.Vms | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Id = [string](Get-VmGuid $_.Name); State = 'Running' } })
            MgmtAddresses = New-Section @([pscustomobject]@{ AddressFamily = 'IPv4'; IPAddress = $Topology.Management.HostAddress; PrefixLength = $Topology.Management.HostPrefix })
            Forwarding = New-Section @([pscustomobject]@{ AddressFamily = 'IPv4'; Forwarding = 'Disabled' }, [pscustomobject]@{ AddressFamily = 'IPv6'; Forwarding = 'Disabled' })
            Bridge = New-Section @(); Nat = New-Section @(); PortProxy = New-Section @(); RemoteAccess = New-Section @()
            Routes = New-Section @([pscustomobject]@{ InterfaceAlias = $alias; DestinationPrefix = $Topology.Management.Subnet; NextHop = '0.0.0.0'; Publish = 'No' })
        }
    }
    # Accepted host-trust risks: forwarding and a published route (proxy ARP); optionally NAT, RRAS and a port proxy.
    function Set-HostRisk($HostData, [switch]$ProxyArpOnly) {
        $HostData.Forwarding = New-Section @([pscustomobject]@{ AddressFamily = 'IPv4'; Forwarding = 'Enabled' }, [pscustomobject]@{ AddressFamily = 'IPv6'; Forwarding = 'Disabled' })
        Add-SectionItem $HostData.Routes ([pscustomobject]@{ InterfaceAlias = $HostData.MgmtAlias; DestinationPrefix = '192.168.250.7/32'; NextHop = '0.0.0.0'; Publish = 'Yes' })
        if (-not $ProxyArpOnly) {
            $HostData.Nat = New-Section @([pscustomobject]@{ Name = 'labnat'; InternalIPInterfaceAddressPrefix = '192.168.250.0/24' })
            $HostData.RemoteAccess = New-Section @([pscustomobject]@{ Status = 'Running'; Start = 2; DelayedAutostart = 0 })
            $HostData.PortProxy = New-Section @([pscustomobject]@{ Key = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\PortProxy\v4tov4\tcp'; Name = '0.0.0.0/8080'; Value = '10.0.0.1/80' })
        }
    }
    function New-Fixture([int]$VmCount = 2, [string[]]$Families = @('IPv4', 'IPv6')) {
        $topology = Get-CtsLabTopology -Definition $script:Definition -VmCount $VmCount
        $guests = foreach ($vm in $topology.Vms) {
            [pscustomobject]@{
                VmName = $vm.Name; ComputerName = $vm.ComputerName; VmId = [string](Get-VmGuid $vm.Name); State = 'Running'
                Ok = $true; Error = $null; SessionSource = 'Caller'; Data = (New-GuestData $vm $Families)
            }
        }
        [pscustomobject]@{ Topology = $topology; Host = (New-HostData $topology); Guests = @($guests) }
    }
    function Remove-GuestAddress($Fixture, [string]$VmName, [string]$Address) {
        Remove-SectionItem (Get-GuestData $Fixture $VmName).Addresses ({ param($a) $a.IPAddress -eq $Address }.GetNewClosure())
    }
    function Set-RemoteAccess($Fixture, [string]$VmName, [object[]]$Services) {
        (Get-GuestData $Fixture $VmName).RemoteAccess = New-Section @([pscustomobject]@{ Present = $true; Services = @($Services) })
    }
    function Get-Isolation($Fixture, [object[]]$PlannedGuestSteps = @()) {
        Test-CtsExternalIsolation -Topology $Fixture.Topology -HostObservation $Fixture.Host -GuestObservations $Fixture.Guests -PlannedGuestSteps $PlannedGuestSteps
    }
    function Get-Change($Fixture, [string]$Family) {
        & (Get-Module CtsReliability) { param($f, $a) Get-CtsTestNetworkChange -Topology $f.Topology -Observation $f -AddressFamily $a } $Fixture $Family
    }
    function Get-Readiness($Fixture, [string]$Family) {
        & (Get-Module CtsReliability) { param($f, $a) Test-CtsTestNetworkReadiness -Topology $f.Topology -Observation $f -AddressFamily $a } $Fixture $Family
    }
    function Get-RouteOutcome($Record) {
        & (Get-Module CtsReliability) { param($r) ConvertTo-CtsRouteLookupOutcome -Result $r } $Record
    }
    function ConvertTo-Deserialized($Value) {
        [System.Management.Automation.PSSerializer]::Deserialize([System.Management.Automation.PSSerializer]::Serialize($Value, 6))
    }
    function Get-Journal([string]$Path) { @(Get-Content -LiteralPath $Path | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json }) }
}

Describe 'test address policy and endpoint resolution' {
    It 'accepts canonical unicast <Address>' -ForEach @(@{ Address = '192.168.1.1' }, @{ Address = 'fd00:1::1' }) {
        InModuleScope CtsReliability -Parameters @{ Address = $Address } {
            param($Address)
            (ConvertTo-CtsTestAddress -Address $Address).Address | Should -Be $Address
        }
    }

    It 'rejects <Address>' -ForEach @(
        @{ Address = '' }, @{ Address = '[fd00:1::1]' }, @{ Address = 'fd00:1::1%5' }, @{ Address = '192.168.1.1/24' }, @{ Address = ' 192.168.1.1' }
        @{ Address = '0.0.0.0' }, @{ Address = '::' }, @{ Address = '127.0.0.1' }, @{ Address = '::1' }, @{ Address = '224.0.0.1' }, @{ Address = '255.255.255.255' }
        @{ Address = 'ff02::1' }, @{ Address = 'fe80::1' }, @{ Address = '169.254.1.1' }, @{ Address = 'fec0::1' }, @{ Address = '::ffff:192.168.1.1' }
        @{ Address = '192.168.001.001' }, @{ Address = '1.2.3' }, @{ Address = 'FD00:1::1' }, @{ Address = 'fd00:1:0:0::1' }
    ) {
        InModuleScope CtsReliability -Parameters @{ Address = $Address } {
            param($Address)
            { ConvertTo-CtsTestAddress -Address $Address } | Should -Throw '*not a canonical non-wildcard*'
        }
    }

    It 'rejects an address of the other family' {
        InModuleScope CtsReliability { { ConvertTo-CtsTestAddress -Address 'fd00:1::1' -AddressFamily IPv4 } | Should -Throw '*must be an IPv4 address*' }
    }

    It 'resolves both ends of the direct link for <Family>' -ForEach @(
        @{ Family = 'IPv4'; Server = '192.168.2.1'; Client = '192.168.2.3'; Prefix = '192.168.2.0/24' }
        @{ Family = 'IPv6'; Server = 'fd00:2::1'; Client = 'fd00:2::3'; Prefix = 'fd00:2::/64' }
    ) {
        $topology = Get-CtsLabTopology -Definition $script:Definition -VmCount 3
        $e = Resolve-CtsTestEndpoint -Topology $topology -ServerVmName 'ctsRel-A' -ClientVmName 'ctsRel-C' -AddressFamily $Family
        $e.Link | Should -Be 'AC'
        $e.ServerAddress | Should -Be $Server
        $e.ClientAddress | Should -Be $Client
        $e.LinkPrefix | Should -Be $Prefix
        $e.ServerNic | Should -Be 'NIC-AC'
        $e.ClientNic | Should -Be 'NIC-CA'
        $e.ClientMac | Should -Be '00155DCE0302'
        $reverse = Resolve-CtsTestEndpoint -Topology $topology -ServerVmName 'ctsRel-C' -ClientVmName 'ctsRel-A' -AddressFamily $Family
        $reverse.ServerAddress | Should -Be $Client
        $reverse.ClientAddress | Should -Be $Server
    }

    It 'rejects the same VM, an undeclared VM and VMs without a direct link' {
        $topology = Get-CtsLabTopology -Definition $script:Definition
        { Resolve-CtsTestEndpoint -Topology $topology -ServerVmName 'ctsRel-A' -ClientVmName 'ctsRel-A' -AddressFamily IPv4 } | Should -Throw '*different lab VMs*'
        { Resolve-CtsTestEndpoint -Topology $topology -ServerVmName 'ctsRel-A' -ClientVmName 'ctsRel-C' -AddressFamily IPv4 } | Should -Throw '*one declared lab VM*'
        $topology.Vms[1].TestNics = @()
        { Resolve-CtsTestEndpoint -Topology $topology -ServerVmName 'ctsRel-A' -ClientVmName 'ctsRel-B' -AddressFamily IPv6 } | Should -Throw '*No single direct test link*'
    }
}

Describe 'test network change planning (P rules)' {
    It 'plans nothing when the planned addresses are present' {
        $change = Get-Change (New-Fixture) 'IPv6'
        @($change.Blockers).Count | Should -Be 0
        @($change.Operations).Count | Should -Be 0
        @($change.GuestSteps).Count | Should -Be 0
    }

    It 'plans a missing IPv6 address as one add' {
        $fixture = New-Fixture -Families IPv4
        Add-SectionItem (Get-GuestData $fixture 'ctsRel-B').Addresses (New-Address 11 'NIC-BA' 'fd00:1::2' 64)
        $change = Get-Change $fixture 'IPv6'
        @($change.Blockers).Count | Should -Be 0
        @($change.Operations).Count | Should -Be 1
        $op = $change.Operations[0]
        $op.vmName | Should -Be 'ctsRel-A'
        $op.nicName | Should -Be 'NIC-AB'
        $op.mac | Should -Be '00155DCE0101'
        @($op.before).Count | Should -Be 0
        @($op.remove).Count | Should -Be 0
        $op.add.address | Should -Be 'fd00:1::1'
        $op.add.prefixLength | Should -Be 64
        $op.expected | Should -Be @('fd00:1::1/64')
    }

    It 'replaces an unplanned address with the planned one' {
        $fixture = New-Fixture
        Remove-GuestAddress $fixture 'ctsRel-A' 'fd00:1::1'
        Add-SectionItem (Get-GuestData $fixture 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' 'fd00:1::5' 64)
        $op = @((Get-Change $fixture 'IPv6').Operations)
        $op.Count | Should -Be 1
        $op[0].before | Should -Be @('fd00:1::5/64')
        $op[0].remove | Should -Be @('fd00:1::5')
        $op[0].add.address | Should -Be 'fd00:1::1'
    }

    It 'blocks with only <Rule> when <Case>' -ForEach @(
        @{ Case = 'the guest observation failed'; Rule = 'P0'; Family = 'IPv4'; Mutate = { param($f) $f.Guests[0].Ok = $false } }
        @{ Case = 'a test NIC is renamed'; Rule = 'P1'; Family = 'IPv4'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Adapters.Data | Where-Object Name -eq 'NIC-AB')[0].Name = 'Ethernet 3' } }
        @{ Case = 'a test NIC is on the wrong host switch'; Rule = 'P1'; Family = 'IPv4'; Mutate = { param($f) @($f.Host.VmAdapters.Data | Where-Object MacAddress -eq '00155DCE0101')[0].SwitchName = 'ctsRel-Mgmt' } }
        @{ Case = 'the planned address is on another VM'; Rule = 'P2'; Family = 'IPv6'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-B').Addresses (New-Address 11 'NIC-BA' 'fd00:1::1' 64) } }
        @{ Case = 'an address is Duplicate'; Rule = 'P2'; Family = 'IPv6'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Addresses.Data | Where-Object IPAddress -eq 'fd00:1::1')[0].AddressState = 'Duplicate' } }
        @{ Case = 'IPv4 DHCP is enabled'; Rule = 'P3'; Family = 'IPv4'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 11 -and $_.AddressFamily -eq 'IPv4' })[0].Dhcp = 'Enabled' } }
        @{ Case = 'IPv6 is unbound from the test NIC'; Rule = 'P3'; Family = 'IPv6'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Ipv6Bindings.Data | Where-Object Name -eq 'NIC-AB')[0].Enabled = $false } }
        @{ Case = 'a learned address is present'; Rule = 'P4'; Family = 'IPv4'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Addresses.Data | Where-Object IPAddress -eq '192.168.1.1')[0].PrefixOrigin = 'Dhcp' } }
    ) {
        $fixture = New-Fixture
        & $Mutate $fixture
        @((Get-Change $fixture $Family).Blockers | ForEach-Object Rule | Sort-Object -Unique) | Should -Be @($Rule)
    }
}

Describe 'test network readiness (V rules)' {
    It 'is Ready for a clean IPv6 network' {
        (Get-Readiness (New-Fixture) 'IPv6').Status | Should -Be 'Ready'
    }

    It 'blocks with only <Rule> when <Case>' -ForEach @(
        @{ Case = 'the planned address is not Preferred'; Rule = 'V1'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Addresses.Data | Where-Object IPAddress -eq 'fd00:1::1')[0].AddressState = 'Tentative' } }
        @{ Case = 'an unplanned address is present'; Rule = 'V2'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' 'fd00:1::99' 64) } }
        @{ Case = 'the on-link route is missing'; Rule = 'V3'; Mutate = { param($f) Remove-SectionItem (Get-GuestData $f 'ctsRel-A').Routes { param($r) $r.DestinationPrefix -eq 'fd00:1::/64' } } }
        @{ Case = 'the firewall is not compliant'; Rule = 'V4'; Mutate = { param($f) (Get-GuestData $f 'ctsRel-A').Firewall.Data[0].Status = 'NonCompliant' } }
        @{ Case = 'a Neighbor Discovery rule is disabled'; Rule = 'V5'; Mutate = { param($f) (Get-GuestData $f 'ctsRel-A').NdRules.Data[0].Enabled = 'False' } }
    ) {
        $fixture = New-Fixture
        & $Mutate $fixture
        $result = Get-Readiness $fixture 'IPv6'
        $result.Status | Should -Be 'Blocked'
        @(Get-Rules $result) | Should -Be @($Rule)
    }

    It 'gives InsufficientEvidence when the IPv6 Neighbor Discovery evidence is missing' {
        $fixture = New-Fixture
        (Get-GuestData $fixture 'ctsRel-B').NdRules = New-FailedSection
        (Get-Readiness $fixture 'IPv6').Status | Should -Be 'InsufficientEvidence'
        (Get-Readiness $fixture 'IPv4').Status | Should -Be 'Ready'
    }
}

Describe 'external isolation' {
    BeforeEach { Set-NoRoutePatterns @($script:L0Fixture) }

    It 'finds <Expected> for <Case> despite accepted host risks' -ForEach @(
        @{ Case = 'a default route via the management gateway'; Expected = @('G2'); Mutate = { param($f, $d) Add-SectionItem $d.Routes (New-Route 10 'NIC-Mgmt' '0.0.0.0/0' '192.168.250.1' 'ActiveStore' 'NetMgmt') } }
        @{ Case = 'a default route that the route lookup selects'; Expected = @('G2', 'G3'); Mutate = {
                param($f, $d)
                Add-SectionItem $d.Routes (New-Route 10 'NIC-Mgmt' '0.0.0.0/0' '192.168.250.1' 'ActiveStore' 'NetMgmt')
                $d.Probes[0] = [pscustomobject]@{ Destination = '192.0.2.1'; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                    Routes = @([pscustomobject]@{ InterfaceIndex = 10; InterfaceAlias = 'NIC-Mgmt'; DestinationPrefix = '0.0.0.0/0'; NextHop = '192.168.250.1'; SourceAddress = '192.168.250.1' }) }
            } }
        @{ Case = 'an off-link route'; Expected = @('G2'); Mutate = { param($f, $d) Add-SectionItem $d.Routes (New-Route 10 'NIC-Mgmt' '203.0.113.0/24' '192.168.250.1' 'ActiveStore' 'NetMgmt') } }
        @{ Case = 'an on-link default route'; Expected = @('G2'); Mutate = { param($f, $d) Add-SectionItem $d.Routes (New-Route 10 'NIC-Mgmt' '0.0.0.0/0' '' 'ActiveStore' 'NetMgmt') } }
        @{ Case = 'an on-link 0.0.0.0/1 route'; Expected = @('G2'); Mutate = { param($f, $d) Add-SectionItem $d.Routes (New-Route 10 'NIC-Mgmt' '0.0.0.0/1' '' 'ActiveStore' 'NetMgmt') } }
        @{ Case = 'an on-link 192.168.0.0/16 route'; Expected = @('G2'); Mutate = { param($f, $d) Add-SectionItem $d.Routes (New-Route 10 'NIC-Mgmt' '192.168.0.0/16' '' 'ActiveStore' 'NetMgmt') } }
        @{ Case = 'a persistent-store-only default route'; Expected = @('G2'); Mutate = { param($f, $d) Add-SectionItem $d.Routes (New-Route 10 'NIC-Mgmt' '0.0.0.0/0' '192.168.250.1' 'PersistentStore' 'NetMgmt') } }
        @{ Case = 'an IPv6 default route via a link-local next hop on a test NIC'; Expected = @('G2'); Mutate = { param($f, $d) Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' '::/0' 'fe80::1' 'ActiveStore' 'NetMgmt') } }
        @{ Case = 'IPv6 bound to the management NIC'; Expected = @('G6'); Mutate = { param($f, $d) $d.Ipv6Bindings.Data[0].Enabled = $true } }
        @{ Case = 'IPv4 DHCP on a test NIC in an IPv6 run'; Families = @('IPv6'); Expected = @('G5-Cfg'); Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 11 -and $_.AddressFamily -eq 'IPv4' })[0].Dhcp = 'Enabled' } }
        @{ Case = 'IPv6 router discovery on a test NIC in an IPv4 run'; Families = @('IPv4'); Expected = @('G5-Cfg'); Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 11 -and $_.AddressFamily -eq 'IPv6' })[0].RouterDiscovery = 'Enabled' } }
        @{ Case = 'IPv6 managed address configuration'; Expected = @('G5-Cfg'); Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 11 -and $_.AddressFamily -eq 'IPv6' })[0].ManagedAddressConfiguration = 'Enabled' } }
        @{ Case = 'IPv6 other stateful configuration'; Expected = @('G5-Cfg'); Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 11 -and $_.AddressFamily -eq 'IPv6' })[0].OtherStatefulConfiguration = 'Enabled' } }
        @{ Case = 'management DHCP in an IPv4 run'; Families = @('IPv4'); Expected = @('G5-Cfg'); Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 10 })[0].Dhcp = 'Enabled' } }
        @{ Case = 'management DHCP in an IPv6 run'; Families = @('IPv6'); Expected = @('G5-Cfg'); Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 10 })[0].Dhcp = 'Enabled' } }
        @{ Case = 'IPv4 router discovery on management'; Expected = @('G5-Cfg'); Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 10 })[0].RouterDiscovery = 'Enabled' } }
        @{ Case = 'an active Teredo interface'; Expected = @('G1-Adapter', 'G1-Tunnel'); Tunnel = 'Teredo Tunneling Pseudo-Interface' }
        @{ Case = 'an active ISATAP interface'; Expected = @('G1-Adapter', 'G1-Tunnel'); Tunnel = 'isatap.{6E3B7E0A-0000-0000-0000-000000000000}' }
        @{ Case = 'an active 6to4 interface'; Expected = @('G1-Adapter', 'G1-Tunnel'); Tunnel = '6TO4 Adapter' }
        @{ Case = 'a router-advertised route'; Expected = @('G2', 'G5-RA'); Mutate = { param($f, $d) Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' 'fd00:9::/64' 'fe80::1' 'ActiveStore' 'RouterAdvertisement') } }
        @{ Case = 'a temporary address'; Expected = @('G5-Temp'); Mutate = { param($f, $d) Add-SectionItem $d.Addresses (New-Address 11 'NIC-AB' 'fd00:1::abcd' 64 'Manual' 'Random') } }
        @{ Case = 'advertising on a test NIC'; Expected = @('G4'); Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 11 -and $_.AddressFamily -eq 'IPv6' })[0].Advertising = 'Enabled' } }
        @{ Case = 'guest RRAS running without a plan'; Expected = @('G7'); Mutate = { param($f, $d) Set-RemoteAccess $f 'ctsRel-A' @(New-Svc 'RemoteAccess' 'Running' 2) } }
    ) {
        $families = if ($Families) { $Families } else { @('IPv4', 'IPv6') }
        $fixture = New-Fixture -Families $families
        Set-HostRisk $fixture.Host
        $data = Get-GuestData $fixture 'ctsRel-A'
        if ($Tunnel) {
            Add-SectionItem $data.Adapters ([pscustomobject]@{ Name = $Tunnel; Description = $Tunnel; ifIndex = 20; MacAddress = ''; Status = 'Up'; InterfaceType = 131; Hidden = $true })
            Add-SectionItem $data.IpInterfaces (New-IpInterface 20 $Tunnel 'IPv6')
            Add-SectionItem $data.Addresses (New-Address 20 $Tunnel '2001:0:4136:e378::1' 32)
        }
        else { & $Mutate $fixture $data }
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Blocked'
        @(Get-Rules $result) | Should -Be @($Expected | Sort-Object)
    }

    It 'reports nothing for a disabled tunnel interface with no addresses' {
        $fixture = New-Fixture
        $data = Get-GuestData $fixture 'ctsRel-A'
        Add-SectionItem $data.Adapters ([pscustomobject]@{ Name = 'Teredo Tunneling Pseudo-Interface'; Description = 'Teredo'; ifIndex = 20; MacAddress = ''; Status = 'Disabled'; InterfaceType = 131; Hidden = $true })
        $tunnel = New-IpInterface 20 'Teredo Tunneling Pseudo-Interface' 'IPv6'
        $tunnel.ConnectionState = 'Disconnected'
        Add-SectionItem $data.IpInterfaces $tunnel
        (Get-Isolation $fixture).Status | Should -Be 'Isolated'
    }

    It 'is Isolated for clean guests and records <Present> as host information' -ForEach @(
        @{ ProxyArpOnly = $false; Present = @('H4', 'H6', 'H7', 'H8', 'H9') }
        @{ ProxyArpOnly = $true; Present = @('H4', 'H9') }
    ) {
        $fixture = New-Fixture
        Set-HostRisk $fixture.Host -ProxyArpOnly:$ProxyArpOnly
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Isolated'
        @($result.Findings).Count | Should -Be 0
        @($result.HostInformation | Where-Object State -eq 'Present' | ForEach-Object Rule | Sort-Object) | Should -Be $Present
    }

    It 'gives InsufficientEvidence (G3) while no reviewed L0 no-route pattern exists' {
        Set-NoRoutePatterns @()
        $result = Get-Isolation (New-Fixture)
        $result.Status | Should -Be 'InsufficientEvidence'
        @($result.Insufficient | ForEach-Object Rule | Sort-Object -Unique) | Should -Be @('G3')
    }

    It 'gives InsufficientEvidence (G3) with the reason when an <Family> probe route has no unique source address, and still checks the other guests' -ForEach @(
        @{ Family = 'IPv4'; Probe = 0; Destination = '192.0.2.1'; Prefix = '0.0.0.0/0'; NextHop = '192.168.250.1' }
        @{ Family = 'IPv6'; Probe = 1; Destination = '2001:db8::1'; Prefix = '::/0'; NextHop = 'fe80::1' }
    ) {
        $fixture = New-Fixture
        (Get-GuestData $fixture 'ctsRel-A').Probes[$Probe] = [pscustomobject]@{ Destination = $Destination; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
            Routes = @([pscustomobject]@{ InterfaceIndex = 10; InterfaceAlias = 'NIC-Mgmt'; DestinationPrefix = $Prefix; NextHop = $NextHop; SourceAddress = $null }) }
        # B's probe to the same destination fails differently; its G3 entry shows B was still evaluated after A.
        (Get-GuestData $fixture 'ctsRel-B').Probes[$Probe] = [pscustomobject]@{ Destination = $Destination; Completed = $false; Routes = @(); ErrorType = 'X'; HResult = -1; NativeErrorCode = 'Y'; CategoryReason = 'Z' }
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'InsufficientEvidence'
        @($result.Insufficient | ForEach-Object Rule | Sort-Object -Unique) | Should -Be @('G3')
        $a = @($result.Insufficient | Where-Object Scope -eq 'ctsRel-A')
        $a.Count | Should -Be 1
        $a[0].Detail | Should -BeLike "*$Family*$Destination*No unique source address on interface 10.*"
        @($result.Insufficient | Where-Object Scope -eq 'ctsRel-B').Count | Should -Be 1

        Add-SectionItem (Get-GuestData $fixture 'ctsRel-B').Routes (New-Route 10 'NIC-Mgmt' '0.0.0.0/0' '192.168.250.1' 'ActiveStore' 'NetMgmt')
        $blocked = Get-Isolation $fixture
        $blocked.Status | Should -Be 'Blocked'
        @($blocked.Findings | Where-Object Rule -eq 'G2' | ForEach-Object Scope) | Should -Be @('ctsRel-B')
        @($blocked.Insufficient | Where-Object Scope -eq 'ctsRel-A').Count | Should -Be 1
    }

    It 'blocks with <Rule> when <Case>' -ForEach @(
        @{ Case = 'the management switch is external'; Rule = 'H1'; Mutate = { param($h) $h.Switches.Data[0].SwitchType = 'External'; $h.Switches.Data[0].NetAdapterInterfaceDescription = 'Physical NIC' } }
        @{ Case = 'an undeclared VM adapter is on a link switch'; Rule = 'H2'; Mutate = { param($h) Add-SectionItem $h.VmAdapters ([pscustomobject]@{ VMName = 'other'; VMId = 'x'; IsManagementOs = $false; SwitchName = 'ctsRel-Private-AB'; MacAddress = '00155D000099'; Name = 'Network Adapter' }) } }
        @{ Case = 'the bridge is bound to the management vNIC'; Rule = 'H5'; Mutate = { param($h) $h.Bridge = New-Section @([pscustomobject]@{ Enabled = $true }) } }
    ) {
        $fixture = New-Fixture
        & $Mutate $fixture.Host
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Blocked'
        @(Get-Rules $result) | Should -Be @($Rule)
    }

    It 'gives InsufficientEvidence when the <Section> query for <Rule> fails' -ForEach @(
        @{ Rule = 'H1'; Section = 'Switches' }, @{ Rule = 'H2'; Section = 'VmAdapters' }, @{ Rule = 'H5'; Section = 'Bridge' }
    ) {
        $fixture = New-Fixture
        $fixture.Host.$Section = New-FailedSection
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'InsufficientEvidence'
        @($result.Insufficient | ForEach-Object Rule) | Should -Be @($Rule)
    }

    It 'records <Rule> as Unavailable without changing the status when <Section> fails' -ForEach @(
        @{ Rule = 'H3'; Section = 'MgmtAddresses' }, @{ Rule = 'H4'; Section = 'Forwarding' }, @{ Rule = 'H6'; Section = 'Nat' }
        @{ Rule = 'H7'; Section = 'PortProxy' }, @{ Rule = 'H8'; Section = 'RemoteAccess' }, @{ Rule = 'H9'; Section = 'Routes' }
    ) {
        $fixture = New-Fixture
        $fixture.Host.$Section = New-FailedSection
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Isolated'
        @($result.HostInformation | Where-Object Rule -eq $Rule)[0].State | Should -Be 'Unavailable'
    }
}

Describe 'route lookup classifier' {
    BeforeAll {
        $script:Route = [pscustomobject]@{ InterfaceIndex = 11; InterfaceAlias = 'NIC-AB'; DestinationPrefix = 'fd00:1::/64'; NextHop = '::'; SourceAddress = 'fd00:1::1' }
        function New-Lookup([bool]$Completed, [object[]]$Routes = @(), $ErrorType = $null, $HResult = $null, $Native = $null, $Reason = $null) {
            [pscustomobject]@{ Destination = 'fd00:1::2'; Completed = $Completed; Routes = @($Routes); ErrorType = $ErrorType; HResult = $HResult; NativeErrorCode = $Native; CategoryReason = $Reason }
        }
        # The lab no-route signature recorded on L0 (Win32 1231), as the guest reports it, with one field changed or removed.
        function New-SignatureLookup([hashtable]$Change = @{}, [string[]]$Remove = @()) {
            $record = [ordered]@{
                Destination = '192.0.2.1'; Completed = $false; Routes = @(); ErrorType = 'Microsoft.Management.Infrastructure.CimException'
                HResult = -2146233088; NativeErrorCode = 'Failed'; CategoryReason = 'CimException'; MessageId = 'Windows System Error 1231'
            }
            foreach ($name in $Change.Keys) { $record[$name] = $Change[$name] }
            foreach ($name in $Remove) { $record.Remove($name) }
            [pscustomobject]$record
        }
        $script:LabSignature = New-SignatureLookup -Remove 'Destination', 'Routes'
        # Runs the real guest script in Reach mode with stand-in cmdlets; Find-NetRoute throws, optionally with a MessageId.
        function Invoke-FakeRouteRecord($MessageId) {
            $fakeMessageId = $MessageId
            function Get-NetAdapter { [CmdletBinding()] param([switch]$IncludeHidden) }
            function Find-NetRoute {
                [CmdletBinding()] param([string]$RemoteIPAddress)
                $ex = [System.InvalidOperationException]::new('simulated route lookup failure')
                if ($null -ne $fakeMessageId) { Add-Member -InputObject $ex -NotePropertyName MessageId -NotePropertyValue $fakeMessageId }
                throw $ex
            }
            function Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Filter) }
            function Get-NetNeighbor { [CmdletBinding()] param([string]$IPAddress) }
            $guest = [scriptblock]::Create((& (Get-Module CtsReliability) { $script:CtsTestNetworkGuestScript }).ToString())
            (& $guest -Mode Reach -NicMac '00155D000001' -PeerAddress '192.0.2.1' -TimeoutMs 100).Route
        }
    }
    BeforeEach { Set-NoRoutePatterns @($script:L0Fixture) }

    It 'gives <Outcome> for <Case> (<Form>)' -ForEach @(
        foreach ($form in 'live', 'deserialized') {
            @{ Form = $form; Case = 'the L0 no-route record'; Outcome = 'NoRoute'; Record = { New-NoRouteProbe 'fd00:1::2' } }
            @{ Form = $form; Case = 'a selected route'; Outcome = 'RouteFound'; Record = { New-Lookup $true @($script:Route) } }
            @{ Form = $form; Case = 'access denied'; Outcome = 'QueryFailed'; Record = { New-Lookup $false @() 'Microsoft.Management.Infrastructure.CimException' -2147024891 'AccessDenied' 'CimException' } }
            @{ Form = $form; Case = 'an unknown error code'; Outcome = 'QueryFailed'; Record = { New-Lookup $false @() $script:L0Fixture.ErrorType -2147467259 'Failed' 'CimException' } }
            @{ Form = $form; Case = 'a malformed route record'; Outcome = 'QueryFailed'; Record = { New-Lookup $true @([pscustomobject]@{ InterfaceIndex = 'x'; DestinationPrefix = 'fd00:1::/64'; NextHop = '::'; SourceAddress = 'fd00:1::1' }) } }
            @{ Form = $form; Case = 'a remoting failure'; Outcome = 'QueryFailed'; Record = { $null } }
            @{ Form = $form; Case = 'routes plus an error'; Outcome = 'QueryFailed'; Record = { New-Lookup $true @($script:Route) $script:L0Fixture.ErrorType $script:L0Fixture.HResult 'NotFound' 'CimException' } }
            @{ Form = $form; Case = 'a route with a null source address'; Outcome = 'QueryFailed'; Record = { New-Lookup $true @([pscustomobject]@{ InterfaceIndex = 11; DestinationPrefix = 'fd00:1::/64'; NextHop = '::'; SourceAddress = $null }) } }
            @{ Form = $form; Case = 'a route with an empty source address'; Outcome = 'QueryFailed'; Record = { New-Lookup $true @([pscustomobject]@{ InterfaceIndex = 11; DestinationPrefix = 'fd00:1::/64'; NextHop = '::'; SourceAddress = '' }) } }
            @{ Form = $form; Case = 'a route with an empty next hop'; Outcome = 'QueryFailed'; Record = { New-Lookup $true @([pscustomobject]@{ InterfaceIndex = 11; DestinationPrefix = 'fd00:1::/64'; NextHop = ''; SourceAddress = 'fd00:1::1' }) } }
        }
    ) {
        $record = & $Record
        if ($Form -eq 'deserialized' -and $null -ne $record) { $record = ConvertTo-Deserialized $record }
        Get-RouteOutcome $record | Should -Be $Outcome
    }

    It 'gives QueryFailed for the L0 record when the pattern list is empty' {
        Set-NoRoutePatterns @()
        Get-RouteOutcome (New-NoRouteProbe 'fd00:1::2') | Should -Be 'QueryFailed'
    }

    It 'gives NoRoute for the lab no-route signature with the shipped patterns (<Form>)' -ForEach @(@{ Form = 'live' }, @{ Form = 'deserialized' }) {
        Set-NoRoutePatterns $script:ShippedNoRoutePatterns
        $record = New-SignatureLookup
        if ($Form -eq 'deserialized') { $record = ConvertTo-Deserialized $record }
        Get-RouteOutcome $record | Should -Be 'NoRoute'
    }

    It 'gives QueryFailed for the lab signature with <Case>' -ForEach @(
        @{ Case = 'MessageId missing'; Change = @{}; Remove = @('MessageId') }
        @{ Case = 'a different MessageId'; Change = @{ MessageId = 'Windows System Error 1232' }; Remove = @() }
        @{ Case = 'a MessageId differing only in letter case'; Change = @{ MessageId = 'windows system error 1231' }; Remove = @() }
    ) {
        Set-NoRoutePatterns @($script:LabSignature)
        Get-RouteOutcome (New-SignatureLookup) | Should -Be 'NoRoute' -Because 'the unchanged signature matches the installed pattern'
        Get-RouteOutcome (New-SignatureLookup -Change $Change -Remove $Remove) | Should -Be 'QueryFailed'
    }

    It 'gives QueryFailed, not RouteFound, for a completed lookup with routes and a MessageId' {
        Get-RouteOutcome (New-Lookup $true @($script:Route)) | Should -Be 'RouteFound'
        $record = New-Lookup $true @($script:Route)
        $record | Add-Member -NotePropertyName MessageId -NotePropertyValue 'Windows System Error 1231'
        Get-RouteOutcome $record | Should -Be 'QueryFailed'
    }

    It 'records the Find-NetRoute exception MessageId in the guest route record (<Case>)' -ForEach @(
        @{ Case = 'exception has MessageId'; MessageId = 'Windows System Error 1231' }
        @{ Case = 'exception has no MessageId'; MessageId = $null }
    ) {
        $record = Invoke-FakeRouteRecord $MessageId
        $record.Completed | Should -BeFalse
        $record.ErrorType | Should -Be 'System.InvalidOperationException'
        $record.PSObject.Properties.Name | Should -Contain 'MessageId'
        $record.MessageId | Should -Be $MessageId
    }

    It 'treats NoRoute to the peer as Failed and QueryFailed as Insufficient' {
        InModuleScope CtsReliability -Parameters @{ NoRoute = (New-NoRouteProbe 'fd00:1::2'); Failed = (New-Lookup $false @() 'X' -1 'Y' 'Z') } {
            param($NoRoute, $Failed)
            $data = [pscustomobject]@{ Adapter = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ Name = 'NIC-AB'; ifIndex = 11 }) }; Route = $NoRoute }
            (Test-CtsReachResult -Data $data -SourceAddress 'fd00:1::1' -PeerAddress 'fd00:1::2').Outcome | Should -Be 'Failed'
            $data.Route = $Failed
            (Test-CtsReachResult -Data $data -SourceAddress 'fd00:1::1' -PeerAddress 'fd00:1::2').Outcome | Should -Be 'Insufficient'
        }
    }

    It 'gives Insufficient with the reason when the selected route has no unique source address' {
        $route = New-Lookup $true @([pscustomobject]@{ InterfaceIndex = 11; DestinationPrefix = 'fd00:1::/64'; NextHop = '::'; SourceAddress = $null })
        InModuleScope CtsReliability -Parameters @{ Route = $route } {
            param($Route)
            $data = [pscustomobject]@{ Adapter = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ Name = 'NIC-AB'; ifIndex = 11 }) }; Route = $Route }
            $check = Test-CtsReachResult -Data $data -SourceAddress 'fd00:1::1' -PeerAddress 'fd00:1::2'
            $check.Outcome | Should -Be 'Insufficient'
            $check.Detail | Should -Be 'Route lookup failed: No unique source address on interface 11.'
        }
    }
}

Describe 'test network with mocked Hyper-V and guests' {
    BeforeAll {
        function New-ReachData([string]$VmName, [string]$Mac, [string]$Peer) {
            $vm = @($script:Net.Topology.Vms | Where-Object Name -eq $VmName)[0]
            $position = 0
            foreach ($nic in $vm.TestNics) { if ($nic.MacAddress -eq $Mac) { break }; $position++ }
            $nic = $vm.TestNics[$position]
            $index = 11 + $position
            $family = if ($Peer.Contains(':')) { 'IPv6' } else { 'IPv4' }
            $source = if ($family -eq 'IPv6') { $nic.IPv6Address } else { $nic.IPv4Address }
            $length = if ($family -eq 'IPv6') { $nic.IPv6Prefix } else { $nic.IPv4Prefix }
            [pscustomobject]@{
                Adapter = New-Section @([pscustomobject]@{ Name = $nic.Name; ifIndex = $index })
                Route = [pscustomobject]@{ Destination = $Peer; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                    Routes = @([pscustomobject]@{ InterfaceIndex = $index; InterfaceAlias = $nic.Name; DestinationPrefix = (Get-Prefix $source $length); NextHop = $(if ($family -eq 'IPv6') { '::' } else { '0.0.0.0' }); SourceAddress = $source }) }
                Ping = New-Section @([pscustomobject]@{ StatusCode = 0; ProtocolAddress = $Peer })
                Neighbor = New-Section @([pscustomobject]@{ InterfaceIndex = $index; IPAddress = $Peer; State = 'Reachable' })
            }
        }
        function Invoke-FakeStep([string]$VmName, $Step) {
            $data = Get-GuestData $script:Net $VmName
            if ($Step.kind -eq 'Address') {
                $index = @($data.Adapters.Data | Where-Object MacAddress -eq $Step.mac)[0].ifIndex
                foreach ($address in @($Step.remove | Where-Object { $_ })) {
                    Remove-SectionItem $data.Addresses ({ param($a) $a.InterfaceIndex -eq $index -and $a.IPAddress -eq $address }.GetNewClosure())
                }
                if ($Step.add) { Add-SectionItem $data.Addresses (New-Address $index $Step.nicName $Step.add.address $Step.add.prefixLength) }
            }
            else {
                $services = @($data.RemoteAccess.Data[0].Services | ForEach-Object {
                        $status = if ($_.Name -eq 'RemoteAccess' -or @($Step.dependentsToStop) -contains $_.Name) { 'Stopped' } else { $_.Status }
                        $start = if ($_.Name -eq 'RemoteAccess') { 4 } else { $_.Start }
                        New-Svc $_.Name $status $start $_.DelayedAutostart $_.Depth
                    })
                Set-RemoteAccess $script:Net $VmName $services
            }
            [pscustomobject]@{ Outcome = 'Completed'; Detail = $null; Before = @(); After = @() }
        }
        function New-PlanFile([string]$Family = 'IPv6') {
            $plan = Get-CtsTestNetworkPlan -Definition $script:Definition -AddressFamily $Family -Credential $script:Credential -TimeoutSeconds 5
            $saved = Save-CtsTestNetworkPlan -Plan $plan -Path (Join-Path $TestDrive "plan-$([guid]::NewGuid()).json")
            [pscustomobject]@{ Plan = $plan; Path = $saved.Path; Hash = $saved.ApprovalSha256 }
        }
        function Invoke-Apply($Saved, [string]$Family = 'IPv6', [string]$Hash, [string]$Journal) {
            if (-not $Hash) { $Hash = $Saved.Hash }
            if (-not $Journal) { $Journal = Join-Path $TestDrive "journal-$([guid]::NewGuid()).jsonl" }
            $script:JournalPath = $Journal
            Set-CtsTestNetwork -Definition $script:Definition -AddressFamily $Family -PlanPath $Saved.Path -ApprovedPlanSha256 $Hash `
                -EvidencePath $Journal -Apply -Credential $script:Credential -TimeoutSeconds 5
        }
        $script:HostMutators = @('New-NetIPAddress', 'Remove-NetIPAddress', 'Set-NetIPAddress', 'Set-NetIPInterface', 'New-NetRoute', 'Remove-NetRoute',
            'Set-Service', 'Stop-Service', 'Start-Service', 'Set-ItemProperty', 'Set-NetFirewallRule', 'Disable-NetAdapterBinding', 'Enable-NetAdapterBinding',
            'Set-VMNetworkAdapter', 'Connect-VMNetworkAdapter', 'Set-VMSwitch', 'Stop-VM', 'Start-VM') | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue }
    }

    BeforeEach {
        Set-NoRoutePatterns @($script:L0Fixture)
        $script:Net = New-Fixture
        $script:Applied = [System.Collections.Generic.List[object]]::new()
        $script:OnApply = { param($VmName, $Step) Invoke-FakeStep $VmName $Step }
        $script:Unreachable = @()
        $script:VmState = @{}
        # Host observation runs for real over mocked read-only cmdlets.
        Mock -ModuleName CtsReliability Get-VMSwitch { $script:Net.Host.Switches.Data }
        Mock -ModuleName CtsReliability Get-VMNetworkAdapter { $script:Net.Host.VmAdapters.Data }
        Mock -ModuleName CtsReliability Get-NetIPAddress { $script:Net.Host.MgmtAddresses.Data }
        Mock -ModuleName CtsReliability Get-NetIPInterface { $script:Net.Host.Forwarding.Data }
        Mock -ModuleName CtsReliability Get-NetAdapter { [pscustomobject]@{ Name = 'vEthernet (ctsRel-Mgmt)' } }
        Mock -ModuleName CtsReliability Get-NetAdapterBinding { }
        Mock -ModuleName CtsReliability Get-NetNat { }
        Mock -ModuleName CtsReliability Get-NetRoute { $script:Net.Host.Routes.Data }
        Mock -ModuleName CtsReliability Test-Path { if ($LiteralPath -like 'HKLM:*') { $false } else { [IO.File]::Exists($LiteralPath) -or [IO.Directory]::Exists($LiteralPath) } }
        Mock -ModuleName CtsReliability Get-VM {
            $names = if ($Name) { @($Name) } else { @($script:Net.Topology.Vms | ForEach-Object Name) }
            foreach ($n in $names) {
                $state = if ($script:VmState.ContainsKey($n)) { $script:VmState[$n] } else { 'Running' }
                [pscustomobject]@{ Name = $n; Id = (Get-VmGuid $n); State = $state }
            }
        }
        Mock -ModuleName CtsReliability New-PSSession { [pscustomobject]@{ VMId = @($VMId)[0]; Owned = $true } }
        Mock -ModuleName CtsReliability Remove-PSSession { } -RemoveParameterType Session
        Mock -ModuleName CtsReliability Get-CtsTestNetworkFirewallConfig { [pscustomobject]@{ firewall = $null } }
        Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest {
            $vmName = [string]$GuestSession.Target
            $first = @($ArgumentList)[0]
            if ($first -is [string] -and $first -eq 'Observe') {
                if ($script:Unreachable -contains $vmName) { throw 'The PowerShell Direct session is not available.' }
                return (Get-GuestData $script:Net $vmName)
            }
            if ($first -is [string] -and $first -eq 'Reach') { return (New-ReachData $vmName ([string]$ArgumentList[4]) ([string]$ArgumentList[5])) }
            $script:Applied.Add([pscustomobject]@{ VmName = $vmName; Operation = $Operation; Step = $first })
            & $script:OnApply $vmName $first
        }
        foreach ($name in $script:HostMutators) { Mock -ModuleName CtsReliability $name { throw "Host mutation: $name" } }
    }

    Context 'sessions' {
        BeforeEach {
            $script:Net = New-Fixture -VmCount 3
            $script:Callers = @(foreach ($n in 'ctsRel-A', 'ctsRel-B') {
                    [pscustomobject]@{ Target = $n; VMName = $n; Channel = 'Direct'; Session = [pscustomobject]@{ VMId = (Get-VmGuid $n); Owned = $false }; LogPath = '' }
                })
            function Get-Observation([object[]]$Sessions = $script:Callers, [switch]$NoCredential) {
                $credential = if ($NoCredential) { $null } else { $script:Credential }
                & (Get-Module CtsReliability) {
                    param($d, $t, $c, $s)
                    Get-CtsTestNetworkObservation -Definition $d -Topology $t -Credential $c -GuestSessions $s -TimeoutSeconds 5
                } $script:Definition $script:Net.Topology $credential $Sessions
            }
        }

        It 'uses VM-ID-bound caller sessions, opens an owned session for C and removes only that one' {
            $observation = Get-Observation
            @($observation.Guests | ForEach-Object SessionSource) | Should -Be @('Caller', 'Caller', 'Owned')
            @($observation.Guests | Where-Object Ok).Count | Should -Be 3
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 1 -Exactly -ParameterFilter { [string]@($VMId)[0] -eq [string](Get-VmGuid 'ctsRel-C') }
            Should -Invoke -ModuleName CtsReliability Remove-PSSession -Times 1 -Exactly
            Should -Invoke -ModuleName CtsReliability Remove-PSSession -Times 0 -ParameterFilter { -not @($Session)[0].Owned }
            (Get-Isolation ([pscustomobject]@{ Topology = $script:Net.Topology; Host = $observation.Host; Guests = $observation.Guests })).Status | Should -Be 'Isolated'
        }

        It 'gives InsufficientEvidence when C is <Case>, and still removes the owned session' -ForEach @(
            @{ Case = 'unreachable'; Off = $false; Owned = 1 }
            @{ Case = 'Off'; Off = $true; Owned = 0 }
        ) {
            if ($Off) { $script:VmState['ctsRel-C'] = 'Off' } else { $script:Unreachable = @('ctsRel-C') }
            $observation = Get-Observation
            $c = @($observation.Guests | Where-Object VmName -eq 'ctsRel-C')[0]
            $c.Ok | Should -BeFalse
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times $Owned -Exactly
            Should -Invoke -ModuleName CtsReliability Remove-PSSession -Times $Owned -Exactly
            $isolation = Get-Isolation ([pscustomobject]@{ Topology = $script:Net.Topology; Host = $observation.Host; Guests = $observation.Guests })
            $isolation.Status | Should -Be 'InsufficientEvidence'
            @($isolation.Insufficient | Where-Object Scope -eq 'ctsRel-C').Count | Should -BeGreaterThan 0
        }

        It 'does not use a caller session bound to another VM ID' {
            $wrong = [pscustomobject]@{ Target = 'ctsRel-C'; VMName = 'ctsRel-C'; Channel = 'Direct'; Session = [pscustomobject]@{ VMId = [guid]::NewGuid(); Owned = $false }; LogPath = '' }
            $observation = Get-Observation -Sessions (@($script:Callers) + $wrong) -NoCredential
            $c = @($observation.Guests | Where-Object VmName -eq 'ctsRel-C')[0]
            $c.Ok | Should -BeFalse
            $c.Error | Should -Match 'No VM-ID-bound session'
            Should -Invoke -ModuleName CtsReliability Invoke-CtsTestNetworkGuest -Times 0 -ParameterFilter { $GuestSession.Session.VMId -eq $wrong.Session.VMId }
        }

        It 'rejects a guest whose computer name does not match' {
            (Get-GuestData $script:Net 'ctsRel-B').ComputerName = 'OTHER'
            $b = @((Get-Observation).Guests | Where-Object VmName -eq 'ctsRel-B')[0]
            $b.Ok | Should -BeFalse
            $b.Error | Should -Match 'does not match'
        }
    }

    Context 'host bridge and reachability evidence' {
        BeforeAll {
            function Get-HostIsolation {
                $observedHost = & (Get-Module CtsReliability) { param($t) Get-CtsTestNetworkHostObservation -Topology $t } $script:Net.Topology
                $result = Get-Isolation ([pscustomobject]@{ Topology = $script:Net.Topology; Host = $observedHost; Guests = $script:Net.Guests })
                [pscustomobject]@{ Bridge = $observedHost.Bridge; Isolation = $result }
            }
        }

        # The real cmdlet honors the caller's -ErrorAction; a mock body runs under the test file's preference instead,
        # so the mocks below write their errors with -ErrorAction Continue to stay non-terminating like the cmdlet.
        It 'treats only a CIM not-found binding error as an absent bridge (H5 clean)' {
            Mock -ModuleName CtsReliability Get-NetAdapterBinding { Write-Error -Message 'No MSFT_NetAdapterBindingSettingData objects found' -ErrorId 'CmdletizationQuery_NotFound,Get-NetAdapterBinding' -Category ObjectNotFound -ErrorAction Continue }
            $observed = Get-HostIsolation
            $observed.Bridge.Ok | Should -BeTrue
            @($observed.Bridge.Data).Count | Should -Be 0
            $observed.Isolation.Status | Should -Be 'Isolated'
        }

        It 'gives InsufficientEvidence (H5) when the bridge binding query fails with <Case>' -ForEach @(
            @{ Case = 'access denied'; ErrorId = 'HRESULT 0x80041003,Get-NetAdapterBinding'; Category = 'PermissionDenied' }
            @{ Case = 'the not-found ID in another category'; ErrorId = 'CmdletizationQuery_NotFound,Get-NetAdapterBinding'; Category = 'InvalidOperation' }
            @{ Case = 'another ID in the ObjectNotFound category'; ErrorId = 'Windows System Error 1168,Get-NetAdapterBinding'; Category = 'ObjectNotFound' }
        ) {
            $script:BindingError = @{ ErrorId = $ErrorId; Category = $Category }
            Mock -ModuleName CtsReliability Get-NetAdapterBinding { Write-Error -Message 'binding query failed' -ErrorId $script:BindingError.ErrorId -Category $script:BindingError.Category -ErrorAction Continue }
            $observed = Get-HostIsolation
            $observed.Bridge.Ok | Should -BeFalse
            $observed.Isolation.Status | Should -Be 'InsufficientEvidence'
            @($observed.Isolation.Insufficient | ForEach-Object Rule) | Should -Be @('H5')
        }

        It 'blocks (H5) when the bridge is bound to the management vNIC' {
            Mock -ModuleName CtsReliability Get-NetAdapterBinding { [pscustomobject]@{ Name = 'vEthernet (ctsRel-Mgmt)'; ComponentID = 'ms_bridge'; Enabled = $true } }
            $observed = Get-HostIsolation
            $observed.Isolation.Status | Should -Be 'Blocked'
            @(Get-Rules $observed.Isolation) | Should -Be @('H5')
        }

        It 'gives InsufficientEvidence, not Reachable, when a route to the peer has no unique source address' {
            Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest {
                $vmName = [string]$GuestSession.Target
                $data = New-ReachData $vmName ([string]$ArgumentList[4]) ([string]$ArgumentList[5])
                if ($vmName -eq 'ctsRel-A') { $data.Route.Routes[0].SourceAddress = $null }
                $data
            }
            $sessions = @{}
            foreach ($n in 'ctsRel-A', 'ctsRel-B') { $sessions[$n] = [pscustomobject]@{ Target = $n } }
            $reach = & (Get-Module CtsReliability) { param($t, $s) Test-CtsTestNetworkReachability -Topology $t -AddressFamily IPv6 -Sessions $s -TimeoutSeconds 5 } $script:Net.Topology $sessions
            $reach.Status | Should -Be 'InsufficientEvidence'
            $a = @($reach.Results | Where-Object From -eq 'ctsRel-A')
            $a.Count | Should -Be 1
            $a[0].Outcome | Should -Be 'Insufficient'
            $a[0].Detail | Should -Be 'Route lookup failed: No unique source address on interface 11.'
            @($reach.Results | Where-Object From -eq 'ctsRel-B' | ForEach-Object Outcome) | Should -Be @('Reachable')
        }
    }

    Context 'plan, apply and verify' {
        It 'repairs a missing IPv6 address end to end, journals exactly that add and changes nothing on the host' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            $saved.Plan.status | Should -Be 'ApplyRequired'
            $result = Invoke-Apply $saved
            $result.Status | Should -Be 'Ready'
            $result.Readiness.Status | Should -Be 'Ready'
            $result.Isolation.Status | Should -Be 'Isolated'
            $result.Reachability.Status | Should -Be 'Reachable'
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'verify', 'final')
            $journal[0].planSha256 | Should -Be $saved.Hash.ToUpperInvariant()
            $journal[1].vmName | Should -Be 'ctsRel-A'
            $journal[1].step.add.address | Should -Be 'fd00:1::1'
            @($journal[1].step.remove).Count | Should -Be 0
            $journal[2].result.Outcome | Should -Be 'Completed'
            $journal[4].status | Should -Be 'Ready'
            & (Get-Module CtsReliability) { param($p) Get-CtsTestNetworkJournalState -Path $p } $script:JournalPath | Should -Be 'Ready'
            @($script:Applied | ForEach-Object Operation) | Should -Be @('TestNetworkAddress')
            foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
        }

        It 'refuses <Case> before creating a journal or changing a guest' -ForEach @(
            @{ Case = 'a wrong hash'; Message = '*does not match the plan file*'; Act = { param($s) Invoke-Apply $s -Hash ('0' * 64) } }
            @{ Case = 'an edited plan'; Message = '*does not match the plan file*'; Act = { param($s) [IO.File]::AppendAllText($s.Path, ' '); Invoke-Apply $s } }
            @{ Case = 'a malformed hash'; Message = '*64-character SHA-256*'; Act = { param($s) Invoke-Apply $s -Hash 'abc' } }
            @{ Case = 'the other family'; Message = '*is for IPv6, not IPv4*'; Act = { param($s) Invoke-Apply $s -Family IPv4 } }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            $journal = Join-Path $TestDrive "refused-$([guid]::NewGuid()).jsonl"
            $script:JournalPath = $journal
            { & $Act $saved } | Should -Throw $Message
            $script:Applied.Count | Should -Be 0
        }

        It 'refuses a <Status> plan' -ForEach @(
            @{ Status = 'NoChange'; Message = '*use -Verify*' }
            @{ Status = 'Blocked'; Message = '*only ApplyRequired*' }
        ) {
            if ($Status -eq 'Blocked') { @((Get-GuestData $script:Net 'ctsRel-A').Adapters.Data | Where-Object Name -eq 'NIC-AB')[0].Name = 'Ethernet 3' }
            $saved = New-PlanFile
            $saved.Plan.status | Should -Be $Status
            { Invoke-Apply $saved } | Should -Throw $Message
            $script:Applied.Count | Should -Be 0
        }

        It 'changes guests only with -Apply' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            { Set-CtsTestNetwork -Definition $script:Definition -AddressFamily IPv6 -PlanPath $saved.Path -ApprovedPlanSha256 $saved.Hash -EvidencePath (Join-Path $TestDrive 'x.jsonl') -Credential $script:Credential } |
                Should -Throw '*only with -Apply*'
            $script:Applied.Count | Should -Be 0
        }

        It 'refuses and journals <Case> with no guest change' -ForEach @(
            @{ Case = 'drift since the plan'; Reason = '*Observed operations differ*'; Mutate = { Add-SectionItem (Get-GuestData $script:Net 'ctsRel-B').Addresses (New-Address 11 'NIC-BA' 'fd00:1::77' 64) } }
            @{ Case = 'a new P blocker'; Reason = 'P1 *'; Mutate = { @((Get-GuestData $script:Net 'ctsRel-B').Adapters.Data | Where-Object Name -eq 'NIC-BA')[0].Name = 'Ethernet 3' } }
            @{ Case = 'a new isolation blocker'; Reason = 'G2 *'; Mutate = { Add-SectionItem (Get-GuestData $script:Net 'ctsRel-B').Routes (New-Route 10 'NIC-Mgmt' '0.0.0.0/0' '192.168.250.1' 'ActiveStore' 'NetMgmt') } }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            & $Mutate
            $result = Invoke-Apply $saved
            $result.Status | Should -Be 'Blocked'
            @($result.Refusal | Where-Object { $_ -like $Reason }).Count | Should -BeGreaterThan 0
            $script:Applied.Count | Should -Be 0
            @(Get-Journal $script:JournalPath | ForEach-Object type) | Should -Be @('start', 'refused', 'final')
        }

        It 'stops with no change when the journal path exists' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            $journal = Join-Path $TestDrive "existing-$([guid]::NewGuid()).jsonl"
            Set-Content -LiteralPath $journal -Value 'keep'
            { Invoke-Apply $saved -Journal $journal } | Should -Throw '*already exists*'
            Get-Content -LiteralPath $journal | Should -Be 'keep'
            $script:Applied.Count | Should -Be 0
            # Only the plan's observation opened sessions (A and B); the apply stopped before opening any.
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 2 -Exactly
        }

        It 'stops with no change when the journal cannot be <Case>' -ForEach @(
            @{ Case = 'created'; Function = 'New-CtsTestNetworkFile' }
            @{ Case = 'written'; Function = 'Add-CtsTestNetworkJournalRecord' }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            Mock -ModuleName CtsReliability $Function { throw 'disk full' }
            { Invoke-Apply $saved } | Should -Throw '*disk full*'
            $script:Applied.Count | Should -Be 0
        }

        It 'records the prior RemoteAccess configuration, then intent and result per step, GR1 first' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            Set-RemoteAccess $script:Net 'ctsRel-A' @(New-Svc 'RemoteAccess' 'Stopped' 2 1)
            $saved = New-PlanFile
            $saved.Plan.isolation.Status | Should -Be 'RemediationPlanned'
            (Invoke-Apply $saved).Status | Should -Be 'Ready'
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'intent', 'result', 'verify', 'final')
            $prior = @($journal[0].prior.guestSteps)[0].services[0]
            $prior.Start | Should -Be 2
            $prior.DelayedAutostart | Should -Be 1
            @($journal[0].prior.vms | ForEach-Object vmId) | Should -Be @([string](Get-VmGuid 'ctsRel-A'), [string](Get-VmGuid 'ctsRel-B'))
            @($journal | Where-Object type -eq 'intent' | ForEach-Object { $_.step.kind }) | Should -Be @('GR1', 'Address')
        }

        It 'gives Unknown when <Case>' -ForEach @(
            @{ Case = 'the second step does not complete'; Second = 'Unknown' }
            @{ Case = 'the second step is refused after the first completed'; Second = 'Refused' }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            Remove-GuestAddress $script:Net 'ctsRel-B' 'fd00:1::2'
            $script:Second = $Second
            $script:OnApply = { param($VmName, $Step) if ($VmName -eq 'ctsRel-B') { [pscustomobject]@{ Outcome = $script:Second; Detail = 'x' } } else { Invoke-FakeStep $VmName $Step } }
            $result = Invoke-Apply (New-PlanFile)
            $result.Status | Should -Be 'Unknown'
            (Get-Journal $script:JournalPath)[-1].status | Should -Be 'Unknown'
        }

        It 'gives Blocked when the first step is refused' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $script:OnApply = { param($VmName, $Step) [pscustomobject]@{ Outcome = 'Refused'; Detail = 'changed' } }
            (Invoke-Apply (New-PlanFile)).Status | Should -Be 'Blocked'
        }

        It 'stops at the refusal and gives Blocked without invoking a later guest' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            Remove-GuestAddress $script:Net 'ctsRel-B' 'fd00:1::2'
            $script:OnApply = { param($VmName, $Step) if ($VmName -eq 'ctsRel-A') { [pscustomobject]@{ Outcome = 'Refused'; Detail = 'changed' } } else { Invoke-FakeStep $VmName $Step } }
            $result = Invoke-Apply (New-PlanFile)
            @($script:Applied | ForEach-Object VmName) | Should -Be @('ctsRel-A')
            $result.Status | Should -Be 'Blocked'
        }

        It 'stops and gives Unknown without invoking a later guest when <Case>' -ForEach @(
            @{ Case = 'the first guest step ends Unknown'; Running = $false; Expected = @('ctsRel-A') }
            @{ Case = 'the first guest completed a step and then refused one'; Running = $true; Expected = @('ctsRel-A', 'ctsRel-A') }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            Remove-GuestAddress $script:Net 'ctsRel-B' 'fd00:1::2'
            if ($Running) { Set-RemoteAccess $script:Net 'ctsRel-A' @(New-Svc 'RemoteAccess' 'Running' 2) }
            $script:AddressOutcome = if ($Running) { 'Refused' } else { 'Unknown' }
            $script:OnApply = {
                param($VmName, $Step)
                if ($VmName -eq 'ctsRel-A' -and $Step.kind -eq 'Address') { [pscustomobject]@{ Outcome = $script:AddressOutcome; Detail = 'x' } }
                else { Invoke-FakeStep $VmName $Step }
            }
            $result = Invoke-Apply (New-PlanFile)
            @($script:Applied | ForEach-Object VmName) | Should -Be $Expected
            $result.Status | Should -Be 'Unknown'
        }

        It 'runs no address step on a guest whose GR1 ended Unknown' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            Set-RemoteAccess $script:Net 'ctsRel-A' @(New-Svc 'RemoteAccess' 'Running' 2)
            $script:OnApply = { param($VmName, $Step) if ($Step.kind -eq 'GR1') { [pscustomobject]@{ Outcome = 'Unknown'; Detail = 'Stop-Service failed' } } else { Invoke-FakeStep $VmName $Step } }
            $result = Invoke-Apply (New-PlanFile)
            $result.Status | Should -Be 'Unknown'
            @($script:Applied | Where-Object VmName -eq 'ctsRel-A' | ForEach-Object Operation) | Should -Be @('TestNetworkGR1')
        }

        It 'keeps the journal and appends Unknown when verification throws after a change' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            Mock -ModuleName CtsReliability Test-CtsTestNetworkReadiness { throw 'verify failed' }
            { Invoke-Apply $saved } | Should -Throw '*verify failed*'
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'final')
            $journal[-1].status | Should -Be 'Unknown'
        }

        It 'blocks verification when RemoteAccess is re-enabled after apply' {
            Set-RemoteAccess $script:Net 'ctsRel-B' @(New-Svc 'RemoteAccess' 'Running' 2)
            $isolation = Get-Isolation $script:Net
            $isolation.Status | Should -Be 'Blocked'
            @(Get-Rules $isolation) | Should -Be @('G7')
        }

        It 'reads a journal with no final record as Unknown' {
            $path = Join-Path $TestDrive 'partial.jsonl'
            [IO.File]::WriteAllText($path, "{`"type`":`"start`"}`n{`"type`":`"intent`"}`n")
            & (Get-Module CtsReliability) { param($p) Get-CtsTestNetworkJournalState -Path $p } $path | Should -Be 'Unknown'
        }

        It 'never overwrites a plan file' {
            $plan = [pscustomobject]@{ schema = 'ctsReliability.testNetworkPlan/1' }
            $path = Join-Path $TestDrive 'once.json'
            $first = Save-CtsTestNetworkPlan -Plan $plan -Path $path
            { Save-CtsTestNetworkPlan -Plan $plan -Path $path } | Should -Throw '*already exists*'
            $first.ApprovalSha256 | Should -Match '^[0-9A-F]{64}$'
        }
    }
}

Describe 'guest RemoteAccess remediation (GR1)' {
    BeforeAll {
        function New-Services([string]$Status, [int]$Start, [int]$Delayed = 0, [switch]$Chain) {
            $services = @{ RemoteAccess = @{ Status = $Status; Start = $Start; Delayed = $Delayed; Depth = 0; Dependents = @() } }
            if ($Chain) {
                $services.RemoteAccess.Dependents = @('DepA')
                $services.DepA = @{ Status = $Status; Start = 3; Delayed = 0; Depth = 1; Dependents = @('DepB') }
                $services.DepB = @{ Status = $Status; Start = 2; Delayed = 1; Depth = 2; Dependents = @() }
            }
            $services
        }
        function Get-GR1Step($Services) {
            $fixture = New-Fixture -Families IPv4
            Set-RemoteAccess $fixture 'ctsRel-A' @(foreach ($name in $Services.Keys) { $s = $Services[$name]; New-Svc $name $s.Status $s.Start $s.Delayed $s.Depth })
            $steps = @((Get-Change $fixture 'IPv4').GuestSteps)
            if ($steps.Count) { ConvertTo-Json -InputObject $steps[0] -Depth 8 | ConvertFrom-Json }
        }
        # Runs the real apply script locally against fake service cmdlets; Calls records each mutation in order.
        function Invoke-FakeGR1($Step, $Services, [scriptblock]$OnStop, [string]$ThrowOnStop) {
            # The apply script has its own $services local; the fakes use distinct names so they see the test state.
            $fakeServices = $Services
            $fakeCalls = [System.Collections.Generic.List[string]]::new()
            function New-FakeService([string]$Name) { [pscustomobject]@{ Name = $Name; Status = $fakeServices[$Name].Status; DependentServices = @($fakeServices[$Name].Dependents | ForEach-Object { New-FakeService $_ }) } }
            function Get-Service { param([string]$Name) New-FakeService $Name }
            function Get-ItemProperty {
                param([string]$LiteralPath)
                $s = $fakeServices[(Split-Path -Leaf $LiteralPath)]
                $o = [pscustomobject]@{ Start = $s.Start }
                if ($s.Delayed) { $o | Add-Member -NotePropertyName DelayedAutostart -NotePropertyValue $s.Delayed }
                $o
            }
            function Set-Service { param([string]$Name, [string]$StartupType, [switch]$Force) $fakeCalls.Add("Set-Service $Name $StartupType$(if ($Force) { ' -Force' })"); if ($StartupType -eq 'Disabled') { $fakeServices[$Name].Start = 4 } }
            function Stop-Service {
                param([string]$Name, [switch]$Force)
                $fakeCalls.Add("Stop-Service $Name$(if ($Force) { ' -Force' })")
                if ($Name -eq $ThrowOnStop) { throw 'Stop failed' }
                $fakeServices[$Name].Status = 'Stopped'
                if ($OnStop) { & $OnStop $Name $fakeServices }
            }
            function Start-Service { $fakeCalls.Add('Start-Service') }
            function Start-Sleep { param([int]$Milliseconds) }
            $apply = [scriptblock]::Create((& (Get-Module CtsReliability) { $script:CtsTestNetworkApplyScript }).ToString())
            $result = & $apply $Step 0
            [pscustomobject]@{ Result = $result; Calls = @($fakeCalls) }
        }
    }
    BeforeEach { Set-NoRoutePatterns @($script:L0Fixture) }

    It 'plans <Plan> for RemoteAccess <Status> with Start=<Start>' -ForEach @(
        @{ Status = 'Stopped'; Start = 2; Delayed = 0; Chain = $false; Plan = 'disable only'; Disable = $true; Stop = $false; Deps = @() }
        @{ Status = 'Stopped'; Start = 2; Delayed = 1; Chain = $false; Plan = 'disable only (delayed auto)'; Disable = $true; Stop = $false; Deps = @() }
        @{ Status = 'Stopped'; Start = 3; Delayed = 0; Chain = $false; Plan = 'disable only'; Disable = $true; Stop = $false; Deps = @() }
        @{ Status = 'Running'; Start = 2; Delayed = 0; Chain = $true; Plan = 'disable, then dependents deepest first, then stop'; Disable = $true; Stop = $true; Deps = @('DepB', 'DepA') }
        @{ Status = 'Running'; Start = 4; Delayed = 0; Chain = $true; Plan = 'dependents, then stop'; Disable = $false; Stop = $true; Deps = @('DepB', 'DepA') }
    ) {
        $services = New-Services $Status $Start $Delayed -Chain:$Chain
        $step = Get-GR1Step $services
        $step.disable | Should -Be $Disable
        $step.stopRemoteAccess | Should -Be $Stop
        @($step.dependentsToStop) | Should -Be $Deps
        @($step.services | Where-Object Name -eq 'RemoteAccess')[0].DelayedAutostart | Should -Be $Delayed
        $fixture = New-Fixture -Families IPv4
        Set-RemoteAccess $fixture 'ctsRel-A' @(foreach ($name in $services.Keys) { $s = $services[$name]; New-Svc $name $s.Status $s.Start $s.Delayed $s.Depth })
        (Get-Isolation $fixture @((Get-Change $fixture 'IPv4').GuestSteps)).Status | Should -Be 'RemediationPlanned'
    }

    It 'plans no GR1 when RemoteAccess is Stopped and Disabled' {
        Get-GR1Step (New-Services 'Stopped' 4) | Should -BeNullOrEmpty
        $fixture = New-Fixture -Families IPv4
        (Get-Isolation $fixture).Status | Should -Be 'Isolated'
    }

    It 'plans no GR1 and finds G7-Transitional for a transitional state' {
        $services = New-Services 'Running' 2 -Chain
        $services.DepA.Status = 'StopPending'
        Get-GR1Step $services | Should -BeNullOrEmpty
        $fixture = New-Fixture -Families IPv4
        Set-RemoteAccess $fixture 'ctsRel-A' @(foreach ($name in $services.Keys) { $s = $services[$name]; New-Svc $name $s.Status $s.Start $s.Delayed $s.Depth })
        @(Get-Rules (Get-Isolation $fixture)) | Should -Be @('G7-Transitional')
    }

    It 'runs <Expected> for RemoteAccess <Status> with Start=<Start>, and reaches Stopped and Disabled' -ForEach @(
        @{ Status = 'Running'; Start = 2; Delayed = 0; Chain = $true; Expected = @('Set-Service RemoteAccess Disabled', 'Stop-Service DepB', 'Stop-Service DepA', 'Stop-Service RemoteAccess') }
        @{ Status = 'Running'; Start = 4; Delayed = 0; Chain = $true; Expected = @('Stop-Service DepB', 'Stop-Service DepA', 'Stop-Service RemoteAccess') }
        @{ Status = 'Stopped'; Start = 2; Delayed = 1; Chain = $false; Expected = @('Set-Service RemoteAccess Disabled') }
        @{ Status = 'Stopped'; Start = 3; Delayed = 0; Chain = $false; Expected = @('Set-Service RemoteAccess Disabled') }
    ) {
        $services = New-Services $Status $Start $Delayed -Chain:$Chain
        $run = Invoke-FakeGR1 (Get-GR1Step $services) $services
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Calls | Should -Be $Expected
        $services.RemoteAccess.Status | Should -Be 'Stopped'
        $services.RemoteAccess.Start | Should -Be 4
        if ($Chain) { $services.DepA.Start | Should -Be 3; $services.DepB.Start | Should -Be 2; $services.DepB.Delayed | Should -Be 1 }
    }

    It 'gives Unknown when a dependent startup type changes during apply' {
        $services = New-Services 'Running' 2 -Chain
        $step = Get-GR1Step $services
        $run = Invoke-FakeGR1 $step $services { param($name, $s) if ($name -eq 'DepA') { $s.DepA.Start = 4 } }
        $run.Result.Outcome | Should -Be 'Unknown'
    }

    It 'records a dependent the plan does not stop and gives <Outcome> when its startup type <Case>' -ForEach @(
        @{ Case = 'is unchanged'; Outcome = 'Completed'; OnStop = $null }
        @{ Case = 'changes during apply'; Outcome = 'Unknown'; OnStop = { param($name, $s) if ($name -eq 'DepA') { $s.DepB.Start = 4 } } }
    ) {
        $services = New-Services 'Running' 2 -Chain
        $services.DepB.Status = 'Stopped'
        $step = Get-GR1Step $services
        @($step.dependentsToStop) | Should -Be @('DepA')
        $run = Invoke-FakeGR1 $step $services $OnStop
        $run.Result.Outcome | Should -Be $Outcome
        $run.Calls | Should -Not -Contain 'Stop-Service DepB'
        if ($Outcome -eq 'Completed') { @($run.Result.After | Where-Object Name -eq 'DepB')[0].Status | Should -Be 'Stopped' }
    }

    It 'gives Unknown when Stop-Service throws after the disable' {
        $services = New-Services 'Running' 2 -Chain
        $run = Invoke-FakeGR1 (Get-GR1Step $services) $services -ThrowOnStop 'DepA'
        $run.Result.Outcome | Should -Be 'Unknown'
        $run.Calls | Should -Be @('Set-Service RemoteAccess Disabled', 'Stop-Service DepB', 'Stop-Service DepA')
    }

    It 'refuses with no change when a dependent is <Case> at apply' -ForEach @(
        @{ Case = 'new'; Mutate = { param($s) $s.DepB.Dependents = @('DepC'); $s.DepC = @{ Status = 'Running'; Start = 3; Delayed = 0; Depth = 3; Dependents = @() } } }
        @{ Case = 'missing'; Mutate = { param($s) $s.DepA.Dependents = @(); $s.Remove('DepB') } }
        @{ Case = 'changed'; Mutate = { param($s) $s.DepA.Start = 2 } }
    ) {
        $services = New-Services 'Running' 2 -Chain
        $step = Get-GR1Step $services
        & $Mutate $services
        $run = Invoke-FakeGR1 $step $services
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Calls.Count | Should -Be 0
    }
}

Describe 'guest address step' {
    BeforeAll {
        function Invoke-FakeAddress($Step, [object[]]$Current, [string]$AdapterName = 'NIC-AB') {
            $fakeAdapterName = $AdapterName
            $fakeCalls = [System.Collections.Generic.List[string]]::new()
            $fakeAddresses = [System.Collections.Generic.List[object]]::new()
            foreach ($a in $Current) { $fakeAddresses.Add($a) }
            function Get-NetAdapter { [CmdletBinding()] param([switch]$IncludeHidden) [pscustomobject]@{ Name = $fakeAdapterName; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 11 } }
            function Get-NetIPAddress {
                [CmdletBinding()] param([int]$InterfaceIndex, [string]$AddressFamily, [string]$IPAddress)
                @($fakeAddresses | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex -and (-not $AddressFamily -or $_.AddressFamily -eq $AddressFamily) -and (-not $IPAddress -or $_.IPAddress -eq $IPAddress) })
            }
            function New-NetIPAddress {
                [CmdletBinding()] param([int]$InterfaceIndex, [string]$IPAddress, [int]$PrefixLength)
                $fakeCalls.Add("New-NetIPAddress $InterfaceIndex $IPAddress $PrefixLength")
                $fakeAddresses.Add((New-Address $InterfaceIndex 'NIC-AB' $IPAddress $PrefixLength))
            }
            function Remove-NetIPAddress {
                [CmdletBinding(SupportsShouldProcess)] param([int]$InterfaceIndex, [string]$IPAddress)
                $fakeCalls.Add("Remove-NetIPAddress $InterfaceIndex $IPAddress")
                foreach ($a in @($fakeAddresses | Where-Object IPAddress -eq $IPAddress)) { $null = $fakeAddresses.Remove($a) }
            }
            function Start-Sleep { param([int]$Milliseconds) }
            $apply = [scriptblock]::Create((& (Get-Module CtsReliability) { $script:CtsTestNetworkApplyScript }).ToString())
            [pscustomobject]@{ Result = (& $apply $Step 0); Calls = @($fakeCalls) }
        }
        function Get-AddressStep([object[]]$Extra = @()) {
            $fixture = New-Fixture -Families IPv4
            foreach ($a in $Extra) { Add-SectionItem (Get-GuestData $fixture 'ctsRel-A').Addresses $a }
            Add-SectionItem (Get-GuestData $fixture 'ctsRel-B').Addresses (New-Address 11 'NIC-BA' 'fd00:1::2' 64)
            ConvertTo-Json -InputObject @((Get-Change $fixture 'IPv6').Operations)[0] -Depth 8 | ConvertFrom-Json
        }
    }

    It 'adds the missing planned address and nothing else' {
        $run = Invoke-FakeAddress (Get-AddressStep) @((New-Address 11 'NIC-AB' 'fe80::11' 64 'WellKnown' 'Link'))
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Calls | Should -Be @('New-NetIPAddress 11 fd00:1::1 64')
    }

    It 'removes the unplanned address before adding the planned one' {
        $wrong = New-Address 11 'NIC-AB' 'fd00:1::5' 64
        $run = Invoke-FakeAddress (Get-AddressStep @($wrong)) @($wrong)
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Calls | Should -Be @('Remove-NetIPAddress 11 fd00:1::5', 'New-NetIPAddress 11 fd00:1::1 64')
    }

    It 'refuses with no change when <Case>' -ForEach @(
        @{ Case = 'the test NIC was renamed'; Adapter = 'Ethernet 3'; Current = @() }
        @{ Case = 'an address appeared since the plan'; Adapter = 'NIC-AB'; Current = @(@{ Address = 'fd00:1::9' }) }
    ) {
        $current = @($Current | ForEach-Object { New-Address 11 'NIC-AB' $_.Address 64 })
        $run = Invoke-FakeAddress (Get-AddressStep) $current $Adapter
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Calls.Count | Should -Be 0
    }
}

Describe 'guest script API contract' {
    It 'uses Win32_PingStatus properties and cmdlet parameters that exist' {
        $class = Get-CimClass -ClassName Win32_PingStatus -ErrorAction SilentlyContinue
        if (-not $class) { Set-ItResult -Skipped -Because 'Not run: Win32_PingStatus is not available here.'; return }
        foreach ($name in 'Address', 'Timeout', 'StatusCode', 'ProtocolAddress') { @($class.CimClassProperties | ForEach-Object Name) | Should -Contain $name }
        $required = 'Find-NetRoute', 'Get-NetNeighbor', 'Get-NetIPAddress', 'Get-NetRoute', 'Get-NetIPInterface', 'Set-Service', 'Stop-Service'
        $checked = $required + @('Get-NetAdapter', 'Get-NetAdapterBinding', 'Get-NetFirewallRule', 'Get-DnsClientServerAddress', 'Get-CimInstance', 'Get-Service', 'New-NetIPAddress', 'Remove-NetIPAddress')
        $missing = @($checked | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
        if ($missing) { Set-ItResult -Skipped -Because "Not run: $($missing -join ', ') not available here."; return }
        $scripts = & (Get-Module CtsReliability) { $script:CtsTestNetworkGuestScript; $script:CtsTestNetworkApplyScript }
        $used = @{}
        $bad = foreach ($sb in $scripts) {
            foreach ($command in $sb.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = $command.GetCommandName()
                if ($checked -notcontains $name) { continue }
                $used[$name] = $true
                $meta = Get-Command $name
                $known = @($meta.Parameters.Keys) + @($meta.Parameters.Values | ForEach-Object { $_.Aliases })
                foreach ($p in $command.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] }) {
                    if ($known -notcontains $p.ParameterName) { "$name -$($p.ParameterName)" }
                }
            }
        }
        @($bad) | Should -BeNullOrEmpty
        foreach ($name in $required) { $used.ContainsKey($name) | Should -BeTrue -Because "$name is part of the contract" }
    }

    It 'has no Start-Service or restore path in the test network code' {
        $path = Join-Path $PSScriptRoot '..\src\TestNetwork.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $path).Path, [ref]$null, [ref]$null)
        $names = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        $names | Should -Not -Contain 'Start-Service'
        $names | Should -Not -Contain 'Restart-Service'
        $names | Should -Not -Contain 'Resume-Service'
    }
}
