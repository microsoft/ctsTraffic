#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    # The module's own reviewed patterns, captured before any test replaces them.
    $script:ShippedNoRoutePatterns = & (Get-Module CtsReliability) { @($script:CtsNoRoutePatterns) }
    # Pinned to an in-memory 2-VM lab; the checked-in lab.v1.json declares 3 VMs.
    $script:Definition = New-CtsTestLab -VmCount 2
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

    # The cross-link evidence a clean guest reports for the topology's probe plan: no route toward a link the VM is not
    # on (and no echo reply), an on-link route toward the other link's peer address, and a source-pinned lookup that is
    # Skipped while the source is not assigned and has no route otherwise.
    function New-CrossLinkEvidence($Vm, $Topology, [string[]]$Assigned) {
        $plan = & (Get-Module CtsReliability) { param($t, $v) Get-CtsTestNetworkProbePlan -Topology $t -Vm $v } $Topology $Vm
        $probes = @(); $pinned = @(); $active = @()
        $seen = @{}
        foreach ($entry in $plan.Entries) {
            if ($entry.Role -eq 'NonAttached') {
                if (-not $seen.ContainsKey($entry.Destination)) { $probes += New-NoRouteProbe $entry.Destination; $seen[$entry.Destination] = $true }
                $active += [pscustomobject]@{ Destination = $entry.Destination; Ok = $true; Replied = $false; ExitCode = 1 }
            }
            elseif ($entry.Role -eq 'Attached') {
                $position = 0
                foreach ($nic in $Vm.TestNics) { if ((([string]$nic.MacAddress -replace '[^0-9A-Fa-f]','').ToUpperInvariant()) -eq $entry.ToMac) { break }; $position++ }
                $nic = $Vm.TestNics[$position]
                $family = $entry.Family
                $source = if ($family -eq 'IPv6') { $nic.IPv6Address } else { $nic.IPv4Address }
                $length = if ($family -eq 'IPv6') { $nic.IPv6Prefix } else { $nic.IPv4Prefix }
                $probes += [pscustomobject]@{ Destination = $entry.Destination; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                    Routes = @([pscustomobject]@{ InterfaceIndex = (11 + $position); InterfaceAlias = $nic.Name; DestinationPrefix = (Get-Prefix $source $length); NextHop = $(if ($family -eq 'IPv6') { '::' } else { '0.0.0.0' }); SourceAddress = $source }) }
            }
            else {
                $record = if ($Assigned -contains $entry.Source) {
                    $r = New-NoRouteProbe $entry.Destination; $r | Add-Member -NotePropertyName Source -NotePropertyValue $entry.Source; $r | Add-Member -NotePropertyName Skipped -NotePropertyValue $false -PassThru
                }
                else { [pscustomobject]@{ Destination = $entry.Destination; Source = $entry.Source; Skipped = $true; Completed = $false; Routes = @() } }
                $pinned += $record
            }
        }
        [pscustomobject]@{ Probes = $probes; Pinned = $pinned; Active = $active }
    }
    # A clean Observe-mode guest record: management NIC (ifIndex 10, IPv4 only, IPv6 unbound) and test NICs
    # (ifIndex 11, 12, ...) with the declared addresses for the requested families, on-link routes only.
    function Get-DeclaredPairs($Nic, [string]$Family) {
        $entries = & (Get-Module CtsReliability) { param($n, $f) Get-CtsTestNicAddresses -Nic $n -AddressFamily $f } $Nic $Family
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($e in $entries) { $list.Add(@([string]$e.Address, [int]$e.PrefixLength)) }
        , $list.ToArray()
    }
    function New-GuestData($Vm, [string[]]$Families, $Topology) {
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
            $declared = { param($Family) @(& (Get-Module CtsReliability) { param($n, $f) Get-CtsTestNicAddresses -Nic $n -AddressFamily $f } $nic $Family | ForEach-Object { , @([string]$_.Address, [int]$_.PrefixLength) }) }
            if ($mgmt) { $pairs += , @([string]$nic.IPv4Address, [int]$nic.IPv4Prefix) }
            elseif ($Families -contains 'IPv4') { foreach ($p in (Get-DeclaredPairs $nic 'IPv4')) { $pairs += , $p } }
            if (-not $mgmt) {
                $ifs += New-IpInterface $index $nic.Name 'IPv6'
                $addresses += New-Address $index $nic.Name "fe80::$index" 64 'WellKnown' 'Link'
                $routes += New-Route $index $nic.Name 'fe80::/64'
                $routes += New-Route $index $nic.Name 'ff00::/8'
                if ($Families -contains 'IPv6') { foreach ($p in (Get-DeclaredPairs $nic 'IPv6')) { $pairs += , $p } }
            }
            $prefixSeen = @{}
            foreach ($pair in $pairs) {
                $addresses += New-Address $index $nic.Name $pair[0] $pair[1]
                # Windows keeps one on-link route per prefix however many addresses share it.
                $prefix = Get-Prefix $pair[0] $pair[1]
                if (-not $prefixSeen.ContainsKey($prefix)) { $routes += New-Route $index $nic.Name $prefix; $prefixSeen[$prefix] = $true }
                $hostLength = if ($pair[0].Contains(':')) { 128 } else { 32 }
                $routes += New-Route $index $nic.Name "$($pair[0])/$hostLength"
            }
            $index++
        }
        $cross = New-CrossLinkEvidence $Vm $Topology @($addresses | ForEach-Object IPAddress)
        [pscustomobject]@{
            ComputerName = $Vm.ComputerName; CapturedUtc = '2026-01-01T00:00:00.0000000Z'; Mode = 'Observe'
            Adapters = New-Section $adapters; IpInterfaces = New-Section $ifs; Addresses = New-Section $addresses; Routes = New-Section $routes
            Dns = New-Section @(); Ipv6Bindings = New-Section $bindings
            NdRules = New-Section @([pscustomobject]@{ Name = 'CoreNet-ICMP6-NDA-In'; Enabled = 'True' }, [pscustomobject]@{ Name = 'CoreNet-ICMP6-NDS-In'; Enabled = 'True' })
            Firewall = New-Section @([pscustomobject]@{ Item = 'Firewall'; Status = 'Compliant' })
            Probes = @((New-NoRouteProbe '192.0.2.1'), (New-NoRouteProbe '2001:db8::1'), (New-NoRouteProbe 'fd00:ffff::1')) + @($cross.Probes)
            PinnedProbes = @($cross.Pinned); ActiveProbes = @($cross.Active)
            FirewallRules = New-Section @()
            FirewallProfiles = New-Section @('Domain', 'Private', 'Public' | ForEach-Object { [pscustomobject]@{ Name = $_; Enabled = 'True'; DefaultInboundAction = 'Block'; DisabledInterfaceAliases = @() } })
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
    function New-Fixture([int]$VmCount = 2, [string[]]$Families = @('IPv4', 'IPv6'), $Definition) {
        if (-not $Definition) { $Definition = $script:Definition }
        $topology = Get-CtsLabTopology -Definition $Definition -VmCount $VmCount
        $guests = foreach ($vm in $topology.Vms) {
            [pscustomobject]@{
                VmName = $vm.Name; ComputerName = $vm.ComputerName; VmId = [string](Get-VmGuid $vm.Name); State = 'Running'
                Ok = $true; Error = $null; SessionSource = 'Caller'; TestPorts = @(); Data = (New-GuestData $vm $Families $topology)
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
    function Get-Journal([string]$Path) { @(Get-Content -LiteralPath $Path -Encoding UTF8 | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json }) }
    # The Hyper-V host probe and guard scripts the host passes to every apply step (the guest never defaults them).
    function Get-GuardScripts { & (Get-Module CtsReliability) { [pscustomobject]@{ Probe = $script:CtsHyperVHostProbeScript; Guard = $script:CtsHyperVGuardScript } } }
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

    It 'accepts a zoned link-local target' {
        InModuleScope CtsReliability {
            $target = ConvertTo-CtsLinkLocalTarget -Address 'fe80::1%12' -InterfaceIndex 12
            $target.Address | Should -BeExactly 'fe80::1%12'
            $target.BareAddress | Should -BeExactly 'fe80::1'
            $target.ZoneId | Should -Be 12
        }
    }

    It 'rejects the link-local target <Address>' -ForEach @(
        @{ Address = '' }, @{ Address = 'fe80::1' }, @{ Address = 'fe80::1%0' }, @{ Address = 'fe80::1%012' }, @{ Address = 'fe80::1%Ethernet' }
        @{ Address = 'fe80::1%99999999999' }, @{ Address = 'fe80::1%4294967308' }, @{ Address = 'fe80::1%%12' }, @{ Address = 'fe80::1%12%12' }
        @{ Address = '[fe80::1%12]' }, @{ Address = 'fe80::1/64%12' }, @{ Address = 'fe80::1%12/64' }, @{ Address = ' fe80::1%12' }
        @{ Address = "fe80::1%12`n" }, @{ Address = 'FE80::1%12' }, @{ Address = 'fe80::A%12' }, @{ Address = 'fe80:0:0:0::1%12' }
        @{ Address = 'fe80::0001%12' }, @{ Address = 'peer.example%12' }, @{ Address = 'fd00:1::1%12' }, @{ Address = 'ff02::1%12' }
        @{ Address = 'fe80:1::1%12' }, @{ Address = 'fe80::%12' }, @{ Address = 'fe80::1%13' }
    ) {
        InModuleScope CtsReliability -Parameters @{ Address = $Address } {
            param($Address)
            { ConvertTo-CtsLinkLocalTarget -Address $Address -InterfaceIndex 12 } | Should -Throw '*not a canonical link-local address*'
        }
    }

    It 'still rejects a zoned link-local address as a routable test address' {
        InModuleScope CtsReliability { { ConvertTo-CtsTestAddress -Address 'fe80::1%12' } | Should -Throw '*not a canonical non-wildcard*' }
    }

    It 'selects planned address index 1 on both ends for <Family> and never falls back' -ForEach @(
        @{ Family = 'IPv4' }, @{ Family = 'IPv6' }
    ) {
        $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
        $call = @{ Topology = $topology; ServerVmName = 'ctsRel-A'; ClientVmName = 'ctsRel-B'; AddressFamily = $Family }
        $zero = Resolve-CtsTestEndpoint @call
        $one = Resolve-CtsTestEndpoint @call -Index 1
        $zero.Index | Should -Be 0
        $zero.Scope | Should -BeExactly 'Routable'
        $one.Index | Should -Be 1
        foreach ($end in 'Server', 'Client') {
            $nic = $topology.Vms[@('Server', 'Client').IndexOf($end)].TestNics[0]
            $planned = @($nic.Addresses | Where-Object { $_.Family -eq $Family -and $_.Index -eq 1 })[0].Address
            $one."${end}Address" | Should -Be ([Net.IPAddress]::Parse($planned).ToString())
            $one."${end}Address" | Should -Not -Be $zero."${end}Address"
        }
        $nic = $topology.Vms[1].TestNics[0]
        $nic.Addresses = @($nic.Addresses | Where-Object { -not ($_.Family -eq $Family -and $_.Index -eq 1) })
        { Resolve-CtsTestEndpoint @call -Index 1 } | Should -Throw '*at index 1*'
    }

    It 'returns NIC identities and no address literal for link-local scope' {
        $topology = Get-CtsLabTopology -Definition $script:Definition
        $call = @{ Topology = $topology; ServerVmName = 'ctsRel-A'; ClientVmName = 'ctsRel-B'; AddressFamily = 'IPv6'; Scope = 'LinkLocal' }
        $e = Resolve-CtsTestEndpoint @call
        $e.Scope | Should -BeExactly 'LinkLocal'
        $e.ServerAddress | Should -BeNullOrEmpty
        $e.ClientAddress | Should -BeNullOrEmpty
        $e.LinkPrefix | Should -BeExactly 'fe80::/64'
        $e.PrefixLength | Should -Be 64
        $e.ServerMac | Should -Not -BeNullOrEmpty
        ($e | ConvertTo-Json) | Should -Not -Match '%|fe80::[0-9a-f]'
        { Resolve-CtsTestEndpoint @call -Index 1 } | Should -Throw '*IPv6 and Index 0*'
        $call.AddressFamily = 'IPv4'
        { Resolve-CtsTestEndpoint @call } | Should -Throw '*IPv6 and Index 0*'
        $call.AddressFamily = 'IPv6'
        $topology.Vms[1].TestNics[0].MacAddress = $topology.Vms[0].TestNics[0].MacAddress
        { Resolve-CtsTestEndpoint @call } | Should -Throw '*two different MAC*'
        $topology.Vms[1].TestNics[0].MacAddress = ''
        { Resolve-CtsTestEndpoint @call } | Should -Throw '*two different MAC*'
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
        $op.adds.Count | Should -Be 1
        $op.adds[0].address | Should -Be 'fd00:1::1'
        $op.adds[0].prefixLength | Should -Be 64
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
        @($op[0].adds | ForEach-Object address) | Should -Be @('fd00:1::1')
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

    It 'blocks with V1 for the planned address when it is also present elsewhere: <Case>' -ForEach @(
        @{ Case = 'on another VM'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-B').Addresses (New-Address 11 'NIC-BA' 'fd00:1::1' 64) } }
        @{ Case = 'on a second interface of the same VM'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Addresses (New-Address 12 'NIC-X' 'fd00:1::1' 64) } }
        @{ Case = 'twice on the same interface'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' 'fd00:1::1' 64) } }
        @{ Case = 'on the same interface with another length'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' 'fd00:1::1' 48) } }
        @{ Case = 'on another VM, spelled differently'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-B').Addresses (New-Address 11 'NIC-BA' 'FD00:0001::1' 64) } }
    ) {
        $fixture = New-Fixture
        & $Mutate $fixture
        $result = Get-Readiness $fixture 'IPv6'
        $result.Status | Should -Be 'Blocked'
        @($result.Findings | Where-Object { $_.Rule -eq 'V1' -and $_.Scope -eq 'ctsRel-A' -and $_.Detail -like 'fd00:1::1/64 is not Preferred exactly once*' }).Count | Should -Be 1
        @($result.Findings | Where-Object { $_.Rule -eq 'V1' -and $_.Scope -eq 'ctsRel-B' }).Count | Should -Be 0
    }

    It 'blocks with V1 when the only copy of the planned address is not the planned one: <Case>' -ForEach @(
        @{ Case = 'it is on another interface of the same VM'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Addresses.Data | Where-Object IPAddress -eq 'fd00:1::1')[0].InterfaceIndex = 12 } }
        @{ Case = 'it moved to the same interface number on another VM'; Mutate = { param($f) Remove-GuestAddress $f 'ctsRel-A' 'fd00:1::1'; Add-SectionItem (Get-GuestData $f 'ctsRel-B').Addresses (New-Address 11 'NIC-BA' 'fd00:1::1' 64) } }
        @{ Case = 'it has another length'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Addresses.Data | Where-Object IPAddress -eq 'fd00:1::1')[0].PrefixLength = 48 } }
    ) {
        $fixture = New-Fixture
        & $Mutate $fixture
        $result = Get-Readiness $fixture 'IPv6'
        $result.Status | Should -Be 'Blocked'
        @($result.Findings | Where-Object { $_.Rule -eq 'V1' -and $_.Scope -eq 'ctsRel-A' -and $_.Detail -like 'fd00:1::1/64 is not Preferred exactly once*' }).Count | Should -Be 1
    }
    It 'blocks with only V6 when <Case>' -ForEach @(
        @{ Case = 'the link-local address is Tentative'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Addresses.Data | Where-Object IPAddress -eq 'fe80::11')[0].AddressState = 'Tentative' } }
        @{ Case = 'the link-local address is Deprecated'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Addresses.Data | Where-Object IPAddress -eq 'fe80::11')[0].AddressState = 'Deprecated' } }
        @{ Case = 'the link-local address is missing'; Mutate = { param($f) Remove-GuestAddress $f 'ctsRel-A' 'fe80::11' } }
        @{ Case = 'the only link-local address is on another interface'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Addresses.Data | Where-Object IPAddress -eq 'fe80::11')[0].InterfaceIndex = 12 } }
        @{ Case = 'the only link-local address is an IPv4 one'; Mutate = { param($f) Remove-GuestAddress $f 'ctsRel-A' 'fe80::11'; Add-SectionItem (Get-GuestData $f 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' '169.254.7.7' 16 'WellKnown' 'Link') } }
        @{ Case = 'the on-link fe80::/64 route is missing'; Mutate = { param($f) Remove-SectionItem (Get-GuestData $f 'ctsRel-A').Routes { param($r) $r.DestinationPrefix -eq 'fe80::/64' } } }
        @{ Case = 'the on-link fe80::/64 route is only in the persistent store'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Routes.Data | Where-Object { $_.DestinationPrefix -eq 'fe80::/64' -and $_.InterfaceIndex -eq 11 })[0].Store = 'PersistentStore' } }
        @{ Case = 'the fe80::/64 route has a next hop'; Mutate = { param($f) @((Get-GuestData $f 'ctsRel-A').Routes.Data | Where-Object { $_.DestinationPrefix -eq 'fe80::/64' -and $_.InterfaceIndex -eq 11 })[0].NextHop = 'fe80::1' } }
        @{ Case = 'a fe80::/64 route with a next hop is added'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 11 'NIC-AB' 'fe80::/64' 'fe80::99') } }
        @{ Case = 'a fe80::/10 route with a next hop is added'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 11 'NIC-AB' 'fe80::/10' 'fe80::99') } }
        @{ Case = 'a link-local host route with a next hop is added'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 11 'NIC-AB' 'fe80::5/128' 'fe80::99') } }
        @{ Case = 'a link-local route with a next hop is added in the persistent store'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 11 'NIC-AB' 'fe80::/64' 'fe80::99' 'PersistentStore') } }
    ) {
        $fixture = New-Fixture
        & $Mutate $fixture
        $result = Get-Readiness $fixture 'IPv6'
        $result.Status | Should -Be 'Blocked'
        @(Get-Rules $result) | Should -Be @('V6')
        @($result.Findings | Where-Object Scope -ne 'ctsRel-A').Count | Should -Be 0
    }

    It 'stays Ready when <Case>' -ForEach @(
        @{ Case = 'a link-local route with a next hop is on another interface'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 12 'NIC-X' 'fe80::/64' 'fe80::99') } }
        @{ Case = 'a multicast route has a next hop'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 11 'NIC-AB' 'ff00::/8' 'fe80::99') } }
        @{ Case = 'a link-local on-link host route is added'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 11 'NIC-AB' 'fe80::5/128') } }
        @{ Case = 'the on-link fe80::/64 route is also in the persistent store'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 11 'NIC-AB' 'fe80::/64' '' 'PersistentStore') } }
        @{ Case = 'a global route has a next hop'; Mutate = { param($f) Add-SectionItem (Get-GuestData $f 'ctsRel-A').Routes (New-Route 11 'NIC-AB' 'fd00:9::/64' 'fd00:1::ff') } }
    ) {
        $fixture = New-Fixture
        & $Mutate $fixture
        (Get-Readiness $fixture 'IPv6').Status | Should -Be 'Ready'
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

    It 'flags a duplicate on-link route for a link prefix exactly once: <Case>' -ForEach @(
        @{ Case = 'IPv6 twice in the active store'; Add = { param($d) Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' 'fd00:1::/64') }; Prefix = 'fd00:1::/64' }
        @{ Case = 'IPv6 three times in the active store'; Add = { param($d) Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' 'fd00:1::/64'); Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' 'fd00:1::/64') }; Prefix = 'fd00:1::/64' }
        @{ Case = 'IPv4 twice in the active store'; Add = { param($d) Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' '192.168.1.0/24') }; Prefix = '192.168.1.0/24' }
        @{ Case = 'IPv6 twice in the persistent store'; Add = { param($d) Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' 'fd00:1::/64' '' 'PersistentStore'); Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' 'fd00:1::/64' '' 'PersistentStore') }; Prefix = 'fd00:1::/64' }
    ) {
        $fixture = New-Fixture
        & $Add (Get-GuestData $fixture 'ctsRel-A')
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Blocked'
        @(Get-Rules $result) | Should -Be @('G2')
        @($result.Findings).Count | Should -Be 1
        $result.Findings[0].Scope | Should -Be 'ctsRel-A'
        $result.Findings[0].Detail | Should -BeExactly "Duplicate on-link route for link prefix $Prefix."
    }

    It 'does not flag a duplicate on-link route when <Case>' -ForEach @(
        @{ Case = 'the same prefix is on-link once in each store'; Add = { param($d) Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' 'fd00:1::/64' '' 'PersistentStore') }; Findings = 0 }
        @{ Case = 'the second route has a next hop (only that route is not allowed)'; Add = { param($d) Add-SectionItem $d.Routes (New-Route 11 'NIC-AB' 'fd00:1::/64' 'fe80::1') }; Findings = 1 }
    ) {
        $fixture = New-Fixture
        & $Add (Get-GuestData $fixture 'ctsRel-A')
        $result = Get-Isolation $fixture
        @($result.Findings | Where-Object { $_.Detail -like 'Duplicate on-link route*' }).Count | Should -Be 0
        @($result.Findings).Count | Should -Be $Findings
        if ($Findings) { $result.Findings[0].Detail | Should -BeLike '*is not allowed.' } else { $result.Status | Should -Be 'Isolated' }
    }

    It 'allows only the IPv4 directed broadcast of an own prefix on its own interface: <Case>' -ForEach @(
        @{ Case = 'the broadcast of the test link'; Index = 11; Alias = 'NIC-AB'; Prefix = '192.168.1.255/32'; NextHop = ''; Allowed = $true }
        @{ Case = 'the broadcast of the management subnet'; Index = 10; Alias = 'NIC-Mgmt'; Prefix = '192.168.250.255/32'; NextHop = ''; Allowed = $true }
        @{ Case = 'another host address of the test link'; Index = 11; Alias = 'NIC-AB'; Prefix = '192.168.1.254/32'; NextHop = ''; Allowed = $false }
        @{ Case = 'the network address of the test link as a host route'; Index = 11; Alias = 'NIC-AB'; Prefix = '192.168.1.0/32'; NextHop = ''; Allowed = $false }
        @{ Case = 'the broadcast of another link'; Index = 11; Alias = 'NIC-AB'; Prefix = '192.168.2.255/32'; NextHop = ''; Allowed = $false }
        @{ Case = 'the test-link broadcast on the management interface'; Index = 10; Alias = 'NIC-Mgmt'; Prefix = '192.168.1.255/32'; NextHop = ''; Allowed = $false }
        @{ Case = 'the management broadcast on the test interface'; Index = 11; Alias = 'NIC-AB'; Prefix = '192.168.250.255/32'; NextHop = ''; Allowed = $false }
        @{ Case = 'the test-link broadcast with a next hop'; Index = 11; Alias = 'NIC-AB'; Prefix = '192.168.1.255/32'; NextHop = '192.168.1.254'; Allowed = $false }
        @{ Case = 'the all-ones IPv6 host of the test link'; Index = 11; Alias = 'NIC-AB'; Prefix = 'fd00:1::ffff:ffff:ffff:ffff/128'; NextHop = ''; Allowed = $false }
    ) {
        $fixture = New-Fixture
        Add-SectionItem (Get-GuestData $fixture 'ctsRel-A').Routes (New-Route $Index $Alias $Prefix $NextHop)
        $result = Get-Isolation $fixture
        if ($Allowed) { $result.Status | Should -Be 'Isolated'; @($result.Findings).Count | Should -Be 0 }
        else {
            $result.Status | Should -Be 'Blocked'
            @($result.Findings).Count | Should -Be 1
            $result.Findings[0].Rule | Should -Be 'G2'
            $result.Findings[0].Detail | Should -BeLike "*route $Prefix via*is not allowed."
        }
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
        function Invoke-FakeRouteRecord($MessageId, [object[]]$RouteOutput, [string]$Source = '') {
            $fakeMessageId = $MessageId
            $fakeRouteOutput = $RouteOutput
            function Get-NetAdapter { [CmdletBinding()] param([switch]$IncludeHidden) }
            function Find-NetRoute {
                [CmdletBinding()] param([string]$LocalIPAddress, [string]$RemoteIPAddress)
                if ($fakeRouteOutput) { return $fakeRouteOutput }
                $ex = [System.InvalidOperationException]::new('simulated route lookup failure')
                if ($null -ne $fakeMessageId) { Add-Member -InputObject $ex -NotePropertyName MessageId -NotePropertyValue $fakeMessageId }
                throw $ex
            }
            function Get-CimInstance { [CmdletBinding()] param([string]$ClassName, [string]$Filter) }
            function Get-NetNeighbor { [CmdletBinding()] param([string]$IPAddress) }
            $script = & (Get-Module CtsReliability) { $script:CtsTestNetworkGuestScript }
            # With a source, Reach mode echoes through ping.exe; replace that door so nothing is sent.
            $pingDoor = $script.Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-PingExe' }, $true).Extent.Text
            $guest = [scriptblock]::Create($script.ToString().Replace($pingDoor, 'function Invoke-PingExe([string[]]$Arguments) { [pscustomobject]@{ Lines = @(); ExitCode = 1 } }'))
            (& $guest -Mode Reach -NicMac '00155D000001' -PeerAddress '192.0.2.1' -TimeoutMs 100 -SourceAddress $Source).Route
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

    It 'records the source address of the route interface (source argument: <Source>; matches: <Matches>)' -ForEach @(
        @{ Source = ''; Matches = 1; Expected = '192.168.1.1'; Outcome = 'RouteFound' }
        @{ Source = '192.168.1.1'; Matches = 1; Expected = '192.168.1.1'; Outcome = 'RouteFound' }
        @{ Source = ''; Matches = 0; Expected = $null; Outcome = 'QueryFailed' }
        @{ Source = '192.168.1.1'; Matches = 2; Expected = $null; Outcome = 'QueryFailed' }
    ) {
        $output = @([pscustomobject]@{ InterfaceIndex = 11; InterfaceAlias = 'NIC-AB'; DestinationPrefix = '192.0.2.0/24'; NextHop = '0.0.0.0' })
        # An address on another interface never counts as a match.
        $output += [pscustomobject]@{ InterfaceIndex = 12; IPAddress = '192.168.2.1' }
        foreach ($i in 1..2 | Select-Object -First $Matches) { $output += [pscustomobject]@{ InterfaceIndex = 11; IPAddress = "192.168.1.$i" } }
        $record = Invoke-FakeRouteRecord $null -RouteOutput $output -Source $Source
        $record.Completed | Should -BeTrue
        $record.Source | Should -BeExactly $Source
        @($record.Routes).Count | Should -Be 1
        if ($null -eq $Expected) { $null -eq $record.Routes[0].SourceAddress | Should -BeTrue }
        else { $record.Routes[0].SourceAddress | Should -BeExactly $Expected }
        Get-RouteOutcome $record | Should -Be $Outcome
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
        function New-ReachData([string]$VmName, [string]$Mac, [string]$Peer, [string]$Source) {
            $vm = @($script:Net.Topology.Vms | Where-Object Name -eq $VmName)[0]
            $position = 0
            foreach ($nic in $vm.TestNics) { if ($nic.MacAddress -eq $Mac) { break }; $position++ }
            $nic = $vm.TestNics[$position]
            $index = 11 + $position
            $family = if ($Peer.Contains(':')) { 'IPv6' } else { 'IPv4' }
            # The source the host asked for is echoed back (an N>1 pair uses a non-first address); without one, the NIC's first.
            $source = if ($Source) { $Source } elseif ($family -eq 'IPv6') { $nic.IPv6Address } else { $nic.IPv4Address }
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
                foreach ($add in @($Step.adds)) { Add-SectionItem $data.Addresses (New-Address $index $Step.nicName $add.address $add.prefixLength) }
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
        function Invoke-Apply($Saved, [string]$Family = 'IPv6', [string]$Hash, [string]$Journal, [int]$TimeoutSeconds = 5) {
            if (-not $Hash) { $Hash = $Saved.Hash }
            if (-not $Journal) { $Journal = Join-Path $TestDrive "journal-$([guid]::NewGuid()).jsonl" }
            $script:JournalPath = $Journal
            Set-CtsTestNetwork -Definition $script:Definition -AddressFamily $Family -PlanPath $Saved.Path -ApprovedPlanSha256 $Hash `
                -EvidencePath $Journal -Apply -Credential $script:Credential -TimeoutSeconds $TimeoutSeconds
        }
        $script:HostMutators = @('New-NetIPAddress', 'Remove-NetIPAddress', 'Set-NetIPAddress', 'Set-NetIPInterface', 'New-NetRoute', 'Remove-NetRoute',
            'Set-Service', 'Stop-Service', 'Start-Service', 'Set-ItemProperty', 'Set-NetFirewallRule', 'Disable-NetAdapterBinding', 'Enable-NetAdapterBinding',
            'Set-VMNetworkAdapter', 'Connect-VMNetworkAdapter', 'Set-VMSwitch', 'Stop-VM', 'Start-VM') | Where-Object { Get-Command $_ -ErrorAction SilentlyContinue }
    }

    BeforeEach {
        Set-NoRoutePatterns @($script:L0Fixture)
        $script:Net = New-Fixture
        $script:Applied = [System.Collections.Generic.List[object]]::new()
        $script:ReachCalls = [System.Collections.Generic.List[object]]::new()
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
            if ($first -is [string] -and $first -eq 'Reach') {
                $script:ReachCalls.Add([pscustomobject]@{ VmName = $vmName; Mac = [string]$ArgumentList[4]; Peer = [string]$ArgumentList[5]; Source = [string]$ArgumentList[7] })
                return (New-ReachData $vmName ([string]$ArgumentList[4]) ([string]$ArgumentList[5]) ([string]$ArgumentList[7]))
            }
            $script:Applied.Add([pscustomobject]@{ VmName = $vmName; Operation = $Operation; Step = $first; Arguments = @($ArgumentList); TimeoutSeconds = $TimeoutSeconds })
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
                $data = New-ReachData $vmName ([string]$ArgumentList[4]) ([string]$ArgumentList[5]) ([string]$ArgumentList[7])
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

    Context 'plan/2 binding, drift refusal and determinism' {
        BeforeAll {
            # Edits a saved plan and saves it as a new file. The apply digest is recomputed unless -KeepApplyHash, so a test
            # can isolate the check it targets from the digest check.
            function New-RehashedPlan($Saved, [scriptblock]$Edit, [switch]$KeepApplyHash) {
                $p = Get-Content -LiteralPath $Saved.Path -Raw | ConvertFrom-Json
                & $Edit $p
                if (-not $KeepApplyHash) {
                    $p.applyPlanSha256 = & (Get-Module CtsReliability) {
                        param($p) Get-CtsApplyPlanSha256 -HostName ([string]$p.host) -Vms $p.vms -Operations $p.operations -GuestSteps $p.guestSteps -AddressPlanSha256 ([string]$p.addressPlanSha256)
                    } $p
                }
                $s = Save-CtsTestNetworkPlan -Plan $p -Path (Join-Path $TestDrive "edited-$([guid]::NewGuid()).json")
                [pscustomobject]@{ Plan = $p; Path = $s.Path; Hash = $s.ApprovalSha256 }
            }
            function Get-ApplyHash($Fixture, [string]$Family, [string]$HostName = 'H', [string]$AddressPlan = ('a' * 64), [scriptblock]$EditOperations) {
                & (Get-Module CtsReliability) {
                    param($f, $a, $h, $ap, $edit)
                    $c = Get-CtsTestNetworkChange -Topology $f.Topology -Observation $f -AddressFamily $a
                    $ops = @($c.Operations)
                    if ($edit) { $ops = @(& $edit $ops) }
                    Get-CtsApplyPlanSha256 -HostName $h -Vms $c.Vms -Operations $ops -GuestSteps $c.GuestSteps -AddressPlanSha256 $ap
                } $Fixture $Family $HostName $AddressPlan $EditOperations
            }
            function Use-WideLab([int]$Count) {
                $script:SavedDefinition = $script:Definition
                $script:Definition = New-CtsTestLab -VmCount 2 -Ipv4Count $Count -Ipv6Count $Count
                $script:Net = New-Fixture -Definition $script:Definition
            }
            function Get-PlannedAddresses($Fixture, [string]$VmName, [string]$Family) {
                $nic = @($Fixture.Topology.Vms | Where-Object Name -eq $VmName)[0].TestNics[0]
                @(& (Get-Module CtsReliability) { param($n, $f) Get-CtsTestNicAddresses -Nic $n -AddressFamily $f } $nic $Family | ForEach-Object Address)
            }
        }
        AfterEach { if ($script:SavedDefinition) { $script:Definition = $script:SavedDefinition; $script:SavedDefinition = $null } }

        It 'writes a plan/2 with adds[] and digests that match its content and this lab' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            $plan = $saved.Plan
            $plan.schema | Should -BeExactly 'ctsReliability.testNetworkPlan/2'
            $plan.addressPlanSha256 | Should -MatchExactly '^[0-9a-f]{64}$'
            $plan.applyPlanSha256 | Should -MatchExactly '^[0-9a-f]{64}$'
            $plan.addressPlanSha256 | Should -BeExactly (& (Get-Module CtsReliability) { param($d) (Get-CtsLabTopology -Definition $d).AddressPlanSha256 } $script:Definition)
            @($plan.operations[0].PSObject.Properties.Name) | Should -Not -Contain 'add'
            @($plan.operations[0].adds | ForEach-Object address) | Should -Be @('fd00:1::1')
            $reread = Get-Content -LiteralPath $saved.Path -Raw | ConvertFrom-Json
            $recomputed = & (Get-Module CtsReliability) {
                param($p) Get-CtsApplyPlanSha256 -HostName ([string]$p.host) -Vms $p.vms -Operations $p.operations -GuestSteps $p.guestSteps -AddressPlanSha256 ([string]$p.addressPlanSha256)
            } $reread
            $reread.applyPlanSha256 | Should -BeExactly $recomputed
        }

        It 'applies a re-saved plan whose content and digest are unchanged (control for the refusal tests)' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $same = New-RehashedPlan (New-PlanFile) { param($p) }
            (Invoke-Apply $same).Status | Should -Be 'Ready'
            $script:Applied.Count | Should -Be 1
        }

        It 'rejects <Case> before creating a journal or opening a guest session' -ForEach @(
            @{ Case = 'a plan/1 file'; Edit = { param($p) $p.schema = 'ctsReliability.testNetworkPlan/1' } }
            @{ Case = 'a plan with no schema'; Edit = { param($p) $p.PSObject.Properties.Remove('schema') } }
            @{ Case = 'a schema that differs only in case'; Edit = { param($p) $p.schema = 'ctsreliability.testnetworkplan/2' } }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $edited = New-RehashedPlan (New-PlanFile) $Edit
            { Invoke-Apply $edited } | Should -Throw '*schema is not ctsReliability.testNetworkPlan/2*'
            [IO.File]::Exists($script:JournalPath) | Should -BeFalse
            $script:Applied.Count | Should -Be 0
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 2 -Exactly
        }

        It 'rejects a plan whose applyPlanSha256 does not match its content: <Case>' -ForEach @(
            @{ Case = 'an edited add'; Edit = { param($p) $p.operations[0].adds[0].address = 'fd00:1::99' } }
            @{ Case = 'an edited expected set'; Edit = { param($p) $p.operations[0].expected = @('fd00:1::1/64', 'fd00:1::5/64') } }
            @{ Case = 'an edited host'; Edit = { param($p) $p.host = 'SOMEOTHERHOST' } }
            @{ Case = 'an edited VM id'; Edit = { param($p) $p.vms[0].vmId = [guid]::NewGuid().ToString() } }
            @{ Case = 'a different digest'; Edit = { param($p) $p.applyPlanSha256 = ('a' * 64) } }
            @{ Case = 'an upper-case digest'; Edit = { param($p) $p.applyPlanSha256 = $p.applyPlanSha256.ToUpperInvariant() } }
            @{ Case = 'no digest'; Edit = { param($p) $p.PSObject.Properties.Remove('applyPlanSha256') } }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $edited = New-RehashedPlan (New-PlanFile) $Edit -KeepApplyHash
            { Invoke-Apply $edited } | Should -Throw '*applyPlanSha256 does not match its content*'
            [IO.File]::Exists($script:JournalPath) | Should -BeFalse
            $script:Applied.Count | Should -Be 0
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 2 -Exactly
        }

        It 'rejects an addressPlanSha256 that is <Case>' -ForEach @(
            @{ Case = 'a valid digest of another plan'; Rehash = $true; Message = '*address plan changed since the plan was made*'; Edit = { param($p) $p.addressPlanSha256 = ('b' * 64) } }
            @{ Case = 'upper case'; Rehash = $false; Message = '*no valid addressPlanSha256*'; Edit = { param($p) $p.addressPlanSha256 = $p.addressPlanSha256.ToUpperInvariant() } }
            @{ Case = 'malformed'; Rehash = $false; Message = '*no valid addressPlanSha256*'; Edit = { param($p) $p.addressPlanSha256 = 'abc' } }
            @{ Case = 'missing'; Rehash = $false; Message = '*no valid addressPlanSha256*'; Edit = { param($p) $p.PSObject.Properties.Remove('addressPlanSha256') } }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $edited = if ($Rehash) { New-RehashedPlan (New-PlanFile) $Edit } else { New-RehashedPlan (New-PlanFile) $Edit -KeepApplyHash }
            { Invoke-Apply $edited } | Should -Throw $Message
            [IO.File]::Exists($script:JournalPath) | Should -BeFalse
            $script:Applied.Count | Should -Be 0
        }

        It 'rejects a plan made for a lab with a different address plan, with no journal and no guest contact' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            $other = New-CtsTestLab -VmCount 2 -Ipv6Count 2
            (& (Get-Module CtsReliability) { param($d) (Get-CtsLabTopology -Definition $d).AddressPlanSha256 } $other) | Should -Not -BeExactly $saved.Plan.addressPlanSha256
            $journal = Join-Path $TestDrive "other-lab-$([guid]::NewGuid()).jsonl"
            { Set-CtsTestNetwork -Definition $other -AddressFamily IPv6 -PlanPath $saved.Path -ApprovedPlanSha256 $saved.Hash -EvidencePath $journal -Apply -Credential $script:Credential -TimeoutSeconds 5 } |
                Should -Throw '*address plan changed since the plan was made*'
            [IO.File]::Exists($journal) | Should -BeFalse
            $script:Applied.Count | Should -Be 0
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 2 -Exactly
        }

        It 'refuses a plan made on another host before opening any session, and journals start, refused, final' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $edited = New-RehashedPlan (New-PlanFile) { param($p) $p.host = 'SOMEOTHERHOST' }
            $result = Invoke-Apply $edited
            $result.Status | Should -Be 'Blocked'
            @($result.Refusal).Count | Should -Be 1
            @($result.Refusal)[0] | Should -BeLike "Host '*' is not the planned host 'SOMEOTHERHOST'.*"
            $script:Applied.Count | Should -Be 0
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 2 -Exactly
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'refused', 'final')
            $journal[0].applyPlanSha256 | Should -BeExactly $edited.Plan.applyPlanSha256
            $journal[0].addressPlanSha256 | Should -BeExactly $edited.Plan.addressPlanSha256
            $journal[2].status | Should -Be 'Blocked'
        }

        It 'refuses and changes nothing when the guest state drifted: <Case>' -ForEach @(
            @{ Case = 'an extra address on the planned NIC'; Part = 'operations'; Mutate = { Add-SectionItem (Get-GuestData $script:Net 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' 'fd00:1::9' 64) } }
            @{ Case = 'the planned address appeared'; Part = 'operations'; Mutate = { Add-SectionItem (Get-GuestData $script:Net 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' 'fd00:1::1' 64) } }
            @{ Case = 'another VM lost its address (changed before-state)'; Part = 'operations'; Mutate = { Remove-GuestAddress $script:Net 'ctsRel-B' 'fd00:1::2' } }
            @{ Case = 'RemoteAccess became active'; Part = 'guestSteps'; Mutate = { Set-RemoteAccess $script:Net 'ctsRel-B' @(New-Svc 'RemoteAccess' 'Running' 2) } }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            & $Mutate
            $result = Invoke-Apply $saved
            $result.Status | Should -Be 'Blocked'
            @($result.Refusal) | Should -Contain "Observed $Part differ from the approved plan; re-plan."
            @($result.Refusal) | Should -Contain 'The apply plan differs from the approved plan; re-plan.'
            $script:Applied.Count | Should -Be 0
            @(Get-Journal $script:JournalPath | ForEach-Object type) | Should -Be @('start', 'refused', 'final')
            foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
        }

        It 'names the digest that drifted in the refusal: <Case>' -ForEach @(
            @{ Case = 'only the address plan digest'; Property = 'addressPlanSha256'; Expected = 'The address plan differs from the approved plan; re-plan.' }
            @{ Case = 'only the apply plan digest'; Property = 'applyPlanSha256'; Expected = 'The apply plan differs from the approved plan; re-plan.' }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            $script:RealPlanObject = & (Get-Module CtsReliability) { ${function:New-CtsTestNetworkPlanObject} }
            $script:DriftProperty = $Property
            Mock -ModuleName CtsReliability New-CtsTestNetworkPlanObject {
                $o = & $script:RealPlanObject -Definition $Definition -Topology $Topology -Observation $Observation -AddressFamily $AddressFamily
                $o.($script:DriftProperty) = ('c' * 64)
                $o
            }
            $result = Invoke-Apply $saved
            $result.Status | Should -Be 'Blocked'
            @($result.Refusal) | Should -Be @($Expected)
            $script:Applied.Count | Should -Be 0
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'refused', 'final')
            @($journal[1].reasons) | Should -Be @($Expected)
            foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
        }
        It 'stops with Blocked and no guest change when a VM id differs from the plan' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            Mock -ModuleName CtsReliability Get-VM {
                foreach ($n in @($Name)) { $id = if ($n -eq 'ctsRel-B') { [guid]::NewGuid() } else { Get-VmGuid $n }; [pscustomobject]@{ Name = $n; Id = $id; State = 'Running' } }
            }
            { Invoke-Apply $saved } | Should -Throw "*VM identity for 'ctsRel-B' differs from the plan.*"
            $script:Applied.Count | Should -Be 0
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'final')
            $journal[-1].status | Should -Be 'Blocked'
        }

        It 'orders adds by ordinal key, not by index or observation order, and hashes the plan identically' {
            Use-WideLab 3
            foreach ($a in (Get-PlannedAddresses $script:Net 'ctsRel-A' 'IPv6')) { Remove-GuestAddress $script:Net 'ctsRel-A' $a }
            $planned = @(Get-PlannedAddresses $script:Net 'ctsRel-A' 'IPv6')
            $ordinal = [string[]]@($planned | ForEach-Object { "$_/64" })
            [Array]::Sort($ordinal, [StringComparer]::Ordinal)
            $baseline = Get-Change $script:Net 'IPv6'
            $op = @($baseline.Operations | Where-Object vmName -eq 'ctsRel-A')[0]
            @($op.adds | ForEach-Object { "$($_.address)/$($_.prefixLength)" }) | Should -Be $ordinal
            @($op.expected) | Should -Be $ordinal
            $hash = Get-ApplyHash $script:Net 'IPv6'
            # Observed order reversed.
            $a = Get-GuestData $script:Net 'ctsRel-A'
            $a.Addresses.Data = @([object[]]$a.Addresses.Data | Sort-Object { [string]$_.IPAddress } -Descending)
            Get-ApplyHash $script:Net 'IPv6' | Should -BeExactly $hash
            # Declared Index order reversed: the first and last planned entries swap indexes.
            $nic = $script:Net.Topology.Vms[0].TestNics[0]
            $v6 = @($nic.Addresses | Where-Object Family -eq 'IPv6')
            $first = $v6[0].Index; $v6[0].Index = $v6[2].Index; $v6[2].Index = $first
            $reordered = @((Get-Change $script:Net 'IPv6').Operations | Where-Object vmName -eq 'ctsRel-A')[0]
            @($reordered.adds | ForEach-Object { "$($_.address)/$($_.prefixLength)" }) | Should -Be $ordinal
            Get-ApplyHash $script:Net 'IPv6' | Should -BeExactly $hash
        }

        It 'changes the apply digest when any bound input changes' {
            Use-WideLab 2
            foreach ($a in (Get-PlannedAddresses $script:Net 'ctsRel-A' 'IPv6')) { Remove-GuestAddress $script:Net 'ctsRel-A' $a }
            $base = Get-ApplyHash $script:Net 'IPv6'
            Get-ApplyHash $script:Net 'IPv6' | Should -BeExactly $base
            Get-ApplyHash $script:Net 'IPv6' -HostName 'OTHER' | Should -Not -BeExactly $base
            Get-ApplyHash $script:Net 'IPv6' -AddressPlan ('b' * 64) | Should -Not -BeExactly $base
            Get-ApplyHash $script:Net 'IPv6' -EditOperations { param($ops) $ops[0].adds[0].address = 'fd00:1::77'; $ops } | Should -Not -BeExactly $base
            Get-ApplyHash $script:Net 'IPv6' -EditOperations { param($ops) $ops[0].adds = @($ops[0].adds[1], $ops[0].adds[0]); $ops } | Should -Not -BeExactly $base
        }

        It 'plans NoChange with no operation when the observed set equals the planned set at N=<N>' -ForEach @(@{ N = 1 }, @{ N = 3 }) {
            if ($N -gt 1) { Use-WideLab $N }
            $change = Get-Change $script:Net 'IPv6'
            @($change.Operations).Count | Should -Be 0
            @($change.Blockers).Count | Should -Be 0
            $plan = New-PlanFile
            @($plan.Plan.blockers).Count | Should -Be 0
            $plan.Plan.status | Should -Be 'NoChange'
            { Invoke-Apply $plan } | Should -Throw '*use -Verify*'
            $script:Applied.Count | Should -Be 0
        }

        It 'at N=3 adds only the missing address, keeps the others, and removes a wrong-length one' {
            Use-WideLab 3
            $planned = @(Get-PlannedAddresses $script:Net 'ctsRel-A' 'IPv6')
            Remove-GuestAddress $script:Net 'ctsRel-A' $planned[1]
            $op = @((Get-Change $script:Net 'IPv6').Operations)[0]
            @($op.adds | ForEach-Object address) | Should -Be @($planned[1])
            @($op.before).Count | Should -Be 2
            @($op.remove).Count | Should -Be 0
            Add-SectionItem (Get-GuestData $script:Net 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' $planned[1] 48)
            $op = @((Get-Change $script:Net 'IPv6').Operations)[0]
            @($op.remove) | Should -Be @($planned[1])
            @($op.adds | ForEach-Object { "$($_.address)/$($_.prefixLength)" }) | Should -Be @("$($planned[1])/64")
        }

        It 'removes the address and re-adds the planned length when the guest reports one address with two lengths' {
            Use-WideLab 3
            $planned = @(Get-PlannedAddresses $script:Net 'ctsRel-A' 'IPv6')
            Add-SectionItem (Get-GuestData $script:Net 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' $planned[0] 48)
            $op = @((Get-Change $script:Net 'IPv6').Operations)[0]
            @($op.before).Count | Should -Be 4
            @($op.expected).Count | Should -Be 3
            @($op.remove) | Should -Be @($planned[0])
            @($op.adds | ForEach-Object { "$($_.address)/$($_.prefixLength)" }) | Should -Be @("$($planned[0])/64")
        }
        It 'lists the addresses to remove in ordinal order whatever order the guest reported them in' {
            Use-WideLab 3
            foreach ($stale in 'fd00:1::ff', 'fd00:1::22', 'fd00:1::a') { Add-SectionItem (Get-GuestData $script:Net 'ctsRel-A').Addresses (New-Address 11 'NIC-AB' $stale 64) }
            $op = @((Get-Change $script:Net 'IPv6').Operations)[0]
            @($op.remove) | Should -Be @('fd00:1::22', 'fd00:1::a', 'fd00:1::ff')
            @($op.adds).Count | Should -Be 0
        }

        It 'changes no guest or host without -Apply, for plan and verify at N=3' {
            Use-WideLab 3
            foreach ($a in (Get-PlannedAddresses $script:Net 'ctsRel-A' 'IPv6')) { Remove-GuestAddress $script:Net 'ctsRel-A' $a }
            $saved = New-PlanFile
            ($saved.Plan.blockers -join '; ') | Should -BeNullOrEmpty
            $saved.Plan.status | Should -Be 'ApplyRequired'
            { Set-CtsTestNetwork -Definition $script:Definition -AddressFamily IPv6 -PlanPath $saved.Path -ApprovedPlanSha256 $saved.Hash -EvidencePath (Join-Path $TestDrive 'noapply.jsonl') -Credential $script:Credential } |
                Should -Throw '*only with -Apply*'
            $script:Applied.Count | Should -Be 0
            foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
        }

        It 'passes the host probe and guard scripts to every step and never offers an AllowHyperVHost override' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $null = Invoke-Apply (New-PlanFile)
            $guard = Get-GuardScripts
            $script:Applied.Count | Should -Be 1
            $arguments = @($script:Applied[0].Arguments)
            $arguments.Count | Should -Be 4
            [string]$arguments[2] | Should -BeExactly ([string]$guard.Probe)
            [string]$arguments[3] | Should -BeExactly ([string]$guard.Guard)
            $text = [IO.File]::ReadAllText((Resolve-Path (Join-Path $PSScriptRoot '..\src\TestNetwork.ps1')).Path)
            $text | Should -Not -Match 'AllowHyperVHost'
            $entry = [IO.File]::ReadAllText((Resolve-Path (Join-Path $PSScriptRoot '..\Set-CtsTestNetwork.ps1')).Path)
            $entry | Should -Not -Match 'AllowHyperVHost'
        }

        It 'never overwrites an apply journal or an evidence file that exists' {
            $path = Join-Path $TestDrive 'evidence-keep.json'
            Set-Content -LiteralPath $path -Value 'keep'
            { Test-CtsTestNetwork -Definition $script:Definition -AddressFamily IPv6 -EvidencePath $path -Credential $script:Credential } | Should -Throw '*already exists*'
            Get-Content -LiteralPath $path | Should -Be 'keep'
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 0 -Exactly
        }
    }

    Context 'optional approval gate (S14)' {
        BeforeAll {
            $script:ApprScenarioBytes = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Fixtures\SchemaV2\base.scenario.json'))
            $script:ApprNow = [long]1900000000
            $script:ApprSigner = & (Get-Module CtsReliability) { New-CtsPilotAuthoritySigner }
            $script:ApprEnrolled = @([pscustomobject]@{ EnrolledAuthorityId = 'authority-1'; PublicKeyHex = $script:ApprSigner.PublicKeyHex; PublicKeySha256 = $script:ApprSigner.PublicKeySha256; Epoch = 7 })
            function New-ApprScenarioPlan([string]$RunId = 'run-0001') {
                $lab = New-CtsTestLab -VmCount 3
                $splat = @{
                    ScenarioBytes = $script:ApprScenarioBytes; LabBytes = (New-CtsTestLabBytes -VmCount 3); SnapshotBytes = (ConvertTo-CtsTestSnapshotBytes -Snapshot (New-CtsTestSnapshot -Definition $lab))
                    Architecture = 'amd64'; BinarySha256 = ('a' * 64); BinaryArchitecture = 'amd64'; RunId = $RunId; HostLabRoot = 'C:\ctsReliability'
                }
                @(& (Get-Module CtsReliability) { param($p) Resolve-CtsScenarioPlan @p } $splat)[0]
            }
            # The clock is not caller-controlled; a test pins the module's test clock and resets it after each test.
            function Set-ApprClock($Value) { & (Get-Module CtsReliability) { param($v) $script:CtsApprovalTestNowUtcEpoch = $v } $Value }
            function New-ApprEndpoint { [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A'; hostMachineId = [string]$env:COMPUTERNAME } }
            function New-ApprRoot { $p = Join-Path $TestDrive "ledger-$([guid]::NewGuid().ToString('N'))"; [void][IO.Directory]::CreateDirectory($p); $p }
            function New-ApprContext([hashtable]$Over = @{}) {
                $c = @{ ScenarioPlan = $script:ApprScenario; EnrolledAuthorities = $script:ApprEnrolled; ExpectedEndpoint = (New-ApprEndpoint); HostLabRoot = $script:ApprLedgerRoot; ConsumerId = 'seam-test' }
                foreach ($key in $Over.Keys) { $c[$key] = $Over[$key] }
                $c
            }
            # An envelope for the networkApply approval of this exact plan file, signed by the fake enrolled authority.
            function New-ApprEnvelope($Saved, [hashtable]$Over = @{}) {
                $apply = Get-Content -LiteralPath $Saved.Path -Raw | ConvertFrom-Json
                $digest = & (Get-Module CtsReliability) { param($s, $a, $f) Get-CtsNetworkApplyApprovalSha256 -ScenarioPlan $s -ApplyPlan $a -PlanFileSha256 $f } $script:ApprScenario $apply $Saved.Hash
                $splat = @{
                    Signer = $script:ApprSigner; EnrolledAuthorityId = 'authority-1'; Subject = 'networkApply'; ApprovalSha256 = $digest; AttemptId = [guid]::NewGuid().ToString('D'); Epoch = [long]7
                    Endpoint = (New-ApprEndpoint); MachineScope = @([string]$env:COMPUTERNAME); NotBeforeUtc = ($script:ApprNow - 100); NotAfterUtc = ($script:ApprNow + 500)
                }
                foreach ($key in $Over.Keys) { $splat[$key] = $Over[$key] }
                & (Get-Module CtsReliability) { param($p) New-CtsApprovalEnvelope @p } $splat
            }
            function Invoke-ApprApply($Saved, [hashtable]$Parameters = @{}, [string]$Hash) {
                if (-not $Hash) { $Hash = $Saved.Hash }
                $script:JournalPath = Join-Path $TestDrive "journal-$([guid]::NewGuid()).jsonl"
                $splat = @{ Definition = $script:Definition; AddressFamily = 'IPv6'; PlanPath = $Saved.Path; ApprovedPlanSha256 = $Hash; EvidencePath = $script:JournalPath; Apply = $true; Credential = $script:Credential; TimeoutSeconds = 5 }
                foreach ($key in $Parameters.Keys) { $splat[$key] = $Parameters[$key] }
                Set-CtsTestNetwork @splat
            }
            function Get-ApprLedgerFiles { if ([IO.Directory]::Exists((Join-Path $script:ApprLedgerRoot 'approvals\consumed'))) { @(Get-ChildItem -LiteralPath (Join-Path $script:ApprLedgerRoot 'approvals\consumed') -File) } else { @() } }
            function Assert-ApprRefusedUntouched($Result, [string]$Code) {
                $Result.Status | Should -BeExactly 'Blocked'
                ($Result.Refusal -join ' ') | Should -Match ("Approval refused \($Code\)")
                @(Get-Journal $script:JournalPath | ForEach-Object type) | Should -Be @('start', 'refused', 'final')
                (Get-Journal $script:JournalPath)[2].status | Should -BeExactly 'Blocked'
                $script:Applied.Count | Should -Be 0
                Get-ApprLedgerFiles | Should -BeNullOrEmpty
                [IO.Directory]::Exists((Join-Path $script:ApprLedgerRoot 'approvals')) | Should -BeFalse
                foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
            }
            # A replay: refused as the approval code, the one earlier ledger entry is the only entry and nothing more was applied.
            function Assert-ApprRefusedUntouchedExceptLedger($Result, [string]$Code, [int]$AppliedBefore) {
                $Result.Status | Should -BeExactly 'Blocked'
                ($Result.Refusal -join ' ') | Should -Match ("Approval refused \($Code\)")
                @(Get-Journal $script:JournalPath | ForEach-Object type) | Should -Be @('start', 'refused', 'final')
                $script:Applied.Count | Should -Be $AppliedBefore
                @(Get-ApprLedgerFiles).Count | Should -Be 1
            }
        }
        AfterAll { if ($script:ApprSigner) { $script:ApprSigner.Dispose() } }
        BeforeEach {
            # The scenario plan is for the 3-VM base lab, so the mocked lab is 3 VMs as well (the address plan must agree).
            $script:SavedApprDefinition = $script:Definition
            $script:Definition = New-CtsTestLab -VmCount 3
            $script:Net = New-Fixture -VmCount 3 -Definition $script:Definition
            $script:ApprScenario = New-ApprScenarioPlan
            $script:ApprLedgerRoot = New-ApprRoot
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            Set-ApprClock $script:ApprNow
        }
        AfterEach { Set-ApprClock $null; if ($script:SavedApprDefinition) { $script:Definition = $script:SavedApprDefinition; $script:SavedApprDefinition = $null } }

        It 'the scenario plan and the mocked lab agree (control for the gate tests)' {
            $saved = New-PlanFile
            $saved.Plan.labId | Should -BeExactly ([string]$script:ApprScenario.identity.labId)
            $saved.Plan.addressPlanSha256 | Should -BeExactly ([string]$script:ApprScenario.identity.addressPlanSha256)
            ($saved.Plan.blockers -join '; ') | Should -BeNullOrEmpty
            $saved.Plan.status | Should -Be 'ApplyRequired'
        }

        It 'omitting both parameters leaves the behaviour unchanged: no approval record, nothing consumed' {
            $saved = New-PlanFile
            (Invoke-ApprApply $saved).Status | Should -Be 'Ready'
            @(Get-Journal $script:JournalPath | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'applied', 'verify', 'final')
            $script:Applied.Count | Should -Be 1
            [IO.Directory]::Exists((Join-Path $script:ApprLedgerRoot 'approvals')) | Should -BeFalse
        }

        It 'giving only <Given> throws before the journal, the plan file or any guest is touched' -ForEach @(
            @{ Given = 'ApprovalEnvelope' }, @{ Given = 'ApprovalContext' }
        ) {
            $saved = New-PlanFile
            # Planning opened sessions; from here on a guest session is a tripwire.
            $script:SessionTripwire = 0
            Mock -ModuleName CtsReliability New-PSSession { $script:SessionTripwire++; throw 'tripwire: a guest session was opened' }
            $parameters = if ($Given -ceq 'ApprovalEnvelope') { @{ ApprovalEnvelope = (New-ApprEnvelope $saved) } } else { @{ ApprovalContext = (New-ApprContext) } }
            { Invoke-ApprApply $saved $parameters } | Should -Throw '*ApprovalEnvelope and ApprovalContext must be given together*'
            [IO.File]::Exists($script:JournalPath) | Should -BeFalse
            $script:Applied.Count | Should -Be 0
            $script:SessionTripwire | Should -Be 0
            [IO.Directory]::Exists((Join-Path $script:ApprLedgerRoot 'approvals')) | Should -BeFalse
        }

        It 'a bad approval context throws before the journal is created or any guest is opened: <Case>' -ForEach @(
            @{ Case = 'an unknown key'; Over = @{ AllowReplay = $true } }
            @{ Case = 'a null scenario plan'; Over = @{ ScenarioPlan = $null } }
            @{ Case = 'an empty ConsumerId'; Over = @{ ConsumerId = '' } }
            @{ Case = 'a ConsumerId with a leading space'; Over = @{ ConsumerId = ' seam' } }
            @{ Case = 'a ConsumerId with a trailing space'; Over = @{ ConsumerId = 'seam ' } }
            @{ Case = 'a ConsumerId of 129 characters'; Over = @{ ConsumerId = ('c' * 129) } }
            @{ Case = 'a ConsumerId with a control character'; Over = @{ ConsumerId = "seam	tab" } }
            @{ Case = 'a non-ASCII ConsumerId'; Over = @{ ConsumerId = "seam-é" } }
            @{ Case = 'a clock key (the clock is not caller-controlled)'; Over = @{ NowUtcEpoch = [long]1900000000 } }
        ) {
            $saved = New-PlanFile
            # Planning opened sessions; from here on a guest session is a tripwire.
            $script:SessionTripwire = 0
            Mock -ModuleName CtsReliability New-PSSession { $script:SessionTripwire++; throw 'tripwire: a guest session was opened' }
            { Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext $Over) } } | Should -Throw -ExceptionType ([System.ArgumentException])
            [IO.File]::Exists($script:JournalPath) | Should -BeFalse
            $script:Applied.Count | Should -Be 0
            $script:SessionTripwire | Should -Be 0
            [IO.Directory]::Exists((Join-Path $script:ApprLedgerRoot 'approvals')) | Should -BeFalse
            foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
        }

        It 'a valid envelope is consumed once, just before the first change, and journaled as approvalConsumed' {
            $saved = New-PlanFile
            $envelope = New-ApprEnvelope $saved
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext) }
            $result.Status | Should -Be 'Ready'
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'approvalConsumed', 'intent', 'result', 'applied', 'verify', 'final')
            $journal[1].approvalSha256 | Should -BeExactly $envelope['approvalSha256']
            $journal[1].attemptId | Should -BeExactly $envelope['attemptId']
            $journal[1].epoch | Should -Be 7
            @(Get-ApprLedgerFiles).Count | Should -Be 1
            (Get-ApprLedgerFiles)[0].Name | Should -BeExactly "$($envelope['approvalSha256']).json"
            [IO.File]::ReadAllText((Get-ApprLedgerFiles)[0].FullName) | Should -Match '"subject":"networkApply"'
            $ledger = [IO.File]::ReadAllText((Get-ApprLedgerFiles)[0].FullName)
            $ledger | Should -Match '"consumerId":"seam-test"'
            $ledger | Should -Match '"epoch":7'
            $ledger | Should -Match ('"attemptId":"' + $envelope['attemptId'] + '"')
            $script:Applied.Count | Should -Be 1
            foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
        }

        It 'refuses with nothing consumed and nothing changed when the approval fails: <Case>' -ForEach @(
            @{ Case = 'a tampered signature'; Code = 'Signature'; Over = @{}; Edit = { param($e) $e['epoch'] = [long]8 }; Context = @{} }
            @{ Case = 'an expired window'; Code = 'Expired'; Over = @{}; Edit = { param($e) }; Context = @{}; Clock = [long]1900000500 }
            @{ Case = 'a window not yet open'; Code = 'NotYetValid'; Over = @{}; Edit = { param($e) }; Context = @{}; Clock = [long]1899999899 }
            @{ Case = 'another machine'; Code = 'Machine'; Over = @{ MachineScope = @('SOME-OTHER-HOST') }; Edit = { param($e) }; Context = @{} }
            @{ Case = 'another endpoint'; Code = 'Endpoint'; Over = @{}; Edit = { param($e) }; Context = @{ ExpectedEndpoint = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000009'; guestName = 'ctsRel-A'; hostMachineId = [string]$env:COMPUTERNAME } } }
            @{ Case = 'a machine scope of two entries including the host'; Code = 'Machine'; Over = @{ MachineScope = @([string]$env:COMPUTERNAME, 'SOME-OTHER-HOST') }; Edit = { param($e) }; Context = @{} }
            @{ Case = 'a machine scope of two entries not including the host'; Code = 'Machine'; Over = @{ MachineScope = @('SOME-OTHER-HOST', 'ANOTHER-HOST') }; Edit = { param($e) }; Context = @{} }
            @{ Case = 'a machine id that is not the expected endpoint host'; Code = 'Machine'; Over = @{}; Edit = { param($e) }; Context = @{ MachineId = 'SOME-OTHER-HOST' } }
            @{ Case = 'an expected endpoint host that is not the host of the plan'; Code = 'Endpoint'; Over = @{}; Edit = { param($e) }; Context = @{ MachineId = 'SOME-OTHER-HOST'; ExpectedEndpoint = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A'; hostMachineId = 'SOME-OTHER-HOST' } } }
            @{ Case = 'an unenrolled authority'; Code = 'Authority'; Over = @{}; Edit = { param($e) }; Context = @{ EnrolledAuthorities = @() } }
            @{ Case = 'another subject'; Code = 'Subject'; Over = @{ Subject = 'run' }; Edit = { param($e) }; Context = @{} }
            @{ Case = 'another digest'; Code = 'Digest'; Over = @{ ApprovalSha256 = ('c' * 64) }; Edit = { param($e) }; Context = @{} }
            @{ Case = 'an embedded key member'; Code = 'Shape'; Over = @{}; Edit = { param($e) $e['publicKey'] = 'x' }; Context = @{} }
        ) {
            $saved = New-PlanFile
            $envelope = New-ApprEnvelope $saved $Over
            & $Edit $envelope
            if ($null -ne $Clock) { Set-ApprClock $Clock }
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext $Context) }
            Assert-ApprRefusedUntouched $result $Code
        }

        It 'a journal failure while recording a refusal still ends the journal as Blocked (nothing was consumed, so nothing is Unknown)' {
            $saved = New-PlanFile
            $envelope = New-ApprEnvelope $saved
            Mock -ModuleName CtsReliability Write-CtsTestNetworkBytes {
                if ([Text.Encoding]::UTF8.GetString($Bytes) -match '"type":"refused"') { throw 'The journal could not be written.' }
                $Stream.Write($Bytes, 0, $Bytes.Length)
                $Stream.Flush()
            }
            Set-ApprClock ([long]1900000500)
            { Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext) } } | Should -Throw '*journal could not be written*'
            $journal = Get-Journal $script:JournalPath
            $journal[-1].type | Should -BeExactly 'final'
            $journal[-1].status | Should -BeExactly 'Blocked'
            $script:Applied.Count | Should -Be 0
            Get-ApprLedgerFiles | Should -BeNullOrEmpty
        }
        It 'a scenario plan other than the approved one is refused as Digest, and one with blockers as PlanBlocked' {
            $saved = New-PlanFile
            $envelope = New-ApprEnvelope $saved
            Assert-ApprRefusedUntouched (Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext @{ ScenarioPlan = (New-ApprScenarioPlan 'run-0002') }) }) 'Digest'
            $blocked = New-ApprScenarioPlan
            $blocked['blockers'] = @([ordered]@{ id = 'open-1'; note = 'x' })
            Assert-ApprRefusedUntouched (Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext @{ ScenarioPlan = $blocked }) }) 'PlanBlocked'
        }

        It 'a plan file whose bytes changed after the approval is refused as Digest (the envelope bound the old bytes)' {
            $saved = New-PlanFile
            $envelope = New-ApprEnvelope $saved
            [IO.File]::AppendAllText($saved.Path, "`n")
            $newHash = (Get-FileHash -LiteralPath $saved.Path -Algorithm SHA256).Hash
            $newHash | Should -Not -BeExactly $saved.Hash.ToUpperInvariant()
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext) } $newHash
            Assert-ApprRefusedUntouched $result 'Digest'
        }

        It 'drift after planning is refused by the existing checks first, with the envelope unconsumed and still usable' {
            $saved = New-PlanFile
            $envelope = New-ApprEnvelope $saved
            Remove-GuestAddress $script:Net 'ctsRel-B' 'fd00:1::2'
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext) }
            $result.Status | Should -BeExactly 'Blocked'
            ($result.Refusal -join ' ') | Should -Match 'differ from the approved plan'
            ($result.Refusal -join ' ') | Should -Not -Match 'Approval refused'
            $script:Applied.Count | Should -Be 0
            Get-ApprLedgerFiles | Should -BeNullOrEmpty
        }

        It 'a replay of a consumed approval is refused as AlreadyConsumed, also for a new envelope under a new attemptId' {
            $saved = New-PlanFile
            (Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) }).Status | Should -Be 'Ready'
            @(Get-ApprLedgerFiles).Count | Should -Be 1
            $applied = $script:Applied.Count
            # The guest was repaired by the first run; break it again and apply the very same plan file.
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $second = Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) }
            Assert-ApprRefusedUntouchedExceptLedger $second 'AlreadyConsumed' $applied
        }

        It 'a failure after the approval was consumed is Unknown, the approval stays consumed and cannot be reused' {
            $saved = New-PlanFile
            $envelope = New-ApprEnvelope $saved
            $script:OnApply = { param($VmName, $Step) throw 'The guest session dropped.' }
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext) }
            $result.Status | Should -BeExactly 'Unknown'
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Contain 'approvalConsumed'
            $journal[-1].status | Should -BeExactly 'Unknown'
            @(Get-ApprLedgerFiles).Count | Should -Be 1
            $script:OnApply = { param($VmName, $Step) Invoke-FakeStep $VmName $Step }
            $applied = $script:Applied.Count
            $again = Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) }
            Assert-ApprRefusedUntouchedExceptLedger $again 'AlreadyConsumed' $applied
        }

        It 'the machine id in the approval context is matched case-insensitively against the expected endpoint host, the plan host and the machine scope' {
            $saved = New-PlanFile
            $lower = ([string]$env:COMPUTERNAME).ToLowerInvariant()
            $endpoint = New-ApprEndpoint
            $endpoint['hostMachineId'] = $lower
            $envelope = New-ApprEnvelope $saved @{ MachineScope = @($lower); Endpoint = $endpoint }
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext @{ MachineId = ([string]$env:COMPUTERNAME).ToUpperInvariant(); ExpectedEndpoint = $endpoint }) }
            $result.Status | Should -Be 'Ready'
            @(Get-ApprLedgerFiles).Count | Should -Be 1
        }

        It 'a machine id that is not the host of the plan is refused as Machine even when the envelope names that machine' {
            $saved = New-PlanFile
            $endpoint = New-ApprEndpoint
            $endpoint['hostMachineId'] = 'APPROVAL-TEST-HOST'
            $envelope = New-ApprEnvelope $saved @{ MachineScope = @('APPROVAL-TEST-HOST'); Endpoint = $endpoint }
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext @{ MachineId = 'APPROVAL-TEST-HOST'; ExpectedEndpoint = $endpoint }) }
            Assert-ApprRefusedUntouched $result 'Endpoint'
        }

        It 'the module test clock defaults to null, pins the verifier clock and is the only clock' {
            Set-ApprClock $null
            (& (Get-Module CtsReliability) { $script:CtsApprovalTestNowUtcEpoch }) | Should -BeNullOrEmpty
            $real = [long][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $seen = & (Get-Module CtsReliability) { Get-CtsApprovalNowUtcEpoch }
            $seen | Should -BeGreaterOrEqual ($real - 5)
            $seen | Should -BeLessOrEqual ($real + 5)
            Set-ApprClock ([long]1234)
            (& (Get-Module CtsReliability) { Get-CtsApprovalNowUtcEpoch }) | Should -Be 1234
            Set-ApprClock $null
            $saved = New-PlanFile
            # With the real clock the envelope (a window around 2030) is not yet valid.
            Assert-ApprRefusedUntouched (Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) }) 'NotYetValid'
        }

        It 'a context cannot set the clock: NowUtcEpoch in the approval context is an argument exception before anything is read' {
            $saved = New-PlanFile
            $script:SessionTripwire = 0
            Mock -ModuleName CtsReliability New-PSSession { $script:SessionTripwire++; throw 'tripwire: a guest session was opened' }
            { Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext @{ NowUtcEpoch = [long]1900000000 }) } } | Should -Throw -ExceptionType ([System.ArgumentException]) -ExpectedMessage '*unknown key*NowUtcEpoch*'
            $script:SessionTripwire | Should -Be 0
            @(Get-ApprLedgerFiles).Count | Should -Be 0
        }
        It 'a failure after the approval was consumed but before the first step is Unknown, not Blocked' {
            $saved = New-PlanFile
            Mock -ModuleName CtsReliability Write-CtsTestNetworkBytes {
                if ([Text.Encoding]::UTF8.GetString($Bytes) -match '"type":"intent"') { throw 'The journal could not be written.' }
                $Stream.Write($Bytes, 0, $Bytes.Length)
                $Stream.Flush()
            }
            { Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) } } | Should -Throw '*journal could not be written*'
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Contain 'approvalConsumed'
            $journal[-1].type | Should -BeExactly 'final'
            $journal[-1].status | Should -BeExactly 'Unknown'
            $script:Applied.Count | Should -Be 0
            @(Get-ApprLedgerFiles).Count | Should -Be 1
        }

        It 'a ledger write failure after the entry was created is Unknown: the approval is journaled as consumed with outcome Unknown, the entry is kept and no guest was touched' {
            $saved = New-PlanFile
            Mock -ModuleName CtsReliability Initialize-CtsPinnedFileNative { throw 'the native helper is not available' }
            $envelope = New-ApprEnvelope $saved
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext) }
            $result.Status | Should -BeExactly 'Unknown'
            @($result.Refusal).Count | Should -Be 0
            $result.PSObject.Properties.Name | Should -Contain 'Detail'
            $result.Detail | Should -Match 'LedgerWriteFailed'
            $script:Applied.Count | Should -Be 0
            @(Get-ApprLedgerFiles).Count | Should -Be 1
            $journal = Get-Journal $script:JournalPath
            $consumed = @($journal | Where-Object { $_.type -ceq 'approvalConsumed' })
            $consumed.Count | Should -Be 1
            $consumed[0].outcome | Should -BeExactly 'Unknown'
            $consumed[0].approvalSha256 | Should -BeExactly $envelope['approvalSha256']
            $consumed[0].attemptId | Should -BeExactly $envelope['attemptId']
            @($journal | ForEach-Object type) | Should -Not -Contain 'intent'
            $journal[-1].type | Should -BeExactly 'final'
            $journal[-1].status | Should -BeExactly 'Unknown'
            $journal[-1].detail | Should -Not -Match 'before any change'
            $journal[-1].detail | Should -Match 'new approval is required'
            foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
        }

        It 'a failure while writing the ledger record (the entry exists but is empty) is Unknown too, with the same journal record' {
            $saved = New-PlanFile
            $envelope = New-ApprEnvelope $saved
            Mock -ModuleName CtsReliability ConvertTo-CtsCanonicalJsonBytes { $null } -ParameterFilter { $AppendLf }
            $global:S14RealCanon = InModuleScope CtsReliability { ${function:ConvertTo-CtsCanonicalJsonBytes} }
            Mock -ModuleName CtsReliability ConvertTo-CtsCanonicalJsonBytes { , (& $global:S14RealCanon @PesterBoundParameters) }
            try { $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = $envelope; ApprovalContext = (New-ApprContext) } }
            finally { Remove-Variable S14RealCanon -Scope Global -ErrorAction SilentlyContinue }
            $result.Status | Should -BeExactly 'Unknown'
            @($result.Refusal).Count | Should -Be 0
            $script:Applied.Count | Should -Be 0
            $files = @(Get-ApprLedgerFiles)
            $files.Count | Should -Be 1
            $files[0].Length | Should -Be 0
            $consumed = @(Get-Journal $script:JournalPath | Where-Object { $_.type -ceq 'approvalConsumed' })
            $consumed.Count | Should -Be 1
            $consumed[0].outcome | Should -BeExactly 'Unknown'
            $consumed[0].approvalSha256 | Should -BeExactly $envelope['approvalSha256']
            $consumed[0].attemptId | Should -BeExactly $envelope['attemptId']
        }

        It 'the Unknown detail and its journal copy are bounded even when the underlying error is huge' {
            $saved = New-PlanFile
            Mock -ModuleName CtsReliability Initialize-CtsPinnedFileNative { throw ('x' * 5000) }
            $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) }
            $result.Status | Should -BeExactly 'Unknown'
            $result.Detail.Length | Should -BeLessOrEqual 303
            $consumed = @(Get-Journal $script:JournalPath | Where-Object { $_.type -ceq 'approvalConsumed' })
            $consumed[0].detail.Length | Should -BeLessOrEqual 303
        }

        It 'a journal failure while recording the Unknown outcome still ends the journal as Unknown (the mutated flag is set before journaling)' {
            $saved = New-PlanFile
            Mock -ModuleName CtsReliability Initialize-CtsPinnedFileNative { throw 'the native helper is not available' }
            Mock -ModuleName CtsReliability Write-CtsTestNetworkBytes {
                if ([Text.Encoding]::UTF8.GetString($Bytes) -match '"type":"approvalConsumed"') { throw 'The journal could not be written.' }
                $Stream.Write($Bytes, 0, $Bytes.Length)
                $Stream.Flush()
            }
            { Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) } } | Should -Throw '*journal could not be written*'
            $journal = Get-Journal $script:JournalPath
            $journal[-1].type | Should -BeExactly 'final'
            $journal[-1].status | Should -BeExactly 'Unknown'
            $script:Applied.Count | Should -Be 0
            @(Get-ApprLedgerFiles).Count | Should -Be 1
        }
        It 'after an Unknown ledger write failure the approval cannot be used again, under a new attemptId either' {
            $saved = New-PlanFile
            Mock -ModuleName CtsReliability Initialize-CtsPinnedFileNative { throw 'the native helper is not available' }
            (Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) }).Status | Should -BeExactly 'Unknown'
            $applied = $script:Applied.Count
            $again = Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) }
            Assert-ApprRefusedUntouchedExceptLedger $again 'AlreadyConsumed' $applied
        }
        It 'a ledger directory that is a reparse point is refused with nothing written and nothing changed' {
            $saved = New-PlanFile
            $target = Join-Path $TestDrive "ledger-target-$([guid]::NewGuid().ToString('N'))"
            [void][IO.Directory]::CreateDirectory($target)
            $link = Join-Path $script:ApprLedgerRoot 'approvals'
            $null = New-Item -ItemType Junction -Path $link -Target $target
            try {
                $result = Invoke-ApprApply $saved @{ ApprovalEnvelope = (New-ApprEnvelope $saved); ApprovalContext = (New-ApprContext) }
                $result.Status | Should -BeExactly 'Blocked'
                ($result.Refusal -join ' ') | Should -Match 'reparse point'
                $script:Applied.Count | Should -Be 0
                @(Get-ChildItem -LiteralPath $target -Force).Count | Should -Be 0
            }
            finally { [IO.Directory]::Delete($link, $false) }
        }
    }

    Context 'verify evidence for -AddressFamily Both' {
        BeforeAll {
            # The management addresses are loopback so the management TCP probe never leaves this machine.
            $script:LoopbackLab = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2 -Mutate { param($d) $d.management.subnet = '127.0.0.0/24'; $d.management.hostAddress = '127.0.0.254' }
        }
        BeforeEach {
            $script:Net = New-Fixture -Definition $script:LoopbackLab
            $script:Evidence = Join-Path $TestDrive "verify-$([guid]::NewGuid()).json"
        }

        It 'writes testNetworkVerify/2 with both families, shared isolation and no per-family top-level sections' {
            $result = Test-CtsTestNetwork -Definition $script:LoopbackLab -AddressFamily Both -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5
            $result.schema | Should -BeExactly 'ctsReliability.testNetworkVerify/2'
            $result.addressFamily | Should -BeExactly 'Both'
            @($result.families.PSObject.Properties.Name) | Should -Be @('IPv4', 'IPv6')
            foreach ($family in 'IPv4', 'IPv6') {
                $result.families.$family.readiness.Status | Should -Be 'Ready'
                $result.families.$family.reachability.Status | Should -Be 'Reachable'
            }
            $result.PSObject.Properties.Name | Should -Not -Contain 'readiness'
            $result.PSObject.Properties.Name | Should -Not -Contain 'reachability'
            $result.isolation.Status | Should -Be 'Isolated'
            $saved = Get-Content -LiteralPath $script:Evidence -Raw | ConvertFrom-Json
            $saved.schema | Should -BeExactly 'ctsReliability.testNetworkVerify/2'
            @($saved.families.PSObject.Properties.Name) | Should -Be @('IPv4', 'IPv6')
            # Diagonal pairing, N=2, 2 VMs, both directions: 4 pairs per family.
            @($saved.families.IPv4.reachability.Results).Count | Should -Be 4
            @($saved.families.IPv6.reachability.Results).Count | Should -Be 4
            @($script:ReachCalls | Where-Object { $_.Peer.Contains(':') }).Count | Should -Be 4
            @($script:ReachCalls | Where-Object { -not $_.Peer.Contains(':') }).Count | Should -Be 4
            foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
            @($script:Applied).Count | Should -Be 0
        }

        It 'checks every source against every peer address with -Mesh' {
            $result = Test-CtsTestNetwork -Definition $script:LoopbackLab -AddressFamily Both -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5 -Mesh
            $result.families.IPv4.reachability.Status | Should -Be 'Reachable'
            @($result.families.IPv4.reachability.Results).Count | Should -Be 8
            @($result.families.IPv6.reachability.Results).Count | Should -Be 8
            @($script:ReachCalls | Where-Object { [string]$_.Source -ne '' }).Count | Should -Be 16
        }

        It 'keeps the single-family shape testNetworkVerify/1' {
            $result = Test-CtsTestNetwork -Definition $script:LoopbackLab -AddressFamily IPv4 -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5
            $result.schema | Should -BeExactly 'ctsReliability.testNetworkVerify/1'
            $result.addressFamily | Should -BeExactly 'IPv4'
            $result.PSObject.Properties.Name | Should -Contain 'readiness'
            $result.PSObject.Properties.Name | Should -Not -Contain 'families'
            @($script:ReachCalls | Where-Object { $_.Peer.Contains(':') }).Count | Should -Be 0
        }

        It 'is not Ready when one family has a missing address, and names that family only' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $result = Test-CtsTestNetwork -Definition $script:LoopbackLab -AddressFamily Both -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5
            $result.status | Should -Not -Be 'Ready'
            $result.families.IPv4.readiness.Status | Should -Be 'Ready'
            $result.families.IPv6.readiness.Status | Should -Not -Be 'Ready'
        }
    }

    Context 'address family spelling' {
        BeforeAll {
            function Get-Canonical([string]$Value) { & (Get-Module CtsReliability) { param($v) ConvertTo-CtsCanonicalFamily $v } $Value }
            $script:LoopbackLab2 = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2 -Mutate { param($d) $d.management.subnet = '127.0.0.0/24'; $d.management.hostAddress = '127.0.0.254' }
        }
        BeforeEach {
            $script:Evidence = Join-Path $TestDrive "spelling-$([guid]::NewGuid()).json"
        }

        It 'maps every case spelling of IPv4, IPv6 and Both to the one canonical name: <Value>' -ForEach @(
            @{ Value = 'IPv4'; Canonical = 'IPv4' }, @{ Value = 'ipv4'; Canonical = 'IPv4' }, @{ Value = 'IPV4'; Canonical = 'IPv4' }
            @{ Value = 'IPv6'; Canonical = 'IPv6' }, @{ Value = 'ipv6'; Canonical = 'IPv6' }, @{ Value = 'IPV6'; Canonical = 'IPv6' }
            @{ Value = 'Both'; Canonical = 'Both' }, @{ Value = 'both'; Canonical = 'Both' }, @{ Value = 'BOTH'; Canonical = 'Both' }, @{ Value = 'bOtH'; Canonical = 'Both' }
        ) {
            Get-Canonical $Value | Should -BeExactly $Canonical
        }

        It 'throws for a value that is not a case spelling of IPv4, IPv6 or Both: <Case>' -ForEach @(
            @{ Case = 'another family'; Value = 'IPv5' }
            @{ Case = 'a trailing space'; Value = 'both ' }
            @{ Case = 'a leading space'; Value = ' IPv4' }
            @{ Case = 'a dotless i'; Value = "$([char]0x131)Pv4" }
            @{ Case = 'a dotted capital I'; Value = "$([char]0x130)Pv6" }
            @{ Case = 'a prefix of a name'; Value = 'Bot' }
            @{ Case = 'a longer name'; Value = 'Bothx' }
            @{ Case = 'text with a wildcard'; Value = 'IPv*' }
        ) {
            { Get-Canonical $Value } | Should -Throw
        }

        It 'verifies a lowercase both exactly as Both: testNetworkVerify/2 with the canonical name, in the result and the evidence file' {
            $script:Net = New-Fixture -Definition $script:LoopbackLab2
            $result = Test-CtsTestNetwork -Definition $script:LoopbackLab2 -AddressFamily 'both' -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5
            $result.schema | Should -BeExactly 'ctsReliability.testNetworkVerify/2'
            $result.addressFamily | Should -BeExactly 'Both'
            @($result.families.PSObject.Properties.Name) | Should -Be @('IPv4', 'IPv6')
            $saved = Get-Content -LiteralPath $script:Evidence -Raw | ConvertFrom-Json
            $saved.schema | Should -BeExactly 'ctsReliability.testNetworkVerify/2'
            $saved.addressFamily | Should -BeExactly 'Both'
            @($saved.families.IPv4.reachability.Results).Count | Should -Be 4
        }

        It 'verifies the lowercase <Spelling> as <Canonical>: testNetworkVerify/1 and the canonical name in the result and the evidence file' -ForEach @(
            @{ Spelling = 'ipv4'; Canonical = 'IPv4' }
            @{ Spelling = 'IPV6'; Canonical = 'IPv6' }
        ) {
            $script:Net = New-Fixture -Definition $script:LoopbackLab2
            $result = Test-CtsTestNetwork -Definition $script:LoopbackLab2 -AddressFamily $Spelling -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5
            $result.schema | Should -BeExactly 'ctsReliability.testNetworkVerify/1'
            $result.addressFamily | Should -BeExactly $Canonical
            $result.readiness.Status | Should -Be 'Ready'
            (Get-Content -LiteralPath $script:Evidence -Raw | ConvertFrom-Json).addressFamily | Should -BeExactly $Canonical
            @($script:ReachCalls | Where-Object { $_.Peer.Contains(':') }).Count | Should -Be $(if ($Canonical -eq 'IPv6') { 4 } else { 0 })
        }

        It 'leaves no evidence file and opens no session for a value that is not a family: <Value>' -ForEach @(
            @{ Value = 'bogus' }, @{ Value = 'IPv5' }, @{ Value = 'both ' }, @{ Value = 'ipv4,ipv6' }
        ) {
            { Test-CtsTestNetwork -Definition $script:Definition -AddressFamily $Value -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5 } | Should -Throw
            { Get-CtsTestNetworkPlan -Definition $script:Definition -AddressFamily $Value -Credential $script:Credential -TimeoutSeconds 5 } | Should -Throw
            { Set-CtsTestNetwork -Definition $script:Definition -AddressFamily $Value -PlanPath (Join-Path $TestDrive 'none.json') -ApprovedPlanSha256 ('a' * 64) -EvidencePath $script:Evidence -Apply -Credential $script:Credential -TimeoutSeconds 5 } | Should -Throw
            Test-Path -LiteralPath $script:Evidence | Should -BeFalse
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 0 -Exactly
            @($script:Applied).Count | Should -Be 0
        }

        It 'plans a lowercase family exactly as the canonical one, with the canonical name in every operation' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $canonical = (New-PlanFile 'IPv6').Plan
            $lower = (New-PlanFile 'ipv6').Plan
            $lower.addressFamily | Should -BeExactly 'IPv6'
            @($lower.operations).Count | Should -BeGreaterThan 0
            foreach ($operation in @($lower.operations)) { $operation.addressFamily | Should -BeExactly 'IPv6' }
            $lower.applyPlanSha256 | Should -BeExactly $canonical.applyPlanSha256
            $lower.addressPlanSha256 | Should -BeExactly $canonical.addressPlanSha256
        }

        It 'applies a plan with a lowercase family: the apply is accepted and the guest step and journal carry the canonical name' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile 'ipv6'
            $result = Invoke-Apply $saved -Family 'ipv6'
            $result.Status | Should -Be 'Ready'
            $script:Applied.Count | Should -Be 1
            $script:Applied[0].Step.addressFamily | Should -BeExactly 'IPv6'
            $journal = Get-Journal $script:JournalPath
            $journal[1].step.addressFamily | Should -BeExactly 'IPv6'
        }

        It 'still refuses a plan for another family when the spelling differs only in case' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile 'ipv6'
            { Invoke-Apply $saved -Family 'ipv4' } | Should -Throw '*is for IPv6, not IPv4*'
            $script:Applied.Count | Should -Be 0
        }
    }

    Context 'plan, apply and verify' {
        It 'repairs a missing IPv6 address end to end, journals exactly that add and changes nothing on the host' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            ($saved.Plan.blockers -join '; ') | Should -BeNullOrEmpty
            $saved.Plan.status | Should -Be 'ApplyRequired'
            $result = Invoke-Apply $saved
            $result.Status | Should -Be 'Ready'
            $result.Readiness.Status | Should -Be 'Ready'
            $result.Isolation.Status | Should -Be 'Isolated'
            $result.Reachability.Status | Should -Be 'Reachable'
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'applied', 'verify', 'final')
            $journal[0].planSha256 | Should -Be $saved.Hash.ToUpperInvariant()
            $journal[1].vmName | Should -Be 'ctsRel-A'
            @($journal[1].step.adds | ForEach-Object address) | Should -Be @('fd00:1::1')
            @($journal[1].step.remove).Count | Should -Be 0
            $journal[2].result.Outcome | Should -Be 'Completed'
            $journal[3].status | Should -Be 'Completed'
            $journal[3].steps | Should -Be 1
            $journal[5].status | Should -Be 'Ready'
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
            Test-Path -LiteralPath $script:JournalPath | Should -BeFalse -Because 'a refused apply creates no journal'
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
            @($journal | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'intent', 'result', 'applied', 'verify', 'final')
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

        It 'does not believe a guest outcome that only differs by a zero-width character (BS35): <Case>' -ForEach @(
            @{ Case = 'Completed plus U+200B'; Outcome = ('Completed' + [char]0x200B) }
            @{ Case = 'Refused plus U+200B'; Outcome = ('Refused' + [char]0x200B) }
            @{ Case = 'wrong case'; Outcome = 'completed' }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $script:Forged = $Outcome
            $script:OnApply = { param($VmName, $Step) [pscustomobject]@{ Outcome = $script:Forged; Detail = 'x' } }
            $result = Invoke-Apply (New-PlanFile)
            $result.Status | Should -Be 'Unknown'
            @($result.Steps)[0].Outcome | Should -BeExactly 'Unknown'
            @($result.Steps)[0].Detail | Should -BeLike '*unrecognized*'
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
            @($journal | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'applied', 'final')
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

    Context 'apply and verify status gates (S6-N)' {
        BeforeAll {
            # Loopback management addresses, so the management TCP probe never leaves this machine.
            $script:GateLab = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2 -Mutate { param($d) $d.management.subnet = '127.0.0.0/24'; $d.management.hostAddress = '127.0.0.254' }
            $script:GateListeners = @()
            $topology = & (Get-Module CtsReliability) { param($d) Get-CtsLabTopology -Definition $d } $script:GateLab
            function Test-GateMgmt($Topology) {
                foreach ($vm in $Topology.Vms) {
                    $client = [Net.Sockets.TcpClient]::new()
                    try { if (-not ($client.ConnectAsync($vm.MgmtNic.IPv4Address, 5985).Wait(2000) -and $client.Connected)) { return $false } } catch { return $false } finally { $client.Dispose() }
                }
                $true
            }
            $script:MgmtUp = Test-GateMgmt $topology
            if (-not $script:MgmtUp) {
                # No WinRM listener on this machine: stand in for it on the loopback addresses only.
                foreach ($vm in $topology.Vms) {
                    try { $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($vm.MgmtNic.IPv4Address), 5985); $listener.Start(); $script:GateListeners += $listener } catch { $null = $_ }
                }
                $script:MgmtUp = Test-GateMgmt $topology
            }
        }
        AfterAll { foreach ($listener in $script:GateListeners) { $listener.Stop() } }
        BeforeEach {
            $script:IsoStatus = 'Isolated'
            $script:ReachStatus = @{ IPv4 = 'Reachable'; IPv6 = 'Reachable' }
            # The planner's isolation check (it passes -PlannedGuestSteps) always passes; the post-apply and verify checks return the status under test.
            Mock -ModuleName CtsReliability Test-CtsExternalIsolation { [pscustomobject]@{ Status = $(if ($null -ne $PlannedGuestSteps) { 'Isolated' } else { $script:IsoStatus }); Findings = @(); Insufficient = @() } }
            Mock -ModuleName CtsReliability Test-CtsTestNetworkReachability { [pscustomobject]@{ Status = $script:ReachStatus[$AddressFamily]; Results = @() } }
        }

        Context 'apply is Ready only when readiness, isolation and reachability all pass' {
            It 'is Ready when every clause passes (control), and called each check once' {
                Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
                $saved = New-PlanFile
                $result = Invoke-Apply $saved
                $result.Status | Should -Be 'Ready'
                $result.Readiness.Status | Should -Be 'Ready'
                $result.Isolation.Status | Should -Be 'Isolated'
                $result.Reachability.Status | Should -Be 'Reachable'
                Should -Invoke -ModuleName CtsReliability Test-CtsTestNetworkReachability -Times 1 -Exactly
                @(Get-Journal $script:JournalPath | Where-Object type -eq 'final')[0].status | Should -Be 'Ready'
            }

            It 'is Blocked, never Ready, when exactly one clause fails: <Case>' -ForEach @(
                @{ Case = 'isolation is Blocked'; Iso = 'Blocked'; Reach = 'Reachable'; NoOp = $false; NdMissing = $false }
                @{ Case = 'isolation has no evidence'; Iso = 'InsufficientEvidence'; Reach = 'Reachable'; NoOp = $false; NdMissing = $false }
                @{ Case = 'reachability is Blocked'; Iso = 'Isolated'; Reach = 'Blocked'; NoOp = $false; NdMissing = $false }
                @{ Case = 'reachability has no evidence'; Iso = 'Isolated'; Reach = 'InsufficientEvidence'; NoOp = $false; NdMissing = $false }
                @{ Case = 'readiness is Blocked (the guest reports Completed but changed nothing)'; Iso = 'Isolated'; Reach = 'Reachable'; NoOp = $true; NdMissing = $false }
                @{ Case = 'readiness has no evidence'; Iso = 'Isolated'; Reach = 'Reachable'; NoOp = $false; NdMissing = $true }
            ) {
                Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
                if ($NdMissing) { (Get-GuestData $script:Net 'ctsRel-B').NdRules = New-FailedSection }
                $saved = New-PlanFile
                $script:IsoStatus = $Iso
                $script:ReachStatus = @{ IPv4 = $Reach; IPv6 = $Reach }
                if ($NoOp) { $script:OnApply = { param($VmName, $Step) [pscustomobject]@{ Outcome = 'Completed'; Detail = $null } } }
                $result = Invoke-Apply $saved
                $result.Status | Should -Be 'Blocked'
                @($script:Applied).Count | Should -Be 1
                $journal = Get-Journal $script:JournalPath
                @($journal | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'applied', 'verify', 'final')
                $journal[3].status | Should -Be 'Completed'
                $journal[5].status | Should -Be 'Blocked'
                & (Get-Module CtsReliability) { param($p) Get-CtsTestNetworkJournalState -Path $p } $script:JournalPath | Should -Be 'Blocked'
            }

            It 'bounds the guest step time to the apply timeout plus 60 seconds, at most 600: <Timeout>' -ForEach @(
                @{ Timeout = 1; Want = 61 }, @{ Timeout = 5; Want = 65 }, @{ Timeout = 539; Want = 599 }, @{ Timeout = 540; Want = 600 }, @{ Timeout = 541; Want = 600 }, @{ Timeout = 600; Want = 600 }
            ) {
                Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
                $saved = New-PlanFile
                $null = Invoke-Apply $saved -TimeoutSeconds $Timeout
                @($script:Applied).Count | Should -Be 1
                $script:Applied[0].TimeoutSeconds | Should -Be $Want
                $script:Applied[0].Arguments[1] | Should -Be $Timeout
            }
        }

        Context 'verify status from isolation, readiness, reachability and management' {
            BeforeEach {
                $script:ReadyStatus = @{ IPv4 = 'Ready'; IPv6 = 'Ready' }
                Mock -ModuleName CtsReliability Test-CtsTestNetworkReadiness { [pscustomobject]@{ Status = $script:ReadyStatus[$AddressFamily]; Findings = @() } }
                $script:Net = New-Fixture -Definition $script:GateLab
                $script:Evidence = Join-Path $TestDrive "gate-$([guid]::NewGuid()).json"
            }

            # Spec: isolation | IPv4 readiness | IPv6 readiness | IPv4 reachability | IPv6 reachability
            It 'gives <Want> for <Family> with <Spec><Down>' -ForEach @(
                @{ Family = 'Both'; Spec = 'Isolated|Ready|Ready|Reachable|Reachable'; Down = ''; Want = 'Ready' }
                @{ Family = 'Both'; Spec = 'InsufficientEvidence|Ready|Ready|Reachable|Reachable'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'Both'; Spec = 'Blocked|Ready|Ready|Reachable|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'Both'; Spec = 'Isolated|InsufficientEvidence|Ready|Reachable|Reachable'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'Both'; Spec = 'Isolated|Ready|InsufficientEvidence|Reachable|Reachable'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'Both'; Spec = 'Isolated|Blocked|Ready|Reachable|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'Both'; Spec = 'Isolated|Ready|Blocked|Reachable|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'Both'; Spec = 'Isolated|Ready|Ready|InsufficientEvidence|Reachable'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'Both'; Spec = 'Isolated|Ready|Ready|Reachable|InsufficientEvidence'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'Both'; Spec = 'Isolated|Ready|Ready|Blocked|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'Both'; Spec = 'Isolated|Ready|Ready|Reachable|Blocked'; Down = ''; Want = 'Blocked' }
                @{ Family = 'Both'; Spec = 'Isolated|Blocked|InsufficientEvidence|Reachable|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'Both'; Spec = 'InsufficientEvidence|Ready|Ready|Blocked|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'Both'; Spec = 'Isolated|Ready|Ready|Reachable|Reachable'; Down = ' and a management port closed'; Want = 'Blocked' }
                @{ Family = 'Both'; Spec = 'InsufficientEvidence|Ready|Ready|Reachable|Reachable'; Down = ' and a management port closed'; Want = 'Blocked' }
                @{ Family = 'IPv6'; Spec = 'Isolated|Ready|Ready|Reachable|Reachable'; Down = ''; Want = 'Ready' }
                @{ Family = 'IPv6'; Spec = 'Isolated|Blocked|Ready|Blocked|Reachable'; Down = ''; Want = 'Ready' }
                @{ Family = 'IPv6'; Spec = 'InsufficientEvidence|Ready|Ready|Reachable|Reachable'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'IPv6'; Spec = 'Blocked|Ready|Ready|Reachable|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'IPv6'; Spec = 'Isolated|Ready|InsufficientEvidence|Reachable|Reachable'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'IPv6'; Spec = 'Isolated|Ready|Blocked|Reachable|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'IPv6'; Spec = 'Isolated|Ready|Ready|Reachable|InsufficientEvidence'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'IPv6'; Spec = 'Isolated|Ready|Ready|Reachable|Blocked'; Down = ''; Want = 'Blocked' }
                @{ Family = 'IPv6'; Spec = 'Isolated|Ready|Ready|Reachable|Reachable'; Down = ' and a management port closed'; Want = 'Blocked' }
                @{ Family = 'IPv4'; Spec = 'Isolated|Ready|Ready|Reachable|Reachable'; Down = ''; Want = 'Ready' }
                @{ Family = 'IPv4'; Spec = 'Isolated|Ready|Blocked|Reachable|Blocked'; Down = ''; Want = 'Ready' }
                @{ Family = 'IPv4'; Spec = 'Isolated|InsufficientEvidence|Ready|Reachable|Reachable'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'IPv4'; Spec = 'Isolated|Ready|Ready|InsufficientEvidence|Reachable'; Down = ''; Want = 'InsufficientEvidence' }
                @{ Family = 'IPv4'; Spec = 'Isolated|Ready|Ready|Blocked|Reachable'; Down = ''; Want = 'Blocked' }
                @{ Family = 'IPv4'; Spec = 'Isolated|Ready|Ready|Reachable|Reachable'; Down = ' and a management port closed'; Want = 'Blocked' }
            ) {
                if (($Want -ne 'Blocked' -or $Down) -and -not $script:MgmtUp) { Set-ItResult -Skipped -Because 'The loopback management port could not be made reachable on this machine.'; return }
                $part = $Spec -split '\|'
                $script:IsoStatus = $part[0]
                $script:ReadyStatus = @{ IPv4 = $part[1]; IPv6 = $part[2] }
                $script:ReachStatus = @{ IPv4 = $part[3]; IPv6 = $part[4] }
                if ($Down) {
                    # An address no connection can be made to (rejected locally, nothing is sent).
                    $topology = & (Get-Module CtsReliability) { param($d) Get-CtsLabTopology -Definition $d } $script:GateLab
                    $topology.Vms[1].MgmtNic.IPv4Address = '255.255.255.255'
                    $script:GateTopology = $topology
                    Mock -ModuleName CtsReliability Get-CtsLabTopology { $script:GateTopology }
                }
                $result = Test-CtsTestNetwork -Definition $script:GateLab -AddressFamily $Family -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5
                $result.status | Should -Be $Want
                (Get-Content -LiteralPath $script:Evidence -Raw | ConvertFrom-Json).status | Should -Be $Want
                @($result.management | Where-Object { -not $_.Connected }).Count | Should -Be $(if ($Down) { 1 } else { 0 })
                $families = if ($Family -eq 'Both') { 2 } else { 1 }
                Should -Invoke -ModuleName CtsReliability Test-CtsTestNetworkReadiness -Times $families -Exactly
                Should -Invoke -ModuleName CtsReliability Test-CtsTestNetworkReachability -Times $families -Exactly
            }
        }
    }

    Context 'mesh limit at the entry points and the applied journal record (SEC-S6)' {
        BeforeAll {
            $script:BigLab = New-CtsTestLab -VmCount 2 -Ipv4Count 23 -Ipv6Count 23
            $script:BigIpv6Lab = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 23 -Mutate { param($d) $d.management.subnet = '127.0.0.0/24'; $d.management.hostAddress = '127.0.0.254' }
            $script:SmallLab = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2 -Mutate { param($d) $d.management.subnet = '127.0.0.0/24'; $d.management.hostAddress = '127.0.0.254' }
            function Get-Cut([string]$Text, [int]$Max) { & (Get-Module CtsReliability) { param($t, $m) Format-CtsMessageValue $t $m } $Text $Max }
            function Assert-NothingTouched {
                Should -Invoke -ModuleName CtsReliability New-PSSession -Times 0 -Exactly
                Should -Invoke -ModuleName CtsReliability Invoke-CtsTestNetworkGuest -Times 0 -Exactly
                Should -Invoke -ModuleName CtsReliability Get-VM -Times 0 -Exactly
                Should -Invoke -ModuleName CtsReliability Get-VMSwitch -Times 0 -Exactly
                foreach ($name in $script:HostMutators) { Should -Invoke -ModuleName CtsReliability $name -Times 0 -Exactly }
            }
        }
        BeforeEach {
            Mock -ModuleName CtsReliability Get-CtsStoredCredential { throw 'The credential store must not be read.' }
            $script:Evidence = Join-Path $TestDrive "mesh-$([guid]::NewGuid()).json"
        }

        It 'refuses Test-CtsTestNetwork -Mesh over the limit before the credential, the evidence file or any session: <Family>' -ForEach @(
            @{ Family = 'IPv4'; Lab = 'Big' }
            @{ Family = 'IPv6'; Lab = 'Big' }
            @{ Family = 'Both'; Lab = 'Big' }
            @{ Family = 'Both'; Lab = 'BigIpv6' }
        ) {
            $definition = if ($Lab -eq 'Big') { $script:BigLab } else { $script:BigIpv6Lab }
            { Test-CtsTestNetwork -Definition $definition -AddressFamily $Family -EvidencePath $script:Evidence -TimeoutSeconds 5 -Mesh } | Should -Throw '*safety limit is 1024*'
            Test-Path -LiteralPath $script:Evidence | Should -BeFalse
            Should -Invoke -ModuleName CtsReliability Get-CtsStoredCredential -Times 0 -Exactly
            Assert-NothingTouched
        }

        It 'keeps the default diagonal pairing of the same lab (no -Mesh)' {
            $script:Net = New-Fixture -Definition $script:BigIpv6Lab
            $result = Test-CtsTestNetwork -Definition $script:BigIpv6Lab -AddressFamily IPv4 -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5
            @($result.reachability.Results).Count | Should -BeGreaterThan 0
            Test-Path -LiteralPath $script:Evidence | Should -BeTrue
        }

        It 'does not apply the limit to the IPv4 mesh of the same lab' {
            $script:Net = New-Fixture -Definition $script:BigIpv6Lab
            $result = Test-CtsTestNetwork -Definition $script:BigIpv6Lab -AddressFamily IPv4 -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5 -Mesh
            @($result.reachability.Results).Count | Should -Be 8 -Because 'the IPv4 mesh (2 x 2 x 2) is far under the limit even though the IPv6 mesh is not'
            Test-Path -LiteralPath $script:Evidence | Should -BeTrue
        }

        It 'checks only the requested family against the limit' {
            $script:Net = New-Fixture -Definition $script:BigIpv6Lab
            { Test-CtsTestNetwork -Definition $script:BigIpv6Lab -AddressFamily IPv6 -EvidencePath $script:Evidence -Credential $script:Credential -TimeoutSeconds 5 -Mesh } | Should -Throw '*IPv6 address pairs*'
            Test-Path -LiteralPath $script:Evidence | Should -BeFalse
        }

        It 'refuses Set-CtsTestNetwork -Mesh over the limit after reading the approved plan and before the journal, the credential or any session' {
            $script:Net = New-Fixture -Definition $script:BigLab -Families @('IPv4')
            $first = @($script:Net.Topology.Vms[0].TestNics[0].Addresses | Where-Object { $_.Family -eq 'IPv4' -and $_.Index -eq 0 })[0].Address
            Remove-GuestAddress $script:Net 'ctsRel-A' $first
            $plan = Get-CtsTestNetworkPlan -Definition $script:BigLab -AddressFamily IPv4 -Credential $script:Credential -TimeoutSeconds 5
            $plan.status | Should -Be 'ApplyRequired'
            $saved = Save-CtsTestNetworkPlan -Plan $plan -Path (Join-Path $TestDrive "plan-$([guid]::NewGuid()).json")
            $journal = Join-Path $TestDrive "journal-$([guid]::NewGuid()).jsonl"
            { Set-CtsTestNetwork -Definition $script:BigLab -AddressFamily IPv4 -PlanPath $saved.Path -ApprovedPlanSha256 $saved.ApprovalSha256 -EvidencePath $journal -Apply -Mesh -Credential $script:Credential -TimeoutSeconds 5 } |
                Should -Throw '*safety limit is 1024*'
            Test-Path -LiteralPath $journal | Should -BeFalse
            $script:Applied.Count | Should -Be 0
            Should -Invoke -ModuleName CtsReliability New-PSSession -Times 2 -Exactly -Because 'only the plan observation opened sessions'
        }

        It 'writes an applied record with status <Status> and the step count, after the last step result and before verification' -ForEach @(
            @{ Status = 'Completed'; Steps = 2; Behavior = { param($VmName, $Step) Invoke-FakeStep $VmName $Step } }
            @{ Status = 'Blocked'; Steps = 1; Behavior = { param($VmName, $Step) [pscustomobject]@{ Outcome = 'Refused'; Detail = 'changed' } } }
            @{ Status = 'Unknown'; Steps = 2; Behavior = { param($VmName, $Step) if ($VmName -eq 'ctsRel-B') { [pscustomobject]@{ Outcome = 'Refused'; Detail = 'late' } } else { Invoke-FakeStep $VmName $Step } } }
            @{ Status = 'Unknown'; Steps = 1; Behavior = { param($VmName, $Step) [pscustomobject]@{ Outcome = 'Unknown'; Detail = 'no answer' } } }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            Remove-GuestAddress $script:Net 'ctsRel-B' 'fd00:1::2'
            $script:OnApply = $Behavior
            $result = Invoke-Apply (New-PlanFile)
            $journal = Get-Journal $script:JournalPath
            $types = @($journal | ForEach-Object type)
            $types[-1] | Should -Be 'final'
            $types[-2] | Should -Be 'verify'
            $types[-3] | Should -Be 'applied'
            $types[-4] | Should -Be 'result'
            @($types | Where-Object { $_ -eq 'applied' }).Count | Should -Be 1
            $journal[-3].status | Should -BeExactly $Status
            $journal[-3].steps | Should -Be $Steps
            $result.Status | Should -Be $(if ($Status -eq 'Completed') { 'Ready' } else { $Status })
            $journal[-1].status | Should -Be $result.Status
        }

        It 'writes no applied record when the plan is refused' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $saved = New-PlanFile
            Add-SectionItem (Get-GuestData $script:Net 'ctsRel-B').Addresses (New-Address 11 'NIC-BA' 'fd00:1::77' 64)
            $result = Invoke-Apply $saved
            $result.Status | Should -Be 'Blocked'
            @(Get-Journal $script:JournalPath | ForEach-Object type) | Should -Be @('start', 'refused', 'final')
        }

        It 'escapes and cuts the exception text of a step that throws, in the result and in the journal' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $script:OnApply = { param($VmName, $Step) throw ('apply failed' + [char]27 + '[31m' + [char]0x202E + ('Q' * 400)) }
            $result = Invoke-Apply (New-PlanFile)
            $result.Status | Should -Be 'Unknown'
            $detail = [string]@($result.Steps)[0].Detail
            $detail | Should -BeExactly (Get-Cut ('apply failed' + [char]27 + '[31m' + [char]0x202E + ('Q' * 400)) 200)
            $detail | Should -BeLike 'apply failed\u001b`[31m\u202e*QQQ...'
            @($detail.ToCharArray() | Where-Object { [char]::IsControl($_) -or [int]$_ -eq 0x202E }).Count | Should -Be 0
            $record = @(Get-Journal $script:JournalPath | Where-Object type -eq 'result')[0]
            [string]$record.result.Detail | Should -Be $detail
        }

        It 'believes only the closed outcome set: <Case> is Unknown, stops the apply and leaves the raw guest result in the journal' -ForEach @(
            @{ Case = 'a lower-case Completed'; Reply = [pscustomobject]@{ Outcome = 'completed'; Detail = 'done' } }
            @{ Case = 'a lower-case Unknown'; Reply = [pscustomobject]@{ Outcome = 'unknown'; Detail = 'done' } }
            @{ Case = 'an upper-case UNKNOWN'; Reply = [pscustomobject]@{ Outcome = 'UNKNOWN'; Detail = 'done' } }
            @{ Case = 'Completed with a trailing space'; Reply = [pscustomobject]@{ Outcome = 'Completed '; Detail = 'done' } }
            @{ Case = 'Success'; Reply = [pscustomobject]@{ Outcome = 'Success'; Detail = 'done' } }
            @{ Case = 'an empty outcome'; Reply = [pscustomobject]@{ Outcome = ''; Detail = 'done' } }
            @{ Case = 'a null outcome'; Reply = [pscustomobject]@{ Outcome = $null; Detail = 'done' } }
            @{ Case = 'no Outcome property'; Reply = [pscustomobject]@{ Detail = 'done' } }
            @{ Case = 'a null result'; Reply = $null }
            @{ Case = 'a bare string'; Reply = 'Completed' }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            Remove-GuestAddress $script:Net 'ctsRel-B' 'fd00:1::2'
            $script:Reply = $Reply
            $script:OnApply = { param($VmName, $Step) $script:Reply }
            $result = Invoke-Apply (New-PlanFile)
            $result.Status | Should -Be 'Unknown'
            @($result.Steps).Count | Should -Be 1
            $result.Steps[0].Outcome | Should -BeExactly 'Unknown'
            $result.Steps[0].Detail | Should -BeExactly 'The guest returned an unrecognized outcome.'
            $script:Applied.Count | Should -Be 1 -Because 'the apply stops at the step whose outcome is not understood'
            $journal = Get-Journal $script:JournalPath
            @($journal | ForEach-Object type) | Should -Be @('start', 'intent', 'result', 'applied', 'verify', 'final')
            $journal[3].status | Should -BeExactly 'Unknown'
            $journal[3].steps | Should -Be 1
            if ($Reply -is [pscustomobject] -and $null -ne $Reply.Outcome) { [string]$journal[2].result.Outcome | Should -BeExactly ([string]$Reply.Outcome) }
        }

        It 'accepts the outcome <Outcome> exactly as returned' -ForEach @(
            @{ Outcome = 'Refused'; Status = 'Blocked' }
            @{ Outcome = 'Unknown'; Status = 'Unknown' }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $script:Reply = [pscustomobject]@{ Outcome = $Outcome; Detail = 'guest says' }
            $script:OnApply = { param($VmName, $Step) $script:Reply }
            $result = Invoke-Apply (New-PlanFile)
            $result.Status | Should -Be $Status
            $result.Steps[0].Outcome | Should -BeExactly $Outcome
            $result.Steps[0].Detail | Should -BeExactly 'guest says'
        }

        It 'escapes and cuts the detail a guest step returns, and leaves the journal result raw: <Outcome>' -ForEach @(
            @{ Outcome = 'Refused'; Status = 'Blocked' }
            @{ Outcome = 'Unknown'; Status = 'Unknown' }
            @{ Outcome = 'Completed'; Status = 'Ready' }
        ) {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $script:Raw = 'guest' + [char]27 + '[31m' + [char]0x202E + ('Q' * 400)
            $script:ReplyOutcome = $Outcome
            $script:OnApply = {
                param($VmName, $Step)
                if ($script:ReplyOutcome -eq 'Completed') { $r = Invoke-FakeStep $VmName $Step; $r.Detail = $script:Raw; $r }
                else { [pscustomobject]@{ Outcome = $script:ReplyOutcome; Detail = $script:Raw } }
            }
            $result = Invoke-Apply (New-PlanFile)
            $result.Status | Should -Be $Status
            $detail = [string]$result.Steps[0].Detail
            $detail | Should -BeExactly (Get-Cut $script:Raw 200)
            $detail | Should -BeLike 'guest\u001b`[31m\u202e*QQQ...'
            @($detail.ToCharArray() | Where-Object { [char]::IsControl($_) -or [int]$_ -eq 0x202E }).Count | Should -Be 0
            $record = @(Get-Journal $script:JournalPath | Where-Object type -eq 'result')[0]
            [string]$record.result.Detail | Should -BeExactly $script:Raw
        }

        It 'keeps a null guest detail null' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $script:OnApply = { param($VmName, $Step) [pscustomobject]@{ Outcome = 'Refused'; Detail = $null } }
            $result = Invoke-Apply (New-PlanFile)
            $result.Steps[0].Outcome | Should -BeExactly 'Refused'
            $null -eq $result.Steps[0].Detail | Should -BeTrue
        }

        It 'reads the journal state from the records present: <Case>' -ForEach @(
            @{ Case = 'start, intent, result'; Lines = @('{"type":"start"}', '{"type":"intent"}', '{"type":"result"}'); State = 'Unknown' }
            @{ Case = 'applied without a final record'; Lines = @('{"type":"start"}', '{"type":"intent"}', '{"type":"result"}', '{"type":"applied","status":"Completed","steps":1}'); State = 'AppliedUnverified' }
            @{ Case = 'applied and a torn last line'; Lines = @('{"type":"start"}', '{"type":"applied","status":"Completed","steps":1}', '{"type":"ver'); State = 'AppliedUnverified' }
            @{ Case = 'applied then a Ready final'; Lines = @('{"type":"start"}', '{"type":"applied","status":"Completed","steps":1}', '{"type":"verify"}', '{"type":"final","status":"Ready"}'); State = 'Ready' }
            @{ Case = 'applied then a Blocked final'; Lines = @('{"type":"start"}', '{"type":"applied","status":"Unknown","steps":1}', '{"type":"final","status":"Blocked"}'); State = 'Blocked' }
            @{ Case = 'a refused journal'; Lines = @('{"type":"start"}', '{"type":"refused","reasons":["x"]}', '{"type":"final","status":"Blocked"}'); State = 'Blocked' }
            @{ Case = 'an empty journal'; Lines = @(); State = 'Unknown' }
        ) {
            $path = Join-Path $TestDrive "state-$([guid]::NewGuid()).jsonl"
            [IO.File]::WriteAllText($path, (($Lines -join "`n") + "`n"))
            & (Get-Module CtsReliability) { param($p) Get-CtsTestNetworkJournalState -Path $p } $path | Should -BeExactly $State
        }

        It 'reads a journal of a real apply as Unknown until the applied record, AppliedUnverified until the final record, then as the final status' {
            Remove-GuestAddress $script:Net 'ctsRel-A' 'fd00:1::1'
            $null = Invoke-Apply (New-PlanFile)
            $lines = @(Get-Content -LiteralPath $script:JournalPath | Where-Object { $_.Trim() })
            @($lines | ForEach-Object { ($_ | ConvertFrom-Json).type }) | Should -Be @('start', 'intent', 'result', 'applied', 'verify', 'final')
            $expected = @('Unknown', 'Unknown', 'Unknown', 'AppliedUnverified', 'AppliedUnverified', 'Ready')
            for ($n = 1; $n -le 6; $n++) {
                $cut = Join-Path $TestDrive "cut-$n-$([guid]::NewGuid()).jsonl"
                [IO.File]::WriteAllText($cut, ((@($lines[0..($n - 1)]) -join "`n") + "`n"))
                & (Get-Module CtsReliability) { param($p) Get-CtsTestNetworkJournalState -Path $p } $cut | Should -BeExactly $expected[$n - 1] -Because "the journal was cut after record $n"
            }
        }
        It 'escapes and cuts the exception text of a failed guest observation' {
            Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest { throw ('observe failed' + [char]27 + '[31m' + [char]0x202E + ('Q' * 400)) }
            $observation = & (Get-Module CtsReliability) { param($d, $t, $c) Get-CtsTestNetworkObservation -Definition $d -Topology $t -Credential $c -TimeoutSeconds 5 } $script:Definition $script:Net.Topology $script:Credential
            foreach ($guest in $observation.Guests) {
                $guest.Ok | Should -BeFalse
                $guest.Error | Should -BeExactly (Get-Cut ('observe failed' + [char]27 + '[31m' + [char]0x202E + ('Q' * 400)) 200)
                $guest.Error | Should -BeLike 'observe failed\u001b`[31m\u202e*QQQ...'
                @($guest.Error.ToCharArray() | Where-Object { [char]::IsControl($_) -or [int]$_ -eq 0x202E }).Count | Should -Be 0
            }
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
            function Test-CtsGuestIsHyperVHost { $false }
            $apply = [scriptblock]::Create((& (Get-Module CtsReliability) { $script:CtsTestNetworkApplyScript }).ToString())
            $guard = Get-GuardScripts
            $result = & $apply $Step 0 $guard.Probe $guard.Guard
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
            function Test-CtsGuestIsHyperVHost { $false }
            $apply = [scriptblock]::Create((& (Get-Module CtsReliability) { $script:CtsTestNetworkApplyScript }).ToString())
            $guard = Get-GuardScripts
            [pscustomobject]@{ Result = (& $apply $Step 0 $guard.Probe $guard.Guard); Calls = @($fakeCalls) }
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

Describe 'guest apply guard and step validation' {
    BeforeAll {
        # Runs the real apply script locally. Every read-only cmdlet it uses is a stand-in and every other mutating cmdlet a
        # tripwire that records "TRIPWIRE <name>" and throws, so nothing on this machine can be changed.
        function New-GuestStep {
            param([string[]]$Before = @(), [string[]]$Remove = @(), [object[]]$Adds = @(), [string[]]$Expected, [string]$Family = 'IPv6', [string]$Nic = 'NIC-AB')
            $addObjects = @(foreach ($a in $Adds) {
                    if ($a -is [string]) { $i = $a.LastIndexOf('/'); [pscustomobject]@{ address = $a.Substring(0, $i); prefixLength = [int]$a.Substring($i + 1) } } else { $a }
                })
            if (-not $PSBoundParameters.ContainsKey('Expected')) {
                $set = [System.Collections.Generic.List[string]]::new()
                foreach ($k in $Before) { if ($Remove -cnotcontains $k.Substring(0, $k.LastIndexOf('/'))) { $set.Add($k) } }
                foreach ($a in $addObjects) { $k = "$($a.address)/$($a.prefixLength)"; if (-not $set.Contains($k)) { $set.Add($k) } }
                $set.Sort([StringComparer]::Ordinal)
                $Expected = $set.ToArray()
            }
            [pscustomobject]@{ kind = 'Address'; vmName = 'ctsRel-A'; nicName = $Nic; mac = '00155DCE0101'; addressFamily = $Family; before = @($Before); remove = @($Remove); adds = $addObjects; expected = @($Expected) }
        }
        function Invoke-GuestApply {
            param(
                $Step, [string[]]$Current = @(), [string]$Probe = 'false', [switch]$NoProbeScript, [switch]$NoGuardScript,
                [int]$PreferredAfterSleeps = 0, [int]$TimeoutSeconds = 0, [switch]$ThrowOnNew, [string]$CurrentState = 'Preferred', [scriptblock]$Attempt, [object[]]$Adapters
            )
            $fakeAdapters = if ($PSBoundParameters.ContainsKey('Adapters')) { @($Adapters) } else { @([pscustomobject]@{ Name = 'NIC-AB'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 11 }) }
            $fakeCalls = [System.Collections.Generic.List[string]]::new()
            $fakeState = @{ Sleeps = 0; After = $PreferredAfterSleeps; Probe = $Probe }
            $fakeAddresses = [System.Collections.Generic.List[object]]::new()
            foreach ($c in $Current) { $i = $c.LastIndexOf('/'); $fakeAddresses.Add((New-Address 11 'NIC-AB' $c.Substring(0, $i) ([int]$c.Substring($i + 1)) 'Manual' 'Manual' $CurrentState)) }
            function Get-NetAdapter { [CmdletBinding()] param([switch]$IncludeHidden) $fakeAdapters }
            function Get-NetIPAddress {
                [CmdletBinding()] param([int]$InterfaceIndex, [string]$AddressFamily, [string]$IPAddress)
                @($fakeAddresses | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex -and (-not $AddressFamily -or $_.AddressFamily -eq $AddressFamily) -and (-not $IPAddress -or $_.IPAddress -eq $IPAddress) })
            }
            function New-NetIPAddress {
                [CmdletBinding()] param([int]$InterfaceIndex, [string]$IPAddress, [int]$PrefixLength)
                $fakeCalls.Add("New-NetIPAddress $IPAddress/$PrefixLength")
                if ($ThrowOnNew) { throw 'New-NetIPAddress failed' }
                $state = if ($fakeState.After -eq 0) { 'Preferred' } else { 'Tentative' }
                $fakeAddresses.Add((New-Address $InterfaceIndex 'NIC-AB' $IPAddress $PrefixLength 'Manual' 'Manual' $state))
            }
            function Remove-NetIPAddress {
                [CmdletBinding(SupportsShouldProcess)] param([int]$InterfaceIndex, [string]$IPAddress)
                $fakeCalls.Add("Remove-NetIPAddress $IPAddress")
                foreach ($a in @($fakeAddresses | Where-Object IPAddress -eq $IPAddress)) { $null = $fakeAddresses.Remove($a) }
            }
            function Start-Sleep {
                param([int]$Milliseconds)
                $fakeState.Sleeps++
                if ($fakeState.After -gt 0 -and $fakeState.Sleeps -ge $fakeState.After) { foreach ($a in $fakeAddresses) { $a.AddressState = 'Preferred' } }
            }
            function Test-CtsGuestIsHyperVHost {
                switch ($fakeState.Probe) {
                    'false' { $false }
                    'true' { $true }
                    'throw' { throw 'service manager failed' }
                    'nothing' { }
                    'null' { $null }
                    'text' { 'False' }
                    'zero' { 0 }
                    'two' { $false; $false }
                }
            }
            foreach ($name in 'Set-NetIPInterface', 'New-NetRoute', 'Remove-NetRoute', 'Set-NetFirewallRule', 'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Set-Service', 'Stop-Service',
                'Start-Service', 'Restart-Service', 'Set-NetIPAddress', 'Disable-NetAdapterBinding', 'Enable-NetAdapterBinding', 'Set-ItemProperty', 'Set-DnsClientServerAddress',
                'Restart-NetAdapter', 'Rename-NetAdapter', 'Set-NetAdapter', 'Remove-Item', 'New-ItemProperty', 'Restart-Computer', 'Stop-Computer', 'Disable-NetAdapter') {
                # Dot-sourced so the tripwire is a function of this call's scope; Set-Item function: would overwrite an autoloaded global of the same name for the whole process.
                . ([scriptblock]::Create("function $name { `$fakeCalls.Add('TRIPWIRE $name'); throw 'Tripwire $name' }"))
            }
            if ($Attempt) { try { & $Attempt } catch { $null = $_ } }
            $guard = Get-GuardScripts
            $probeText = if ($NoProbeScript) { '' } else { [string]$guard.Probe }
            $guardText = if ($NoGuardScript) { '' } else { [string]$guard.Guard }
            $apply = [scriptblock]::Create((& (Get-Module CtsReliability) { $script:CtsTestNetworkApplyScript }).ToString())
            $result = & $apply $Step $TimeoutSeconds $probeText $guardText
            [pscustomobject]@{ Result = $result; Calls = @($fakeCalls); Sleeps = $fakeState.Sleeps }
        }
        function Get-Adds([int]$Count, [string]$Family) {
            if ($Family -eq 'IPv4') { @(1..$Count | ForEach-Object { '192.168.1.{0}/24' -f ($_ + 100) }) }
            else { @(1..$Count | ForEach-Object { 'fd00:1::{0:x}/64' -f ($_ + 100) }) }
        }
    }

    It 'has working tripwires, so a mutation outside the address cmdlets would be recorded' {
        $run = Invoke-GuestApply (New-GuestStep -Adds @('fd00:1::1/64')) -Attempt { try { Set-Service -Name Spooler -StartupType Disabled } catch { $null = $_ }; try { Stop-Service -Name Spooler } catch { $null = $_ }; try { New-NetRoute -DestinationPrefix 0.0.0.0/0 } catch { $null = $_ } }
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Calls | Should -Be @('TRIPWIRE Set-Service', 'TRIPWIRE Stop-Service', 'TRIPWIRE New-NetRoute', 'New-NetIPAddress fd00:1::1/64')
    }

    It 'refuses with no change when the host guard <Case>' -ForEach @(
        @{ Case = 'was not supplied'; Arguments = @{ NoProbeScript = $true; NoGuardScript = $true }; Detail = '*guard was not supplied*' }
        @{ Case = 'has no probe script'; Arguments = @{ NoProbeScript = $true }; Detail = '*guard was not supplied*' }
        @{ Case = 'has no guard script'; Arguments = @{ NoGuardScript = $true }; Detail = '*guard was not supplied*' }
        @{ Case = 'finds a Hyper-V host'; Arguments = @{ Probe = 'true' }; Detail = '*Hyper-V host*' }
        @{ Case = 'probe throws'; Arguments = @{ Probe = 'throw' }; Detail = '*Hyper-V host*' }
        @{ Case = 'probe returns nothing'; Arguments = @{ Probe = 'nothing' }; Detail = '*Hyper-V host*' }
        @{ Case = 'probe returns null'; Arguments = @{ Probe = 'null' }; Detail = '*Hyper-V host*' }
        @{ Case = 'probe returns text'; Arguments = @{ Probe = 'text' }; Detail = '*Hyper-V host*' }
        @{ Case = 'probe returns 0'; Arguments = @{ Probe = 'zero' }; Detail = '*Hyper-V host*' }
        @{ Case = 'probe returns two values'; Arguments = @{ Probe = 'two' }; Detail = '*Hyper-V host*' }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Adds @('fd00:1::1/64')) @Arguments
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike $Detail
        $run.Calls.Count | Should -Be 0
    }

    It 'has no default for the guard parameters and no AllowHyperVHost parameter' {
        $block = (& (Get-Module CtsReliability) { $script:CtsTestNetworkApplyScript }).Ast.ParamBlock
        $names = @($block.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $names | Should -Contain 'HostProbeScript'
        $names | Should -Contain 'HostGuardScript'
        $names | Should -Not -Contain 'AllowHyperVHost'
        foreach ($parameter in $block.Parameters) { if ($parameter.Name.VariablePath.UserPath -like 'Host*Script') { $parameter.DefaultValue | Should -BeNullOrEmpty } }
    }

    It 'accepts the family limit and refuses one more: <Family> <Limit>' -ForEach @(
        @{ Family = 'IPv4'; Limit = 24 }
        @{ Family = 'IPv6'; Limit = 64 }
    ) {
        $ok = Invoke-GuestApply (New-GuestStep -Family $Family -Adds (Get-Adds $Limit $Family))
        $ok.Result.Outcome | Should -Be 'Completed'
        $ok.Calls.Count | Should -Be $Limit
        $over = Invoke-GuestApply (New-GuestStep -Family $Family -Adds (Get-Adds ($Limit + 1) $Family))
        $over.Result.Outcome | Should -Be 'Refused'
        $over.Result.Detail | Should -BeLike '*more addresses than the family allows*'
        $over.Calls.Count | Should -Be 0
    }

    It 'refuses an add that is <Case>, with no change' -ForEach @(
        @{ Case = 'of the other family (IPv4 in an IPv6 step)'; Family = 'IPv6'; Add = @([pscustomobject]@{ address = '192.168.1.5'; prefixLength = 24 }) }
        @{ Case = 'of the other family (IPv6 in an IPv4 step)'; Family = 'IPv4'; Add = @([pscustomobject]@{ address = 'fd00:1::5'; prefixLength = 64 }) }
        @{ Case = 'an IPv6 prefix of 0'; Family = 'IPv6'; Add = @([pscustomobject]@{ address = 'fd00:1::5'; prefixLength = 0 }) }
        @{ Case = 'an IPv6 prefix of 129'; Family = 'IPv6'; Add = @([pscustomobject]@{ address = 'fd00:1::5'; prefixLength = 129 }) }
        @{ Case = 'an IPv4 prefix of 0'; Family = 'IPv4'; Add = @([pscustomobject]@{ address = '192.168.1.5'; prefixLength = 0 }) }
        @{ Case = 'an IPv4 prefix of 33'; Family = 'IPv4'; Add = @([pscustomobject]@{ address = '192.168.1.5'; prefixLength = 33 }) }
        @{ Case = 'a non-numeric prefix'; Family = 'IPv6'; Add = @([pscustomobject]@{ address = 'fd00:1::5'; prefixLength = 'abc' }) }
        @{ Case = 'text that is not an address'; Family = 'IPv6'; Add = @([pscustomobject]@{ address = 'fd00:1::zz'; prefixLength = 64 }) }
        @{ Case = 'an IPv6 link-local address'; Family = 'IPv6'; Add = @([pscustomobject]@{ address = 'fe80::5'; prefixLength = 64 }) }
        @{ Case = 'an IPv6 multicast address'; Family = 'IPv6'; Add = @([pscustomobject]@{ address = 'ff02::1'; prefixLength = 64 }) }
        @{ Case = 'the IPv6 unspecified address'; Family = 'IPv6'; Add = @([pscustomobject]@{ address = '::'; prefixLength = 64 }) }
        @{ Case = 'the IPv4 unspecified address'; Family = 'IPv4'; Add = @([pscustomobject]@{ address = '0.0.0.0'; prefixLength = 24 }) }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Family $Family -Adds $Add)
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*address in the step is not*'
        $run.Calls.Count | Should -Be 0
    }

    It 'refuses a removal that is not an IP address, with no change' {
        $run = Invoke-GuestApply (New-GuestStep -Before @('fd00:1::5/64') -Remove @('not-an-ip') -Adds @('fd00:1::1/64')) -Current @('fd00:1::5/64')
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*removal in the step is not an IP address*'
        $run.Calls.Count | Should -Be 0
    }

    It 'refuses the unassignable <Case> before any change: <Family> <Address>/<Prefix>' -ForEach @(
        @{ Case = 'IPv4 first octet 0'; Family = 'IPv4'; Address = '0.1.2.3'; Prefix = 24 }
        @{ Case = 'IPv4 loopback'; Family = 'IPv4'; Address = '127.0.0.5'; Prefix = 8 }
        @{ Case = 'IPv4 loopback edge'; Family = 'IPv4'; Address = '127.255.255.254'; Prefix = 24 }
        @{ Case = 'IPv4 link-local'; Family = 'IPv4'; Address = '169.254.1.1'; Prefix = 16 }
        @{ Case = 'IPv4 link-local, second octet 254 only'; Family = 'IPv4'; Address = '169.254.0.1'; Prefix = 24 }
        @{ Case = 'IPv4 multicast'; Family = 'IPv4'; Address = '224.0.0.5'; Prefix = 24 }
        @{ Case = 'IPv4 multicast top'; Family = 'IPv4'; Address = '239.255.255.250'; Prefix = 24 }
        @{ Case = 'IPv4 reserved class E'; Family = 'IPv4'; Address = '240.0.0.1'; Prefix = 24 }
        @{ Case = 'IPv4 limited broadcast'; Family = 'IPv4'; Address = '255.255.255.255'; Prefix = 32 }
        @{ Case = 'IPv4 text with leading zeros'; Family = 'IPv4'; Address = '192.168.01.5'; Prefix = 24 }
        @{ Case = 'IPv4 short form'; Family = 'IPv4'; Address = '192.168.1'; Prefix = 24 }
        @{ Case = 'IPv4 text with surrounding space'; Family = 'IPv4'; Address = ' 192.168.1.5'; Prefix = 24 }
        @{ Case = 'IPv4 text with a prefix length in it'; Family = 'IPv4'; Address = '192.168.1.5/24'; Prefix = 24 }
        @{ Case = 'IPv6 loopback'; Family = 'IPv6'; Address = '::1'; Prefix = 128 }
        @{ Case = 'IPv6 unspecified'; Family = 'IPv6'; Address = '::'; Prefix = 64 }
        @{ Case = 'IPv6 link-local'; Family = 'IPv6'; Address = 'fe80::5'; Prefix = 64 }
        @{ Case = 'IPv6 link-local, top of the range'; Family = 'IPv6'; Address = 'febf::1'; Prefix = 64 }
        @{ Case = 'IPv6 site-local'; Family = 'IPv6'; Address = 'fec0::1'; Prefix = 64 }
        @{ Case = 'IPv6 site-local, top of the range'; Family = 'IPv6'; Address = 'feff::1'; Prefix = 64 }
        @{ Case = 'IPv6 multicast'; Family = 'IPv6'; Address = 'ff02::1'; Prefix = 64 }
        @{ Case = 'IPv4-mapped IPv6'; Family = 'IPv6'; Address = '::ffff:1.2.3.4'; Prefix = 64 }
        @{ Case = 'IPv4-compatible IPv6'; Family = 'IPv6'; Address = '::1.2.3.4'; Prefix = 64 }
        @{ Case = 'IPv6 with a zone'; Family = 'IPv6'; Address = 'fd00:1::5%11'; Prefix = 64 }
        @{ Case = 'IPv6 in brackets'; Family = 'IPv6'; Address = '[fd00:1::5]'; Prefix = 64 }
        @{ Case = 'IPv6 upper-case (not canonical)'; Family = 'IPv6'; Address = 'FD00:1::5'; Prefix = 64 }
        @{ Case = 'IPv6 with leading zeros (not canonical)'; Family = 'IPv6'; Address = 'fd00:0001::5'; Prefix = 64 }
        @{ Case = 'IPv6 written out in full (not canonical)'; Family = 'IPv6'; Address = 'fd00:1:0:0:0:0:0:5'; Prefix = 64 }
        @{ Case = 'IPv6 with a trailing space'; Family = 'IPv6'; Address = 'fd00:1::5 '; Prefix = 64 }
        @{ Case = 'IPv6 with a prefix length in it'; Family = 'IPv6'; Address = 'fd00:1::5/64'; Prefix = 64 }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Family $Family -Adds @([pscustomobject]@{ address = $Address; prefixLength = $Prefix }))
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*address in the step is not*'
        $run.Calls.Count | Should -Be 0
    }

    It 'refuses a bad add that follows a good one, so nothing is applied: <Family>' -ForEach @(
        @{ Family = 'IPv4'; Good = '192.168.1.5'; Bad = '127.0.0.5' }
        @{ Family = 'IPv6'; Good = 'fd00:1::5'; Bad = 'fec0::1' }
    ) {
        $adds = @([pscustomobject]@{ address = $Good; prefixLength = 24 }, [pscustomobject]@{ address = $Bad; prefixLength = 24 })
        $run = Invoke-GuestApply (New-GuestStep -Family $Family -Adds $adds)
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Calls.Count | Should -Be 0
    }

    It 'refuses a valid address outside 192.168.0.0/16 and fd00::/8 before any change: <Case>: <Family> <Address>/<Prefix>' -ForEach @(
        @{ Case = 'IPv4 just below 127'; Family = 'IPv4'; Address = '126.255.255.254'; Prefix = 24 }
        @{ Case = 'IPv4 just above 127'; Family = 'IPv4'; Address = '128.0.0.1'; Prefix = 24 }
        @{ Case = 'IPv4 first octet 1'; Family = 'IPv4'; Address = '1.0.0.1'; Prefix = 24 }
        @{ Case = 'IPv4 top of class C'; Family = 'IPv4'; Address = '223.255.255.254'; Prefix = 24 }
        @{ Case = 'IPv4 169.253'; Family = 'IPv4'; Address = '169.253.1.1'; Prefix = 24 }
        @{ Case = 'IPv4 169.255'; Family = 'IPv4'; Address = '169.255.1.1'; Prefix = 24 }
        @{ Case = 'IPv4 170.254'; Family = 'IPv4'; Address = '170.254.1.1'; Prefix = 24 }
        @{ Case = 'IPv4 10/8'; Family = 'IPv4'; Address = '10.0.0.1'; Prefix = 24 }
        @{ Case = 'IPv4 172.16/12'; Family = 'IPv4'; Address = '172.16.0.1'; Prefix = 24 }
        @{ Case = 'IPv4 public'; Family = 'IPv4'; Address = '8.8.8.8'; Prefix = 24 }
        @{ Case = 'IPv4 192.167 (second octet one below)'; Family = 'IPv4'; Address = '192.167.255.254'; Prefix = 24 }
        @{ Case = 'IPv4 192.169 (second octet one above)'; Family = 'IPv4'; Address = '192.169.0.1'; Prefix = 24 }
        @{ Case = 'IPv4 191.168 (first octet one below)'; Family = 'IPv4'; Address = '191.168.1.1'; Prefix = 24 }
        @{ Case = 'IPv4 193.168 (first octet one above)'; Family = 'IPv4'; Address = '193.168.1.1'; Prefix = 24 }
        @{ Case = 'IPv6 fc00::/8 (unique-local, not fd)'; Family = 'IPv6'; Address = 'fc00::1'; Prefix = 64 }
        @{ Case = 'IPv6 fcff'; Family = 'IPv6'; Address = 'fcff::1'; Prefix = 64 }
        @{ Case = 'IPv6 fe00'; Family = 'IPv6'; Address = 'fe00::1'; Prefix = 64 }
        @{ Case = 'IPv6 fe7f'; Family = 'IPv6'; Address = 'fe7f::1'; Prefix = 64 }
        @{ Case = 'IPv6 documentation'; Family = 'IPv6'; Address = '2001:db8::1'; Prefix = 64 }
        @{ Case = 'IPv6 100::'; Family = 'IPv6'; Address = '100::1'; Prefix = 64 }
        @{ Case = 'IPv6 first 12 bytes not all zero'; Family = 'IPv6'; Address = '::1:0:0:0:1'; Prefix = 64 }
        @{ Case = 'IPv6 byte 11 only'; Family = 'IPv6'; Address = '::1:0:1'; Prefix = 64 }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Family $Family -Adds @([pscustomobject]@{ address = $Address; prefixLength = $Prefix }))
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*not an assignable test address*'
        $run.Calls.Count | Should -Be 0
    }

    It 'still assigns an address at the edge of the planned ranges: <Family> <Address>/<Prefix>' -ForEach @(
        @{ Family = 'IPv4'; Address = '192.168.0.1'; Prefix = 24 }
        @{ Family = 'IPv4'; Address = '192.168.255.254'; Prefix = 24 }
        @{ Family = 'IPv4'; Address = '192.168.100.200'; Prefix = 24 }
        @{ Family = 'IPv6'; Address = 'fd00::1'; Prefix = 64 }
        @{ Family = 'IPv6'; Address = 'fd00:1::5'; Prefix = 64 }
        @{ Family = 'IPv6'; Address = 'fdff:ffff:ffff:ffff:ffff:ffff:ffff:fffe'; Prefix = 64 }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Family $Family -Adds @([pscustomobject]@{ address = $Address; prefixLength = $Prefix }))
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Calls | Should -Be @("New-NetIPAddress $Address/$Prefix")
    }

    It 'refuses a removal that is not an address of the test NIC, with no change' {
        $run = Invoke-GuestApply (New-GuestStep -Before @('fd00:1::5/64') -Remove @('fd00:1::9') -Adds @('fd00:1::1/64')) -Current @('fd00:1::5/64')
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*removal in the step is not an address of the test NIC*'
        $run.Calls.Count | Should -Be 0
    }

    It 'refuses an empty expected address set, with no change' {
        $run = Invoke-GuestApply (New-GuestStep -Before @('fd00:1::5/64') -Remove @('fd00:1::5')) -Current @('fd00:1::5/64')
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*expected address set is empty*'
        $run.Calls.Count | Should -Be 0
    }
    It 'refuses an add that repeats an address before any change: <Case>' -ForEach @(
        @{ Case = 'IPv6 same address and prefix'; Family = 'IPv6'; Adds = @('fd00:1::5/64', 'fd00:1::5/64') }
        @{ Case = 'IPv6 same address, other prefix'; Family = 'IPv6'; Adds = @('fd00:1::5/64', 'fd00:1::5/48') }
        @{ Case = 'IPv6 repeated after another add'; Family = 'IPv6'; Adds = @('fd00:1::5/64', 'fd00:1::6/64', 'fd00:1::5/64') }
        @{ Case = 'IPv4 same address and prefix'; Family = 'IPv4'; Adds = @('192.168.1.5/24', '192.168.1.5/24') }
        @{ Case = 'IPv4 same address, other prefix'; Family = 'IPv4'; Adds = @('192.168.1.5/24', '192.168.1.5/16') }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Family $Family -Adds $Adds)
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*adds the same address more than once*'
        $run.Calls.Count | Should -Be 0
    }

    It 'refuses an add of an address the guest already has unless the step removes it first: <Case>' -ForEach @(
        @{ Case = 'same address and prefix'; Before = @('fd00:1::5/64'); Adds = @('fd00:1::5/64') }
        @{ Case = 'same address, other prefix'; Before = @('fd00:1::5/64'); Adds = @('fd00:1::5/48') }
        @{ Case = 'present next to another kept address'; Before = @('fd00:1::4/64', 'fd00:1::5/64'); Adds = @('fd00:1::5/64', 'fd00:1::6/64') }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Before $Before -Adds $Adds) -Current $Before
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*adds an address that is already present*'
        $run.Calls.Count | Should -Be 0
    }

    It 're-adds an address the same step removes: <Case>' -ForEach @(
        @{ Case = 'with a new prefix'; Before = @('fd00:1::5/48'); Remove = @('fd00:1::5'); Adds = @('fd00:1::5/64') }
        @{ Case = 'with the same prefix'; Before = @('fd00:1::5/64'); Remove = @('fd00:1::5'); Adds = @('fd00:1::5/64') }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Before $Before -Remove $Remove -Adds $Adds) -Current $Before
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Calls | Should -Be @('Remove-NetIPAddress fd00:1::5', 'New-NetIPAddress fd00:1::5/64')
    }

    It 'refuses an expected set larger than the family allows even when the adds alone fit: <Family> <Limit>' -ForEach @(
        @{ Family = 'IPv4'; Limit = 24; Extra = '192.168.1.200/24' }
        @{ Family = 'IPv6'; Limit = 64; Extra = 'fd00:1::c8/64' }
    ) {
        $before = @(Get-Adds $Limit $Family)
        $run = Invoke-GuestApply (New-GuestStep -Family $Family -Before $before -Adds @($Extra)) -Current $before
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike '*expected address set is larger than the family allows*'
        $run.Calls.Count | Should -Be 0
        $removeOne = $before[0].Substring(0, $before[0].LastIndexOf('/'))
        $ok = Invoke-GuestApply (New-GuestStep -Family $Family -Before $before -Remove @($removeOne) -Adds @($Extra)) -Current $before
        $ok.Result.Outcome | Should -Be 'Completed'
        $ok.Calls | Should -Be @("Remove-NetIPAddress $removeOne", "New-NetIPAddress $Extra")
    }

    It 'refuses a step that is inconsistent or stale: <Case>' -ForEach @(
        @{ Case = 'an expected set with an extra address'; Detail = '*expected set does not follow*'; Step = { New-GuestStep -Adds @('fd00:1::1/64') -Expected @('fd00:1::1/64', 'fd00:1::9/64') } }
        @{ Case = 'an expected set that omits an add'; Detail = '*expected set does not follow*'; Step = { New-GuestStep -Adds @('fd00:1::1/64', 'fd00:1::2/64') -Expected @('fd00:1::1/64') } }
        @{ Case = 'an expected set that is not in ordinal order'; Detail = '*expected set does not follow*'; Step = { New-GuestStep -Adds @('192.168.1.2/24', '192.168.1.11/24') -Family IPv4 -Expected @('192.168.1.2/24', '192.168.1.11/24') } }
        @{ Case = 'a before-set that differs from the guest'; Detail = '*changed since the plan*'; Step = { New-GuestStep -Before @('fd00:1::7/64') -Adds @('fd00:1::1/64') } }
        @{ Case = 'a family that differs only in case'; Detail = '*Unknown address family*'; Step = { New-GuestStep -Family 'ipv6' -Adds @('fd00:1::1/64') } }
        @{ Case = 'a NIC name that differs only in case'; Detail = '*missing, duplicated or renamed*'; Step = { New-GuestStep -Nic 'nic-ab' -Adds @('fd00:1::1/64') } }
        @{ Case = 'no adds list (the old single add)'; Detail = '*no adds list*'; Step = { $s = New-GuestStep -Adds @('fd00:1::1/64'); $s.PSObject.Properties.Remove('adds'); $s | Add-Member -NotePropertyName add -NotePropertyValue ([pscustomobject]@{ address = 'fd00:1::1'; prefixLength = 64 }) -PassThru } }
        @{ Case = 'an unknown step kind'; Detail = '*Unknown step kind*'; Step = { $s = New-GuestStep -Adds @('fd00:1::1/64'); $s.kind = 'Other'; $s } }
    ) {
        $run = Invoke-GuestApply (& $Step)
        $run.Result.Outcome | Should -Be 'Refused'
        $run.Result.Detail | Should -BeLike $Detail
        $run.Calls.Count | Should -Be 0
    }

    It 'refuses with no change unless exactly one adapter has the MAC and the planned name: <Case>' -ForEach @(
        @{ Case = 'no adapter at all'; Adapters = @() }
        @{ Case = 'only an adapter with another MAC'; Adapters = @([pscustomobject]@{ Name = 'NIC-AB'; MacAddress = '00-15-5D-CE-01-02'; ifIndex = 12 }) }
        @{ Case = 'two adapters with the MAC and the planned name'; Adapters = @([pscustomobject]@{ Name = 'NIC-AB'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 11 }, [pscustomobject]@{ Name = 'NIC-AB'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 13 }) }
        @{ Case = 'two adapters with the MAC, the first with the planned name'; Adapters = @([pscustomobject]@{ Name = 'NIC-AB'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 11 }, [pscustomobject]@{ Name = 'Hidden'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 13 }) }
        @{ Case = 'two adapters with the MAC, the second with the planned name'; Adapters = @([pscustomobject]@{ Name = 'Hidden'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 13 }, [pscustomobject]@{ Name = 'NIC-AB'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 11 }) }
        @{ Case = 'one adapter with the MAC and another name'; Adapters = @([pscustomobject]@{ Name = 'Renamed'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 11 }) }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Before @('fd00:1::7/64') -Remove @('fd00:1::7') -Adds @('fd00:1::1/64')) -Current @('fd00:1::7/64') -Adapters $Adapters
        $run.Result.Outcome | Should -BeExactly 'Refused'
        $run.Result.Detail | Should -BeLike '*missing, duplicated or renamed*'
        $run.Calls.Count | Should -Be 0
    }

    It 'proceeds when exactly one adapter has the MAC, whatever else is present' {
        $others = @([pscustomobject]@{ Name = 'Other'; MacAddress = '00-15-5D-CE-01-02'; ifIndex = 12 }, [pscustomobject]@{ Name = 'NIC-AB'; MacAddress = '00-15-5D-CE-01-01'; ifIndex = 11 }, [pscustomobject]@{ Name = 'Loop'; MacAddress = ''; ifIndex = 1 })
        $run = Invoke-GuestApply (New-GuestStep -Adds @('fd00:1::1/64')) -Adapters $others
        $run.Result.Outcome | Should -BeExactly 'Completed'
        $run.Calls | Should -Be @('New-NetIPAddress fd00:1::1/64')
    }
    It 'recomputes the expected set: a removal drops the address and the planned add replaces it' {
        $step = New-GuestStep -Before @('fd00:1::5/64', 'fd00:1::6/64') -Remove @('fd00:1::5') -Adds @('fd00:1::1/64')
        @($step.expected) | Should -Be @('fd00:1::1/64', 'fd00:1::6/64')
        $run = Invoke-GuestApply $step -Current @('fd00:1::5/64', 'fd00:1::6/64')
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Calls | Should -Be @('Remove-NetIPAddress fd00:1::5', 'New-NetIPAddress fd00:1::1/64')
    }

    It 'adds in ordinal order whatever the order in the step: <Family>' -ForEach @(
        @{ Family = 'IPv4'; Adds = @('192.168.1.2/24', '192.168.1.11/24', '192.168.1.1/24'); Expected = @('New-NetIPAddress 192.168.1.1/24', 'New-NetIPAddress 192.168.1.11/24', 'New-NetIPAddress 192.168.1.2/24') }
        @{ Family = 'IPv6'; Adds = @('fd00:1::b/64', 'fd00:1::1/64', 'fd00:1::a/64'); Expected = @('New-NetIPAddress fd00:1::1/64', 'New-NetIPAddress fd00:1::a/64', 'New-NetIPAddress fd00:1::b/64') }
    ) {
        $run = Invoke-GuestApply (New-GuestStep -Family $Family -Adds $Adds)
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Calls | Should -Be $Expected
    }

    It 'waits for every expected address to be Preferred' {
        $run = Invoke-GuestApply (New-GuestStep -Adds @('fd00:1::1/64')) -PreferredAfterSleeps 3 -TimeoutSeconds 30
        $run.Result.Outcome | Should -Be 'Completed'
        $run.Sleeps | Should -Be 3
    }

    It 'gives Unknown, after the change, when an address is not Preferred before the timeout' {
        $run = Invoke-GuestApply (New-GuestStep -Adds @('fd00:1::1/64')) -PreferredAfterSleeps -1 -TimeoutSeconds 0
        $run.Result.Outcome | Should -Be 'Unknown'
        $run.Result.Detail | Should -Be 'Planned addresses were not Preferred in time.'
        $run.Calls | Should -Be @('New-NetIPAddress fd00:1::1/64')
    }

    It 'treats an existing expected address in the <State> state as <Outcome>' -ForEach @(
        @{ State = 'Preferred'; Outcome = 'Completed' }
        @{ State = 'Deprecated'; Outcome = 'Unknown' }
        @{ State = 'preferred'; Outcome = 'Unknown' }
    ) {
        $step = New-GuestStep -Before @('fd00:1::1/64') -Expected @('fd00:1::1/64')
        $run = Invoke-GuestApply $step -Current @('fd00:1::1/64') -CurrentState $State
        $run.Result.Outcome | Should -Be $Outcome
        $run.Calls.Count | Should -Be 0
    }

    It 'gives Unknown when an add fails after the guest was changed, and Refused when nothing was changed' {
        $changed = Invoke-GuestApply (New-GuestStep -Before @('fd00:1::5/64') -Remove @('fd00:1::5') -Adds @('fd00:1::1/64')) -Current @('fd00:1::5/64') -ThrowOnNew
        $changed.Result.Outcome | Should -Be 'Unknown'
        $untouched = Invoke-GuestApply (New-GuestStep -Adds @('fd00:1::1/64')) -Probe 'throw'
        $untouched.Result.Outcome | Should -Be 'Refused'
    }

    It 'calls mutating cmdlets only inside the apply script, and starts it only from Set-CtsTestNetwork' {
        $path = (Resolve-Path (Join-Path $PSScriptRoot '..\src\TestNetwork.ps1')).Path
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $assignment = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:CtsTestNetworkApplyScript' }, $true))
        $assignment.Count | Should -Be 1
        $span = $assignment[0].Extent
        $mutators = 'New-NetIPAddress', 'Remove-NetIPAddress', 'Set-NetIPAddress', 'Set-NetIPInterface', 'New-NetRoute', 'Remove-NetRoute', 'Set-Service', 'Stop-Service', 'Start-Service', 'Restart-Service',
        'Set-ItemProperty', 'New-ItemProperty', 'Set-NetFirewallRule', 'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Disable-NetAdapterBinding', 'Enable-NetAdapterBinding', 'Set-DnsClientServerAddress',
        'Set-VMNetworkAdapter', 'Connect-VMNetworkAdapter', 'Disconnect-VMNetworkAdapter', 'Set-VMSwitch', 'Stop-VM', 'Start-VM', 'Remove-VM', 'Restore-VMSnapshot', 'Checkpoint-VM', 'Restart-Computer'
        $outside = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $mutators -contains $n.GetCommandName() -and ($n.Extent.StartOffset -lt $span.StartOffset -or $n.Extent.EndOffset -gt $span.EndOffset) }, $true) |
                ForEach-Object { "$($_.GetCommandName()) line $($_.Extent.StartLineNumber)" })
        $outside | Should -BeNullOrEmpty
        $starts = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-CtsTestNetworkGuest' -and $n.Extent.Text -match 'CtsTestNetworkApplyScript' }, $true))
        $starts.Count | Should -Be 1
        $function = $starts[0].Parent
        while ($function -and $function -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $function = $function.Parent }
        $function.Name | Should -Be 'Set-CtsTestNetwork'
    }
}

Describe 'three-VM cross-link gates (I6)' {
    BeforeAll {
        function Get-Entries($Fixture, [string]$VmName, [string]$Role, [string]$Family = 'IPv4') {
            $vm = @($Fixture.Topology.Vms | Where-Object Name -eq $VmName)[0]
            $plan = & (Get-Module CtsReliability) { param($t, $v) Get-CtsTestNetworkProbePlan -Topology $t -Vm $v } $Fixture.Topology $vm
            @($plan.Entries | Where-Object { $_.Role -eq $Role -and $_.Family -eq $Family })
        }
        function New-FoundProbe([string]$Destination, [int]$Index, [string]$Alias, [string]$NextHop = '0.0.0.0', [string]$Source = '') {
            $p = [pscustomobject]@{ Destination = $Destination; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                Routes = @([pscustomobject]@{ InterfaceIndex = $Index; InterfaceAlias = $Alias; DestinationPrefix = '192.168.0.0/16'; NextHop = $NextHop; SourceAddress = '192.168.1.1' }) }
            if ($Source) { $p | Add-Member -NotePropertyName Source -NotePropertyValue $Source; $p | Add-Member -NotePropertyName Skipped -NotePropertyValue $false }
            $p
        }
        function Set-Probe($Data, [string]$Destination, $Record, [string]$Source = '') {
            $collection = if ($Source) { 'PinnedProbes' } else { 'Probes' }
            $Data.$collection = @($Data.$collection | ForEach-Object { if ($_.Destination -eq $Destination -and [string]$_.Source -eq $Source) { $Record } else { $_ } })
        }
    }
    BeforeEach { Set-NoRoutePatterns @($script:L0Fixture) }

    It 'is Isolated for the clean triangle and plans the cross-link evidence per VM' {
        $fixture = New-Fixture -VmCount 3
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Isolated'
        @($result.Findings).Count | Should -Be 0
        @($result.Insufficient).Count | Should -Be 0
        @(Get-Entries $fixture 'ctsRel-A' 'NonAttached').Count | Should -Be 1
        @(Get-Entries $fixture 'ctsRel-A' 'Attached').Count | Should -Be 2
        @(Get-Entries $fixture 'ctsRel-A' 'Pinned').Count | Should -Be 2
        @(Get-Entries $fixture 'ctsRel-A' 'NonAttached')[0].Link | Should -Be 'BC'
    }

    It 'blocks with <Rule> when <Case>' -ForEach @(
        @{ Case = 'a non-attached destination has a route'; Rule = 'I6-Route'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'NonAttached')[0]; Set-Probe $d $e.Destination (New-FoundProbe $e.Destination 11 'NIC-AB') } }
        @{ Case = 'a non-attached destination answers an echo'; Rule = 'I6-Active'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'NonAttached')[0]; @($d.ActiveProbes | Where-Object Destination -eq $e.Destination)[0].Replied = $true } }
        @{ Case = 'an attached lookup selects the other link NIC (a stray cross-link route)'; Rule = 'I6-Route'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'Attached')[0]; Set-Probe $d $e.Destination (New-FoundProbe $e.Destination 99 'Other') } }
        @{ Case = 'an attached lookup goes through a next hop'; Rule = 'I6-Route'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'Attached')[0]; $i = if ($e.Link -eq 'AC') { 12 } else { 11 }; Set-Probe $d $e.Destination (New-FoundProbe $e.Destination $i 'NIC' '192.168.9.9') } }
        @{ Case = 'a source-pinned lookup selects an interface outside the attached NICs'; Rule = 'I6-Route'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'Pinned')[0]; Set-Probe $d $e.Destination (New-FoundProbe $e.Destination 10 'NIC-Mgmt' '0.0.0.0' $e.Source) $e.Source } }
        @{ Case = 'a source-pinned lookup goes through a next hop'; Rule = 'I6-Route'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'Pinned')[0]; $i = if ($e.Link -eq 'AC') { 12 } else { 11 }; Set-Probe $d $e.Destination (New-FoundProbe $e.Destination $i 'NIC' '192.168.9.9' $e.Source) $e.Source } }
        @{ Case = 'forwarding is enabled on a test NIC'; Rule = 'G4'; Mutate = { param($f, $d) @($d.IpInterfaces.Data | Where-Object { $_.InterfaceIndex -eq 12 -and $_.AddressFamily -eq 'IPv4' })[0].Forwarding = 'Enabled' } }
    ) {
        $fixture = New-Fixture -VmCount 3
        & $Mutate $fixture (Get-GuestData $fixture 'ctsRel-A')
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Blocked'
        @(Get-Rules $result) | Should -Be @($Rule)
        @($result.Findings | ForEach-Object Scope | Sort-Object -Unique) | Should -Be @('ctsRel-A')
    }

    It 'accepts an attached on-link route that selects the attached NIC' {
        $fixture = New-Fixture -VmCount 3
        $d = Get-GuestData $fixture 'ctsRel-A'
        $e = @(Get-Entries $fixture 'ctsRel-A' 'Attached')[0]
        $i = if ($e.Link -eq 'AC') { 12 } else { 11 }
        Set-Probe $d $e.Destination (New-FoundProbe $e.Destination $i 'NIC' '0.0.0.0')
        (Get-Isolation $fixture).Status | Should -Be 'Isolated'
        Set-Probe $d $e.Destination (New-FoundProbe $e.Destination $i 'NIC' '::')
        (Get-Isolation $fixture).Status | Should -Be 'Isolated'
    }

    It 'gives InsufficientEvidence with <Rule> when <Case>' -ForEach @(
        @{ Case = 'the echo result is unusable'; Rule = 'I6-Active'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'NonAttached')[0]; @($d.ActiveProbes | Where-Object Destination -eq $e.Destination)[0].Ok = $false } }
        @{ Case = 'the echo result is missing'; Rule = 'I6-Active'; Mutate = { param($f, $d) $d.ActiveProbes = @() } }
        @{ Case = 'a pinned lookup record is missing'; Rule = 'I6-Route'; Mutate = { param($f, $d) $d.PinnedProbes = @($d.PinnedProbes | Select-Object -Skip 1) } }
        @{ Case = 'a pinned lookup failed unrecognizably'; Rule = 'I6-Route'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'Pinned')[0]; Set-Probe $d $e.Destination ([pscustomobject]@{ Destination = $e.Destination; Source = $e.Source; Skipped = $false; Completed = $false; Routes = @(); ErrorType = 'System.Exception'; HResult = -1; NativeErrorCode = 'X'; CategoryReason = 'Y' }) $e.Source } }
        @{ Case = 'a non-attached lookup failed unrecognizably'; Rule = 'I6-Route'; Mutate = { param($f, $d) $e = @(Get-Entries $f 'ctsRel-A' 'NonAttached')[0]; Set-Probe $d $e.Destination ([pscustomobject]@{ Destination = $e.Destination; Completed = $false; Routes = @(); ErrorType = 'System.Exception'; HResult = -1; NativeErrorCode = 'X'; CategoryReason = 'Y' }) } }
    ) {
        $fixture = New-Fixture -VmCount 3
        & $Mutate $fixture (Get-GuestData $fixture 'ctsRel-A')
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'InsufficientEvidence'
        @($result.Findings).Count | Should -Be 0
        @($result.Insufficient | ForEach-Object Rule | Sort-Object -Unique) | Should -Be @($Rule)
    }

    It 'skips a source-pinned lookup while its source is unassigned, and checks it once it is assigned' {
        $fixture = New-Fixture -VmCount 3
        $d = Get-GuestData $fixture 'ctsRel-A'
        $e = @(Get-Entries $fixture 'ctsRel-A' 'Pinned')[0]
        $bad = New-FoundProbe $e.Destination 10 'NIC-Mgmt' '0.0.0.0' $e.Source
        $bad.Skipped = $true
        Set-Probe $d $e.Destination $bad $e.Source
        (Get-Isolation $fixture).Status | Should -Be 'Isolated'
        $bad.Skipped = $false
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Blocked'
        @(Get-Rules $result) | Should -Be @('I6-Route')
    }

    It 'honours Skipped=$true whatever the other record fields say: <Case>' -ForEach @(
        @{ Case = 'not completed, no routes'; Completed = $false; Routes = @() }
        @{ Case = 'completed with no routes'; Completed = $true; Routes = @() }
        @{ Case = 'not completed with an outside route'; Completed = $false; Routes = $null }
    ) {
        $fixture = New-Fixture -VmCount 3
        $d = Get-GuestData $fixture 'ctsRel-A'
        $e = @(Get-Entries $fixture 'ctsRel-A' 'Pinned')[0]
        $record = New-FoundProbe $e.Destination 10 'NIC-Mgmt' '0.0.0.0' $e.Source
        $record.Skipped = $true
        $record.Completed = $Completed
        if ($null -ne $Routes) { $record.Routes = $Routes }
        Set-Probe $d $e.Destination $record $e.Source
        (Get-Isolation $fixture).Status | Should -Be 'Isolated'
    }

    It 'does not treat Skipped=<Case> as a skip' -ForEach @(
        @{ Case = '$false'; Value = $false }
        @{ Case = '$null'; Value = $null }
        @{ Case = '0'; Value = 0 }
    ) {
        $fixture = New-Fixture -VmCount 3
        $d = Get-GuestData $fixture 'ctsRel-A'
        $e = @(Get-Entries $fixture 'ctsRel-A' 'Pinned')[0]
        $record = New-FoundProbe $e.Destination 10 'NIC-Mgmt' '0.0.0.0' $e.Source
        $record.Skipped = $Value
        Set-Probe $d $e.Destination $record $e.Source
        (Get-Isolation $fixture).Status | Should -Be 'Blocked'
    }

    It 'compares probe <Side> ordinally on its own' -ForEach @(
        @{ Side = 'sources'; UpperSource = $true; UpperDestination = $false }
        @{ Side = 'destinations'; UpperSource = $false; UpperDestination = $true }
        @{ Side = 'destinations and sources together'; UpperSource = $true; UpperDestination = $true }
    ) {
        $fixture = New-Fixture -VmCount 3
        $d = Get-GuestData $fixture 'ctsRel-A'
        $e = @(Get-Entries $fixture 'ctsRel-A' 'Pinned' 'IPv6')[0]
        $record = @($d.PinnedProbes | Where-Object { $_.Destination -eq $e.Destination -and $_.Source -eq $e.Source })[0]
        if ($UpperSource) { $record.Source = $e.Source.ToUpperInvariant() }
        if ($UpperDestination) { $record.Destination = $e.Destination.ToUpperInvariant() }
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'InsufficientEvidence'
        @($result.Insufficient | ForEach-Object Rule | Sort-Object -Unique) | Should -Be @('I6-Route')
    }

    It 'blocks an extra inbound rule that admits a test port from the management range (I6-Mgmt): <Case>' -ForEach @(
        @{ Case = 'any protocol, any port, any address'; Rule = @{ Name = 'Allow-All'; Protocol = 'Any'; LocalPort = @('Any'); RemoteAddress = @('Any') }; Blocked = $true }
        @{ Case = 'TCP on the test port from the management subnet'; Rule = @{ Name = 'Allow-Mgmt'; Protocol = 'TCP'; LocalPort = @('5000'); RemoteAddress = @('192.168.250.0/24') }; Blocked = $true }
        @{ Case = 'TCP in a port range that includes the test port'; Rule = @{ Name = 'Allow-Range'; Protocol = 'TCP'; LocalPort = @('4000-6000'); RemoteAddress = @('LocalSubnet') }; Blocked = $true }
        @{ Case = 'protocol number 6 with no remote filter'; Rule = @{ Name = 'Allow-Six'; Protocol = '6'; LocalPort = @('5000'); RemoteAddress = @() }; Blocked = $true }
        @{ Case = 'TCP on the test port from a test link only'; Rule = @{ Name = 'Allow-Link'; Protocol = 'TCP'; LocalPort = @('5000'); RemoteAddress = @('192.168.1.0/24') }; Blocked = $false }
        @{ Case = 'TCP on another port'; Rule = @{ Name = 'Allow-Other'; Protocol = 'TCP'; LocalPort = @('6000'); RemoteAddress = @('Any') }; Blocked = $false }
        @{ Case = 'UDP on the TCP test port'; Rule = @{ Name = 'Allow-Udp'; Protocol = 'UDP'; LocalPort = @('5000'); RemoteAddress = @('Any') }; Blocked = $false }
        @{ Case = 'WinRM 5985 from the management subnet'; Rule = @{ Name = 'ctsRel-WinRM-HTTP'; Protocol = 'TCP'; LocalPort = @('5985'); RemoteAddress = @('192.168.250.0/24') }; Blocked = $false }
    ) {
        $fixture = New-Fixture -VmCount 3
        $guest = @($fixture.Guests | Where-Object VmName -eq 'ctsRel-A')[0]
        $guest.TestPorts = @([pscustomobject]@{ Protocol = 'TCP'; Port = '5000' })
        $guest.Data.FirewallRules = New-Section @([pscustomobject]$Rule)
        $result = Get-Isolation $fixture
        if ($Blocked) {
            $result.Status | Should -Be 'Blocked'
            @(Get-Rules $result) | Should -Be @('I6-Mgmt')
            @($result.Findings | ForEach-Object Detail)[0] | Should -BeLike "*'$($Rule.Name)'*admits TCP 5000*"
        }
        else {
            $result.Status | Should -Be 'Isolated'
            @($result.Findings).Count | Should -Be 0
        }
    }

    It 'gives InsufficientEvidence (I6-Mgmt) when test ports exist and the rules were not observed, and ignores rules when there are no test ports' {
        $fixture = New-Fixture -VmCount 3
        $guest = @($fixture.Guests | Where-Object VmName -eq 'ctsRel-A')[0]
        $guest.TestPorts = @([pscustomobject]@{ Protocol = 'TCP'; Port = '5000' })
        $guest.Data.FirewallRules = New-FailedSection
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'InsufficientEvidence'
        @($result.Insufficient | ForEach-Object Rule | Sort-Object -Unique) | Should -Be @('I6-Mgmt')
        $guest.TestPorts = @()
        $guest.Data.FirewallRules = New-Section @([pscustomobject]@{ Name = 'Allow-All'; Protocol = 'Any'; LocalPort = @('Any'); RemoteAddress = @('Any') })
        (Get-Isolation $fixture).Status | Should -Be 'Isolated'
    }

    It 'gives InsufficientEvidence (I6-Mgmt) without test ports when <Case>' -ForEach @(
        @{ Case = 'the profile section is missing'; Mutate = { param($d) $d.PSObject.Properties.Remove('FirewallProfiles') } }
        @{ Case = 'the profile section failed'; Mutate = { param($d) $d.FirewallProfiles = New-FailedSection } }
        @{ Case = 'a profile is missing'; Mutate = { param($d) $d.FirewallProfiles.Data = @($d.FirewallProfiles.Data | Select-Object -First 2) } }
        @{ Case = 'there is a fourth profile'; Mutate = { param($d) Add-SectionItem $d.FirewallProfiles ([pscustomobject]@{ Name = 'Other'; Enabled = 'True'; DefaultInboundAction = 'Block'; DisabledInterfaceAliases = @() }) } }
        @{ Case = 'a name is repeated in place of another'; Mutate = { param($d) $d.FirewallProfiles.Data[1].Name = 'Domain' } }
        @{ Case = 'Enabled is empty'; Mutate = { param($d) $d.FirewallProfiles.Data[0].Enabled = '' } }
        @{ Case = 'DefaultInboundAction is missing'; Mutate = { param($d) $d.FirewallProfiles.Data[1].PSObject.Properties.Remove('DefaultInboundAction') } }
        @{ Case = 'the disabled interface list is missing'; Mutate = { param($d) $d.FirewallProfiles.Data[2].PSObject.Properties.Remove('DisabledInterfaceAliases') } }
    ) {
        $fixture = New-Fixture -VmCount 3
        & $Mutate (Get-GuestData $fixture 'ctsRel-A')
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'InsufficientEvidence'
        @($result.Findings).Count | Should -Be 0
        @($result.Insufficient | ForEach-Object Rule | Sort-Object -Unique) | Should -Be @('I6-Mgmt')
    }

    It 'blocks (I6-Mgmt) without test ports when a firewall profile has <Field> = <Value>' -ForEach @(
        @{ Field = 'Enabled'; Value = 'False' }
        @{ Field = 'Enabled'; Value = 'NotConfigured' }
        @{ Field = 'DefaultInboundAction'; Value = 'Allow' }
        @{ Field = 'DefaultInboundAction'; Value = 'NotConfigured' }
        @{ Field = 'DisabledInterfaceAliases'; Value = @('NIC-AB') }
    ) {
        $fixture = New-Fixture -VmCount 3
        (Get-GuestData $fixture 'ctsRel-A').FirewallProfiles.Data[2].$Field = $Value
        $result = Get-Isolation $fixture
        $result.Status | Should -Be 'Blocked'
        @(Get-Rules $result) | Should -Be @('I6-Mgmt')
        @($result.Findings).Count | Should -Be 1
        $result.Findings[0].Detail | Should -BeLike '*profile Public*'
        @($result.Insufficient).Count | Should -Be 0
    }

    It 'derives the test ports from the firewall config and leaves the WinRM management rule out' {
        $config = [pscustomobject]@{ firewall = [pscustomobject]@{ rules = @(
                    [pscustomobject]@{ name = 'ctsRel-WinRM-HTTP'; protocol = 'TCP'; localPort = '5985' }
                    [pscustomobject]@{ name = 'ctsRel-T1'; protocol = 'TCP'; localPort = '5000' }
                    [pscustomobject]@{ name = 'ctsRel-T2'; protocol = 'TCP'; localPort = '5000' }
                    [pscustomobject]@{ name = 'ctsRel-U1'; protocol = 'UDP'; localPort = '5001' }
                    [pscustomobject]@{ name = 'ctsRel-I'; protocol = 'ICMPv4'; localPort = '' }
                    [pscustomobject]@{ name = 'ctsRel-lower'; protocol = 'tcp'; localPort = '5002' }) } }
        $ports = @(& (Get-Module CtsReliability) { param($c) Get-CtsTestPorts -FirewallConfig $c } $config)
        @($ports | ForEach-Object { "$($_.Protocol)|$($_.Port)" }) | Should -Be @('TCP|5000', 'UDP|5001')
    }
}

Describe 'test link pairing and the echo probe' {
    BeforeAll {
        function Get-Pairs($Topology, [string]$Family, [switch]$Mesh) {
            @(& (Get-Module CtsReliability) { param($t, $f, $m) Get-CtsTestNetworkReachPairs -Topology $t -AddressFamily $f -Mesh:$m } $Topology $Family $Mesh)
        }
        # The guest echo helper, extracted from the guest script's syntax tree, over a stand-in for ping.exe.
        function Get-EchoSource {
            $sb = & (Get-Module CtsReliability) { $script:CtsTestNetworkGuestScript }
            $function = $sb.Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-EchoProbe' }, $true)
            $function.Extent.Text
        }
        function Get-DefaultSource([string]$Peer) { if ($Peer -match ':') { 'fd00:1::1' } else { '192.168.1.1' } }
        # Invoke-PingExe is the guest script's only door to ping.exe: the stand-in records the argument list and returns the canned text.
        function Invoke-Echo([string]$Source, [string]$Peer, [int]$Exit, [string[]]$Output, [int]$Milliseconds = 1000) {
            $global:EchoExit = $Exit
            $global:EchoOutput = $Output
            $script:PingArguments = 'not run'
            function Invoke-PingExe { param([string[]]$Arguments) $script:PingArguments = @($Arguments); [pscustomobject]@{ Lines = @($global:EchoOutput); ExitCode = $global:EchoExit } }
            . ([scriptblock]::Create((Get-EchoSource)))
            Invoke-EchoProbe $Source $Peer $Milliseconds
        }
    }

    It 'pairs address k with address k by default and every source with every peer with -Mesh: <VmCount> VMs, N=<N>' -ForEach @(
        @{ VmCount = 3; N = 2; DiagonalCount = 12; MeshCount = 24 }
        @{ VmCount = 2; N = 3; DiagonalCount = 6; MeshCount = 18 }
        @{ VmCount = 2; N = 1; DiagonalCount = 2; MeshCount = 2 }
    ) {
        $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount $VmCount -Ipv4Count $N -Ipv6Count $N)
        $diagonal = Get-Pairs $topology 'IPv4'
        $diagonal.Count | Should -Be $DiagonalCount
        foreach ($pair in $diagonal) { $pair.Index | Should -Be $pair.PeerIndex; $pair.Unpaired | Should -BeFalse }
        $mesh = Get-Pairs $topology 'IPv4' -Mesh
        $mesh.Count | Should -Be $MeshCount
        @($mesh | Where-Object { $_.Index -ne $_.PeerIndex }).Count | Should -Be ($MeshCount - $DiagonalCount)
        @($mesh | ForEach-Object { "$($_.From)|$($_.Source)|$($_.Peer)" } | Select-Object -Unique).Count | Should -Be $MeshCount
    }

    It 'reports the longer side of a diagonal as Unpaired, and Mesh has no Unpaired pair' {
        $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 3 -Ipv6Count 3)
        $topology.Vms[0].TestNics[0].Addresses = @($topology.Vms[0].TestNics[0].Addresses | Where-Object { $_.Family -ne 'IPv4' -or $_.Index -lt 2 })
        $diagonal = Get-Pairs $topology 'IPv4'
        @($diagonal | Where-Object Unpaired).Count | Should -Be 1
        $unpaired = @($diagonal | Where-Object Unpaired)[0]
        $unpaired.From | Should -Be 'ctsRel-B'
        $unpaired.Peer | Should -BeExactly ''
        $unpaired.PeerIndex | Should -Be -1
        @(Get-Pairs $topology 'IPv4' -Mesh | Where-Object Unpaired).Count | Should -Be 0
    }

    It 'uses the pair source and peer for each guest reach request and does not fail on Unpaired' {
        $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
        $topology.Vms[0].TestNics[0].Addresses = @($topology.Vms[0].TestNics[0].Addresses | Where-Object { $_.Family -ne 'IPv4' -or $_.Index -lt 1 })
        $script:Reaches = [System.Collections.Generic.List[object]]::new()
        $sessions = @{ 'ctsRel-A' = [pscustomobject]@{ Target = 'ctsRel-A' }; 'ctsRel-B' = [pscustomobject]@{ Target = 'ctsRel-B' } }
        $script:ReachTopology = $topology
        Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest {
            $source = [string]$ArgumentList[7]; $peer = [string]$ArgumentList[5]
            $script:Reaches.Add([pscustomobject]@{ Vm = [string]$GuestSession.Target; Source = $source; Peer = $peer })
            $nic = @(@($script:ReachTopology.Vms | Where-Object Name -eq ([string]$GuestSession.Target))[0].TestNics)[0]
            [pscustomobject]@{
                Adapter = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ Name = $nic.Name; ifIndex = 11 }) }
                Route = [pscustomobject]@{ Destination = $peer; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                    Routes = @([pscustomobject]@{ InterfaceIndex = 11; InterfaceAlias = $nic.Name; DestinationPrefix = '192.168.1.0/24'; NextHop = '0.0.0.0'; SourceAddress = $source }) }
                Ping = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ StatusCode = 0; ProtocolAddress = $peer }) }
                Neighbor = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ InterfaceIndex = 11; IPAddress = $peer; State = 'Reachable' }) }
            }
        }
        $reach = & (Get-Module CtsReliability) { param($t, $s) Test-CtsTestNetworkReachability -Topology $t -AddressFamily IPv4 -Sessions $s -TimeoutSeconds 5 } $topology $sessions
        $reach.Status | Should -Be 'Reachable'
        @($reach.Results | Where-Object Outcome -eq 'Unpaired').Count | Should -Be 1
        @($reach.Results | Where-Object Outcome -eq 'Reachable').Count | Should -Be 2
        $script:Reaches.Count | Should -Be 2
        foreach ($r in $script:Reaches) { $r.Source | Should -Not -BeNullOrEmpty; $r.Peer | Should -Not -BeNullOrEmpty }
    }

    It 'forces the source with -S, validates addresses and passes only parsed text to ping.exe' {
        $result = Invoke-Echo '192.168.1.1' '192.168.1.2' 0 @('Reply from 192.168.1.2: bytes=32 time<1ms TTL=128') 1500
        $result.Replied | Should -BeTrue
        $script:PingArguments | Should -Be @('-4', '-S', '192.168.1.1', '-n', '1', '-w', '1500', '192.168.1.2')
        $v6 = Invoke-Echo 'FD00:1::1' 'fd00:1::2' 0 @('Reply from fd00:1::2: time<1ms') 0
        $script:PingArguments | Should -Be @('-6', '-S', 'fd00:1::1', '-n', '1', '-w', '1', 'fd00:1::2')
        $none = Invoke-Echo '192.168.1.1' '192.168.1.2' 1 @('Request timed out.')
        $script:PingArguments | Should -Be @('-4', '-S', '192.168.1.1', '-n', '1', '-w', '1000', '192.168.1.2')
        $none.Replied | Should -BeFalse
    }

    It 'throws, before running ping.exe, for <Case>' -ForEach @(
        @{ Case = 'a peer that is not an address'; Source = '192.168.1.1'; Peer = '192.168.1.2 -t' }
        @{ Case = 'a peer with an option-like text'; Source = '192.168.1.1'; Peer = '-t' }
        @{ Case = 'an empty source (an unforced echo is not allowed here)'; Source = ''; Peer = '192.168.1.2' }
        @{ Case = 'an empty source with an IPv6 peer'; Source = ''; Peer = 'fd00:1::2' }
        @{ Case = 'an IPv6 source with an IPv4-peer'; Source = 'fd00:1::1'; Peer = '192.168.1.2' }
        @{ Case = 'an IPv4 source with an IPv6 peer'; Source = '192.168.1.1'; Peer = 'fd00:1::2' }
        @{ Case = 'a source that is not an address'; Source = '192.168.1.1 & calc'; Peer = '192.168.1.2' }
        @{ Case = 'a source of the other family'; Source = 'fd00:1::1'; Peer = '192.168.1.2' }
    ) {
        $script:PingArguments = 'not run'
        { Invoke-Echo $Source $Peer 0 @('Reply from x: TTL=1') } | Should -Throw
        $script:PingArguments | Should -Be 'not run'
    }

    It 'parses the output of <Case> as <Replied>' -ForEach @(
        @{ Case = 'an English IPv4 reply'; Peer = '192.168.1.2'; Exit = 0; Output = @('Pinging 192.168.1.2 with 32 bytes of data:', 'Reply from 192.168.1.2: bytes=32 time<1ms TTL=128'); Replied = $true }
        @{ Case = 'a localized IPv4 reply (German)'; Peer = '192.168.1.2'; Exit = 0; Output = @('Antwort von 192.168.1.2: Bytes=32 Zeit<1ms TTL=128'); Replied = $true }
        @{ Case = 'an IPv4 reply that has no TTL'; Peer = '192.168.1.2'; Exit = 0; Output = @('Reply from 192.168.1.2: bytes=32 time<1ms'); Replied = $false }
        @{ Case = 'a timeout'; Peer = '192.168.1.2'; Exit = 1; Output = @('Request timed out.'); Replied = $false }
        @{ Case = 'destination host unreachable from the local host'; Peer = '192.168.1.2'; Exit = 0; Output = @('Reply from 192.168.1.1: Destination host unreachable.'); Replied = $false }
        @{ Case = 'a TTL-expired report from a router'; Peer = '192.168.1.2'; Exit = 0; Output = @('Reply from 192.168.9.9: TTL expired in transit.'); Replied = $false }
        @{ Case = 'a reply line from another host'; Peer = '192.168.1.2'; Exit = 0; Output = @('Reply from 192.168.1.20: bytes=32 time<1ms TTL=128'); Replied = $false }
        @{ Case = 'a peer address embedded in a longer one'; Peer = '192.168.1.2'; Exit = 0; Output = @('Reply from 10.192.168.1.2: bytes=32 time<1ms TTL=128'); Replied = $false }
        @{ Case = 'a reply line with a non-zero exit code'; Peer = '192.168.1.2'; Exit = 1; Output = @('Reply from 192.168.1.2: bytes=32 time<1ms TTL=128'); Replied = $false }
        @{ Case = 'an IPv6 reply'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time<1ms'); Replied = $true }
        @{ Case = 'an IPv6 reply written in a different form'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:0001:0000::2: time<1ms'); Replied = $false }
        @{ Case = 'an IPv6 unreachable report naming the local source'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::1: Destination host unreachable.'); Replied = $false }
    ) {
        (Invoke-Echo (Get-DefaultSource $Peer) $Peer $Exit $Output).Replied | Should -Be $Replied
    }

    It 'parses the output of <Case> as <Replied> (hardened reply rules)' -ForEach @(
        @{ Case = 'an IPv4 reply with a space before the colon (French style)'; Peer = '192.168.1.2'; Exit = 0; Output = @("R$([char]0xE9)ponse de 192.168.1.2 : octets=32 temps<1ms TTL=128"); Replied = $true }
        @{ Case = 'an IPv4 reply with a space before the colon from another host'; Peer = '192.168.1.2'; Exit = 0; Output = @("R$([char]0xE9)ponse de 192.168.1.1 : octets=32 temps<1ms TTL=128"); Replied = $false }
        @{ Case = 'an IPv4 reply with a space before the colon and no TTL'; Peer = '192.168.1.2'; Exit = 0; Output = @("R$([char]0xE9)ponse de 192.168.1.2 : octets=32 temps<1ms"); Replied = $false }
        @{ Case = 'an IPv4 reply from the sender of the request (the source)'; Peer = '192.168.1.2'; Exit = 0; Output = @('Reply from 192.168.1.1: bytes=32 time<1ms TTL=128'); Replied = $false }
        @{ Case = 'an IPv4 reply from a longer address with the peer as its prefix'; Peer = '192.168.1.2'; Exit = 0; Output = @('Reply from 192.168.1.22: bytes=32 time<1ms TTL=128'); Replied = $false }
        @{ Case = 'an IPv6 reply with a time'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=3ms'); Replied = $true }
        @{ Case = 'an IPv6 reply with a spaced time'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time = 3 ms'); Replied = $true }
        @{ Case = 'an IPv6 reply with a space before the colon'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2 : time<1ms'); Replied = $true }
        @{ Case = 'an IPv6 reply naming the peer in upper case'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from FD00:1::2: time<1ms'); Replied = $true }
        @{ Case = 'a localized IPv6 reply (French, space before the colon)'; Peer = 'fd00:1::2'; Exit = 0; Output = @("R$([char]0xE9)ponse de fd00:1::2 : temps=3 ms"); Replied = $true }
        @{ Case = 'a localized IPv6 reply (German)'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Antwort von fd00:1::2: Zeit=3ms'); Replied = $true }
        @{ Case = 'an IPv6 reply with no time field'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: bytes=32'); Replied = $false }
        @{ Case = 'an IPv6 reply whose time has no digits'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=ms'); Replied = $false }
        @{ Case = 'an IPv6 reply line with no time while another line has a time'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: bytes=32', 'Approximate round trip times in milli-seconds: Minimum = 0ms, Maximum = 0ms'); Replied = $false }
        @{ Case = 'an IPv6 reply from the sender of the request (the source)'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::1: time<1ms'); Replied = $false }
        @{ Case = 'an IPv6 reply from the sender with a space before the colon'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::1 : time<1ms'); Replied = $false }
        @{ Case = 'an IPv6 reply from a longer address with the peer as its prefix'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::22: time<1ms'); Replied = $false }
        @{ Case = 'an IPv6 reply whose colon is not the end of the token'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2:time=3ms'); Replied = $false }
        @{ Case = 'an IPv6 reply from an address that extends the peer'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2:3: time<1ms'); Replied = $false }
        @{ Case = 'an IPv6 reply with a non-zero exit code'; Peer = 'fd00:1::2'; Exit = 1; Output = @('Reply from fd00:1::2: time=3ms'); Replied = $false }
        @{ Case = 'an IPv6 unreachable report that names the peer, exit code 0'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: Destination unreachable.'); Replied = $false }
        @{ Case = 'an IPv6 host-unreachable report that names the peer, with a time'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: Destination host unreachable. time=1ms'); Replied = $false }
        @{ Case = 'a good IPv6 reply line next to an unreachable line'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=1ms', 'Destination host unreachable.'); Replied = $false }
        @{ Case = 'a good IPv6 reply line next to a TTL-expired line'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=1ms', 'Reply from fd00:1::9: TTL expired in transit.'); Replied = $false }
        @{ Case = 'a good IPv6 reply line next to a timed-out line'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=1ms', 'Request timed out.'); Replied = $false }
        @{ Case = 'a good IPv6 reply line next to a time-out line'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=1ms', 'The time out period elapsed.'); Replied = $false }
        @{ Case = 'a good IPv6 reply line next to a general-failure line'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=1ms', 'General failure.'); Replied = $false }
        @{ Case = 'a good IPv6 reply line next to a transmit-failed line'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=1ms', 'PING: transmit failed.'); Replied = $false }
        @{ Case = 'a failure report in upper case next to a good IPv6 reply line'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Reply from fd00:1::2: time=1ms', 'DESTINATION HOST UNREACHABLE.'); Replied = $false }
        @{ Case = 'a timeout with exit code 0 and no reply line'; Peer = 'fd00:1::2'; Exit = 0; Output = @('Request timed out.'); Replied = $false }
        @{ Case = 'no output at all with exit code 0'; Peer = 'fd00:1::2'; Exit = 0; Output = @(); Replied = $false }
    ) {
        (Invoke-Echo (Get-DefaultSource $Peer) $Peer $Exit $Output).Replied | Should -Be $Replied
    }

    It 'matches the peer by its canonical text, so a reply to a differently written peer is the same host: <Written>' -ForEach @(
        @{ Written = 'FD00:1::2'; Line = 'Reply from fd00:1::2: time<1ms' }
        @{ Written = 'fd00:0001::2'; Line = 'Reply from fd00:1::2: time<1ms' }
    ) {
        (Invoke-Echo (Get-DefaultSource $Written) $Written 0 @($Line)).Replied | Should -BeTrue
        $script:PingArguments[-1] | Should -BeExactly 'fd00:1::2'
    }
}

Describe 'guest script API contract' {
    It 'uses Win32_PingStatus properties and cmdlet parameters that exist' {
        $class = Get-CimClass -ClassName Win32_PingStatus -ErrorAction SilentlyContinue
        if (-not $class) { Set-ItResult -Skipped -Because 'Not run: Win32_PingStatus is not available here.'; return }
        foreach ($name in 'Address', 'Timeout', 'StatusCode', 'ProtocolAddress') { @($class.CimClassProperties | ForEach-Object Name) | Should -Contain $name }
        $required = 'Find-NetRoute', 'Get-NetNeighbor', 'Get-NetIPAddress', 'Get-NetRoute', 'Get-NetIPInterface', 'Set-Service', 'Stop-Service'
        $checked = $required + @('Get-NetAdapter', 'Get-NetAdapterBinding', 'Get-NetFirewallRule', 'Get-NetFirewallPortFilter', 'Get-NetFirewallAddressFilter', 'Get-NetFirewallProfile', 'Get-DnsClientServerAddress', 'Get-CimInstance', 'Get-Service', 'New-NetIPAddress', 'Remove-NetIPAddress')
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

Describe 'guest echo helpers and reachability evidence (SEC-S6)' {
    BeforeAll {
        function Get-GuestScriptBlock { & (Get-Module CtsReliability) { $script:CtsTestNetworkGuestScript } }
        function Get-GuestFunctionText([string]$Name) {
            $function = (Get-GuestScriptBlock).Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
            $function.Extent.Text
        }
        # The real guest script with named inner functions replaced (the guest's own helpers cannot be shadowed from outside).
        function New-PatchedGuest([hashtable]$Replace = @{}) {
            $text = (Get-GuestScriptBlock).ToString()
            foreach ($name in $Replace.Keys) {
                $original = Get-GuestFunctionText $name
                if (-not $text.Contains($original)) { throw "Function $name not found in the guest script." }
                $text = $text.Replace($original, [string]$Replace[$name])
            }
            [scriptblock]::Create($text)
        }
        $script:FakePing = 'function Invoke-PingExe([string[]]$Arguments) { $global:PingCalls += , @($Arguments); [pscustomobject]@{ Lines = @($global:PingLines); ExitCode = [int]$global:PingExit } }'
        $script:FakeApi = 'function Send-ApiEcho([Net.IPAddress]$Peer, [int]$Milliseconds) { $global:ApiCalls += , @($Peer.ToString(), $Milliseconds, $Peer.GetType().FullName); if ($global:ApiThrow) { throw "send failed" }; if ($global:ApiNull) { return $null }; [pscustomobject]@{ Status = $global:ApiStatus } }'
        $script:ThrowingApi = 'function Send-ApiEcho([Net.IPAddress]$Peer, [int]$Milliseconds) { throw $global:ApiException }'
        function New-PingFailure([int]$Code) { [Net.NetworkInformation.PingException]::new('send failed', [ComponentModel.Win32Exception]::new($Code)) }
        function Reset-FakeState {
            $global:PingCalls = @(); $global:PingLines = @(); $global:PingExit = 0
            $global:ApiCalls = @(); $global:ApiThrow = $false; $global:ApiNull = $false; $global:ApiStatus = 'Success'
            $global:CimCalls = 0
        }
        function Remove-FakeState { foreach ($n in 'PingCalls', 'PingLines', 'PingExit', 'ApiCalls', 'ApiThrow', 'ApiNull', 'ApiStatus', 'CimCalls', 'EchoExit', 'EchoOutput', 'ApiException') { Remove-Variable -Name $n -Scope Global -ErrorAction SilentlyContinue } }
        function Use-UICulture([string]$Name, [scriptblock]$Body) {
            $saved = [Globalization.CultureInfo]::CurrentUICulture
            try { [Globalization.CultureInfo]::CurrentUICulture = [Globalization.CultureInfo]::GetCultureInfo($Name); & $Body }
            finally { [Globalization.CultureInfo]::CurrentUICulture = $saved }
        }
        # Observe mode of the real guest script over stand-ins for every read cmdlet; the helper functions it calls are patched.
        function Invoke-GuestObserve([string[]]$Active = @(), [hashtable]$Patch = @{}) {
            function Get-NetAdapter { }
            function Get-NetIPInterface { }
            function Get-NetIPAddress { }
            function Get-NetRoute { }
            function Get-DnsClientServerAddress { }
            function Get-NetAdapterBinding { }
            function Get-NetFirewallRule { }
            function Get-NetFirewallPortFilter { }
            function Get-NetFirewallAddressFilter { }
            function Get-NetFirewallProfile { }
            function Find-NetRoute { throw 'stand-in' }
            $guest = New-PatchedGuest $Patch
            & $guest -Mode Observe -FirewallScript '' -FirewallConfig $null -Probes @() -NicMac '' -PeerAddress '' -TimeoutMs 0 -SourceAddress '' -PinnedProbes @() -ActiveProbes $Active
        }
        # Reach mode of the real guest script: ping.exe, the CIM echo query and every read cmdlet are stand-ins.
        function Invoke-GuestReach([string]$Source, [string]$Peer) {
            function Get-NetAdapter { }
            function Find-NetRoute { throw 'stand-in' }
            function Get-NetNeighbor { }
            function Get-CimInstance { $global:CimCalls = 1 + [int]$global:CimCalls; [pscustomobject]@{ StatusCode = 0; ProtocolAddress = '192.168.1.2' } }
            $guest = New-PatchedGuest @{ 'Invoke-PingExe' = $script:FakePing }
            & $guest -Mode Reach -NicMac '00155D000001' -PeerAddress $Peer -TimeoutMs 1500 -SourceAddress $Source
        }
        # Observe mode with one source-pinned pair; Get-NetIPAddress is a stand-in that fails as the test chooses.
        function Invoke-GuestObservePinned([string]$Pair, [string]$AddressFailure) {
            $script:AddressFailure = $AddressFailure
            function Get-NetAdapter { }
            function Get-NetIPInterface { }
            function Get-NetIPAddress {
                [CmdletBinding()] param($IPAddress)
                if ($script:AddressFailure -eq 'NotFound') { Write-Error -Message 'No matching MSFT_NetIPAddress objects found.' -Category ObjectNotFound -ErrorId 'CmdletizationQuery_NotFound' }
                else { throw [UnauthorizedAccessException]::new('Access is denied.') }
            }
            function Get-NetRoute { }
            function Get-DnsClientServerAddress { }
            function Get-NetAdapterBinding { }
            function Get-NetFirewallRule { }
            function Get-NetFirewallPortFilter { }
            function Get-NetFirewallAddressFilter { }
            function Get-NetFirewallProfile { }
            function Find-NetRoute { throw 'stand-in' }
            $guest = New-PatchedGuest @{}
            & $guest -Mode Observe -FirewallScript '' -FirewallConfig $null -Probes @() -NicMac '' -PeerAddress '' -TimeoutMs 0 -SourceAddress '' -PinnedProbes @($Pair) -ActiveProbes @()
        }
        function New-ReachFixture($Reply) {
            $route = [pscustomobject]@{ Destination = '192.168.1.2'; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                Routes = @([pscustomobject]@{ InterfaceIndex = 11; InterfaceAlias = 'NIC-AB'; DestinationPrefix = '192.168.1.0/24'; NextHop = '0.0.0.0'; SourceAddress = '192.168.1.1' }) }
            [pscustomobject]@{
                Adapter = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ Name = 'NIC-AB'; ifIndex = 11 }) }
                Route = $route
                Ping = [pscustomobject]@{ Ok = $true; Data = @($Reply) }
                Neighbor = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ InterfaceIndex = 11; IPAddress = '192.168.1.2'; State = 'Reachable' }) }
            }
        }
    }
    BeforeEach { Reset-FakeState }
    AfterAll { Remove-FakeState }

    Context 'the source-assigned check before a pinned lookup (BS04)' {
        It 'records a pinned pair as Skipped when Get-NetIPAddress reports the source is not found' {
            $record = @((Invoke-GuestObservePinned '192.168.1.1|192.168.1.2' 'NotFound').PinnedProbes)[0]
            $record.Skipped | Should -BeTrue
        }

        It 'does not record a pinned pair as Skipped (unassigned) when Get-NetIPAddress fails for another reason' {
            $record = @((Invoke-GuestObservePinned '192.168.1.1|192.168.1.2' 'AccessDenied').PinnedProbes)[0]
            $record.Skipped | Should -Not -BeTrue -Because 'an access failure does not prove the source is unassigned; Skipped would hide the pair from the I6-Route gate'
            $record.Completed | Should -BeFalse
        }
    }

    Context 'the API echo behind the I6-Active probe' {
        It 'maps the API status <Status> to Ok=<Ok> Replied=<Replied>, with no exit code and no ping.exe' -ForEach @(
            @{ Status = 'Success'; Ok = $true; Replied = $true }
            @{ Status = 'TimedOut'; Ok = $true; Replied = $false }
            @{ Status = 'DestinationNetworkUnreachable'; Ok = $true; Replied = $false }
            @{ Status = 'DestinationHostUnreachable'; Ok = $true; Replied = $false }
            @{ Status = 'DestinationUnreachable'; Ok = $true; Replied = $false }
            @{ Status = 'DestinationProhibited'; Ok = $true; Replied = $false }
            @{ Status = 'TtlExpired'; Ok = $true; Replied = $false }
            @{ Status = 'TimeExceeded'; Ok = $true; Replied = $false }
            @{ Status = 'PacketTooBig'; Ok = $false; Replied = $false }
            @{ Status = 'BadRoute'; Ok = $false; Replied = $false }
            @{ Status = 'NoResources'; Ok = $false; Replied = $false }
            @{ Status = 'HardwareError'; Ok = $false; Replied = $false }
            @{ Status = 'DestinationPortUnreachable'; Ok = $false; Replied = $false }
            @{ Status = 'Unknown'; Ok = $false; Replied = $false }
            @{ Status = 'success'; Ok = $false; Replied = $false }
            @{ Status = 'SUCCESS'; Ok = $false; Replied = $false }
            @{ Status = 'timedout'; Ok = $false; Replied = $false }
            @{ Status = ''; Ok = $false; Replied = $false }
        ) {
            $global:ApiStatus = $Status
            $probe = @((Invoke-GuestObserve -Active @('192.168.9.9') -Patch @{ 'Send-ApiEcho' = $script:FakeApi; 'Invoke-PingExe' = $script:FakePing }).ActiveProbes)
            $probe.Count | Should -Be 1
            $probe[0].Destination | Should -Be '192.168.9.9'
            $probe[0].Ok | Should -Be $Ok
            $probe[0].Replied | Should -Be $Replied
            $probe[0].ExitCode | Should -BeNullOrEmpty
            $global:PingCalls.Count | Should -Be 0 -Because 'the I6-Active echo never goes through the localized ping.exe text'
        }

        It 'never records a usable result when the API send throws or returns nothing: <Case>' -ForEach @(
            @{ Case = 'a throw'; Throw = $true; IsNull = $false }
            @{ Case = 'a null result'; Throw = $false; IsNull = $true }
        ) {
            $global:ApiThrow = $Throw; $global:ApiNull = $IsNull
            $probe = @((Invoke-GuestObserve -Active @('192.168.9.9') -Patch @{ 'Send-ApiEcho' = $script:FakeApi; 'Invoke-PingExe' = $script:FakePing }).ActiveProbes)[0]
            $probe.Ok | Should -BeFalse
            $probe.Replied | Should -BeFalse
            $global:ApiCalls.Count | Should -Be 1
        }

        It 'records Win32 1231 (network unreachable) from the send as a usable no-reply: <Peer>' -ForEach @(
            @{ Peer = '192.168.9.9' }, @{ Peer = 'fd00:9::9' }
        ) {
            $global:ApiException = New-PingFailure 1231
            $probe = @((Invoke-GuestObserve -Active @($Peer) -Patch @{ 'Send-ApiEcho' = $script:ThrowingApi }).ActiveProbes)[0]
            $probe.Ok | Should -BeTrue
            $probe.Replied | Should -BeFalse
            . ([scriptblock]::Create($script:ThrowingApi))
            . ([scriptblock]::Create((Get-GuestFunctionText 'Invoke-ApiEchoProbe')))
            (Invoke-ApiEchoProbe $Peer 1000).Status | Should -BeExactly 'NetworkUnreachable'
        }

        It 'records no usable result for another send failure: <Case>' -ForEach @(
            @{ Case = 'Win32 1232'; Failure = { New-PingFailure 1232 } }
            @{ Case = 'Win32 5'; Failure = { New-PingFailure 5 } }
            @{ Case = 'a PingException without an inner exception'; Failure = { [Net.NetworkInformation.PingException]::new('send failed') } }
            @{ Case = 'a thrown string naming 1231'; Failure = { 'Windows System Error 1231' } }
        ) {
            $global:ApiException = & $Failure
            $probe = @((Invoke-GuestObserve -Active @('192.168.9.9') -Patch @{ 'Send-ApiEcho' = $script:ThrowingApi }).ActiveProbes)[0]
            $probe.Ok | Should -BeFalse
            $probe.Replied | Should -BeFalse
        }

        It 'does not let a 1231 no-reply replace the route evidence: <Case> route lookup' -ForEach @(
            @{ Case = 'a successful'; Completed = $true; Status = 'Blocked' }
            @{ Case = 'an unrecognized failed'; Completed = $false; Status = 'InsufficientEvidence' }
        ) {
            Set-NoRoutePatterns @($script:L0Fixture)
            $fixture = New-Fixture -VmCount 3
            $data = Get-GuestData $fixture 'ctsRel-A'
            $vm = @($fixture.Topology.Vms | Where-Object Name -eq 'ctsRel-A')[0]
            $plan = & (Get-Module CtsReliability) { param($t, $v) Get-CtsTestNetworkProbePlan -Topology $t -Vm $v } $fixture.Topology $vm
            $destination = @($plan.Entries | Where-Object Role -eq 'NonAttached')[0].Destination
            $global:ApiException = New-PingFailure 1231
            $observed = @((Invoke-GuestObserve -Active @($destination) -Patch @{ 'Send-ApiEcho' = $script:ThrowingApi }).ActiveProbes)[0]
            $data.ActiveProbes = @($data.ActiveProbes | ForEach-Object { if ($_.Destination -eq $destination) { $observed } else { $_ } })
            $route = @($data.Probes | Where-Object Destination -eq $destination)[0]
            if ($Completed) {
                $route.Completed = $true; $route.ErrorType = $null; $route.HResult = $null; $route.NativeErrorCode = $null; $route.CategoryReason = $null
                $route.Routes = @([pscustomobject]@{ InterfaceIndex = 11; InterfaceAlias = 'NIC-AB'; DestinationPrefix = '192.168.0.0/16'; NextHop = '0.0.0.0'; SourceAddress = '192.168.1.1' })
            }
            else { $route.NativeErrorCode = 'Failed' }
            $result = Get-Isolation $fixture
            $result.Status | Should -Be $Status
            @(@($result.Findings) + @($result.Insufficient) | ForEach-Object Rule | Sort-Object -Unique) | Should -Be @('I6-Route')
        }

        It 'catches an answered echo in a <Culture> UI culture, where ping.exe text could not be parsed' -ForEach @(
            @{ Culture = 'zh-CN' }, @{ Culture = 'ja-JP' }, @{ Culture = 'fr-FR' }
        ) {
            $global:ApiStatus = 'Success'
            $global:PingLines = @('Unparsable CJK text')
            Use-UICulture $Culture {
                $probe = @((Invoke-GuestObserve -Active @('192.168.9.9') -Patch @{ 'Send-ApiEcho' = $script:FakeApi; 'Invoke-PingExe' = $script:FakePing }).ActiveProbes)[0]
                $probe.Ok | Should -BeTrue
                $probe.Replied | Should -BeTrue
            }
            $global:PingCalls.Count | Should -Be 0
        }

        It 'sends one echo per destination, as an IPAddress object, and records the destination of each result' {
            $global:ApiStatus = 'TimedOut'
            $probes = @((Invoke-GuestObserve -Active @('192.168.9.9', 'fd00:9::9') -Patch @{ 'Send-ApiEcho' = $script:FakeApi; 'Invoke-PingExe' = $script:FakePing }).ActiveProbes)
            @($probes | ForEach-Object Destination) | Should -Be @('192.168.9.9', 'fd00:9::9')
            @($global:ApiCalls | ForEach-Object { $_[0] }) | Should -Be @('192.168.9.9', 'fd00:9::9')
            @($global:ApiCalls | ForEach-Object { $_[2] } | Select-Object -Unique) | Should -Be @('System.Net.IPAddress')
            @($global:ApiCalls | ForEach-Object { $_[1] } | Select-Object -Unique) | Should -Be @(1000)
        }

        It 'sends nothing for a destination that is not an IP address, and records no usable result' -ForEach @(
            @{ Destination = '192.168.9.9 -t' }, @{ Destination = '-t' }, @{ Destination = 'host.example' }, @{ Destination = '' }
        ) {
            $probe = @((Invoke-GuestObserve -Active @($Destination) -Patch @{ 'Send-ApiEcho' = $script:FakeApi; 'Invoke-PingExe' = $script:FakePing }).ActiveProbes)
            $probe.Count | Should -Be 1
            $probe[0].Ok | Should -BeFalse
            $global:ApiCalls.Count | Should -Be 0
            $global:PingCalls.Count | Should -Be 0
        }

        It 'throws for a peer that is not an IP address before anything is sent: <Peer>' -ForEach @(
            @{ Peer = '192.168.9.9 -t' }, @{ Peer = '-t' }, @{ Peer = 'host.example' }, @{ Peer = '' }
        ) {
            $script:Sent = 0
            function Send-ApiEcho([Net.IPAddress]$Peer, [int]$Milliseconds) { $script:Sent++; [pscustomobject]@{ Status = 'Success' } }
            . ([scriptblock]::Create((Get-GuestFunctionText 'Invoke-ApiEchoProbe')))
            { Invoke-ApiEchoProbe $Peer 1000 } | Should -Throw
            $script:Sent | Should -Be 0
        }
        It 'passes at least one millisecond to the API: <Milliseconds> gives <Sent>' -ForEach @(
            @{ Milliseconds = 0; Sent = 1 }, @{ Milliseconds = -5; Sent = 1 }, @{ Milliseconds = 1; Sent = 1 }, @{ Milliseconds = 1500; Sent = 1500 }
        ) {
            function Send-ApiEcho([Net.IPAddress]$Peer, [int]$Milliseconds) { $script:SentMilliseconds = $Milliseconds; [pscustomobject]@{ Status = 'TimedOut' } }
            . ([scriptblock]::Create((Get-GuestFunctionText 'Invoke-ApiEchoProbe')))
            $null = Invoke-ApiEchoProbe '192.168.9.9' $Milliseconds
            $script:SentMilliseconds | Should -Be $Sent
        }
    }

    Context 'the firewall collector' {
        It 'reads rules, filters and profiles from ActiveStore' {
            # Each stand-in has data only in ActiveStore, as a rule or setting delivered by policy would.
            function Get-NetAdapter { }
            function Get-NetIPInterface { }
            function Get-NetIPAddress { }
            function Get-NetRoute { }
            function Get-DnsClientServerAddress { }
            function Get-NetAdapterBinding { }
            function Find-NetRoute { throw 'stand-in' }
            function Get-NetFirewallRule {
                [CmdletBinding()] param($PolicyStore, $Direction, $Enabled, $Action, $Name)
                if ($PolicyStore -eq 'ActiveStore') { [pscustomobject]@{ Name = 'GPO-Allow'; InstanceID = 'gpo' } }
            }
            function Get-NetFirewallPortFilter {
                [CmdletBinding()] param([switch]$All, $PolicyStore)
                if ($PolicyStore -eq 'ActiveStore') { [pscustomobject]@{ InstanceID = 'gpo'; Protocol = 'TCP'; LocalPort = '5000' } }
            }
            function Get-NetFirewallAddressFilter {
                [CmdletBinding()] param([switch]$All, $PolicyStore)
                if ($PolicyStore -eq 'ActiveStore') { [pscustomobject]@{ InstanceID = 'gpo'; RemoteAddress = 'LocalSubnet' } }
            }
            function Get-NetFirewallProfile {
                [CmdletBinding()] param($PolicyStore)
                if ($PolicyStore -ne 'ActiveStore') { return }
                [pscustomobject]@{ Name = 'Domain'; Enabled = 'True'; DefaultInboundAction = 'Block'; DisabledInterfaceAliases = $null }
                [pscustomobject]@{ Name = 'Private'; Enabled = 'True'; DefaultInboundAction = 'Block'; DisabledInterfaceAliases = @() }
                [pscustomobject]@{ Name = 'Public'; Enabled = 'False'; DefaultInboundAction = 'Allow'; DisabledInterfaceAliases = @('NIC-AB') }
            }
            $guest = New-PatchedGuest
            $observed = & $guest -Mode Observe -FirewallScript '' -FirewallConfig $null -Probes @() -NicMac '' -PeerAddress '' -TimeoutMs 0

            $observed.FirewallRules.Ok | Should -BeTrue
            @($observed.FirewallRules.Data | ForEach-Object { "$($_.Name)|$($_.Protocol)|$($_.LocalPort)|$($_.RemoteAddress)" }) | Should -Be @('GPO-Allow|TCP|5000|LocalSubnet')
            $observed.FirewallProfiles.Ok | Should -BeTrue
            @($observed.FirewallProfiles.Data | ForEach-Object { "$($_.Name)|$($_.Enabled)|$($_.DefaultInboundAction)|$(@($_.DisabledInterfaceAliases).Count)" }) |
                Should -Be @('Domain|True|Block|0', 'Private|True|Block|0', 'Public|False|Allow|1')

            # The gate reads the records as they arrive over remoting: an empty alias list is still an observed field.
            $fixture = New-Fixture -VmCount 3
            $observed.FirewallProfiles.Data[2] = [pscustomobject]@{ Name = 'Public'; Enabled = 'True'; DefaultInboundAction = 'Block'; DisabledInterfaceAliases = @() }
            (Get-GuestData $fixture 'ctsRel-A').FirewallProfiles = ConvertTo-Deserialized $observed.FirewallProfiles
            Set-NoRoutePatterns @($script:L0Fixture)
            (Get-Isolation $fixture).Status | Should -Be 'Isolated'
        }
    }

    Context 'the forced-source echo and the ping.exe door' {
        It 'runs ping.exe by its full path under SystemRoot, never by a name that an earlier command could shadow' {
            $savedRoot = $env:SystemRoot
            $missing = Join-Path $TestDrive 'NoSuchWindows'
            $script:Shadowed = $false
            function ping { $script:Shadowed = $true }
            function ping.exe { $script:Shadowed = $true }
            function PING.EXE { $script:Shadowed = $true }
            try {
                $env:SystemRoot = $missing
                . ([scriptblock]::Create((Get-GuestFunctionText 'Invoke-PingExe')))
                $thrown = $null
                try { $null = Invoke-PingExe @('-4', '-n', '1', '192.168.1.2') } catch { $thrown = $_ }
                $thrown | Should -Not -BeNullOrEmpty -Because 'the full path under a missing SystemRoot cannot run'
                $thrown.Exception.Message | Should -BeLike "*$(Join-Path $missing 'System32\PING.EXE')*"
                $script:Shadowed | Should -BeFalse
            }
            finally { $env:SystemRoot = $savedRoot }
            $env:SystemRoot | Should -Be $savedRoot
        }

        It 'builds the ping.exe path from SystemRoot and System32 in the guest script text' {
            (Get-GuestFunctionText 'Invoke-PingExe') | Should -Match "Join-Path \`$env:SystemRoot 'System32\\PING\.EXE'"
            $text = (Get-GuestScriptBlock).ToString()
            $calls = [regex]::Matches($text, '(?im)^\s*(?:&\s+)?ping(?:\.exe)?\s')
            $calls.Count | Should -Be 0 -Because 'no other place may start ping by name'
        }

        It 'sends only parsed addresses, in canonical text, to ping.exe in the Reach mode: <Source> to <Peer>' -ForEach @(
            @{ Source = '192.168.1.1'; Peer = '192.168.1.2'; Expected = @('-4', '-S', '192.168.1.1', '-n', '1', '-w', '1500', '192.168.1.2') }
            @{ Source = 'FD00:0001::1'; Peer = 'FD00:1::2'; Expected = @('-6', '-S', 'fd00:1::1', '-n', '1', '-w', '1500', 'fd00:1::2') }
        ) {
            $global:PingLines = @("Reply from $($Expected[-1]): bytes=32 time<1ms TTL=128", "Reply from $($Expected[-1]): time<1ms")
            $reach = Invoke-GuestReach $Source $Peer
            $global:PingCalls.Count | Should -Be 1
            $global:PingCalls[0] | Should -Be $Expected
            $reach.Ping.Ok | Should -BeTrue
        }

        It 'does not start ping.exe for a Reach peer that is not an address, and gives an unusable echo section' -ForEach @(
            @{ Peer = '192.168.1.2 -t' }, @{ Peer = '-t' }, @{ Peer = '192.168.1.2; calc' }
        ) {
            $reach = Invoke-GuestReach '192.168.1.1' $Peer
            $global:PingCalls.Count | Should -Be 0
            $reach.Ping.Ok | Should -BeFalse
        }

        It 'reports StatusCode, the replying address and the evidence fields from the forced echo: <Case>' -ForEach @(
            @{ Case = 'a reply'; Lines = @('Reply from 192.168.1.2: bytes=32 time<1ms TTL=128'); Exit = 0; Status = 0; Address = '192.168.1.2' }
            @{ Case = 'a timeout'; Lines = @('Request timed out.'); Exit = 1; Status = -1; Address = '' }
        ) {
            $global:PingLines = $Lines; $global:PingExit = $Exit
            $reach = Use-UICulture 'en-US' { Invoke-GuestReach '192.168.1.1' '192.168.1.2' }
            $item = @($reach.Ping.Data)[0]
            $item.StatusCode | Should -Be $Status
            $item.ProtocolAddress | Should -BeExactly $Address
            $item.ExitCode | Should -Be $Exit
            $item.TextParsed | Should -BeTrue
            $item.Culture | Should -BeExactly 'en-US'
        }

        It 'reports TextParsed=<Parsed> for the UI culture <Culture>' -ForEach @(
            @{ Culture = 'en-US'; Parsed = $true }, @{ Culture = 'en-GB'; Parsed = $true }, @{ Culture = 'en'; Parsed = $true }, @{ Culture = 'en-AU'; Parsed = $true }
            @{ Culture = 'fr-FR'; Parsed = $false }, @{ Culture = 'de-DE'; Parsed = $false }, @{ Culture = 'zh-CN'; Parsed = $false }, @{ Culture = 'ja-JP'; Parsed = $false }
            @{ Culture = 'es-ES'; Parsed = $false }
        ) {
            $global:PingLines = @('Request timed out.'); $global:PingExit = 1
            Use-UICulture $Culture {
                $item = @((Invoke-GuestReach '192.168.1.1' '192.168.1.2').Ping.Data)[0]
                $item.TextParsed | Should -Be $Parsed
                $item.Culture | Should -BeExactly $Culture
            }
        }

        It 'reports TextParsed=true for the invariant culture, whose name is empty' {
            $global:PingLines = @('Request timed out.'); $global:PingExit = 1
            Use-UICulture '' {
                $item = @((Invoke-GuestReach '192.168.1.1' '192.168.1.2').Ping.Data)[0]
                $item.TextParsed | Should -BeTrue
                $item.Culture | Should -BeExactly ''
            }
        }

        It 'uses the CIM echo query, not ping.exe, and records no culture fields when no source is forced' {
            $reach = Invoke-GuestReach '' '192.168.1.2'
            $global:PingCalls.Count | Should -Be 0
            $global:CimCalls | Should -Be 1
            $item = @($reach.Ping.Data)[0]
            $item.StatusCode | Should -Be 0
            $item.PSObject.Properties.Name | Should -Not -Contain 'TextParsed'
        }
    }

    Context 'the culture gate on a missing echo reply' {
        It 'gives <Outcome> for a missing reply when <Case>' -ForEach @(
            @{ Case = 'the wording was not understood (fr-FR)'; Reply = @{ StatusCode = -1; ProtocolAddress = ''; TextParsed = $false; Culture = 'fr-FR' }; Outcome = 'Insufficient'; Detail = '*UI culture ''fr-FR'' is not English*' }
            @{ Case = 'the wording was not understood (zh-CN)'; Reply = @{ StatusCode = -1; ProtocolAddress = ''; TextParsed = $false; Culture = 'zh-CN' }; Outcome = 'Insufficient'; Detail = '*UI culture ''zh-CN'' is not English*' }
            @{ Case = 'the wording was not understood (empty culture name)'; Reply = @{ StatusCode = -1; ProtocolAddress = ''; TextParsed = $false; Culture = '' }; Outcome = 'Insufficient'; Detail = '*UI culture '''' is not English*' }
            @{ Case = 'the wording was understood (en-US)'; Reply = @{ StatusCode = -1; ProtocolAddress = ''; TextParsed = $true; Culture = 'en-US' }; Outcome = 'Failed'; Detail = 'No echo reply from the peer.' }
            @{ Case = 'the wording was understood (EN-gb)'; Reply = @{ StatusCode = -1; ProtocolAddress = ''; TextParsed = $true; Culture = 'EN-gb' }; Outcome = 'Failed'; Detail = 'No echo reply from the peer.' }
            @{ Case = 'the wording was understood (en)'; Reply = @{ StatusCode = -1; ProtocolAddress = ''; TextParsed = $true; Culture = 'en' }; Outcome = 'Failed'; Detail = 'No echo reply from the peer.' }
            @{ Case = 'the echo came from the CIM query (no TextParsed field)'; Reply = @{ StatusCode = 11010; ProtocolAddress = '' }; Outcome = 'Failed'; Detail = 'No echo reply from the peer.' }
            @{ Case = 'an other-culture guest got a reply (positive evidence needs no wording)'; Reply = @{ StatusCode = 0; ProtocolAddress = '192.168.1.2'; TextParsed = $false; Culture = 'zh-CN' }; Outcome = 'Reachable'; Detail = $null }
            @{ Case = 'an English guest got a reply'; Reply = @{ StatusCode = 0; ProtocolAddress = '192.168.1.2'; TextParsed = $true; Culture = 'en-US' }; Outcome = 'Reachable'; Detail = $null }
            @{ Case = 'the reply came from another host (other culture)'; Reply = @{ StatusCode = 0; ProtocolAddress = '192.168.1.9'; TextParsed = $false; Culture = 'fr-FR' }; Outcome = 'Failed'; Detail = 'No echo reply from the peer.' }
        ) {
            $data = New-ReachFixture ([pscustomobject]$Reply)
            $check = & (Get-Module CtsReliability) { param($d) Test-CtsReachResult -Data $d -SourceAddress '192.168.1.1' -PeerAddress '192.168.1.2' } $data
            $check.Outcome | Should -Be $Outcome
            if ($null -eq $Detail) { $check.Detail | Should -BeNullOrEmpty } else { $check.Detail | Should -BeLike $Detail }
        }

        It 'gives Failed, not Insufficient, when no reply object exists at all, whatever the culture' {
            $data = New-ReachFixture $null
            $data.Ping.Data = @()
            (& (Get-Module CtsReliability) { param($d) Test-CtsReachResult -Data $d -SourceAddress '192.168.1.1' -PeerAddress '192.168.1.2' } $data).Outcome | Should -Be 'Failed'
        }

        It 'escapes and cuts the reported culture text' {
            $culture = 'xx' + [char]27 + '[31m' + [char]0x202E + ('Z' * 100)
            $data = New-ReachFixture ([pscustomobject]@{ StatusCode = -1; ProtocolAddress = ''; TextParsed = $false; Culture = $culture })
            $check = & (Get-Module CtsReliability) { param($d) Test-CtsReachResult -Data $d -SourceAddress '192.168.1.1' -PeerAddress '192.168.1.2' } $data
            $check.Outcome | Should -Be 'Insufficient'
            $check.Detail | Should -BeLike '*xx\u001b`[31m\u202e*'
            $check.Detail | Should -Not -BeLike ('*' + ('Z' * 41) + '*')
            $check.Detail | Should -BeLike '*ZZZ...*is not English*'
            @($check.Detail.ToCharArray() | Where-Object { [char]::IsControl($_) -or [int]$_ -eq 0x202E }).Count | Should -Be 0
        }
    }

    Context 'planned addresses and route reasons' {
        It 'throws when the NIC has no planned <Family> address: <Case>' -ForEach @(
            @{ Case = 'only the other family'; Family = 'IPv6'; Addresses = @([pscustomobject]@{ Family = 'IPv4'; Address = '192.168.1.1'; PrefixLength = 24; Index = 0 }) }
            @{ Case = 'an empty list'; Family = 'IPv4'; Addresses = @() }
            @{ Case = 'a null list'; Family = 'IPv4'; Addresses = $null }
            @{ Case = 'a null entry only'; Family = 'IPv4'; Addresses = @($null) }
        ) {
            $nic = [pscustomobject]@{ Name = 'NIC-AB'; Addresses = $Addresses }
            { & (Get-Module CtsReliability) { param($n, $f) Get-CtsTestNicAddresses -Nic $n -AddressFamily $f } $nic $Family } | Should -Throw "*Test NIC 'NIC-AB' has no planned $Family address*"
        }

        It 'escapes the NIC name in that message' {
            $nic = [pscustomobject]@{ Name = "bad$([char]27)name"; Addresses = @() }
            { & (Get-Module CtsReliability) { param($n) Get-CtsTestNicAddresses -Nic $n -AddressFamily IPv4 } $nic } | Should -Throw '*bad\u001bname*'
        }

        It 'returns the entries of the family in index order' {
            $nic = [pscustomobject]@{ Name = 'NIC-AB'; Addresses = @(
                    [pscustomobject]@{ Family = 'IPv4'; Address = '192.168.1.3'; PrefixLength = 24; Index = 2 }
                    [pscustomobject]@{ Family = 'IPv6'; Address = 'fd00:1::1'; PrefixLength = 64; Index = 0 }
                    [pscustomobject]@{ Family = 'IPv4'; Address = '192.168.1.1'; PrefixLength = 24; Index = 0 }) }
            $entries = @(& (Get-Module CtsReliability) { param($n) Get-CtsTestNicAddresses -Nic $n -AddressFamily IPv4 } $nic)
            @($entries | ForEach-Object Address) | Should -Be @('192.168.1.1', '192.168.1.3')
        }

        It 'escapes a source address that is not an IP address in the route reason' {
            $bad = 'x' + [char]27 + '[31m' + [char]0x202E + ('Z' * 150)
            $route = [pscustomobject]@{ Destination = 'fd00:1::2'; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                Routes = @([pscustomobject]@{ InterfaceIndex = 11; InterfaceAlias = 'NIC'; DestinationPrefix = 'fd00:1::/64'; NextHop = '::'; SourceAddress = $bad }) }
            $lookup = & (Get-Module CtsReliability) { param($r) Get-CtsRouteLookupResult -Result $r } $route
            $lookup.Outcome | Should -Be 'QueryFailed'
            $lookup.Reason | Should -BeLike "Source address 'x\u001b``[31m\u202e*ZZZ...' is not an IP address."
            @($lookup.Reason.ToCharArray() | Where-Object { [char]::IsControl($_) -or [int]$_ -eq 0x202E }).Count | Should -Be 0
        }
    }
}

Describe 'reachability status and limits (SEC-S6)' {
    BeforeAll {
        function Get-Expected([string]$Text, [int]$Max = 80) { & (Get-Module CtsReliability) { param($t, $m) Format-CtsMessageValue $t $m } $Text $Max }
        function New-ReachResponse([string]$Source, [string]$Peer, [string]$Kind) {
            $v6 = $Peer.Contains(':')
            $reply = if ($Kind -eq 'Reachable') { [pscustomobject]@{ StatusCode = 0; ProtocolAddress = $Peer } } else { [pscustomobject]@{ StatusCode = -1; ProtocolAddress = ''; TextParsed = $true; Culture = 'en-US' } }
            [pscustomobject]@{
                Adapter = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ Name = 'NIC'; ifIndex = 11 }) }
                Route = [pscustomobject]@{ Destination = $Peer; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                    Routes = @([pscustomobject]@{ InterfaceIndex = 11; InterfaceAlias = 'NIC'; DestinationPrefix = $(if ($v6) { 'fd00:1::/64' } else { '192.168.1.0/24' }); NextHop = $(if ($v6) { '::' } else { '0.0.0.0' }); SourceAddress = $Source }) }
                Ping = [pscustomobject]@{ Ok = $true; Data = @($reply) }
                Neighbor = [pscustomobject]@{ Ok = $true; Data = @([pscustomobject]@{ InterfaceIndex = 11; IPAddress = $Peer; State = 'Reachable' }) }
            }
        }
        function New-Sessions { @{ 'ctsRel-A' = [pscustomobject]@{ Target = 'ctsRel-A' }; 'ctsRel-B' = [pscustomobject]@{ Target = 'ctsRel-B' } } }
        function Invoke-Reachability($Topology, [string]$Family = 'IPv4', $Sessions, [switch]$Mesh) {
            if (-not $Sessions) { $Sessions = New-Sessions }
            & (Get-Module CtsReliability) { param($t, $f, $s, $m) Test-CtsTestNetworkReachability -Topology $t -AddressFamily $f -Sessions $s -TimeoutSeconds 5 -Mesh:$m } $Topology $Family $Sessions ([bool]$Mesh)
        }
        function Set-ModuleVariable([string]$Name, $Value) { & (Get-Module CtsReliability) { param($n, $v) Set-Variable -Name $n -Value $v -Scope Script } $Name $Value }
        function Get-ModuleVariable([string]$Name) { & (Get-Module CtsReliability) { param($n) (Get-Variable -Name $n -Scope Script).Value } $Name }
        function Assert-Mesh($Topology, [string[]]$Families) { & (Get-Module CtsReliability) { param($t, $f) Assert-CtsReachMeshWithinLimit -Topology $t -AddressFamilies $f } $Topology $Families }
    }
    BeforeEach {
        $script:Behavior = { param($From, $Source, $Peer) 'Reachable' }
        $script:GuestCalls = 0
        Mock -ModuleName CtsReliability Invoke-CtsTestNetworkGuest {
            $script:GuestCalls++
            $kind = & $script:Behavior ([string]$GuestSession.Target) ([string]$ArgumentList[7]) ([string]$ArgumentList[5])
            if ($kind -eq 'Throw') { throw ('guest failed' + [char]27 + '[31m' + [char]0x202E + ('Q' * 400)) }
            New-ReachResponse ([string]$ArgumentList[7]) ([string]$ArgumentList[5]) $kind
        }
    }

    It 'ships the safety limits of 1024 pairs and 1800 seconds' {
        Get-ModuleVariable 'CtsReachMeshMaxPairs' | Should -Be 1024
        Get-ModuleVariable 'CtsReachDeadlineSeconds' | Should -Be 1800
    }

    Context 'every direction of every link needs a Reachable pair' {
        It 'is Reachable when every pair is Reachable' {
            $result = Invoke-Reachability (Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2))
            $result.Status | Should -Be 'Reachable'
            @($result.Results).Count | Should -Be 4
        }

        It 'is Blocked when one pair is Failed, and InsufficientEvidence when one pair has no usable evidence' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            $script:Behavior = { param($From, $Source, $Peer) if ($From -eq 'ctsRel-B') { 'Failed' } else { 'Reachable' } }
            (Invoke-Reachability $topology).Status | Should -Be 'Blocked'
            $script:Behavior = { param($From, $Source, $Peer) if ($From -eq 'ctsRel-B') { 'Throw' } else { 'Reachable' } }
            $result = Invoke-Reachability $topology
            $result.Status | Should -Be 'InsufficientEvidence'
            @($result.Results | Where-Object Outcome -eq 'Insufficient').Count | Should -Be 2
        }

        It 'is InsufficientEvidence when the only results are Unpaired, since nothing was shown to be reachable' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            $a = $topology.Vms[0].TestNics[0]; $b = $topology.Vms[1].TestNics[0]
            $a.Addresses = @($a.Addresses | Where-Object { $_.Family -ne 'IPv4' -or $_.Index -eq 1 } | ForEach-Object { if ($_.Family -eq 'IPv4') { $_.Index = 5 }; $_ })
            $b.Addresses = @($b.Addresses | Where-Object { $_.Family -ne 'IPv4' -or $_.Index -eq 0 })
            $result = Invoke-Reachability $topology
            @($result.Results | ForEach-Object Outcome | Sort-Object -Unique) | Should -Be @('Unpaired')
            $result.Status | Should -Be 'InsufficientEvidence'
            $script:GuestCalls | Should -Be 0
        }

        It 'judges each direction by itself: one direction with only Unpaired pairs is not covered by a Reachable pair in the other' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            $a = $topology.Vms[0].TestNics[0]; $b = $topology.Vms[1].TestNics[0]
            $a.Addresses = @($a.Addresses | Where-Object { $_.Family -ne 'IPv4' -or $_.Index -eq 0 })
            $b.Addresses = @($b.Addresses | ForEach-Object { $_ })
            $twin = $b.Addresses | Where-Object { $_.Family -eq 'IPv4' -and $_.Index -eq 0 } | Select-Object -First 1
            $b.Addresses = @($b.Addresses | Where-Object { $_.Family -ne 'IPv4' }) + @(
                [pscustomobject]@{ Family = 'IPv4'; Address = $twin.Address; PrefixLength = $twin.PrefixLength; Index = 0 }
                [pscustomobject]@{ Family = 'IPv4'; Address = '192.168.77.1'; PrefixLength = 24; Index = 0 })
            $result = Invoke-Reachability $topology
            @($result.Results | Where-Object { $_.From -eq 'ctsRel-A' } | ForEach-Object Outcome | Sort-Object -Unique) | Should -Be @('Unpaired')
            @($result.Results | Where-Object { $_.From -eq 'ctsRel-B' } | ForEach-Object Outcome | Sort-Object -Unique) | Should -Be @('Reachable')
            $result.Status | Should -Be 'InsufficientEvidence'
        }

        It 'stays Reachable when some pairs are Unpaired and every direction has a Reachable pair' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 3 -Ipv6Count 3)
            $a = $topology.Vms[0].TestNics[0]
            $a.Addresses = @($a.Addresses | Where-Object { $_.Family -ne 'IPv4' -or $_.Index -lt 2 })
            $result = Invoke-Reachability $topology
            $result.Status | Should -Be 'Reachable'
            @($result.Results | Where-Object Outcome -eq 'Unpaired').Count | Should -Be 1
        }

        It 'is InsufficientEvidence for an empty result set' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            $topology.Links = @()
            $result = Invoke-Reachability $topology
            @($result.Results).Count | Should -Be 0
            $result.Status | Should -Be 'InsufficientEvidence'
        }

        It 'is InsufficientEvidence for a direction with no guest session, and does not call a guest for it' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            $result = Invoke-Reachability $topology -Sessions @{ 'ctsRel-A' = [pscustomobject]@{ Target = 'ctsRel-A' } }
            $result.Status | Should -Be 'InsufficientEvidence'
            @($result.Results | Where-Object { $_.From -eq 'ctsRel-B' } | ForEach-Object Detail | Select-Object -Unique) | Should -Be @('No guest session.')
            $script:GuestCalls | Should -Be 2
        }

        It 'escapes and cuts the text of a guest exception in the pair detail' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 1 -Ipv6Count 1)
            $script:Behavior = { param($From, $Source, $Peer) 'Throw' }
            $result = Invoke-Reachability $topology
            $detail = [string]@($result.Results)[0].Detail
            $detail | Should -BeLike 'guest failed\u001b`[31m\u202e*QQQ...'
            $detail | Should -BeExactly (Get-Expected ('guest failed' + [char]27 + '[31m' + [char]0x202E + ('Q' * 400)) 200)
            @($detail.ToCharArray() | Where-Object { [char]::IsControl($_) -or [int]$_ -eq 0x202E }).Count | Should -Be 0
        }
    }

    Context 'the -Mesh pair limit' {
        It 'refuses a mesh over the limit and accepts one at it: <VmCount> VMs, N=<N> (<Pairs> pairs)' -ForEach @(
            @{ VmCount = 2; N = 22; Pairs = 968; Refused = $false }
            @{ VmCount = 2; N = 23; Pairs = 1058; Refused = $true }
        ) {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount $VmCount -Ipv4Count $N -Ipv6Count $N)
            if ($Refused) { { Assert-Mesh $topology @('IPv4') } | Should -Throw "*-Mesh would check $Pairs IPv4 address pairs; the safety limit is 1024*" }
            else { { Assert-Mesh $topology @('IPv4') } | Should -Not -Throw }
        }

        It 'compares with the limit as "more than": a count equal to it passes, one more is refused' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            $saved = Get-ModuleVariable 'CtsReachMeshMaxPairs'
            try {
                Set-ModuleVariable 'CtsReachMeshMaxPairs' 8
                { Assert-Mesh $topology @('IPv4', 'IPv6') } | Should -Not -Throw
                Set-ModuleVariable 'CtsReachMeshMaxPairs' 7
                { Assert-Mesh $topology @('IPv4') } | Should -Throw '*would check 8 IPv4 address pairs; the safety limit is 7*'
                { Assert-Mesh $topology @('IPv6') } | Should -Throw '*would check 8 IPv6 address pairs; the safety limit is 7*'
            }
            finally { Set-ModuleVariable 'CtsReachMeshMaxPairs' $saved }
            Get-ModuleVariable 'CtsReachMeshMaxPairs' | Should -Be 1024
        }

        It 'checks every family it is given: IPv6 alone over the limit is refused' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 23)
            { Assert-Mesh $topology @('IPv4') } | Should -Not -Throw
            { Assert-Mesh $topology @('IPv4', 'IPv6') } | Should -Throw '*IPv6 address pairs*'
        }

        It 'refuses -Mesh in Test-CtsTestNetworkReachability before any guest call, and runs the default pairing of the same lab' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 23 -Ipv6Count 23)
            { Invoke-Reachability $topology -Mesh } | Should -Throw '*safety limit is 1024*'
            $script:GuestCalls | Should -Be 0
            $default = Invoke-Reachability $topology
            $default.Status | Should -Be 'Reachable'
            @($default.Results).Count | Should -Be 46
        }
    }

    Context 'the overall deadline' {
        It 'checks no new pair after the deadline and says why' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            $saved = Get-ModuleVariable 'CtsReachDeadlineSeconds'
            try {
                Set-ModuleVariable 'CtsReachDeadlineSeconds' -1
                $result = Invoke-Reachability $topology
            }
            finally { Set-ModuleVariable 'CtsReachDeadlineSeconds' $saved }
            $script:GuestCalls | Should -Be 0
            $result.Status | Should -Be 'InsufficientEvidence'
            @($result.Results | ForEach-Object Outcome | Sort-Object -Unique) | Should -Be @('Insufficient')
            @($result.Results | ForEach-Object Detail | Select-Object -Unique) | Should -Be @('The overall reachability deadline of -1 seconds was reached before this pair was checked.')
        }

        It 'checks the pairs before the deadline and stops at it' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            $script:Behavior = { param($From, $Source, $Peer) Start-Sleep -Milliseconds 1300; 'Reachable' }
            $saved = Get-ModuleVariable 'CtsReachDeadlineSeconds'
            try {
                Set-ModuleVariable 'CtsReachDeadlineSeconds' 1
                $result = Invoke-Reachability $topology
            }
            finally { Set-ModuleVariable 'CtsReachDeadlineSeconds' $saved }
            $script:GuestCalls | Should -Be 1
            @($result.Results | ForEach-Object Outcome) | Should -Be @('Reachable', 'Insufficient', 'Insufficient', 'Insufficient')
            $result.Status | Should -Be 'InsufficientEvidence'
        }

        It 'does not apply the deadline with the shipped value to a normal run' {
            $topology = Get-CtsLabTopology -Definition (New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2)
            (Invoke-Reachability $topology).Status | Should -Be 'Reachable'
            $script:GuestCalls | Should -Be 4
        }
    }
}

Describe 'guest text in findings is escaped and cut (SEC-S6)' {
    BeforeAll {
        $script:Bad = 'bad' + [char]27 + '[31m' + [char]0x202E + [char]10 + ('Z' * 150)
        function Get-Expected([string]$Text, [int]$Max = 80) { & (Get-Module CtsReliability) { param($t, $m) Format-CtsMessageValue $t $m } $Text $Max }
    }
    BeforeEach { Set-NoRoutePatterns @($script:L0Fixture) }

    It 'escapes control and bidi characters and cuts long guest text in the <Rule> finding: <Case>' -ForEach @(
        @{ Rule = 'G1-Adapter'; Case = 'an undeclared adapter name'; Prefix = ''
            Mutate = { param($d, $bad) Add-SectionItem $d.Adapters ([pscustomobject]@{ Name = $bad; Description = 'x'; ifIndex = 50; MacAddress = 'AABBCC000050'; Status = 'Up'; InterfaceType = 6; Hidden = $false }); Add-SectionItem $d.IpInterfaces (New-IpInterface 50 'Other' 'IPv4') } }
        @{ Rule = 'G1-Adapter'; Case = 'a connected interface alias with no adapter'; Prefix = ''
            Mutate = { param($d, $bad) Add-SectionItem $d.IpInterfaces (New-IpInterface 51 $bad 'IPv4') } }
        @{ Rule = 'G1-Tunnel'; Case = 'tunnel adapter text'; Prefix = 'Teredo '
            Mutate = { param($d, $bad) Add-SectionItem $d.Adapters ([pscustomobject]@{ Name = ('Teredo ' + $bad); Description = ''; ifIndex = 52; MacAddress = 'AABBCC000052'; Status = 'Up'; InterfaceType = 131; Hidden = $false }) } }
        @{ Rule = 'G5-DNS'; Case = 'a DNS server'; Prefix = ''
            Mutate = { param($d, $bad) Add-SectionItem $d.Dns ([pscustomobject]@{ InterfaceIndex = 11; AddressFamily = 2; Server = $bad }) } }
        @{ Rule = 'G5-RA'; Case = 'the alias of a router-advertised address'; Prefix = ''
            Mutate = { param($d, $bad) Add-SectionItem $d.Addresses (New-Address 11 $bad 'fd00:1::77' 64 'RouterAdvertisement' 'Link') } }
        @{ Rule = 'G5-DHCP'; Case = 'the alias of a DHCP address'; Prefix = ''
            Mutate = { param($d, $bad) Add-SectionItem $d.Addresses (New-Address 11 $bad '192.168.1.77' 24 'Dhcp' 'Dhcp') } }
        @{ Rule = 'G4'; Case = 'the alias of a forwarding interface'; Prefix = ''
            Mutate = { param($d, $bad) $i = New-IpInterface 11 $bad 'IPv4'; $i.Forwarding = 'Enabled'; Add-SectionItem $d.IpInterfaces $i } }
        @{ Rule = 'G2'; Case = 'the alias of a route that is not allowed'; Prefix = ''
            Mutate = { param($d, $bad) Add-SectionItem $d.Routes (New-Route 11 $bad '10.0.0.0/8' '192.168.1.9') } }
        @{ Rule = 'G7'; Case = 'the RemoteAccess status'; Prefix = ''
            Mutate = { param($d, $bad) $d.RemoteAccess = New-Section @([pscustomobject]@{ Present = $true; Services = @(New-Svc 'RemoteAccess' $bad 2) }) } }
    ) {
        $fixture = New-Fixture
        & $Mutate (Get-GuestData $fixture 'ctsRel-A') $script:Bad
        $finding = @((Get-Isolation $fixture).Findings | Where-Object Rule -eq $Rule)
        $finding.Count | Should -BeGreaterThan 0
        $expected = Get-Expected ($Prefix + $script:Bad)
        @($finding | Where-Object { $_.Detail.Contains($expected) }).Count | Should -BeGreaterThan 0 -Because "the detail must hold the escaped form $expected"
        foreach ($f in $finding) {
            @($f.Detail.ToCharArray() | Where-Object { [char]::IsControl($_) -or [int]$_ -eq 0x202E }).Count | Should -Be 0
            $f.Detail.Contains('Z' * 81) | Should -BeFalse
        }
    }

    It 'cuts the route store at 20 characters in the G2 finding' {
        $fixture = New-Fixture
        $store = 'S' * 60
        Add-SectionItem (Get-GuestData $fixture 'ctsRel-A').Routes (New-Route 11 'NIC-AB' '10.0.0.0/8' '192.168.1.9' $store)
        $expected = Get-Expected $store 20
        $expected | Should -BeExactly (('S' * 20) + '...')
        @((Get-Isolation $fixture).Findings | Where-Object { $_.Rule -eq 'G2' -and $_.Detail.Contains($expected + ' route') }).Count | Should -BeGreaterThan 0
    }

    It 'escapes the name of an inbound firewall rule that admits a test port (I6-Mgmt)' {
        $fixture = New-Fixture -VmCount 3
        $guest = @($fixture.Guests | Where-Object VmName -eq 'ctsRel-A')[0]
        $guest.TestPorts = @([pscustomobject]@{ Protocol = 'TCP'; Port = '5000' })
        $guest.Data.FirewallRules = New-Section @([pscustomobject]@{ Name = $script:Bad; Protocol = 'Any'; LocalPort = @('Any'); RemoteAddress = @('Any') })
        $detail = [string]@((Get-Isolation $fixture).Findings | Where-Object Rule -eq 'I6-Mgmt')[0].Detail
        $detail.Contains((Get-Expected $script:Bad)) | Should -BeTrue
        @($detail.ToCharArray() | Where-Object { [char]::IsControl($_) -or [int]$_ -eq 0x202E }).Count | Should -Be 0
    }
}

Describe 'reach evidence checks: route, source, next hop and neighbor (S6-M1)' {
    BeforeAll {
        function New-ReachCase([string]$Family, [scriptblock]$Edit) {
            $v6 = $Family -eq 'IPv6'
            $source = if ($v6) { 'fd00:1::1' } else { '192.168.1.1' }
            $peer = if ($v6) { 'fd00:1::2' } else { '192.168.1.2' }
            $data = [pscustomobject]@{
                Adapter = New-Section @([pscustomobject]@{ Name = 'NIC-AB'; ifIndex = 11 })
                Route = [pscustomobject]@{ Destination = $peer; Completed = $true; ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null
                    Routes = @([pscustomobject]@{ InterfaceIndex = 11; InterfaceAlias = 'NIC-AB'; DestinationPrefix = $(if ($v6) { 'fd00:1::/64' } else { '192.168.1.0/24' }); NextHop = $(if ($v6) { '::' } else { '0.0.0.0' }); SourceAddress = $source }) }
                Ping = New-Section @([pscustomobject]@{ StatusCode = 0; ProtocolAddress = $peer; TextParsed = $true; Culture = 'en-US' })
                Neighbor = New-Section @([pscustomobject]@{ InterfaceIndex = 11; IPAddress = $peer; State = 'Reachable' })
            }
            if ($Edit) { & $Edit $data }
            $data
        }
        function Get-ReachCheck($Data, [string]$Family) {
            $v6 = $Family -eq 'IPv6'
            & (Get-Module CtsReliability) { param($d, $s, $p) Test-CtsReachResult -Data $d -SourceAddress $s -PeerAddress $p } $Data $(if ($v6) { 'fd00:1::1' } else { '192.168.1.1' }) $(if ($v6) { 'fd00:1::2' } else { '192.168.1.2' })
        }
    }

    It 'is Reachable for the clean <Family> case (control)' -ForEach @(@{ Family = 'IPv4' }, @{ Family = 'IPv6' }) {
        $check = Get-ReachCheck (New-ReachCase $Family) $Family
        $check.Outcome | Should -Be 'Reachable'
    }

    It 'gives Failed for a selected route that is not the planned NIC and source: <Family> <Case>' -ForEach @(
        @{ Family = 'IPv4'; Case = 'two routes'; Edit = { param($d) $d.Route.Routes = @($d.Route.Routes[0], $d.Route.Routes[0]) } }
        @{ Family = 'IPv6'; Case = 'two routes'; Edit = { param($d) $d.Route.Routes = @($d.Route.Routes[0], $d.Route.Routes[0]) } }
        @{ Family = 'IPv4'; Case = 'another interface'; Edit = { param($d) $d.Route.Routes[0].InterfaceIndex = 12 } }
        @{ Family = 'IPv6'; Case = 'another interface'; Edit = { param($d) $d.Route.Routes[0].InterfaceIndex = 12 } }
        @{ Family = 'IPv4'; Case = 'another source address'; Edit = { param($d) $d.Route.Routes[0].SourceAddress = '192.168.1.9' } }
        @{ Family = 'IPv6'; Case = 'another source address'; Edit = { param($d) $d.Route.Routes[0].SourceAddress = 'fd00:1::9' } }
    ) {
        $check = Get-ReachCheck (New-ReachCase $Family $Edit) $Family
        $check.Outcome | Should -Be 'Failed'
        $check.Detail | Should -Be 'The selected route or source is not the planned test NIC and address.'
    }

    It 'gives Failed when the route to the on-link peer has a next hop: <Family> <NextHop>' -ForEach @(
        @{ Family = 'IPv4'; NextHop = '192.168.1.254' }
        @{ Family = 'IPv4'; NextHop = '192.168.1.2' }
        @{ Family = 'IPv6'; NextHop = 'fe80::1' }
        @{ Family = 'IPv6'; NextHop = 'fd00:1::ff' }
    ) {
        $edit = { param($d) $d.Route.Routes[0].NextHop = $NextHop }.GetNewClosure()
        $check = Get-ReachCheck (New-ReachCase $Family $edit) $Family
        $check.Outcome | Should -Be 'Failed'
        $check.Detail | Should -Be 'The selected route to the peer has a next hop; it must be on-link.'
    }

    It 'gives Insufficient, not Reachable, for a route with no usable next hop text' {
        $check = Get-ReachCheck (New-ReachCase 'IPv4' { param($d) $d.Route.Routes[0].NextHop = '' }) 'IPv4'
        $check.Outcome | Should -Be 'Insufficient'
    }

    It 'gives <Outcome> for the neighbor evidence: <Case>' -ForEach @(
        @{ Case = 'no entries'; Outcome = 'Failed'; Edit = { param($d) $d.Neighbor.Data = @() } }
        @{ Case = 'only an Unreachable entry'; Outcome = 'Failed'; Edit = { param($d) $d.Neighbor.Data[0].State = 'Unreachable' } }
        @{ Case = 'only an Incomplete entry'; Outcome = 'Failed'; Edit = { param($d) $d.Neighbor.Data[0].State = 'Incomplete' } }
        @{ Case = 'only a Reachable entry on another interface'; Outcome = 'Failed'; Edit = { param($d) $d.Neighbor.Data[0].InterfaceIndex = 12 } }
        @{ Case = 'an Unreachable entry here and a Reachable one elsewhere'; Outcome = 'Failed'; Edit = { param($d) $d.Neighbor.Data[0].State = 'Unreachable'; $d.Neighbor.Data = @($d.Neighbor.Data[0], [pscustomobject]@{ InterfaceIndex = 12; IPAddress = '192.168.1.2'; State = 'Reachable' }) } }
        @{ Case = 'a failed neighbor query'; Outcome = 'Failed'; Edit = { param($d) $d.Neighbor.Ok = $false } }
        @{ Case = 'no neighbor section'; Outcome = 'Failed'; Edit = { param($d) $d.Neighbor = $null } }
        @{ Case = 'a Stale entry'; Outcome = 'Reachable'; Edit = { param($d) $d.Neighbor.Data[0].State = 'Stale' } }
        @{ Case = 'a Delay entry'; Outcome = 'Reachable'; Edit = { param($d) $d.Neighbor.Data[0].State = 'Delay' } }
        @{ Case = 'a Probe entry'; Outcome = 'Reachable'; Edit = { param($d) $d.Neighbor.Data[0].State = 'Probe' } }
        @{ Case = 'a Permanent entry'; Outcome = 'Reachable'; Edit = { param($d) $d.Neighbor.Data[0].State = 'Permanent' } }
        @{ Case = 'an Unreachable entry and a Stale one on the NIC'; Outcome = 'Reachable'; Edit = { param($d) $d.Neighbor.Data[0].State = 'Unreachable'; $d.Neighbor.Data = @($d.Neighbor.Data[0], [pscustomobject]@{ InterfaceIndex = 11; IPAddress = '192.168.1.2'; State = 'Stale' }) } }
    ) {
        $check = Get-ReachCheck (New-ReachCase 'IPv4' $Edit) 'IPv4'
        $check.Outcome | Should -Be $Outcome
        if ($Outcome -eq 'Failed') { $check.Detail | Should -Be 'No usable neighbor entry for the peer on the test NIC.' }
    }
}

Describe 'IPv6 test address canonical text (SEC-S6-12)' {
    It 'keeps the runtime canonical text equal to the planned text for fd00:L::V and fd00:L::k:V (L 1-9, V 1-9, k 0-63)' {
        $result = & (Get-Module CtsReliability) {
            $bad = [System.Collections.Generic.List[string]]::new()
            $count = 0
            foreach ($l in 1..9) {
                foreach ($v in 1..9) {
                    foreach ($k in 0..63) {
                        $text = if ($k -eq 0) { "fd00:${l}::$v" } else { 'fd00:{0}::{1:x}:{2}' -f $l, $k, $v }
                        $parsed = [System.Net.IPAddress]::Parse($text).ToString()
                        $derived = Get-CtsDerivedLabAddress -Family IPv6 -LinkNumber $l -VmNumber $v -Index $k
                        $count++
                        if ($parsed -cne $text -or $derived -cne $text) { $bad.Add("$text -> $parsed / $derived") }
                    }
                }
            }
            [pscustomobject]@{ Count = $count; Bad = @($bad.ToArray()) }
        }
        $result.Count | Should -Be 5184
        @($result.Bad) | Should -Be @()
    }

    It 'plans only addresses whose canonical runtime text is the planned text, at the 24/64 limits' {
        $lab = New-CtsTestLab -VmCount 2 -Ipv4Count 24 -Ipv6Count 64
        $topology = Get-CtsLabTopology -Definition $lab
        $checked = 0
        foreach ($vm in $topology.Vms) {
            foreach ($nic in $vm.TestNics) {
                foreach ($entry in @(& (Get-Module CtsReliability) { param($n) Get-CtsTestNicAddresses -Nic $n -AddressFamily IPv6 } $nic)) {
                    [System.Net.IPAddress]::Parse([string]$entry.Address).ToString() | Should -BeExactly ([string]$entry.Address)
                    $checked++
                }
            }
        }
        $checked | Should -Be 128
    }
}
