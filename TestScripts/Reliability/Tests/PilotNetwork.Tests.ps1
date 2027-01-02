#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:Guest = [pscustomobject]@{ Channel = 'Direct'; Target = 'B'; LogPath = ''; Session = $null }
    $script:Sample = [pscustomobject]@{
        Role = 'Client'; Guest = 'client'; ObservedUtc = '2026-01-01T00:00:00Z'
        ServerAddress = '192.168.1.1'; SelectedAddress = '192.168.1.2'
        AddressState = 'Preferred'; InterfaceIndex = 4; InterfaceAlias = 'test'
        AdapterStatus = 'Up'; RoutePrefix = '192.168.1.0/24'; NextHop = '0.0.0.0'; RouteMetric = 256
    }
}

Describe 'pilot network sampling' {
    BeforeEach {
        Mock -ModuleName CtsReliability Find-NetRoute {
            [pscustomobject]@{
                CimClass = [pscustomobject]@{ CimClassName = 'MSFT_NetIPAddress' }
                IPAddress = '192.168.1.2'; AddressState = 'Preferred'; InterfaceIndex = 4; InterfaceAlias = 'test'
            }
            [pscustomobject]@{
                CimClass = [pscustomobject]@{ CimClassName = 'MSFT_NetRoute' }
                InterfaceIndex = 4; DestinationPrefix = '192.168.1.0/24'; NextHop = '0.0.0.0'; RouteMetric = 256
            }
        }
        Mock -ModuleName CtsReliability Get-NetAdapter { [pscustomobject]@{ ifIndex = 4; Status = 'Up' } }
        Mock -ModuleName CtsReliability Get-NetIPAddress {
            [pscustomobject]@{ IPAddress = '192.168.1.1'; AddressState = 'Preferred'; InterfaceIndex = 4; InterfaceAlias = 'test' }
        }
    }

    It 'records the selected client address, route, and adapter' {
        InModuleScope CtsReliability {
            $sample = & $script:CtsPilotNetworkScript 'Client' '192.168.1.1'
            $sample.SelectedAddress | Should -Be '192.168.1.2'
            $sample.RoutePrefix | Should -Be '192.168.1.0/24'
            $sample.AdapterStatus | Should -Be 'Up'
        }
        Should -Invoke -ModuleName CtsReliability Find-NetRoute -Times 1 -Exactly -ParameterFilter { $RemoteIPAddress -eq '192.168.1.1' }
    }

    It 'records the server address without querying a client route' {
        InModuleScope CtsReliability {
            $sample = & $script:CtsPilotNetworkScript 'Server' '192.168.1.1'
            $sample.SelectedAddress | Should -Be '192.168.1.1'
            $sample.RoutePrefix | Should -BeNullOrEmpty
        }
        Should -Invoke -ModuleName CtsReliability Find-NetRoute -Times 0
    }

    It 'rejects inconsistent source and route interfaces' {
        Mock -ModuleName CtsReliability Find-NetRoute {
            [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_NetIPAddress' }; InterfaceIndex = 4 }
            [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_NetRoute' }; InterfaceIndex = 5 }
        }
        InModuleScope CtsReliability {
            { & $script:CtsPilotNetworkScript 'Client' '192.168.1.1' } | Should -Throw '*interfaces do not match*'
        }
    }

    It 'reports remote sampling errors as unknown' {
        Mock -ModuleName CtsReliability Invoke-CtsLogged { throw 'session lost' }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
            param($Guest)
            { Get-CtsPilotNetworkSample -GuestSession $Guest -Role Client -ServerAddress '192.168.1.1' -TimeoutSeconds 2 } |
                Should -Throw '*unknown*session lost*'
        }
    }
}

Describe 'pilot link-local network evidence' {
    BeforeAll {
        $script:LinkSample = [pscustomobject]@{
            Role = 'Client'; Guest = 'client'; ObservedUtc = '2026-01-01T00:00:00Z'
            ServerAddress = 'fe80::1%12'; SelectedAddress = 'fe80::2%12'
            AddressState = 'Preferred'; InterfaceIndex = 12; InterfaceAlias = 'test'
            AdapterStatus = 'Up'; RoutePrefix = 'fe80::/64'; NextHop = '::'; RouteMetric = 256
        }
    }

    It 'looks up the server address only on its own interface' {
        Mock -ModuleName CtsReliability Get-NetIPAddress {
            [pscustomobject]@{ IPAddress = 'fe80::1%12'; AddressState = 'Preferred'; InterfaceIndex = 12; InterfaceAlias = 'test' }
        }
        Mock -ModuleName CtsReliability Get-NetAdapter { [pscustomobject]@{ ifIndex = 12; Status = 'Up' } }
        InModuleScope CtsReliability { $null = & $script:CtsPilotNetworkScript 'Server' 'fe80::1%12' }
        Should -Invoke -ModuleName CtsReliability Get-NetIPAddress -Times 1 -Exactly -ParameterFilter {
            "$InterfaceIndex" -eq '12' -and "$IPAddress" -eq 'fe80::1%12' -and "$AddressFamily" -eq 'IPv6'
        }
    }

    It 'looks up the client route only on the zone interface' {
        Mock -ModuleName CtsReliability Find-NetRoute {
            [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_NetIPAddress' }; IPAddress = 'fe80::2%12'; AddressState = 'Preferred'; InterfaceIndex = 12; InterfaceAlias = 'test' }
            [pscustomobject]@{ CimClass = [pscustomobject]@{ CimClassName = 'MSFT_NetRoute' }; InterfaceIndex = 12; DestinationPrefix = 'fe80::/64'; NextHop = '::'; RouteMetric = 256 }
        }
        Mock -ModuleName CtsReliability Get-NetAdapter { [pscustomobject]@{ ifIndex = 12; Status = 'Up' } }
        InModuleScope CtsReliability { (& $script:CtsPilotNetworkScript 'Client' 'fe80::1%12').RoutePrefix | Should -Be 'fe80::/64' }
        Should -Invoke -ModuleName CtsReliability Find-NetRoute -Times 1 -Exactly -ParameterFilter {
            "$InterfaceIndex" -eq '12' -and "$RemoteIPAddress" -eq 'fe80::1'
        }
    }

    It 'samples only a zoned link-local address that matches the interface' {
        Mock -ModuleName CtsReliability Invoke-CtsLogged { [pscustomobject]@{ Role = 'Client'; ServerAddress = 'fe80::1%12' } }
        InModuleScope CtsReliability -Parameters @{ Guest = $script:Guest } {
            param($Guest)
            $call = @{ GuestSession = $Guest; Role = 'Client'; TimeoutSeconds = 2 }
            (Get-CtsPilotNetworkSample @call -ServerAddress 'fe80::1%12' -AddressScope LinkLocal -InterfaceIndex 12).Role | Should -Be 'Client'
            { Get-CtsPilotNetworkSample @call -ServerAddress 'fe80::1%12' } | Should -Throw '*non-wildcard*'
            { Get-CtsPilotNetworkSample @call -ServerAddress 'fe80::1%12' -AddressScope LinkLocal -InterfaceIndex 7 } | Should -Throw '*link-local*'
            { Get-CtsPilotNetworkSample @call -ServerAddress 'fe80::1%12' -AddressScope LinkLocal } | Should -Throw '*link-local*'
        }
        Should -Invoke -ModuleName CtsReliability Invoke-CtsLogged -Times 1 -Exactly
    }

    It 'accepts a matching client sample with or without a zone on the selected address' {
        InModuleScope CtsReliability -Parameters @{ Original = $script:LinkSample } {
            param($Original)
            $check = @{ Role = 'Client'; ServerAddress = 'fe80::1%12'; ExpectedAddress = 'fe80::2%12'; ExpectedInterfaceAlias = 'test'; AddressScope = 'LinkLocal'; InterfaceIndex = 12 }
            @(Test-CtsPilotNetworkSample -Sample $Original @check) | Should -BeNullOrEmpty
            $sample = $Original.PSObject.Copy()
            $sample.SelectedAddress = 'fe80::2'
            @(Test-CtsPilotNetworkSample -Sample $sample @check) | Should -BeNullOrEmpty
        }
    }

    It 'reports a wrong <Property>' -ForEach @(
        @{ Property = 'SelectedAddress'; Value = 'fe80::3%12'; Finding = 'Selected network address does not match' }
        @{ Property = 'SelectedAddress'; Value = 'fe80::2%7'; Finding = 'Selected network address zone does not match' }
        @{ Property = 'InterfaceIndex'; Value = 7; Finding = 'Network interface does not match the address zone' }
        @{ Property = 'InterfaceAlias'; Value = 'Ethernet'; Finding = 'Network interface is not the expected test NIC' }
        @{ Property = 'RoutePrefix'; Value = 'fe80::1/128'; Finding = 'Client route is missing or invalid' }
        @{ Property = 'RoutePrefix'; Value = 'fe80::/10'; Finding = 'Client route is missing or invalid' }
        @{ Property = 'NextHop'; Value = 'fe80::9'; Finding = 'Client route is missing or invalid' }
    ) {
        $sample = $script:LinkSample.PSObject.Copy()
        $sample.$Property = $Value
        InModuleScope CtsReliability -Parameters @{ Sample = $sample; Finding = $Finding } {
            param($Sample, $Finding)
            $findings = @(Test-CtsPilotNetworkSample -Sample $Sample -Role Client -ServerAddress 'fe80::1%12' -ExpectedAddress 'fe80::2%12' `
                    -ExpectedInterfaceAlias 'test' -AddressScope LinkLocal -InterfaceIndex 12)
            $findings | Should -Contain $Finding
        }
    }
}

Describe 'pilot network sample checks' {
    It 'accepts a matching client observation' {
        InModuleScope CtsReliability -Parameters @{ Sample = $script:Sample } {
            param($Sample)
            @(Test-CtsPilotNetworkSample -Sample $Sample -Role Client -ServerAddress '192.168.1.1' `
                -ExpectedAddress '192.168.1.2').Count | Should -Be 0
        }
    }

    It 'reports the wrong client source and a down adapter' {
        $sample = $script:Sample.PSObject.Copy()
        $sample.SelectedAddress = '192.168.250.2'
        $sample.AdapterStatus = 'Down'
        InModuleScope CtsReliability -Parameters @{ Sample = $sample } {
            param($Sample)
            $findings = @(Test-CtsPilotNetworkSample -Sample $Sample -Role Client -ServerAddress '192.168.1.1' `
                -ExpectedAddress '192.168.1.2')
            $findings | Should -Contain 'Selected network address does not match'
            $findings | Should -Contain 'Network adapter is not up'
        }
    }

    It 'reports missing or malformed route evidence' {
        $sample = $script:Sample.PSObject.Copy()
        $sample.RoutePrefix = 'invalid'
        $sample.InterfaceIndex = 0
        InModuleScope CtsReliability -Parameters @{ Sample = $sample } {
            param($Sample)
            $findings = @(Test-CtsPilotNetworkSample -Sample $Sample -Role Client -ServerAddress '192.168.1.1' `
                -ExpectedAddress '192.168.1.2')
            $findings | Should -Contain 'Client route is missing or invalid'
            $findings | Should -Contain 'Network interface is missing or invalid'
        }
    }

    It 'rejects malformed or unrelated IPv4 routes' {
        InModuleScope CtsReliability -Parameters @{ Original = $script:Sample } {
            param($Original)
            foreach ($route in '999.1.1.0/24', '192.168.1.1/24', '192.168.2.0/24') {
                $sample = $Original.PSObject.Copy()
                $sample.RoutePrefix = $route
                @(Test-CtsPilotNetworkSample -Sample $sample -Role Client -ServerAddress '192.168.1.1' `
                    -ExpectedAddress '192.168.1.2') | Should -Contain 'Client route is missing or invalid'
            }
        }
    }

    It 'requires an on-link client route to the declared prefix on the expected test NIC' {
        InModuleScope CtsReliability -Parameters @{ Original = $script:Sample } {
            param($Original)
            $check = @{ Role = 'Client'; ServerAddress = '192.168.1.1'; ExpectedAddress = '192.168.1.2'; ExpectedPrefix = '192.168.1.0/24'; ExpectedInterfaceAlias = 'test' }
            @(Test-CtsPilotNetworkSample -Sample $Original @check).Count | Should -Be 0
            $sample = $Original.PSObject.Copy()
            $sample.NextHop = '192.168.1.254'
            @(Test-CtsPilotNetworkSample -Sample $sample @check) | Should -Contain 'Client route is missing or invalid'
            $sample = $Original.PSObject.Copy()
            $sample.RoutePrefix = '192.168.0.0/16'
            @(Test-CtsPilotNetworkSample -Sample $sample @check) | Should -Contain 'Client route is missing or invalid'
            $sample = $Original.PSObject.Copy()
            $sample.InterfaceAlias = 'Ethernet'
            @(Test-CtsPilotNetworkSample -Sample $sample @check) | Should -Be @('Network interface is not the expected test NIC')
        }
    }

    It 'accepts an IPv6 client sample with an equivalent address form and rejects a routed or wrong-prefix one' {
        InModuleScope CtsReliability -Parameters @{ Original = $script:Sample } {
            param($Original)
            $sample = $Original.PSObject.Copy()
            $sample.ServerAddress = 'fd00:1::1'; $sample.SelectedAddress = 'fd00:1:0:0::2'; $sample.RoutePrefix = 'fd00:1::/64'; $sample.NextHop = '::'
            $check = @{ Role = 'Client'; ServerAddress = 'fd00:1::1'; ExpectedAddress = 'fd00:1::2'; ExpectedPrefix = 'fd00:1::/64' }
            @(Test-CtsPilotNetworkSample -Sample $sample @check).Count | Should -Be 0
            $sample.NextHop = 'fe80::1'
            @(Test-CtsPilotNetworkSample -Sample $sample @check) | Should -Contain 'Client route is missing or invalid'
            $sample.NextHop = '::'
            $sample.RoutePrefix = 'fd00:2::/64'
            @(Test-CtsPilotNetworkSample -Sample $sample @check) | Should -Contain 'Client route is missing or invalid'
        }
    }

    It 'samples the server address in the IPv6 family' {
        Mock -ModuleName CtsReliability Get-NetIPAddress {
            [pscustomobject]@{ IPAddress = 'fd00:1::1'; AddressState = 'Preferred'; InterfaceIndex = 4; InterfaceAlias = 'test' }
        }
        Mock -ModuleName CtsReliability Get-NetAdapter { [pscustomobject]@{ ifIndex = 4; Status = 'Up' } }
        InModuleScope CtsReliability {
            $sample = & $script:CtsPilotNetworkScript 'Server' 'fd00:1::1'
            $sample.SelectedAddress | Should -Be 'fd00:1::1'
        }
        Should -Invoke -ModuleName CtsReliability Get-NetIPAddress -Times 1 -Exactly -ParameterFilter { $AddressFamily -eq 'IPv6' -and $IPAddress -eq 'fd00:1::1' }
    }
}
