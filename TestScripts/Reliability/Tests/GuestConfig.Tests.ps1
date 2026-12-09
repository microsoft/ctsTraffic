#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Unit tests for src\GuestConfig.ps1.
# - The desired-configuration function is pure and tested directly.
# - The guest script is run from the test scope with only one section in the config at a time; network,
#   firewall, and Defender cmdlets are mocked, and registry sections point at a temporary HKCU key, so the
#   apply path never changes this machine.
# - The 'Live' dry run reads the real machine and must change nothing.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:Def = Get-CtsLabDefinition
    $script:Top2 = Get-CtsLabTopology -Definition $script:Def -VmCount 2
    $script:Top3 = Get-CtsLabTopology -Definition $script:Def -VmCount 3
    $script:GuestScript = [scriptblock]::Create((Get-CtsGuestConfigScript))
    function Invoke-Script($Config, [bool]$DryRun) { & $script:GuestScript -Config ([pscustomobject]$Config) -DryRun $DryRun }
    function Get-Item1($Result, $Name) { @($Result.items | Where-Object item -eq $Name)[0] }
}

Describe 'Get-CtsGuestConfiguration' {
    It 'gives VM-A in a two-VM lab one management and one test adapter with static MACs in guest format' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A'
        @($c.adapters).Count | Should -Be 2
        $c.adapters[0].name | Should -Be 'NIC-Mgmt'
        $c.adapters[0].mac | Should -Be '00-15-5D-CE-01-FE'
        $c.adapters[0].ipv4 | Should -Be '192.168.250.1'
        $c.adapters[0].ipv6Enabled | Should -BeFalse
        $c.adapters[1].name | Should -Be 'NIC-AB'
        $c.adapters[1].ipv6 | Should -Be 'fd00:1::1'
        $c.adapters[1].ipv6Enabled | Should -BeTrue
    }

    It 'scopes the ctsTraffic rule to the port and test IP addresses' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top3 -VmName 'ctsRel-A'
        $tcp = @($c.firewall.rules | Where-Object name -eq 'ctsRel-ctsTraffic-TCP')[0]
        $tcp.group | Should -Be 'ctsTraffic Reliability'
        $tcp.localPort | Should -Be '4444'
        $tcp.localAddress | Should -Be @('192.168.1.1', '192.168.2.1', 'fd00:1::1', 'fd00:2::1')
        $tcp.remoteAddress | Should -Be @('192.168.1.0/24', '192.168.2.0/24', 'fd00:1::/64', 'fd00:2::/64')
        $tcp.Contains('program') | Should -BeFalse
        $tcp.Contains('interfaceAlias') | Should -BeFalse
    }

    It 'splits ICMP rules by IP family and scopes WinRM to management IP addresses' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-B'
        $rules = @{}; foreach ($r in $c.firewall.rules) { $rules[$r.name] = $r }
        $rules['ctsRel-ICMPv4-Echo'].localAddress | Should -Be @('192.168.1.2')
        $rules['ctsRel-ICMPv4-Echo'].remoteAddress | Should -Be @('192.168.1.0/24')
        $rules['ctsRel-ICMPv6-Echo'].localAddress | Should -Be @('fd00:1::2')
        $rules['ctsRel-ICMPv6-Echo'].remoteAddress | Should -Be @('fd00:1::/64')
        $rules['ctsRel-WinRM-HTTP'].localAddress | Should -Be @('192.168.250.2')
        $rules['ctsRel-WinRM-HTTP'].remoteAddress | Should -Be @('192.168.250.0/24')
        $rules['ctsRel-WinRM-HTTP'].localPort | Should -Be '5985'
    }

    It 'sizes the page file and selects the required complete dump path' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A'
        $c.pageFile.initialMB | Should -Be 9216
        $c.pageFile.maximumMB | Should -Be 9216
        $c.crashControl.values.CrashDumpEnabled | Should -Be 1
        $c.crashControl.values.DumpFile | Should -Be 'C:\Windows\MEMORY.DMP'
        $c.crashControl.values.NMICrashDump | Should -Be 1
    }

    It 'round-trips through JSON (it is sent to the guest and saved as evidence)' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A'
        $j = $c | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $j.adapters[1].mac | Should -Be '00-15-5D-CE-01-01'
        @($j.firewall.rules).Count | Should -Be 4
    }

    It 'excludes only the lab folders and the full ctsTraffic.exe path from Defender, and keeps real-time protection out of the config' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A'
        $j = $c | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $root = $c.rootPath
        @($j.defender.exclusionPaths) | Should -Be @("$root\tools", "$root\dumps", "$root\runs")
        @($j.defender.exclusionProcesses) | Should -Be @("$root\tools\ctsTraffic.exe")
        @($j.defender.PSObject.Properties.Name | Sort-Object) | Should -Be @('exclusionPaths', 'exclusionProcesses')
        @($j.directories) | Should -Be @($root, "$root\tools", "$root\dumps", "$root\runs")
        $j.werLocalDumps[0].folder | Should -Be "$root\dumps"
    }

    It 'throws for a VM that is not in the topology' {
        { Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-C' } | Should -Throw '*not in the topology*'
    }

    # A definition built in memory skips Get-CtsLabDefinition, so the exclusions must be derived from a checked root.
    It 'refuses to derive Defender exclusions from guest.rootPath <Root>' -ForEach @(
        @{ Root = 'C:\' }, @{ Root = 'C:\Windows' }, @{ Root = 'C:\Users\lab\cts' }, @{ Root = '\\server\share\cts' }, @{ Root = 'C:\cts\..\Windows' }
    ) {
        $d = $script:Def | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        $d.guest.rootPath = $Root
        { Get-CtsGuestConfiguration -Definition $d -Topology $script:Top2 -VmName 'ctsRel-A' } | Should -Throw -ExpectedMessage '*guest.rootPath*must be a dedicated folder*'
    }

    It 'derives the exclusions from the canonical root when guest.rootPath has a lowercase drive and a trailing separator' {
        $d = $script:Def | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        $d.guest.rootPath = 'c:\ctsTest\'
        $c = Get-CtsGuestConfiguration -Definition $d -Topology $script:Top2 -VmName 'ctsRel-A'
        $c.rootPath | Should -BeExactly 'C:\ctsTest'
        @($c.defender.exclusionPaths) | Should -BeExactly @('C:\ctsTest\tools', 'C:\ctsTest\dumps', 'C:\ctsTest\runs')
        @($c.defender.exclusionProcesses) | Should -BeExactly @('C:\ctsTest\tools\ctsTraffic.exe')
    }
}

Describe 'Guest script: general behavior' {
    It 'defaults to a dry run when -DryRun is not given' {
        $dir = Join-Path $TestDrive 'default-dry'
        $r = & $script:GuestScript -Config ([pscustomobject]@{ directories = @($dir) })
        $r.dryRun | Should -BeTrue
        (Get-Item1 $r 'Directories').status | Should -Be 'WouldChange'
        Test-Path -LiteralPath $dir | Should -BeFalse
    }

    It 'skips absent sections, so an empty config yields no items' {
        $r = Invoke-Script @{} $false
        @($r.items).Count | Should -Be 0
    }

    It 'applies, then reports Compliant on the next run (directories)' {
        $dir = Join-Path $TestDrive 'apply\nested'
        (Get-Item1 (Invoke-Script @{ directories = @($dir) } $false) 'Directories').status | Should -Be 'Changed'
        Test-Path -LiteralPath $dir | Should -BeTrue
        (Get-Item1 (Invoke-Script @{ directories = @($dir) } $false) 'Directories').status | Should -Be 'Compliant'
    }
}

Describe 'Guest script: registry sections (HKCU test key)' {
    BeforeAll { $script:Key = "HKCU:\Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))" }
    AfterAll { Remove-Item -LiteralPath $script:Key -Recurse -Force -ErrorAction SilentlyContinue }

    It 'writes crash-control settings, flags a reboot, and is compliant afterwards' {
        $cfg = @{ crashControl = @{ registryPath = "$script:Key\Crash"; values = [ordered]@{
            CrashDumpEnabled = 1; NMICrashDump = 1; DumpFile = 'C:\Windows\MEMORY.DMP'
        } } }
        $dry = Get-Item1 (Invoke-Script $cfg $true) 'CrashControl'
        $dry.status | Should -Be 'WouldChange'
        Test-Path -LiteralPath "$script:Key\Crash" | Should -BeFalse
        $applied = Get-Item1 (Invoke-Script $cfg $false) 'CrashControl'
        $applied.status | Should -Be 'Changed'
        $applied.rebootRequired | Should -BeTrue
        (Get-ItemProperty -LiteralPath "$script:Key\Crash").NMICrashDump | Should -Be 1
        (Get-Item -LiteralPath "$script:Key\Crash").GetValueKind('NMICrashDump') | Should -Be 'DWord'
        (Get-Item -LiteralPath "$script:Key\Crash").GetValueKind('DumpFile') | Should -Be 'ExpandString'
        (Get-ItemProperty -LiteralPath "$script:Key\Crash").DumpFile | Should -Be 'C:\Windows\MEMORY.DMP'
        (Get-Item1 (Invoke-Script $cfg $false) 'CrashControl').status | Should -Be 'Compliant'
    }

    It 'writes WER LocalDumps with an expandable-string folder' {
        $cfg = @{ werLocalDumps = @(@{ registryPath = "$script:Key\Wer\ctsTraffic.exe"; image = 'ctsTraffic.exe'; folder = 'C:\ctsReliability\dumps'; dumpType = 2; dumpCount = 10 }) }
        (Get-Item1 (Invoke-Script $cfg $false) 'WerLocalDumps:ctsTraffic.exe').status | Should -Be 'Changed'
        $k = Get-Item -LiteralPath "$script:Key\Wer\ctsTraffic.exe"
        $k.GetValueKind('DumpFolder') | Should -Be 'ExpandString'
        $k.GetValue('DumpType') | Should -Be 2
    }
}

Describe 'Guest script: Windows Update policy (HKCU test keys, mocked service)' {
    BeforeAll {
        $script:WuKey = "HKCU:\Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))"
        $script:AuKey = "$script:WuKey\WindowsUpdate\AU"
        $script:DoKey = "$script:WuKey\DeliveryOptimization"
        function New-WuConfig {
            @{ windowsUpdate = @{
                    policies         = @(
                        @{ registryPath = $script:AuKey; values = [ordered]@{ NoAutoUpdate = 1 } }
                        @{ registryPath = $script:DoKey; values = [ordered]@{ DODownloadMode = 99 } }
                    )
                    service          = 'wuauserv'
                    serviceStartType = 'Manual'
                } }
        }
        function Set-WuValue($Key, $Name, $Value) {
            $null = New-Item -Path $Key -Force
            $null = New-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -PropertyType DWord -Force
        }
    }
    AfterAll { Remove-Item -LiteralPath $script:WuKey -Recurse -Force -ErrorAction SilentlyContinue }

    BeforeEach {
        Remove-Item -LiteralPath $script:WuKey -Recurse -Force -ErrorAction SilentlyContinue
        $script:Wu = @{ StartType = 'Disabled' }
        $script:SetServiceLeavesDisabled = $false
        Mock Get-Service { [pscustomobject]@{ Name = 'wuauserv'; Status = 'Stopped'; StartType = $script:Wu.StartType } }
        Mock Set-Service { if (-not $script:SetServiceLeavesDisabled) { $script:Wu.StartType = [string]$StartupType } }
        Mock Stop-Service { }
        Mock Start-Service { }
    }

    # G1
    It 'sets both policy values as DWORD and the service to Manual without stopping or starting it' {
        $applied = Get-Item1 (Invoke-Script (New-WuConfig) $false) 'WindowsUpdate'
        $applied.status | Should -Be 'Changed'
        $applied.error | Should -BeNullOrEmpty
        (Get-Item -LiteralPath $script:AuKey).GetValueKind('NoAutoUpdate') | Should -Be 'DWord'
        (Get-Item -LiteralPath $script:AuKey).GetValue('NoAutoUpdate') | Should -Be 1
        (Get-Item -LiteralPath $script:DoKey).GetValueKind('DODownloadMode') | Should -Be 'DWord'
        (Get-Item -LiteralPath $script:DoKey).GetValue('DODownloadMode') | Should -Be 99
        Should -Invoke Set-Service -Times 1 -Exactly -ParameterFilter { $Name -eq 'wuauserv' -and $StartupType -eq 'Manual' }
        (Get-Item1 (Invoke-Script (New-WuConfig) $false) 'WindowsUpdate').status | Should -Be 'Compliant'
        Should -Invoke Set-Service -Times 1 -Exactly
        Should -Invoke Stop-Service -Times 0
        Should -Invoke Start-Service -Times 0
    }

    # G2
    It 'is Compliant with a Manual service and both values present, without calling Set-Service' {
        $script:Wu.StartType = 'Manual'
        Set-WuValue $script:AuKey 'NoAutoUpdate' 1
        Set-WuValue $script:DoKey 'DODownloadMode' 99
        (Get-Item1 (Invoke-Script (New-WuConfig) $false) 'WindowsUpdate').status | Should -Be 'Compliant'
        Should -Invoke Set-Service -Times 0
        Should -Invoke Stop-Service -Times 0
        Should -Invoke Start-Service -Times 0
    }

    # G3
    It 'reports WouldChange for a Disabled service in a dry run and changes nothing' {
        Set-WuValue $script:AuKey 'NoAutoUpdate' 1
        Set-WuValue $script:DoKey 'DODownloadMode' 99
        $dry = Get-Item1 (Invoke-Script (New-WuConfig) $true) 'WindowsUpdate'
        $dry.status | Should -Be 'WouldChange'
        $dry.before.startType | Should -Be 'Disabled'
        Should -Invoke Set-Service -Times 0
        Should -Invoke Stop-Service -Times 0
        Should -Invoke Start-Service -Times 0
        $script:Wu.StartType | Should -Be 'Disabled'
    }

    It 'writes no registry value in a dry run when the keys are empty' {
        (Get-Item1 (Invoke-Script (New-WuConfig) $true) 'WindowsUpdate').status | Should -Be 'WouldChange'
        Test-Path -LiteralPath $script:AuKey | Should -BeFalse
        Test-Path -LiteralPath $script:DoKey | Should -BeFalse
    }

    # G4
    It 'corrects DODownloadMode=1 to 99 on a Manual service' {
        $script:Wu.StartType = 'Manual'
        Set-WuValue $script:AuKey 'NoAutoUpdate' 1
        Set-WuValue $script:DoKey 'DODownloadMode' 1
        (Get-Item1 (Invoke-Script (New-WuConfig) $false) 'WindowsUpdate').status | Should -Be 'Changed'
        (Get-Item -LiteralPath $script:DoKey).GetValue('DODownloadMode') | Should -Be 99
        Should -Invoke Set-Service -Times 0
    }

    # G5
    It 'fails when the service start type does not change after apply' {
        $script:SetServiceLeavesDisabled = $true
        $applied = Get-Item1 (Invoke-Script (New-WuConfig) $false) 'WindowsUpdate'
        $applied.status | Should -Be 'Failed'
        $applied.error | Should -Be 'State still differs after apply.'
        Should -Invoke Stop-Service -Times 0
        Should -Invoke Start-Service -Times 0
    }

    # G6
    It 'rejects the retired disable/policyPath format in <Mode> without writing or touching the service' -ForEach @(
        @{ Mode = 'a dry run'; DryRun = $true }
        @{ Mode = 'an apply'; DryRun = $false }
    ) {
        $cfg = @{ windowsUpdate = @{ disable = $true; policyPath = $script:AuKey } }
        $item = Get-Item1 (Invoke-Script $cfg $DryRun) 'WindowsUpdate'
        $item.status | Should -Be 'Failed'
        $item.error | Should -Be 'Unsupported windowsUpdate configuration: the disable/policyPath format is retired; regenerate it with Get-CtsGuestConfiguration.'
        Test-Path -LiteralPath $script:AuKey | Should -BeFalse
        Should -Invoke Set-Service -Times 0
        Should -Invoke Stop-Service -Times 0
        Should -Invoke Start-Service -Times 0
    }
}

Describe 'Guest script: adapters (mocked)' {
    BeforeEach {
        $script:Nic = [pscustomobject]@{ Name = 'Ethernet 2'; ifIndex = 7; MacAddress = '00-15-5D-CE-01-01' }
        $script:S = @{ Dhcp = 'Enabled'; V4 = @(); V6 = @(); Register = $true; V6Bound = $true }
        $script:Adapter = [pscustomobject]@{ name = 'NIC-AB'; role = 'Test'; mac = '00-15-5D-CE-01-01'; ipv4 = '192.168.1.1'; ipv4Prefix = 24; ipv6 = 'fd00:1::1'; ipv6Prefix = 64; ipv6Enabled = $true }
        Mock Get-NetAdapter { $script:Nic }
        Mock Get-NetIPAddress { if ($AddressFamily -eq 'IPv4') { $script:S.V4 } else { $script:S.V6 } }
        Mock Get-NetIPInterface { [pscustomobject]@{ Dhcp = $script:S.Dhcp } }
        Mock Get-DnsClient { [pscustomobject]@{ RegisterThisConnectionsAddress = $script:S.Register } }
        Mock Get-NetAdapterBinding { [pscustomobject]@{ Enabled = $script:S.V6Bound } }
        Mock Rename-NetAdapter { $script:Nic.Name = $NewName }
        Mock Set-NetIPInterface { $script:S.Dhcp = [string]$Dhcp }
        Mock Set-DnsClient { $script:S.Register = $RegisterThisConnectionsAddress }
        Mock Enable-NetAdapterBinding { $script:S.V6Bound = $true }
        Mock Disable-NetAdapterBinding { $script:S.V6Bound = $false }
        Mock Remove-NetIPAddress { $script:S.V4 = @($script:S.V4 | Where-Object IPAddress -ne $IPAddress) }
        Mock New-NetIPAddress {
            $o = [pscustomobject]@{ IPAddress = $IPAddress; PrefixLength = $PrefixLength; PrefixOrigin = 'Manual' }
            if ($IPAddress -like '*:*') { $script:S.V6 = @($script:S.V6) + $o } else { $script:S.V4 = @($script:S.V4) + $o }
        }
    }

    It 'renames by MAC, disables DHCP and DNS registration, removes stray addresses, and adds the static ones' {
        $script:S.V4 = @([pscustomobject]@{ IPAddress = '10.9.9.9'; PrefixLength = 8; PrefixOrigin = 'Manual' })
        $r = Get-Item1 (Invoke-Script @{ adapters = @($script:Adapter) } $false) 'Adapter:NIC-AB'
        $r.status | Should -Be 'Changed'
        $script:Nic.Name | Should -Be 'NIC-AB'
        Should -Invoke Remove-NetIPAddress -Times 1 -Exactly -ParameterFilter { $IPAddress -eq '10.9.9.9' }
        Should -Invoke New-NetIPAddress -Times 2 -Exactly
        $r.after.ipv4 | Should -Be @('192.168.1.1/24')
        $r.after.ipv6 | Should -Be @('fd00:1::1/64')
    }

    It 'disables IPv6 on the management adapter' {
        $mgmt = [pscustomobject]@{ name = 'NIC-Mgmt'; role = 'Management'; mac = '00-15-5D-CE-01-01'; ipv4 = '192.168.250.1'; ipv4Prefix = 24; ipv6 = $null; ipv6Prefix = $null; ipv6Enabled = $false }
        (Get-Item1 (Invoke-Script @{ adapters = @($mgmt) } $false) 'Adapter:NIC-Mgmt').status | Should -Be 'Changed'
        Should -Invoke Disable-NetAdapterBinding -Times 1 -Exactly
        Should -Invoke New-NetIPAddress -Times 1 -Exactly
    }

    It 'is Compliant and changes nothing when the adapter already matches' {
        $script:Nic.Name = 'NIC-AB'
        $script:S = @{ Dhcp = 'Disabled'; Register = $false; V6Bound = $true
            V4 = @([pscustomobject]@{ IPAddress = '192.168.1.1'; PrefixLength = 24 })
            V6 = @([pscustomobject]@{ IPAddress = 'fd00:1::1'; PrefixLength = 64; PrefixOrigin = 'Manual' }) }
        (Get-Item1 (Invoke-Script @{ adapters = @($script:Adapter) } $false) 'Adapter:NIC-AB').status | Should -Be 'Compliant'
        Should -Invoke New-NetIPAddress -Times 0
        Should -Invoke Rename-NetAdapter -Times 0
    }

    It 'fails the item when no adapter has the MAC' {
        Mock Get-NetAdapter { @() }
        $r = Get-Item1 (Invoke-Script @{ adapters = @($script:Adapter) } $false) 'Adapter:NIC-AB'
        $r.status | Should -Be 'Failed'
        $r.error | Should -Match 'found 0'
    }

    It 'changes nothing in a dry run' {
        (Get-Item1 (Invoke-Script @{ adapters = @($script:Adapter) } $true) 'Adapter:NIC-AB').status | Should -Be 'WouldChange'
        Should -Invoke Rename-NetAdapter -Times 0
        Should -Invoke New-NetIPAddress -Times 0
    }
}

Describe 'Guest script: interface learning settings, G5-Cfg (mocked)' {
    BeforeAll {
        $script:LearnAll = @('RouterDiscovery', 'Dhcp', 'ManagedAddressConfiguration', 'OtherStatefulConfiguration')
    }
    BeforeEach {
        $script:Nic = [pscustomobject]@{ Name = 'NIC-AB'; ifIndex = 7; MacAddress = '00-15-5D-CE-01-01' }
        $script:If = @{
            IPv4 = @{ RouterDiscovery = 'Enabled' }
            IPv6 = @{ RouterDiscovery = 'Enabled'; Dhcp = 'Enabled'; ManagedAddressConfiguration = 'Enabled'; OtherStatefulConfiguration = 'Enabled' }
        }
        Mock Get-NetAdapter { $script:Nic }
        Mock Get-NetIPInterface { [pscustomobject]$script:If[[string]$AddressFamily] }
        Mock Set-NetIPInterface {
            $state = $script:If[[string]$AddressFamily]
            $given = @{ RouterDiscovery = $RouterDiscovery; Dhcp = $Dhcp; ManagedAddressConfiguration = $ManagedAddressConfiguration; OtherStatefulConfiguration = $OtherStatefulConfiguration }
            foreach ($p in $script:LearnAll) { if ($null -ne $given[$p]) { $state[$p] = [string]$given[$p] } }
        }
    }

    It 'plans learning settings for every adapter, IPv6 only where IPv6 is bound' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top3 -VmName 'ctsRel-A'
        @($c.interfaceLearning | ForEach-Object { "$($_.name)/$($_.mac)/$($_.ipv6)" }) |
            Should -Be @($c.adapters | ForEach-Object { "$($_.name)/$($_.mac)/$([bool]$_.ipv6Enabled)" })
        @($c.interfaceLearning | Where-Object { -not $_.ipv6 } | ForEach-Object name) | Should -Be @('NIC-Mgmt')
    }

    It 'disables IPv4 router discovery and every IPv6 learning setting on a test NIC, then is Compliant' {
        $cfg = @{ interfaceLearning = @(@{ name = 'NIC-AB'; mac = '00-15-5D-CE-01-01'; ipv6 = $true }) }
        $r = Get-Item1 (Invoke-Script $cfg $false) 'Adapter:NIC-AB:Learning'
        $r.status | Should -Be 'Changed'
        Should -Invoke Set-NetIPInterface -Times 1 -Exactly -ParameterFilter { $InterfaceIndex -eq 7 -and $AddressFamily -eq 'IPv4' -and $RouterDiscovery -eq 'Disabled' }
        Should -Invoke Set-NetIPInterface -Times 1 -Exactly -ParameterFilter {
            $InterfaceIndex -eq 7 -and $AddressFamily -eq 'IPv6' -and $RouterDiscovery -eq 'Disabled' -and $Dhcp -eq 'Disabled' -and
            $ManagedAddressConfiguration -eq 'Disabled' -and $OtherStatefulConfiguration -eq 'Disabled'
        }
        (Get-Item1 (Invoke-Script $cfg $false) 'Adapter:NIC-AB:Learning').status | Should -Be 'Compliant'
    }

    It 'touches only IPv4 on the management NIC, where IPv6 is unbound' {
        $cfg = @{ interfaceLearning = @(@{ name = 'NIC-Mgmt'; mac = '00-15-5D-CE-01-01'; ipv6 = $false }) }
        (Get-Item1 (Invoke-Script $cfg $false) 'Adapter:NIC-Mgmt:Learning').status | Should -Be 'Changed'
        Should -Invoke Get-NetIPInterface -Times 0 -ParameterFilter { $AddressFamily -eq 'IPv6' }
        Should -Invoke Set-NetIPInterface -Times 0 -ParameterFilter { $AddressFamily -eq 'IPv6' }
        $script:If.IPv4.RouterDiscovery | Should -Be 'Disabled'
    }

    It 'reports each single enabled IPv6 learning setting as drift and changes nothing in a dry run' -ForEach @(
        @{ Setting = 'RouterDiscovery' }, @{ Setting = 'Dhcp' }, @{ Setting = 'ManagedAddressConfiguration' }, @{ Setting = 'OtherStatefulConfiguration' }
    ) {
        $script:If.IPv4.RouterDiscovery = 'Disabled'
        foreach ($p in $script:LearnAll) { $script:If.IPv6[$p] = 'Disabled' }
        $cfg = @{ interfaceLearning = @(@{ name = 'NIC-AB'; mac = '00-15-5D-CE-01-01'; ipv6 = $true }) }
        (Get-Item1 (Invoke-Script $cfg $true) 'Adapter:NIC-AB:Learning').status | Should -Be 'Compliant'
        $script:If.IPv6[$Setting] = 'Enabled'
        (Get-Item1 (Invoke-Script $cfg $true) 'Adapter:NIC-AB:Learning').status | Should -Be 'WouldChange'
        Should -Invoke Set-NetIPInterface -Times 0
    }

    It 'fails the item when the MAC does not match exactly one adapter' {
        Mock Get-NetAdapter { @() }
        $r = Get-Item1 (Invoke-Script @{ interfaceLearning = @(@{ name = 'NIC-AB'; mac = '00-15-5D-CE-01-01'; ipv6 = $true }) } $false) 'Adapter:NIC-AB:Learning'
        $r.status | Should -Be 'Failed'
        Should -Invoke Set-NetIPInterface -Times 0
    }
}

Describe 'Guest script: firewall rules (mocked)' {
    BeforeAll {
        $script:Rule = [pscustomobject]@{ name = 'ctsRel-ctsTraffic-TCP'; displayName = 'ctsTraffic TCP'; group = 'ctsTraffic Reliability'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'
            protocol = 'TCP'; localPort = '4444'; icmpType = $null; localAddress = @('192.168.1.1', 'fd00:1::1')
            remoteAddress = @('192.168.1.0/24', 'fd00:1::/64') }
        $script:Cfg = @{ firewall = @{ rules = @($script:Rule); disableBuiltinWinRMRules = $false } }
    }
    BeforeEach {
        $script:Fw = $null
        $script:ProgramFilter = 'Any'
        $script:PackageFilter = $null
        $script:ServiceFilter = 'Any'
        $script:InterfaceFilter = 'Any'
        $script:LocalFilter = @($script:Rule.localAddress)
        $script:RemoteFilter = @('192.168.1.0/255.255.255.0', 'fd00:1::/64')
        $script:NewFirewallParameters = $null
        Mock Get-NetFirewallRule { $script:Fw }
        Mock Get-NetFirewallPortFilter { [pscustomobject]@{ Protocol = 'TCP'; LocalPort = '4444'; IcmpType = 'Any' } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Get-NetFirewallApplicationFilter { [pscustomobject]@{ Program = $script:ProgramFilter; Package = $script:PackageFilter } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Get-NetFirewallServiceFilter { [pscustomobject]@{ Service = $script:ServiceFilter } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Get-NetFirewallInterfaceFilter { [pscustomobject]@{ InterfaceAlias = $script:InterfaceFilter } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Get-NetFirewallAddressFilter { [pscustomobject]@{ LocalAddress = $script:LocalFilter; RemoteAddress = $script:RemoteFilter } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Remove-NetFirewallRule { $script:Fw = $null }
        Mock New-NetFirewallRule {
            $script:NewFirewallParameters = $PSBoundParameters
            $script:Fw = [pscustomobject]@{ Enabled = 'True'; Group = $Group; Direction = $Direction; Action = $Action; Profile = $Profile }
            $script:ProgramFilter = 'Any'; $script:PackageFilter = $null; $script:ServiceFilter = 'Any'; $script:InterfaceFilter = 'Any'
            $script:LocalFilter = @($LocalAddress); $script:RemoteFilter = @($RemoteAddress)
        }
    }

    It 'creates a missing rule with port and IP scope, without application or interface filters' {
        (Get-Item1 (Invoke-Script $script:Cfg $false) 'Firewall:ctsRel-ctsTraffic-TCP').status | Should -Be 'Changed'
        Should -Invoke New-NetFirewallRule -Times 1 -Exactly -ParameterFilter {
            ($LocalPort -join ',') -eq '4444' -and $Protocol -eq 'TCP' -and
            ($LocalAddress -join ',') -eq '192.168.1.1,fd00:1::1' -and
            ($RemoteAddress -join ',') -eq '192.168.1.0/24,fd00:1::/64' -and $Group -eq 'ctsTraffic Reliability'
        }
        $script:NewFirewallParameters.ContainsKey('Program') | Should -BeFalse
        $script:NewFirewallParameters.ContainsKey('InterfaceAlias') | Should -BeFalse
    }

    It 'treats an existing rule as Compliant when Windows reports the IPv4 subnet in mask form' {
        $script:Fw = [pscustomobject]@{ Enabled = 'True'; Group = 'ctsTraffic Reliability'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any' }
        (Get-Item1 (Invoke-Script $script:Cfg $false) 'Firewall:ctsRel-ctsTraffic-TCP').status | Should -Be 'Compliant'
        Should -Invoke New-NetFirewallRule -Times 0
    }

    It 'replaces a rule whose scope drifted' {
        $script:Fw = [pscustomobject]@{ Enabled = 'True'; Group = 'ctsTraffic Reliability'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any' }
        Mock Get-NetFirewallAddressFilter { [pscustomobject]@{ LocalAddress = $script:LocalFilter; RemoteAddress = @('Any') } } -RemoveParameterType AssociatedNetFirewallRule
        $r = Get-Item1 (Invoke-Script $script:Cfg $false) 'Firewall:ctsRel-ctsTraffic-TCP'
        Should -Invoke Remove-NetFirewallRule -Times 1 -Exactly
        Should -Invoke New-NetFirewallRule -Times 1 -Exactly
        $r.status | Should -Be 'Failed' -Because 'the mocked address filter still reports Any after the re-create'
    }

    It 'replaces a legacy application- or interface-scoped rule' {
        $script:Fw = [pscustomobject]@{ Enabled = 'True'; Group = 'ctsTraffic Reliability'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any' }
        $script:ProgramFilter = 'C:\ctsReliability\tools\ctsTraffic.exe'
        $script:InterfaceFilter = 'NIC-AB'
        (Get-Item1 (Invoke-Script $script:Cfg $false) 'Firewall:ctsRel-ctsTraffic-TCP').status | Should -Be 'Changed'
        Should -Invoke Remove-NetFirewallRule -Times 1 -Exactly
        Should -Invoke New-NetFirewallRule -Times 1 -Exactly
        $script:NewFirewallParameters.ContainsKey('Program') | Should -BeFalse
        $script:NewFirewallParameters.ContainsKey('InterfaceAlias') | Should -BeFalse
    }

    It 'disables enabled built-in WinRM rules' {
        Mock Get-NetFirewallRule { [pscustomobject]@{ Name = 'WINRM-HTTP-In-TCP'; Enabled = 'True' } } -ParameterFilter { $Group -eq '@FirewallAPI.dll,-30267' }
        Mock Disable-NetFirewallRule { }
        $r = Get-Item1 (Invoke-Script @{ firewall = @{ rules = @(); disableBuiltinWinRMRules = $true } } $false) 'Firewall:BuiltinWinRMRulesDisabled'
        Should -Invoke Disable-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Name -eq 'WINRM-HTTP-In-TCP' }
        $r.status | Should -Be 'Failed' -Because 'the mock keeps reporting the rule as enabled'
    }
}

Describe 'Guest script: WinRM (mocked)' {
    BeforeEach {
        $script:Winrm = @{ Status = 'Running'; StartType = 'Automatic'; DelayedAutoStart = 1 }
        Mock Get-Service { [pscustomobject]@{ Status = $script:Winrm.Status; StartType = $script:Winrm.StartType } }
        Mock Get-ItemProperty { [pscustomobject]@{ DelayedAutoStart = $script:Winrm.DelayedAutoStart } }
        Mock Get-ChildItem { [pscustomobject]@{ Name = 'Listener' } }
        Mock Enable-PSRemoting { }
        Mock Set-Service { $script:Winrm.StartType = [string]$StartupType }
        Mock Test-Path { $true }
        Mock New-ItemProperty { $script:Winrm.DelayedAutoStart = $Value }
        Mock Start-Service { $script:Winrm.Status = 'Running' }
    }

    It 'disables delayed startup and starts WinRM so post-reboot verification need not wait for delayed services' {
        $script:Winrm.Status = 'Stopped'
        $cfg = @{ winrm = @{ enable = $true } }
        $r = Get-Item1 (Invoke-Script $cfg $false) 'WinRM'
        $r.status | Should -Be 'Changed'
        $r.after.delayedAutoStart | Should -Be 0
        Should -Invoke Start-Service -Times 1 -Exactly -ParameterFilter { $Name -eq 'WinRM' }
        (Get-Item1 (Invoke-Script $cfg $true) 'WinRM').status | Should -Be 'Compliant'
    }

    It 'reports delayed startup as drift without changing the service in a dry run' {
        (Get-Item1 (Invoke-Script @{ winrm = @{ enable = $true } } $true) 'WinRM').status | Should -Be 'WouldChange'
        Should -Invoke Set-Service -Times 0
        Should -Invoke New-ItemProperty -Times 0
        Should -Invoke Start-Service -Times 0
    }
}

Describe 'Guest script: page file (mocked)' {
    BeforeEach {
        $script:Computer = New-CimInstance -ClassName Win32_ComputerSystem -ClientOnly -Property @{ AutomaticManagedPagefile = $true }
        $script:PageFiles = @()
        $script:PageConfig = @{ pageFile = @{ path = 'C:\pagefile.sys'; initialMB = 9216; maximumMB = 9216 } }
        Mock Get-CimInstance {
            if ($ClassName -eq 'Win32_ComputerSystem') { $script:Computer } else { $script:PageFiles }
        }
        Mock Set-CimInstance { $script:Computer.AutomaticManagedPagefile = $false }
        Mock New-ItemProperty {
            $script:PageFiles = @([pscustomobject]@{ Name = 'C:\pagefile.sys'; InitialSize = 9216; MaximumSize = 9216 })
        }
    }

    It 'persists complete-dump sizing without using the failing PageFileSetting update provider' {
        $r = Get-Item1 (Invoke-Script $script:PageConfig $false) 'PageFile'
        $r.status | Should -Be 'Changed'
        $r.rebootRequired | Should -BeTrue
        Should -Invoke New-ItemProperty -Times 1 -Exactly -ParameterFilter {
            $LiteralPath -eq 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' -and
            $Name -eq 'PagingFiles' -and $PropertyType -eq 'MultiString' -and
            ($Value -join ';') -eq 'C:\pagefile.sys 9216 9216'
        }
        Should -Invoke Set-CimInstance -Times 1 -Exactly -ParameterFilter { $Property.ContainsKey('AutomaticManagedPagefile') }
        (Get-Item1 (Invoke-Script $script:PageConfig $true) 'PageFile').status | Should -Be 'Compliant'
    }

    It 'does not change page-file settings in a dry run' {
        (Get-Item1 (Invoke-Script $script:PageConfig $true) 'PageFile').status | Should -Be 'WouldChange'
        Should -Invoke Set-CimInstance -Times 0
        Should -Invoke New-ItemProperty -Times 0
    }
}

Describe 'Guest script: Defender exclusions (mocked)' {
    BeforeAll {
        $script:DefRoot = 'C:\ctsReliability'
        $script:DefConfig = @{ defender = @{
                exclusionPaths     = @("$script:DefRoot\tools", "$script:DefRoot\dumps", "$script:DefRoot\runs")
                exclusionProcesses = @("$script:DefRoot\tools\ctsTraffic.exe") } }
        function Set-DefState($Paths, $Processes) { $script:MpPaths = $Paths; $script:MpProcesses = $Processes }
    }

    BeforeEach {
        Set-DefState @() @()
        $script:MpStatus = [pscustomobject]@{ RealTimeProtectionEnabled = $true; IsTamperProtected = $false; AntivirusEnabled = $true }
        Mock Get-MpPreference { [pscustomobject]@{ ExclusionPath = $script:MpPaths; ExclusionProcess = $script:MpProcesses } }
        Mock Get-MpComputerStatus { $script:MpStatus }
        # Records the add in the mocked state, as Defender does.
        Mock Add-MpPreference {
            if ($ExclusionPath) { $script:MpPaths = @($script:MpPaths) + @($ExclusionPath) }
            if ($ExclusionProcess) { $script:MpProcesses = @($script:MpProcesses) + @($ExclusionProcess) }
        }
        Mock Set-MpPreference { }
        Mock Remove-MpPreference { }
    }

    AfterEach {
        Should -Invoke Set-MpPreference -Times 0
        Should -Invoke Remove-MpPreference -Times 0
    }

    It 'is Compliant when every entry is present with a different case and a trailing backslash' {
        Set-DefState @('C:\CTSRELIABILITY\Tools\', 'c:\ctsreliability\dumps', 'C:\ctsReliability\RUNS\') @('C:\CtsReliability\TOOLS\CTSTRAFFIC.EXE')
        (Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions').status | Should -Be 'Compliant'
        Should -Invoke Add-MpPreference -Times 0
    }

    # The guest refuses an exclusion less than two folders below a drive root even if the host check is bypassed.
    It 'fails and reads or adds nothing when the config asks to exclude the too-broad <Kind> <Entry> (dry run <DryRun>)' -ForEach @(
        @{ Kind = 'path'; Entry = 'C:\ctsReliability'; DryRun = $false }
        @{ Kind = 'path'; Entry = 'C:\'; DryRun = $true }
        @{ Kind = 'path'; Entry = '\\server\share\cts'; DryRun = $false }
        @{ Kind = 'process'; Entry = 'C:\ctsTraffic.exe'; DryRun = $false }
        @{ Kind = 'process'; Entry = 'ctsTraffic.exe'; DryRun = $true }
    ) {
        $config = @{ defender = @{
                exclusionPaths     = @("$script:DefRoot\tools") + @(if ($Kind -eq 'path') { $Entry })
                exclusionProcesses = @("$script:DefRoot\tools\ctsTraffic.exe") + @(if ($Kind -eq 'process') { $Entry }) } }
        $r = Get-Item1 (Invoke-Script $config $DryRun) 'DefenderExclusions'
        $r.status | Should -Be 'Failed'
        $r.error | Should -BeLike "*too-broad Defender exclusion*$Entry*"
        Should -Invoke Add-MpPreference -Times 0
        Should -Invoke Get-MpPreference -Times 0
    }

    It 'is Compliant with unrelated entries present and keeps them in before' {
        Set-DefState @('D:\other', "$script:DefRoot\tools", "$script:DefRoot\dumps", "$script:DefRoot\runs") @('other.exe', "$script:DefRoot\tools\ctsTraffic.exe")
        $r = Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions'
        $r.status | Should -Be 'Compliant'
        @($r.before.exclusionPaths) | Should -Contain 'D:\other'
        @($r.before.exclusionProcesses) | Should -Contain 'other.exe'
        Should -Invoke Add-MpPreference -Times 0
    }

    It 'is WouldChange in a dry run with entries missing and Tamper Protection on, and adds nothing' {
        $script:MpStatus.IsTamperProtected = $true
        $r = Get-Item1 (Invoke-Script $script:DefConfig $true) 'DefenderExclusions'
        $r.status | Should -Be 'WouldChange'
        $r.before.tamperProtected | Should -BeTrue
        Should -Invoke Add-MpPreference -Times 0
    }

    It 'adds exactly the missing path and the missing process, once each, and reports Changed' {
        Set-DefState @("$script:DefRoot\tools", "$script:DefRoot\runs") @()
        (Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions').status | Should -Be 'Changed'
        Should -Invoke Add-MpPreference -Times 2 -Exactly
        Should -Invoke Add-MpPreference -Times 1 -Exactly -ParameterFilter { ($ExclusionPath -join '|') -eq "$script:DefRoot\dumps" -and -not $ExclusionProcess }
        Should -Invoke Add-MpPreference -Times 1 -Exactly -ParameterFilter { ($ExclusionProcess -join '|') -eq "$script:DefRoot\tools\ctsTraffic.exe" -and -not $ExclusionPath }
    }

    It 'calls Add-MpPreference only for the list that has missing entries (<Missing> missing)' -ForEach @(
        @{ Missing = 'paths'; Paths = @(); Processes = @('C:\ctsReliability\tools\ctsTraffic.exe') }
        @{ Missing = 'process'; Paths = @('C:\ctsReliability\tools', 'C:\ctsReliability\dumps', 'C:\ctsReliability\runs'); Processes = @() }
    ) {
        Set-DefState $Paths $Processes
        (Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions').status | Should -Be 'Changed'
        Should -Invoke Add-MpPreference -Times 1 -Exactly
        if ($Missing -eq 'paths') { Should -Invoke Add-MpPreference -Times 0 -ParameterFilter { $ExclusionProcess } }
        else { Should -Invoke Add-MpPreference -Times 0 -ParameterFilter { $ExclusionPath } }
    }

    It 'reports Blocked when Defender does not record the add, without suggesting Windows Security' {
        Mock Add-MpPreference { }
        $r = Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions'
        $r.status | Should -Be 'Blocked'
        $r.error | Should -Match 'did not record'
        $r.error | Should -Not -Match 'Windows Security'
        Should -Invoke Add-MpPreference -Times 2 -Exactly
    }

    It 'reports Failed with the message when Add-MpPreference throws' {
        Mock Add-MpPreference { throw 'simulated add failure' }
        $r = Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions'
        $r.status | Should -Be 'Failed'
        $r.error | Should -Match 'simulated add failure'
    }

    It 'completes a partial add on the next apply, then is Compliant without adding' {
        Mock Add-MpPreference {
            if ($ExclusionProcess) { throw 'simulated process add failure' }
            $script:MpPaths = @($script:MpPaths) + @($ExclusionPath)
        }
        (Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions').status | Should -Be 'Failed'
        @($script:MpPaths).Count | Should -Be 3

        $script:MpAdds = [Collections.Generic.List[string]]::new()
        Mock Add-MpPreference {
            if ($ExclusionPath) { $script:MpAdds.Add("path:$($ExclusionPath -join '|')") }
            if ($ExclusionProcess) { $script:MpAdds.Add("process:$($ExclusionProcess -join '|')"); $script:MpProcesses = @($script:MpProcesses) + @($ExclusionProcess) }
        }
        (Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions').status | Should -Be 'Changed'
        @($script:MpAdds) | Should -Be @("process:$script:DefRoot\tools\ctsTraffic.exe")

        $script:MpAdds.Clear()
        (Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions').status | Should -Be 'Compliant'
        $script:MpAdds.Count | Should -Be 0
    }

    It 'reports Failed and adds nothing when Get-MpPreference throws' {
        Mock Get-MpPreference { throw 'simulated read failure' }
        $r = Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions'
        $r.status | Should -Be 'Failed'
        $r.error | Should -Match 'simulated read failure'
        Should -Invoke Add-MpPreference -Times 0
    }

    It 'reports Failed and adds nothing when the exclusions are not readable without elevation' {
        Set-DefState @('N/A: Must be an administrator to view exclusions') @('N/A: Must be an administrator to view exclusions')
        $r = Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions'
        $r.status | Should -Be 'Failed'
        $r.error | Should -Match 'Cannot read Defender exclusions'
        Should -Invoke Add-MpPreference -Times 0
    }

    It 'is Compliant with statusError when Get-MpComputerStatus throws and the exclusions are present' {
        Set-DefState @("$script:DefRoot\tools", "$script:DefRoot\dumps", "$script:DefRoot\runs") @("$script:DefRoot\tools\ctsTraffic.exe")
        Mock Get-MpComputerStatus { throw 'simulated status failure' }
        $r = Get-Item1 (Invoke-Script $script:DefConfig $true) 'DefenderExclusions'
        $r.status | Should -Be 'Compliant'
        $r.before.statusError | Should -Match 'simulated status failure'
    }

    It 'is WouldChange when Defender returns null exclusion lists' {
        Set-DefState $null $null
        (Get-Item1 (Invoke-Script $script:DefConfig $true) 'DefenderExclusions').status | Should -Be 'WouldChange'
    }

    It 'is Compliant with real-time protection and Tamper Protection on when the exclusions are present' {
        Set-DefState @("$script:DefRoot\tools", "$script:DefRoot\dumps", "$script:DefRoot\runs") @("$script:DefRoot\tools\ctsTraffic.exe")
        $script:MpStatus.IsTamperProtected = $true
        $r = Get-Item1 (Invoke-Script $script:DefConfig $false) 'DefenderExclusions'
        $r.status | Should -Be 'Compliant'
        $r.before.realTimeProtection | Should -BeTrue
        $r.before.tamperProtected | Should -BeTrue
        Should -Invoke Add-MpPreference -Times 0
    }
}

Describe 'Guest script: TimeSync, Hyper-V time provider only (HKCU test key, mocked services and w32tm)' {
    BeforeAll {
        $script:TsHive = [Microsoft.Win32.Registry]::CurrentUser
        # A function, not a Mock: Windows PowerShell 5.1 Pester cannot mock sc.exe because of the constant 'sc' alias.
        function sc.exe { $global:LASTEXITCODE = 0; '[SC] QueryServiceConfig2 SUCCESS' }
        # DWORD by default; [string] values are written as REG_SZ.
        function Set-TsValues([string]$Sub, [hashtable]$Values) {
            $k = $script:TsHive.CreateSubKey("$script:TsRel\$Sub")
            foreach ($n in $Values.Keys) {
                if ($null -eq $Values[$n]) { $k.DeleteValue($n, $false); continue }
                $kind = if ($Values[$n] -is [string]) { 'String' } else { 'DWord' }
                $k.SetValue($n, $Values[$n], [Microsoft.Win32.RegistryValueKind]$kind)
            }
            $k.Close()
        }
        function Get-TsValue([string]$Sub, [string]$Name) {
            $k = $script:TsHive.OpenSubKey("$script:TsRel\$Sub")
            if (-not $k) { return $null }
            try { $k.GetValue($Name) } finally { $k.Close() }
        }
        function Get-TsMarker([string]$Sub = 'Activation') {
            InModuleScope CtsReliability -Parameters @{ P = "HKCU:\$script:TsRel\$Sub" } { param($P) (Get-CtsTimeSyncActivationState $P).state }
        }
        # Every key and value under the test root, so "no writes" covers anything the item could touch.
        function Get-TsSnapshot {
            $lines = [System.Collections.Generic.List[string]]::new()
            $walk = {
                param($Path)
                $k = $script:TsHive.OpenSubKey($Path)
                if (-not $k) { return }
                try {
                    $lines.Add("[$Path]")
                    foreach ($n in ($k.GetValueNames() | Sort-Object)) { $lines.Add("$n=$($k.GetValueKind($n)):$($k.GetValue($n))") }
                    foreach ($s in ($k.GetSubKeyNames() | Sort-Object)) { & $walk "$Path\$s" }
                } finally { $k.Close() }
            }
            & $walk $script:TsRel
            $lines -join "`n"
        }
        function Get-TsConfig([string]$Activation = 'Activation') {
            @{ timeSync = @{
                w32TimeRegistryPath = "HKCU:\$script:TsRel\W32Time"; policyRegistryPath = "HKCU:\$script:TsRel\Policy"
                activationRegistryPath = "HKCU:\$script:TsRel\$Activation"; allowedInputProvider = 'VMICTimeProvider'
                utilizeSslTimeData = 0; windowsTimeStartMode = 'Automatic'; windowsTimeState = 'Running'
            } }
        }
        function Invoke-TimeSync([bool]$DryRun, [string]$Activation = 'Activation') {
            Get-Item1 (Invoke-Script (Get-TsConfig $Activation) $DryRun) 'TimeSync'
        }
        function Set-TsCompliant {
            Set-TsValues 'W32Time' @{ Start = 2 }
            Set-TsValues 'W32Time\TimeProviders\NtpClient' @{ Enabled = 0 }
            Set-TsValues 'W32Time\Config' @{ UtilizeSslTimeData = 0 }
            $script:Ts.Status = 'Running'
        }
        function Assert-TsNoChange([string]$Snapshot) {
            Get-TsSnapshot | Should -Be $Snapshot
            Should -Invoke New-ItemProperty -Times 0
            Should -Invoke Set-Service -Times 0
            Should -Invoke Start-Service -Times 0
            Should -Invoke Restart-Service -Times 0
            @($script:Ts.Log | Where-Object { $_ -like 'w32tm*' -and $_ -notlike 'w32tm /query*' }).Count | Should -Be 0
        }
    }
    BeforeEach {
        $script:TsRel = "Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))"
        # Drifted guest: NtpClient on, Secure Time Seeding on, W32Time manual (trigger start) and stopped.
        Set-TsValues 'W32Time' @{ Start = 3 }
        Set-TsValues 'W32Time\TimeProviders\NtpClient' @{ Enabled = 1; InputProvider = 1 }
        Set-TsValues 'W32Time\TimeProviders\VMICTimeProvider' @{ Enabled = 1; InputProvider = 1 }
        Set-TsValues 'W32Time\Config' @{ UtilizeSslTimeData = 1 }
        Set-TsValues 'W32Time\Parameters' @{ Type = 'NTP'; NtpServer = 'time.windows.com,0x9' }
        $script:Ts = @{ Status = 'Stopped'; RuntimeFault = $null; Log = [System.Collections.Generic.List[string]]::new(); MarkerAtFirstChange = $null }
        # Records whether the marker existed (with its volatile subkey and Pending value) at the first change of any kind.
        $script:TsNoteChange = {
            param([string]$Entry)
            if ($null -eq $script:Ts.MarkerAtFirstChange) {
                $script:Ts.MarkerAtFirstChange = [bool]($script:TsHive.OpenSubKey("$script:TsRel\Activation\CurrentBoot")) -and
                    (Get-TsValue 'Activation' 'Pending') -eq 1
            }
            $script:Ts.Log.Add($Entry)
        }
        Mock Get-Service {
            if ($Name -eq 'W32Time') { [pscustomobject]@{ Status = $script:Ts.Status; StartType = 'Automatic' } }
            else { [pscustomobject]@{ Status = 'Running'; StartType = 'Manual' } }
        }
        Mock Set-Service { & $script:TsNoteChange "Set-Service:$StartupType"; if ([string]$StartupType -eq 'Automatic') { Set-TsValues 'W32Time' @{ Start = 2 } } }
        Mock Start-Service { & $script:TsNoteChange 'Start-Service'; $script:Ts.Status = 'Running' }
        Mock Restart-Service { & $script:TsNoteChange 'Restart-Service'; $script:Ts.Status = 'Running' }
        # Performs the write itself (outside the provider) so the log keeps the order of every registry write.
        Mock New-ItemProperty {
            & $script:TsNoteChange "Write:$(Split-Path $LiteralPath -Leaf)\$Name"
            $sub = $LiteralPath -replace '^HKCU:\\', ''
            $k = $script:TsHive.CreateSubKey($sub)
            $k.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]([string]$PropertyType)); $k.Close()
        }
        Mock Get-CimInstance { [pscustomobject]@{ LastBootUpTime = [datetime]::new(2026, 12, 6, 0, 0, 0, [DateTimeKind]::Utc) } }
        # Reports what the running service would load from the test registry, unless a fault is injected.
        Mock w32tm.exe {
            $script:Ts.Log.Add("w32tm $($args -join ' ')")
            if ($args -contains '/source') { $global:LASTEXITCODE = 0; return 'VM IC Time Synchronization Provider' }
            $fault = $script:Ts.RuntimeFault
            if ($fault -eq 'exit') { $global:LASTEXITCODE = 5; return 'The following error occurred: Access is denied. (0x80070005)' }
            $global:LASTEXITCODE = 0
            if ($fault -eq 'garbage') { return @('Konfiguration', 'unerwartete Ausgabe') }
            $ntp = if ($fault -eq 'ntpOn') { 1 } else { Get-TsValue 'W32Time\TimeProviders\NtpClient' 'Enabled' }
            @('[Configuration]', '', "UtilizeSslTimeData: $(Get-TsValue 'W32Time\Config' 'UtilizeSslTimeData') (Local)", '',
                '[TimeProviders]', '', 'NtpClient (Local)', "Enabled: $ntp (Local)", 'InputProvider: 1 (Local)', '',
                'VMICTimeProvider (Local)', "Enabled: $(Get-TsValue 'W32Time\TimeProviders\VMICTimeProvider' 'Enabled') (Local)", 'InputProvider: 1 (Local)')
        }
    }
    AfterEach {
        $script:TsHive.DeleteSubKeyTree($script:TsRel, $false)
    }

    It 'plans the Hyper-V-only time source with an HKLM marker path, and the plan round-trips through JSON' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A'
        $j = $c | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $j.timeSync.allowedInputProvider | Should -Be 'VMICTimeProvider'
        $j.timeSync.utilizeSslTimeData | Should -Be 0
        $j.timeSync.windowsTimeStartMode | Should -Be 'Automatic'
        $j.timeSync.windowsTimeState | Should -Be 'Running'
        $j.timeSync.w32TimeRegistryPath | Should -Be 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
        $j.timeSync.policyRegistryPath | Should -Be 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time'
        $j.timeSync.activationRegistryPath | Should -Be 'HKLM:\SOFTWARE\ctsReliability\TimeSyncActivation'
    }

    It 'writes the marker, then the settings, then sets W32Time Automatic and starts it; a rerun is Compliant with the marker present' {
        $dry = Invoke-TimeSync $true
        $dry.status | Should -Be 'WouldChange'
        Get-TsMarker | Should -Be 'None' -Because 'a dry run never creates the marker'

        $r = Invoke-TimeSync $false
        $r.status | Should -Be 'Changed' -Because "error: $($r.error)"
        $r.rebootRequired | Should -BeTrue
        $script:Ts.MarkerAtFirstChange | Should -BeTrue
        $changes = @($script:Ts.Log | Where-Object { $_ -notlike 'w32tm*' })
        $changes | Should -Be @('Write:NtpClient\Enabled', 'Write:VMICTimeProvider\Enabled', 'Write:VMICTimeProvider\InputProvider',
            'Write:Config\UtilizeSslTimeData', 'Set-Service:Automatic', 'Start-Service')
        Get-TsValue 'W32Time\TimeProviders\NtpClient' 'Enabled' | Should -Be 0
        Get-TsValue 'W32Time\Config' 'UtilizeSslTimeData' | Should -Be 0
        Get-TsValue 'W32Time\TimeProviders\VMICTimeProvider' 'Enabled' | Should -Be 1
        Get-TsValue 'W32Time\Parameters' 'Type' | Should -Be 'NTP'
        Get-TsValue 'W32Time\Parameters' 'NtpServer' | Should -Be 'time.windows.com,0x9'
        $r.after.startMode | Should -Be 'Auto'
        $r.after.status | Should -Be 'Running'
        $r.after.runtime.passed | Should -BeTrue
        $r.after.triggers | Should -Be '[SC] QueryServiceConfig2 SUCCESS' -Because 'sc.exe is stubbed, never run on this host'
        foreach ($n in 'Pending', 'WrittenUtc', 'Reason', 'LastBootUpTime') { Get-TsValue 'Activation' $n | Should -Not -BeNullOrEmpty }
        # Volatile: Windows refuses a stable subkey under a volatile key, which is observable without a logoff.
        $boot = $script:TsHive.OpenSubKey("$script:TsRel\Activation\CurrentBoot", $true)
        try { { $boot.CreateSubKey('stable-probe') } | Should -Throw } finally { $boot.Close() }
        Get-TsMarker | Should -Be 'PendingSameBoot'

        $snapshot = Get-TsSnapshot
        $script:Ts.Log.Clear()
        $again = Invoke-TimeSync $false
        $again.status | Should -Be 'Compliant'
        $again.before.timeSource.activation | Should -Be 'PendingSameBoot'
        Get-TsSnapshot | Should -Be $snapshot
        Should -Invoke New-ItemProperty -Times 4 -Exactly -Because 'only the first apply writes'

        # A reboot (or a restore of a pending checkpoint) drops only the volatile subkey: the marker survives and still gates the clock.
        $script:TsHive.DeleteSubKeyTree("$script:TsRel\Activation\CurrentBoot")
        $rebooted = Invoke-TimeSync $false
        $rebooted.status | Should -Be 'Compliant'
        $rebooted.before.timeSource.activation | Should -Be 'PendingRebooted'
        InModuleScope CtsReliability -Parameters @{ S = $rebooted.before } {
            param($S)
            { Assert-CtsClockGuestTimeSource -State $S -VmName 'ctsRel-A' -RequireRuntime -Runtime $S.runtime } |
                Should -Throw "*activation is pending or unreadable ('PendingRebooted')*"
        }
    }

    It 'restarts a running W32Time after the writes so the new providers load' {
        $script:Ts.Status = 'Running'
        (Invoke-TimeSync $false).status | Should -Be 'Changed'
        @($script:Ts.Log | Where-Object { $_ -notlike 'w32tm*' })[-1] | Should -Be 'Restart-Service'
        Should -Invoke Start-Service -Times 0
    }

    It 'treats Start=2 with DelayedAutostart=1 as Automatic and Compliant' {
        Set-TsCompliant
        Set-TsValues 'W32Time' @{ DelayedAutostart = 1 }
        $r = Invoke-TimeSync $false
        $r.status | Should -Be 'Compliant'
        $r.before.startMode | Should -Be 'Auto'
        $r.before.delayedAutostart | Should -Be '1'
    }

    It 'checks the configured W32Time registry path when w32tm prints no UtilizeSslTimeData line' {
        Set-TsCompliant
        Mock w32tm.exe {
            if ($args -contains '/source') { $global:LASTEXITCODE = 0; return 'VM IC Time Synchronization Provider' }
            $global:LASTEXITCODE = 0
            @('[Configuration]', '', 'EventLogFlags: 2 (Local)', '', '[TimeProviders]', '', 'NtpClient (Local)', 'Enabled: 0 (Local)',
                'InputProvider: 1 (Local)', '', 'VMICTimeProvider (Local)', 'Enabled: 1 (Local)', 'InputProvider: 1 (Local)')
        }
        $script:TsReads = [System.Collections.Generic.List[string]]::new()
        Mock Get-Item {
            $script:TsReads.Add([string]$LiteralPath)
            & $ExecutionContext.InvokeCommand.GetCmdlet('Microsoft.PowerShell.Management\Get-Item') -LiteralPath $LiteralPath -ErrorAction Stop
        }
        $r = Invoke-TimeSync $true
        $r.status | Should -Be 'Compliant' -Because "runtime problems: $($r.before.runtime.problems -join '; ')"
        $r.before.runtime.utilizeSslTimeData | Should -Be '0'
        $r.before.runtime.utilizeSslTimeDataSource | Should -Be 'registry'
        @($script:TsReads | Where-Object { $_ -notlike "HKCU:\$script:TsRel\*" }) | Should -BeNullOrEmpty
    }

    It 'reports trigger-start Start=3 as WouldChange in a dry run' {
        Set-TsCompliant
        Set-TsValues 'W32Time' @{ Start = 3 }
        $snapshot = Get-TsSnapshot
        $r = Invoke-TimeSync $true
        $r.status | Should -Be 'WouldChange'
        $r.before.startMode | Should -Be 'Manual'
        Assert-TsNoChange $snapshot
    }

    It 'blocks <Case> in dry run and apply before any write, marker or service change' -ForEach @(
        @{ Case = 'a policy enabling NtpClient'; Expected = "*'NtpClient' is enabled as an input provider (NtpServer time.windows.com,0x9, policyparams.example, policyclient.example)*"
            Policy = @{ 'Policy\TimeProviders\NtpClient' = @{ Enabled = 1; InputProvider = 1; NtpServer = 'policyclient.example' }; 'Policy\Parameters' = @{ Type = 'NTP'; NtpServer = 'policyparams.example' } } }
        @{ Case = 'policy Secure Time Seeding'; Expected = "*Secure Time Seeding is not disabled (policy UtilizeSslTimeData '1')*"
            Policy = @{ 'Policy\Config' = @{ UtilizeSslTimeData = 1 } } }
        @{ Case = 'a policy disabling VMICTimeProvider'; Expected = '*VMICTimeProvider is not an enabled input provider*'
            Policy = @{ 'Policy\TimeProviders\VMICTimeProvider' = @{ Enabled = 0 } } }
        @{ Case = 'an enabled third-party provider'; Expected = "*'VendorProvider' is enabled as an input provider*"
            Policy = @{ 'W32Time\TimeProviders\VendorProvider' = @{ Enabled = 1; InputProvider = 1 } } }
        @{ Case = 'a third-party provider only under policy'; Expected = "*'VendorProvider' is enabled as an input provider*"
            Policy = @{ 'Policy\TimeProviders\VendorProvider' = @{ Enabled = 1; InputProvider = 1 } } }
        @{ Case = 'a string policy Enabled'; Expected = "*time provider 'NtpClient' has a missing or malformed*"
            Policy = @{ 'Policy\TimeProviders\NtpClient' = @{ Enabled = '0'; InputProvider = 1 } } }
        @{ Case = 'a third-party Enabled=2'; Expected = "*time provider 'VendorProvider' has a missing or malformed*"
            Policy = @{ 'W32Time\TimeProviders\VendorProvider' = @{ Enabled = 2; InputProvider = 1 } } }
        @{ Case = 'a third-party provider without InputProvider'; Expected = "*time provider 'VendorProvider' has a missing or malformed*"
            Policy = @{ 'W32Time\TimeProviders\VendorProvider' = @{ Enabled = 1 } } }
        @{ Case = 'a malformed policy Secure Time Seeding'; Expected = "*Secure Time Seeding is not disabled (policy UtilizeSslTimeData 'Malformed:String')*"
            Policy = @{ 'Policy\Config' = @{ UtilizeSslTimeData = '0' } } }
    ) {
        foreach ($sub in $Policy.Keys) { Set-TsValues $sub $Policy[$sub] }
        $script:Ts.Status = 'Running'
        $snapshot = Get-TsSnapshot
        foreach ($dry in $true, $false) {
            $r = Invoke-TimeSync $dry
            $r.status | Should -Be 'Blocked' -Because "dry run $dry"
            $r.error | Should -BeLike "Provisioning cannot make the guest use only the Hyper-V time provider:$Expected"
        }
        Assert-TsNoChange $snapshot
        Get-TsMarker | Should -Be 'None'
        if ($Case -eq 'a policy enabling NtpClient') {
            $r.before.timeSource.ntp.policyNtpClientNtpServer | Should -Be 'policyclient.example'
            $r.before.timeSource.ntp.policyParametersType | Should -Be 'NTP'
            $r.before.timeSource.ntp.policyParametersNtpServer | Should -Be 'policyparams.example'
        }
    }

    It 'fails closed with no writes when reading <Case> throws <Exception>' -ForEach @(
        @{ Case = 'the policy TimeProviders key'; Leaf = 'Policy\TimeProviders'; Exception = 'UnauthorizedAccessException' }
        @{ Case = 'the policy Config key'; Leaf = 'Policy\Config'; Exception = 'SecurityException' }
        @{ Case = 'the local TimeProviders key'; Leaf = 'W32Time\TimeProviders'; Exception = 'UnauthorizedAccessException' }
        @{ Case = 'the activation marker'; Leaf = 'Activation'; Exception = 'UnauthorizedAccessException' }
    ) {
        Set-TsValues 'Policy\Config' @{ UtilizeSslTimeData = 0 }
        Set-TsValues 'Activation' @{ Pending = 1 }
        $script:TsDenied = "HKCU:\$script:TsRel\$Leaf"
        $script:TsException = $Exception
        Mock Get-Item { & $ExecutionContext.InvokeCommand.GetCmdlet('Microsoft.PowerShell.Management\Get-Item') -LiteralPath $LiteralPath -ErrorAction Stop }
        Mock Get-Item -ParameterFilter { $LiteralPath -eq $script:TsDenied } {
            if ($script:TsException -eq 'SecurityException') { throw [System.Security.SecurityException]::new('Requested registry access is not allowed.') }
            throw [System.UnauthorizedAccessException]::new('Access is denied.')
        }
        $script:Ts.Status = 'Running'
        $snapshot = Get-TsSnapshot
        foreach ($dry in $true, $false) {
            $r = Invoke-TimeSync $dry
            $r.status | Should -Be 'Blocked' -Because "dry run $dry; error: $($r.error)"
            $r.error | Should -BeLike "The Windows Time configuration could not be read: Cannot read '$script:TsDenied'*"
            $r.before.timeSource.readError | Should -Not -BeNullOrEmpty
        }
        Assert-TsNoChange $snapshot
    }

    It 'repairs a <Case> local Secure Time Seeding value when no policy sets it' -ForEach @(
        @{ Case = 'missing'; Value = $null }
        @{ Case = 'string'; Value = '0' }
    ) {
        Set-TsCompliant
        Set-TsValues 'W32Time\Config' @{ UtilizeSslTimeData = $Value }
        (Invoke-TimeSync $true).status | Should -Be 'WouldChange'
        $r = Invoke-TimeSync $false
        $r.status | Should -Be 'Changed' -Because "error: $($r.error)"
        Get-TsValue 'W32Time\Config' 'UtilizeSslTimeData' | Should -Be 0
        $script:TsHive.OpenSubKey("$script:TsRel\W32Time\Config").GetValueKind('UtilizeSslTimeData') | Should -Be 'DWord'
    }

    It 'repairs a string local NtpClient Enabled to DWORD 0' {
        Set-TsCompliant
        Set-TsValues 'W32Time\TimeProviders\NtpClient' @{ Enabled = '1' }
        (Invoke-TimeSync $true).status | Should -Be 'WouldChange'
        (Invoke-TimeSync $false).status | Should -Be 'Changed'
        $script:TsHive.OpenSubKey("$script:TsRel\W32Time\TimeProviders\NtpClient").GetValueKind('Enabled') | Should -Be 'DWord'
    }

    It 'ends Failed, never Changed, when <Case>' -ForEach @(
        @{ Case = 'Restart-Service throws'; Fault = 'restart'; Expected = '*simulated restart failure*' }
        @{ Case = 'Start-Service throws'; Fault = 'start'; Expected = '*simulated start failure*' }
        @{ Case = 'w32tm exits non-zero'; Fault = 'exit'; Expected = 'State still differs after apply.' }
        @{ Case = 'the running service still reports NtpClient enabled'; Fault = 'ntpOn'; Expected = 'State still differs after apply.' }
        @{ Case = 'w32tm output does not parse'; Fault = 'garbage'; Expected = 'State still differs after apply.' }
    ) {
        if ($Fault -eq 'restart') { $script:Ts.Status = 'Running'; Mock Restart-Service { throw 'simulated restart failure' } }
        if ($Fault -eq 'start') { Mock Start-Service { throw 'simulated start failure' } }
        if ($Fault -in 'exit', 'ntpOn', 'garbage') { $script:Ts.RuntimeFault = $Fault }
        $r = Invoke-TimeSync $false
        $r.status | Should -Be 'Failed'
        $r.error | Should -BeLike $Expected
        if ($Fault -in 'exit', 'ntpOn', 'garbage') { $r.after.runtime.passed | Should -BeFalse }
        Get-TsMarker | Should -Be 'PendingSameBoot' -Because 'the marker written before the change stays until a verified clear'
    }

    It 'reports Failed with no time-source writes when the marker cannot be created' {
        # Deny CreateSubKey on the marker's parent; reading the absent marker still works.
        $locked = $script:TsHive.CreateSubKey("$script:TsRel\Locked")
        $acl = $locked.GetAccessControl()
        $deny = [System.Security.AccessControl.RegistryAccessRule]::new([Security.Principal.WindowsIdentity]::GetCurrent().User,
            [System.Security.AccessControl.RegistryRights]::CreateSubKey, [System.Security.AccessControl.AccessControlType]::Deny)
        $acl.AddAccessRule($deny); $locked.SetAccessControl($acl)
        try {
            $snapshot = Get-TsSnapshot
            $r = Invoke-TimeSync $false 'Locked\Activation'
            $r.status | Should -Be 'Failed'
            $r.before.timeSource.activation | Should -Be 'None'
            Assert-TsNoChange $snapshot
        }
        finally { $null = $acl.RemoveAccessRule($deny); $locked.SetAccessControl($acl); $locked.Close() }
    }

    It 'ignores the marker in Test: Compliant whether it is <Marker>' -ForEach @(
        @{ Marker = 'None' }, @{ Marker = 'PendingSameBoot' }, @{ Marker = 'PendingRebooted' }, @{ Marker = 'Partial' }
    ) {
        Set-TsCompliant
        switch ($Marker) {
            'PendingSameBoot' { Set-TsValues 'Activation' @{ Pending = 1 }; $script:TsHive.CreateSubKey("$script:TsRel\Activation\CurrentBoot").Close() }
            'PendingRebooted' { Set-TsValues 'Activation' @{ Pending = 1 } }
            'Partial' { $script:TsHive.CreateSubKey("$script:TsRel\Activation").Close() }
        }
        $snapshot = Get-TsSnapshot
        foreach ($dry in $true, $false) {
            $r = Invoke-TimeSync $dry
            $r.status | Should -Be 'Compliant'
            # A marker key without values still reads as pending, never None.
            $r.before.timeSource.activation | Should -Be $(if ($Marker -eq 'Partial') { 'PendingRebooted' } else { $Marker })
        }
        Assert-TsNoChange $snapshot
    }
}

Describe 'Clear-CtsGuestTimeSyncActivation (HKCU marker)' {
    BeforeEach {
        $script:ClrRel = "Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))"
        $script:ClrPath = "HKCU:\$script:ClrRel\Activation"
        $script:ClrSet = {
            param([string]$State)
            $hive = [Microsoft.Win32.Registry]::CurrentUser
            if ($State -eq 'None') { return }
            $k = $hive.CreateSubKey("$script:ClrRel\Activation"); $k.SetValue('Pending', 1, 'DWord'); $k.Close()
            if ($State -eq 'PendingSameBoot') { $hive.CreateSubKey("$script:ClrRel\Activation\CurrentBoot").Close() }
        }
        $script:ClrVerify = {
            param([string]$TimeSync = 'Compliant', [string]$Defender = 'Compliant')
            [pscustomobject]@{ items = @(
                if ($TimeSync) { [pscustomobject]@{ item = 'TimeSync'; status = $TimeSync } }
                [pscustomobject]@{ item = 'DefenderExclusions'; status = $Defender }
            ) }
        }
        $script:ClrClear = {
            param($Verify)
            InModuleScope CtsReliability -Parameters @{ V = $Verify; P = $script:ClrPath } { param($V, $P) Clear-CtsGuestTimeSyncActivation -VerifyResult $V -ActivationRegistryPath $P }
        }
        $script:ClrState = { InModuleScope CtsReliability -Parameters @{ P = $script:ClrPath } { param($P) (Get-CtsTimeSyncActivationState $P).state } }
    }
    AfterEach { [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($script:ClrRel, $false) }

    It 'deletes a PendingRebooted marker after a Compliant verify (Defender <Defender>) and records before and after' -ForEach @(
        @{ Defender = 'Compliant' }, @{ Defender = 'Blocked' }
    ) {
        & $script:ClrSet 'PendingRebooted'
        $r = & $script:ClrClear (& $script:ClrVerify -Defender $Defender)
        $r.cleared | Should -BeTrue
        $r.before.state | Should -Be 'PendingRebooted'
        $r.after.state | Should -Be 'None'
        & $script:ClrState | Should -Be 'None'
    }

    It 'is a no-op when there is no marker' {
        $r = & $script:ClrClear (& $script:ClrVerify)
        $r.cleared | Should -BeFalse
        $r.before.state | Should -Be 'None'
        Test-Path -LiteralPath $script:ClrPath | Should -BeFalse
    }

    It 'throws and keeps a marker from the current boot' {
        & $script:ClrSet 'PendingSameBoot'
        { & $script:ClrClear (& $script:ClrVerify) } | Should -Throw '*is from the current boot*'
        & $script:ClrState | Should -Be 'PendingSameBoot'
    }

    It 'throws and keeps the marker when verify TimeSync is <Status>' -ForEach @(
        @{ Status = 'Failed' }, @{ Status = 'Blocked' }, @{ Status = 'WouldChange' }, @{ Status = '' }
    ) {
        & $script:ClrSet 'PendingRebooted'
        { & $script:ClrClear (& $script:ClrVerify -TimeSync $Status -Defender 'Blocked') } | Should -Throw '*TimeSync must be Compliant*'
        & $script:ClrState | Should -Be 'PendingRebooted'
    }

    It 'throws when the marker is unreadable or its delete fails' -ForEach @(
        @{ Fault = 'read'; Expected = '*cannot be read*' }, @{ Fault = 'delete'; Expected = '*simulated delete failure*' }
    ) {
        & $script:ClrSet 'PendingRebooted'
        InModuleScope CtsReliability -Parameters @{ Fault = $Fault; P = $script:ClrPath } {
            param($Fault, $P)
            if ($Fault -eq 'read') {
                Mock Get-Item { & $ExecutionContext.InvokeCommand.GetCmdlet('Microsoft.PowerShell.Management\Get-Item') -LiteralPath $LiteralPath -ErrorAction Stop }
                Mock Get-Item -ParameterFilter { $LiteralPath -eq $P } { throw [System.UnauthorizedAccessException]::new('Access is denied.') }
            }
            else { Mock Remove-Item { throw 'simulated delete failure' } }
        }
        { & $script:ClrClear (& $script:ClrVerify) } | Should -Throw $Expected
        # Checked outside the provider because Get-Item is mocked for the read fault.
        $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("$script:ClrRel\Activation")
        $k | Should -Not -BeNullOrEmpty
        $k.Close()
    }
}

Describe 'Guest script: live dry run on this machine' -Tag 'Live' {
    It 'reads every section of a real VM configuration and changes nothing' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A'
        $r = Invoke-CtsGuestConfiguration -Configuration $c
        $r.dryRun | Should -BeTrue
        @($r.items | Where-Object status -eq 'Changed').Count | Should -Be 0
        @($r.items | Where-Object status -eq 'Blocked').Count | Should -Be 0
        $defender = @($r.items | Where-Object item -eq 'DefenderExclusions')
        $defender.Count | Should -Be 1
        if ($defender[0].status -eq 'Failed') { $defender[0].error | Should -Match 'Cannot read Defender exclusions' -Because 'only a non-elevated read may fail' }
        else { $defender[0].status | Should -BeIn @('Compliant', 'WouldChange') }
        @($r.items).Count | Should -Be ($r.counts.compliant + $r.counts.wouldChange + $r.counts.blocked + $r.counts.failed)
        @($r.items | ForEach-Object item) | Should -Contain 'PageFile'
        @($r.items | ForEach-Object item) | Should -Contain 'Firewall:ctsRel-ctsTraffic-TCP'
        foreach ($f in @($r.items | Where-Object { $_.status -eq 'Failed' -and $_.item -ne 'DefenderExclusions' })) { $f.item | Should -BeLike 'Adapter:*' -Because 'only the lab MACs are absent on the host' }
    }
}
