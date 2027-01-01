#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

<#
Purpose:
    Pester unit and dry-run tests for src\GuestConfig.ps1 (CtsReliability module).
    Covers Get-CtsGuestConfiguration desired-state generation (including
    protectedDirectories and WER LocalDumps for ctsTraffic.exe, svchost.exe, and
    ctstraffic_verifier.exe), the embedded guest configuration script (general
    behavior, ProtectedDirectories non-reparse and ACL enforcement under TestDrive,
    Directories guard against failed ProtectedDirectories, unlisted child
    directory creation under a valid ProtectedDirectories parent, and standalone
    Directories convergence, registry sections under HKCU test keys including
    WerLocalDumps fail-closed behavior on failed ProtectedDirectories or
    reparse points, Windows Update, adapters, interface learning, firewall rules,
    WinRM, page file, Defender exclusions including fail-closed behavior on
    failed ProtectedDirectories or reparse points, and TimeSync),
    Clear-CtsGuestTimeSyncActivation, and a read-only Live dry run against the
    local host.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester >= 5.0.
    - Sibling module ..\CtsReliability.psm1 and its helper files exist.
    - Non-Live tests mock network/firewall/Defender/service/CIM cmdlets, target
      directories strictly under Pester $TestDrive (using cmd.exe mklink /J for
      non-elevated reparse-point junction tests), and redirect registry targets
      to temporary HKCU:\Software\ctsReliabilityPester-* keys so HKLM and local
      machine state are never modified.
    - The 'Live' tagged block reads the local machine in dry-run mode (no changes).

Post-conditions:
    - Reports Pester pass/fail results for GuestConfig.Tests.ps1.
    - Temporary HKCU test keys, TestDrive junctions, and TestDrive directories
      are cleaned up in AfterAll / AfterEach blocks and by Pester; no HKLM keys
      or guest VMs are modified.
#>

BeforeDiscovery {
    $script:IsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    # Pinned in-memory labs: neither the checked-in vm.count nor lab.local.json is read as a test input.
    $script:Def = New-CtsTestLab -VmCount 2
    $script:Def3 = New-CtsTestLab -VmCount 3
    $script:Top2 = Get-CtsLabTopology -Definition $script:Def -VmCount 2
    $script:Top3 = Get-CtsLabTopology -Definition $script:Def3 -VmCount 3
    $script:GuestScript = [scriptblock]::Create((Get-CtsGuestConfigScript))
    function Invoke-Script($Config, [bool]$DryRun) { & $script:GuestScript -Config ([pscustomobject]$Config) -DryRun $DryRun }
    function Get-Item1($Result, $Name) { @($Result.items | Where-Object item -eq $Name)[0] }

    # Host guard seam: this machine may run vmms, and an apply on a Hyper-V host is refused. The guest script uses a
    # command of this name when one exists, so this test-scope mock makes every apply below behave as on a guest.
    Mock Test-CtsGuestIsHyperVHost { $false }

    # Tripwire: every command the guest script uses to change the machine is mocked for the whole file with a mock
    # that throws, so a test that reaches one without mocking it itself fails loudly instead of changing the host.
    # A Describe that applies those items mocks the command it needs, which takes precedence over these.
    $script:TripwireCommands = @(
        'Set-Service', 'Start-Service', 'Stop-Service', 'Restart-Service',
        'Add-MpPreference', 'Set-MpPreference', 'Remove-MpPreference',
        'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Disable-NetFirewallRule', 'Enable-NetFirewallRule', 'Set-NetFirewallRule',
        'Enable-PSRemoting', 'Set-CimInstance',
        'Rename-NetAdapter', 'Set-NetIPInterface', 'Set-DnsClient', 'Enable-NetAdapterBinding', 'Disable-NetAdapterBinding',
        'Remove-NetIPAddress', 'New-NetIPAddress'
    )
    foreach ($command in $script:TripwireCommands) {
        Mock $command ([scriptblock]::Create("throw 'TRIPWIRE: the mutating command $command was called without a test mock.'"))
    }
    # The registry cmdlets are real against the HKCU test keys and the native tools are real for reads, so these default
    # mocks pass through and throw only for the dangerous targets. They are defaults (not parameter-filtered) on purpose:
    # a Describe's own default mock then takes precedence, while a filtered mock here would beat it.
    $script:HklmPattern = '^(HKLM:|Registry::HKEY_LOCAL_MACHINE)'
    Mock New-ItemProperty { if ("$LiteralPath$Path" -match $script:HklmPattern) { throw 'TRIPWIRE: New-ItemProperty wrote under HKLM.' }; & (Get-Command -Name New-ItemProperty -CommandType Cmdlet) @PesterBoundParameters }
    Mock Set-ItemProperty { if ("$LiteralPath$Path" -match $script:HklmPattern) { throw 'TRIPWIRE: Set-ItemProperty wrote under HKLM.' }; & (Get-Command -Name Set-ItemProperty -CommandType Cmdlet) @PesterBoundParameters }
    Mock New-Item { if ("$Path" -match $script:HklmPattern) { throw 'TRIPWIRE: New-Item created under HKLM.' }; & (Get-Command -Name New-Item -CommandType Cmdlet) @PesterBoundParameters }
    Mock Remove-Item { if ("$LiteralPath$Path" -match $script:HklmPattern -or "$LiteralPath$Path" -like "$env:WINDIR*") { throw 'TRIPWIRE: Remove-Item removed under HKLM or the Windows directory.' }; & (Get-Command -Name Remove-Item -CommandType Cmdlet) @PesterBoundParameters }
    Mock powercfg.exe { if ("$args" -match '/(setactive|duplicatescheme|hibernate|change)') { throw 'TRIPWIRE: powercfg changed power settings.' }; & (Get-Command -Name powercfg.exe -CommandType Application) @args }
    Mock w32tm.exe { if ("$args" -match '/(config|register|unregister|resync|update)') { throw 'TRIPWIRE: w32tm changed the time configuration.' }; & (Get-Command -Name w32tm.exe -CommandType Application) @args }

    # The same registry and file tripwires for code that runs inside the module (Clear-CtsGuestTimeSyncActivation runs the
    # guest block there): the real HKLM time-sync marker can never be removed or written by a test.
    Mock -ModuleName CtsReliability New-ItemProperty { if ("$LiteralPath$Path" -match $script:HklmPattern) { throw 'TRIPWIRE: module New-ItemProperty wrote under HKLM.' }; & (Get-Command -Name New-ItemProperty -CommandType Cmdlet) @PesterBoundParameters }
    Mock -ModuleName CtsReliability Set-ItemProperty { if ("$LiteralPath$Path" -match $script:HklmPattern) { throw 'TRIPWIRE: module Set-ItemProperty wrote under HKLM.' }; & (Get-Command -Name Set-ItemProperty -CommandType Cmdlet) @PesterBoundParameters }
    Mock -ModuleName CtsReliability New-Item { if ("$Path" -match $script:HklmPattern) { throw 'TRIPWIRE: module New-Item created under HKLM.' }; & (Get-Command -Name New-Item -CommandType Cmdlet) @PesterBoundParameters }
    Mock -ModuleName CtsReliability Remove-Item { if ("$LiteralPath$Path" -match $script:HklmPattern -or "$LiteralPath$Path" -like "$env:WINDIR*") { throw 'TRIPWIRE: module Remove-Item removed under HKLM or the Windows directory.' }; & (Get-Command -Name Remove-Item -CommandType Cmdlet) @PesterBoundParameters }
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

    It 'scopes one ctsTraffic rule per link to the port and that link''s own test IP addresses and prefixes' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A'
        @($c.firewall.rules | Where-Object name -like 'ctsRel-ctsTraffic-*').Count | Should -Be 2
        $ab = @($c.firewall.rules | Where-Object name -ceq 'ctsRel-ctsTraffic-TCP-4444-AB')[0]
        $ab.group | Should -Be 'ctsTraffic Reliability'
        $ab.localPort | Should -Be '4444'
        $ab.localAddress | Should -Be @('192.168.1.1', 'fd00:1::1')
        $ab.remoteAddress | Should -Be @('192.168.1.0/24', 'fd00:1::/64')
        $ab.Contains('program') | Should -BeFalse
        $ab.Contains('interfaceAlias') | Should -BeFalse
        $ac = @($c.firewall.rules | Where-Object name -ceq 'ctsRel-ctsTraffic-TCP-4444-AC')[0]
        $ac.localAddress | Should -Be @('192.168.2.1', 'fd00:2::1')
        $ac.remoteAddress | Should -Be @('192.168.2.0/24', 'fd00:2::/64')
    }

    It 'splits ICMP rules by IP family and link and scopes WinRM to management IP addresses' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-B'
        $rules = @{}; foreach ($r in $c.firewall.rules) { $rules[$r.name] = $r }
        $rules['ctsRel-ICMPv4-Echo-AB'].localAddress | Should -Be @('192.168.1.2')
        $rules['ctsRel-ICMPv4-Echo-AB'].remoteAddress | Should -Be @('192.168.1.0/24')
        $rules['ctsRel-ICMPv6-Echo-AB'].localAddress | Should -Be @('fd00:1::2')
        $rules['ctsRel-ICMPv6-Echo-AB'].remoteAddress | Should -Be @('fd00:1::/64')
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
        @($j.protectedDirectories) | Should -Be @($root, "$root\tools", "$root\dumps", "$root\runs")
        $j.werLocalDumps[0].folder | Should -Be "$root\dumps"
    }

    It 'configures WER LocalDumps for ctsTraffic.exe, svchost.exe, and ctstraffic_verifier.exe' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A'
        $j = $c | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        $dumps = "$($c.rootPath)\dumps"
        @($j.werLocalDumps | ForEach-Object image) | Should -Be @('ctsTraffic.exe', 'svchost.exe', 'ctstraffic_verifier.exe')
        foreach ($entry in $j.werLocalDumps) {
            $entry.registryPath | Should -Be "HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\$($entry.image)"
            $entry.folder | Should -Be $dumps
            $entry.dumpType | Should -Be 2
            $entry.dumpCount | Should -Be 10
        }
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

    It 'derives the exclusions and protectedDirectories from the canonical root when guest.rootPath has a lowercase drive and a trailing separator' {
        $d = $script:Def | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        $d.guest.rootPath = 'c:\ctsTest\'
        $c = Get-CtsGuestConfiguration -Definition $d -Topology $script:Top2 -VmName 'ctsRel-A'
        $c.rootPath | Should -BeExactly 'C:\ctsTest'
        @($c.protectedDirectories) | Should -BeExactly @('C:\ctsTest', 'C:\ctsTest\tools', 'C:\ctsTest\dumps', 'C:\ctsTest\runs')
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

    It 'reports WouldChange in dry run, applies, and detects drift for WerLocalDumps (ctsTraffic.exe, svchost.exe, and ctstraffic_verifier.exe)' {
        $ctsPath = "$script:Key\WerAll\ctsTraffic.exe"
        $svcPath = "$script:Key\WerAll\svchost.exe"
        $verPath = "$script:Key\WerAll\ctstraffic_verifier.exe"
        $cfg = @{
            werLocalDumps = @(
                @{ registryPath = $ctsPath; image = 'ctsTraffic.exe'; folder = 'C:\ctsReliability\dumps'; dumpType = 2; dumpCount = 10 }
                @{ registryPath = $svcPath; image = 'svchost.exe'; folder = 'C:\ctsReliability\dumps'; dumpType = 2; dumpCount = 10 }
                @{ registryPath = $verPath; image = 'ctstraffic_verifier.exe'; folder = 'C:\ctsReliability\dumps'; dumpType = 2; dumpCount = 10 }
            )
        }

        $dry = Invoke-Script $cfg $true
        (Get-Item1 $dry 'WerLocalDumps:ctsTraffic.exe').status | Should -Be 'WouldChange'
        (Get-Item1 $dry 'WerLocalDumps:svchost.exe').status | Should -Be 'WouldChange'
        (Get-Item1 $dry 'WerLocalDumps:ctstraffic_verifier.exe').status | Should -Be 'WouldChange'
        Test-Path -LiteralPath $svcPath | Should -BeFalse
        Test-Path -LiteralPath $verPath | Should -BeFalse

        $applied = Invoke-Script $cfg $false
        foreach ($img in 'ctsTraffic.exe', 'svchost.exe', 'ctstraffic_verifier.exe') {
            $item = Get-Item1 $applied "WerLocalDumps:$img"
            $item.status | Should -Be 'Changed'
            $item.rebootRequired | Should -BeFalse
        }

        foreach ($regPath in $ctsPath, $svcPath, $verPath) {
            $k = Get-Item -LiteralPath $regPath
            $k.GetValueKind('DumpFolder') | Should -Be 'ExpandString'
            $k.GetValue('DumpFolder') | Should -Be 'C:\ctsReliability\dumps'
            $k.GetValueKind('DumpType') | Should -Be 'DWord'
            $k.GetValue('DumpType') | Should -Be 2
            $k.GetValueKind('DumpCount') | Should -Be 'DWord'
            $k.GetValue('DumpCount') | Should -Be 10
        }

        foreach ($img in 'ctsTraffic.exe', 'svchost.exe', 'ctstraffic_verifier.exe') {
            (Get-Item1 (Invoke-Script $cfg $true) "WerLocalDumps:$img").status | Should -Be 'Compliant'
            (Get-Item1 (Invoke-Script $cfg $false) "WerLocalDumps:$img").status | Should -Be 'Compliant'
        }

        Set-ItemProperty -LiteralPath $svcPath -Name DumpCount -Value 5
        $driftSvcDry = Invoke-Script $cfg $true
        (Get-Item1 $driftSvcDry 'WerLocalDumps:ctsTraffic.exe').status | Should -Be 'Compliant'
        (Get-Item1 $driftSvcDry 'WerLocalDumps:svchost.exe').status | Should -Be 'WouldChange'
        (Get-Item1 $driftSvcDry 'WerLocalDumps:ctstraffic_verifier.exe').status | Should -Be 'Compliant'

        (Get-Item1 (Invoke-Script $cfg $false) 'WerLocalDumps:svchost.exe').status | Should -Be 'Changed'
        (Get-Item -LiteralPath $svcPath).GetValue('DumpCount') | Should -Be 10
        (Get-Item1 (Invoke-Script $cfg $false) 'WerLocalDumps:svchost.exe').status | Should -Be 'Compliant'

        Set-ItemProperty -LiteralPath $verPath -Name DumpType -Value 1
        Set-ItemProperty -LiteralPath $verPath -Name DumpFolder -Value 'C:\wrong'
        $driftVerDry = Invoke-Script $cfg $true
        (Get-Item1 $driftVerDry 'WerLocalDumps:ctsTraffic.exe').status | Should -Be 'Compliant'
        (Get-Item1 $driftVerDry 'WerLocalDumps:svchost.exe').status | Should -Be 'Compliant'
        (Get-Item1 $driftVerDry 'WerLocalDumps:ctstraffic_verifier.exe').status | Should -Be 'WouldChange'

        $verFixed = Get-Item1 (Invoke-Script $cfg $false) 'WerLocalDumps:ctstraffic_verifier.exe'
        $verFixed.status | Should -Be 'Changed'
        $verFixed.rebootRequired | Should -BeFalse
        $verKey = Get-Item -LiteralPath $verPath
        $verKey.GetValueKind('DumpFolder') | Should -Be 'ExpandString'
        $verKey.GetValue('DumpFolder') | Should -Be 'C:\ctsReliability\dumps'
        $verKey.GetValue('DumpType') | Should -Be 2
        (Get-Item1 (Invoke-Script $cfg $false) 'WerLocalDumps:ctstraffic_verifier.exe').status | Should -Be 'Compliant'
    }

    It 'fails closed for WerLocalDumps in dry run and apply when ProtectedDirectories fails, without writing HKCU' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('wer-prot-fail-' + [guid]::NewGuid().ToString('n'))))
        $target = Join-Path $base 'real-target'
        $junction = Join-Path $base 'junction-root'
        $validDumps = Join-Path $base 'valid\dumps'
        $null = New-Item -ItemType Directory -Path $target -Force
        & cmd.exe /c mklink /J $junction $target 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 0
        (([System.IO.File]::GetAttributes($junction)) -band [System.IO.FileAttributes]::ReparsePoint) | Should -Not -Be 0

        try {
            $werBase = "$script:Key\WerProtFail"
            $cfg = @{
                protectedDirectories = @($junction)
                werLocalDumps        = @(
                    @{ registryPath = "$werBase\ctsTraffic.exe"; image = 'ctsTraffic.exe'; folder = $validDumps; dumpType = 2; dumpCount = 10 }
                    @{ registryPath = "$werBase\svchost.exe"; image = 'svchost.exe'; folder = $validDumps; dumpType = 2; dumpCount = 10 }
                    @{ registryPath = "$werBase\ctstraffic_verifier.exe"; image = 'ctstraffic_verifier.exe'; folder = $validDumps; dumpType = 2; dumpCount = 10 }
                )
            }

            foreach ($dry in $true, $false) {
                $res = Invoke-Script $cfg $dry
                $prot = Get-Item1 $res 'ProtectedDirectories'
                $prot.status | Should -Be 'Failed'
                $prot.error | Should -BeLike '*reparse point*'

                foreach ($img in 'ctsTraffic.exe', 'svchost.exe', 'ctstraffic_verifier.exe') {
                    $werItem = Get-Item1 $res "WerLocalDumps:$img"
                    $werItem.status | Should -Be 'Failed'
                    $werItem.error | Should -BeLike 'Cannot configure WER LocalDumps because ProtectedDirectories did not succeed (Failed):*reparse point*'
                    Test-Path -LiteralPath "$werBase\$img" | Should -BeFalse
                }
            }
            Test-Path -LiteralPath $werBase | Should -BeFalse
            Test-Path -LiteralPath $validDumps | Should -BeFalse
        }
        finally {
            if (Test-Path -LiteralPath $junction) {
                [System.IO.Directory]::Delete($junction)
            }
        }
    }

    It 'fails closed for standalone WerLocalDumps in dry run and apply on a junction or child under a junction without writing HKCU' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('wer-standalone-junc-' + [guid]::NewGuid().ToString('n'))))
        $target = Join-Path $base 'real-target'
        $junction = Join-Path $base 'junction-dir'
        $null = New-Item -ItemType Directory -Path $target -Force
        & cmd.exe /c mklink /J $junction $target 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 0
        (([System.IO.File]::GetAttributes($junction)) -band [System.IO.FileAttributes]::ReparsePoint) | Should -Not -Be 0

        try {
            $werBase = "$script:Key\WerStandaloneJunc"
            foreach ($candidate in $junction, (Join-Path $junction 'dumps')) {
                $cfg = @{
                    werLocalDumps = @(
                        @{ registryPath = "$werBase\ctsTraffic.exe"; image = 'ctsTraffic.exe'; folder = $candidate; dumpType = 2; dumpCount = 10 }
                    )
                }
                foreach ($dry in $true, $false) {
                    $res = Invoke-Script $cfg $dry
                    @($res.items | Where-Object item -eq 'ProtectedDirectories').Count | Should -Be 0
                    $werItem = Get-Item1 $res 'WerLocalDumps:ctsTraffic.exe'
                    $werItem.status | Should -Be 'Failed'
                    $werItem.error | Should -BeLike '*reparse point*'
                    Test-Path -LiteralPath "$werBase\ctsTraffic.exe" | Should -BeFalse
                }
            }
            Test-Path -LiteralPath (Join-Path $target 'dumps') | Should -BeFalse
        }
        finally {
            if (Test-Path -LiteralPath $junction) {
                [System.IO.Directory]::Delete($junction)
            }
        }
    }
}

Describe 'Guest script: ProtectedDirectories (TestDrive)' {
    BeforeAll {
        # The guest script asks a command of this name whether the caller is elevated, so a test can pin either answer.
        function Test-CtsGuestCallerIsAdministrator {
            ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        $script:CurrentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $script:ExpectedAllowedSids = @('S-1-5-18', 'S-1-5-32-544') + @(
            if (-not (Test-CtsGuestCallerIsAdministrator) -and $script:CurrentUserSid -and ($script:CurrentUserSid -notin @('S-1-5-18', 'S-1-5-32-544'))) {
                $script:CurrentUserSid
            }
        )
        function Get-TestDirAcl([string]$Path) {
            $dirInfo = [System.IO.DirectoryInfo]::new($Path)
            $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
            if ('System.IO.FileSystemAclExtensions' -as [type]) {
                return [System.IO.FileSystemAclExtensions]::GetAccessControl($dirInfo, $sections)
            }
            return $dirInfo.GetAccessControl($sections)
        }
        function Set-TestDirAcl([string]$Path, [System.Security.AccessControl.DirectorySecurity]$Security) {
            $dirInfo = [System.IO.DirectoryInfo]::new($Path)
            if ('System.IO.FileSystemAclExtensions' -as [type]) {
                [System.IO.FileSystemAclExtensions]::SetAccessControl($dirInfo, $Security)
            }
            else {
                $dirInfo.SetAccessControl($Security)
            }
        }
        function Get-TestFileAcl([string]$Path) {
            $fileInfo = [System.IO.FileInfo]::new($Path)
            $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
            if ('System.IO.FileSystemAclExtensions' -as [type]) {
                return [System.IO.FileSystemAclExtensions]::GetAccessControl($fileInfo, $sections)
            }
            return $fileInfo.GetAccessControl($sections)
        }
        function Assert-ProtectedDirectoryAcl([string]$Path) {
            $attr = [System.IO.File]::GetAttributes($Path)
            ($attr -band [System.IO.FileAttributes]::Directory) | Should -Not -Be 0
            ($attr -band [System.IO.FileAttributes]::ReparsePoint) | Should -Be 0
            $acl = Get-TestDirAcl $Path
            $acl.AreAccessRulesProtected | Should -BeTrue
            $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
            @($rules | Where-Object { $_.IsInherited }).Count | Should -Be 0
            @($rules | Where-Object { $_.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow }).Count | Should -Be 0
            $actualSids = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
            $actualSids | Should -Be @($script:ExpectedAllowedSids | Sort-Object -Unique)
            $requiredInherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            foreach ($r in $rules) {
                ($r.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) |
                    Should -Be ([System.Security.AccessControl.FileSystemRights]::FullControl)
                ($r.InheritanceFlags -band $requiredInherit) | Should -Be $requiredInherit
                $r.PropagationFlags | Should -Be ([System.Security.AccessControl.PropagationFlags]::None)
            }
        }
    }

    It 'creates missing parent and child directories with protected ACLs (WouldChange -> Changed -> Compliant) and deduplicates case/trailing backslash' {
        $root = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-new-' + [guid]::NewGuid().ToString('n'))))
        $tools = Join-Path $root 'tools'
        $dumps = Join-Path $root 'dumps'
        $runs = Join-Path $root 'runs'
        $cfg = @{
            protectedDirectories = @($tools, ($tools.ToUpperInvariant() + '\'), $dumps, $runs, $root)
        }

        $dry = Get-Item1 (Invoke-Script $cfg $true) 'ProtectedDirectories'
        $dry.status | Should -Be 'WouldChange'
        $dry.rebootRequired | Should -BeFalse
        @($dry.before).Count | Should -Be 4
        @($dry.before | Where-Object { $_.exists }).Count | Should -Be 0
        Test-Path -LiteralPath $root | Should -BeFalse

        $applied = Get-Item1 (Invoke-Script $cfg $false) 'ProtectedDirectories'
        $applied.status | Should -Be 'Changed'
        $applied.rebootRequired | Should -BeFalse
        @($applied.after).Count | Should -Be 4
        @($applied.after | Where-Object { $_.compliant }).Count | Should -Be 4
        foreach ($d in $root, $tools, $dumps, $runs) {
            Test-Path -LiteralPath $d -PathType Container | Should -BeTrue
            Assert-ProtectedDirectoryAcl $d
        }

        (Get-Item1 (Invoke-Script $cfg $true) 'ProtectedDirectories').status | Should -Be 'Compliant'
        (Get-Item1 (Invoke-Script $cfg $false) 'ProtectedDirectories').status | Should -Be 'Compliant'
    }

    It 'strips inherited ACEs and untrusted explicit ACEs (S-1-5-11 and S-1-5-32-545) and disables inheritance' {
        $parent = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-strip-parent-' + [guid]::NewGuid().ToString('n'))))
        $child = Join-Path $parent 'sub'
        $null = New-Item -ItemType Directory -Path $parent -Force
        $inheritBoth = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $noneProp = [System.Security.AccessControl.PropagationFlags]::None
        $allow = [System.Security.AccessControl.AccessControlType]::Allow

        $parentAcl = Get-TestDirAcl $parent
        $parentAcl.SetAccessRuleProtection($false, $false)
        foreach ($untrustedSid in 'S-1-5-11', 'S-1-5-32-545') {
            $parentAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                    [System.Security.Principal.SecurityIdentifier]::new($untrustedSid),
                    [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
                    $inheritBoth,
                    $noneProp,
                    $allow))
        }
        Set-TestDirAcl -Path $parent -Security $parentAcl

        $null = New-Item -ItemType Directory -Path $child -Force
        $childAcl = Get-TestDirAcl $child
        $childAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                [System.Security.Principal.SecurityIdentifier]::new('S-1-5-11'),
                [System.Security.AccessControl.FileSystemRights]::Modify,
                $inheritBoth,
                $noneProp,
                $allow))
        Set-TestDirAcl -Path $child -Security $childAcl

        $cfg = @{ protectedDirectories = @($parent, $child) }
        $dry = Get-Item1 (Invoke-Script $cfg $true) 'ProtectedDirectories'
        $dry.status | Should -Be 'WouldChange'
        $dry.before[0].accessRulesProtected | Should -BeFalse
        @($dry.before[0].extraPrincipals) | Should -Contain 'S-1-5-11'
        @($dry.before[0].extraPrincipals) | Should -Contain 'S-1-5-32-545'
        $dry.before[1].inheritedRuleCount | Should -BeGreaterThan 0
        @($dry.before[1].extraPrincipals) | Should -Contain 'S-1-5-11(Inherited)'
        @($dry.before[1].extraPrincipals) | Should -Contain 'S-1-5-32-545(Inherited)'
        @($dry.before[1].extraPrincipals) | Should -Contain 'S-1-5-11'

        # Verify dry run left untrusted ACEs untouched on disk.
        $afterDryChildSids = @((Get-TestDirAcl $child).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
        $afterDryChildSids | Should -Contain 'S-1-5-11'
        $afterDryChildSids | Should -Contain 'S-1-5-32-545'

        $applied = Get-Item1 (Invoke-Script $cfg $false) 'ProtectedDirectories'
        $applied.status | Should -Be 'Changed'
        Assert-ProtectedDirectoryAcl $parent
        Assert-ProtectedDirectoryAcl $child

        (Get-Item1 (Invoke-Script $cfg $true) 'ProtectedDirectories').status | Should -Be 'Compliant'
    }

    It 'does not grant the current user SID when the caller is an administrator, so the machine-scope launcher accepts the directories (BS27)' {
        Mock Test-CtsGuestCallerIsAdministrator { $true }
        $dir = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-bs27-admin-' + [guid]::NewGuid().ToString('n'))))
        $dry = Get-Item1 (Invoke-Script @{ protectedDirectories = @($dir) } $true) 'ProtectedDirectories'
        @($dry.before[0].allowedSids) | Should -Be @('S-1-5-18', 'S-1-5-32-544')
    }

    It 'still grants the current user SID when the caller is not an administrator (BS27)' {
        Mock Test-CtsGuestCallerIsAdministrator { $false }
        $dir = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-bs27-user-' + [guid]::NewGuid().ToString('n'))))
        $dry = Get-Item1 (Invoke-Script @{ protectedDirectories = @($dir) } $true) 'ProtectedDirectories'
        @($dry.before[0].allowedSids) | Should -Be @('S-1-5-18', 'S-1-5-32-544', $script:CurrentUserSid)
    }

    It 'detects and repairs a protected directory with a Deny ACE or insufficient rights/inheritance on an allowed SID' {
        $dir = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-drift-' + [guid]::NewGuid().ToString('n'))))
        $null = New-Item -ItemType Directory -Path $dir -Force
        $cfg = @{ protectedDirectories = @($dir) }
        (Get-Item1 (Invoke-Script $cfg $false) 'ProtectedDirectories').status | Should -Be 'Changed'

        # Replace S-1-5-18 with ReadAndExecute and non-inheritable scope, and add a Deny ACE for S-1-5-32-545.
        $acl = Get-TestDirAcl $dir
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($r in @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-18' })) {
            $null = $acl.RemoveAccessRule($r)
        }
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
                [System.Security.AccessControl.FileSystemRights]::ReadAndExecute,
                [System.Security.AccessControl.InheritanceFlags]::None,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow))
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'),
                [System.Security.AccessControl.FileSystemRights]::Write,
                [System.Security.AccessControl.InheritanceFlags]::None,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Deny))
        Set-TestDirAcl -Path $dir -Security $acl

        $dry = Get-Item1 (Invoke-Script $cfg $true) 'ProtectedDirectories'
        $dry.status | Should -Be 'WouldChange'
        @($dry.before[0].extraPrincipals) | Should -Contain 'S-1-5-18(ScopeOrRights)'
        @($dry.before[0].extraPrincipals) | Should -Contain 'S-1-5-32-545(Deny)'
        @($dry.before[0].missingAllowedSids) | Should -Contain 'S-1-5-18'

        (Get-Item1 (Invoke-Script $cfg $false) 'ProtectedDirectories').status | Should -Be 'Changed'
        Assert-ProtectedDirectoryAcl $dir
        (Get-Item1 (Invoke-Script $cfg $false) 'ProtectedDirectories').status | Should -Be 'Compliant'
    }

    It 'propagates allowed ACEs to newly created child subdirectories and files without untrusted SIDs' {
        $dir = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-inherit-' + [guid]::NewGuid().ToString('n'))))
        (Get-Item1 (Invoke-Script @{ protectedDirectories = @($dir) } $false) 'ProtectedDirectories').status | Should -Be 'Changed'

        $childDir = Join-Path $dir 'nested'
        $childFile = Join-Path $childDir 'dump.dmp'
        $null = New-Item -ItemType Directory -Path $childDir -Force
        [System.IO.File]::WriteAllText($childFile, 'probe')

        $childDirAcl = Get-TestDirAcl $childDir
        $childDirAcl.AreAccessRulesProtected | Should -BeFalse
        $childDirRules = @($childDirAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        @($childDirRules | Where-Object { -not $_.IsInherited }).Count | Should -Be 0
        @($childDirRules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) |
            Should -Be @($script:ExpectedAllowedSids | Sort-Object -Unique)
        @($childDirRules | Where-Object { $_.IdentityReference.Value -in @('S-1-5-11', 'S-1-5-32-545') }).Count | Should -Be 0

        $childFileAcl = Get-TestFileAcl $childFile
        $childFileRules = @($childFileAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
        @($childFileRules | Where-Object { $_.IsInherited }).Count | Should -Be $script:ExpectedAllowedSids.Count
        @($childFileRules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) |
            Should -Be @($script:ExpectedAllowedSids | Sort-Object -Unique)
        @($childFileRules | Where-Object { $_.IdentityReference.Value -in @('S-1-5-11', 'S-1-5-32-545') }).Count | Should -Be 0
    }

    It 'rejects a reparse point (junction) at the target or parent segment without modifying the target' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-reparse-' + [guid]::NewGuid().ToString('n'))))
        $target = Join-Path $base 'real-target'
        $junction = Join-Path $base 'junction-dir'
        $null = New-Item -ItemType Directory -Path $target -Force
        $targetAclBefore = (Get-TestDirAcl $target).Sddl
        & cmd.exe /c mklink /J $junction $target 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 0
        (([System.IO.File]::GetAttributes($junction)) -band [System.IO.FileAttributes]::ReparsePoint) | Should -Not -Be 0

        try {
            foreach ($candidate in $junction, (Join-Path $junction 'child')) {
                foreach ($dry in $true, $false) {
                    $r = Get-Item1 (Invoke-Script @{ protectedDirectories = @($candidate) } $dry) 'ProtectedDirectories'
                    $r.status | Should -Be 'Failed'
                    $r.error | Should -BeLike '*reparse point*'
                }
            }
            Test-Path -LiteralPath (Join-Path $target 'child') | Should -BeFalse
            (Get-TestDirAcl $target).Sddl | Should -Be $targetAclBefore
        }
        finally {
            if (Test-Path -LiteralPath $junction) {
                [System.IO.Directory]::Delete($junction)
            }
        }
    }

    It 'rejects a non-directory file entry at the target or parent segment' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-file-' + [guid]::NewGuid().ToString('n'))))
        $null = New-Item -ItemType Directory -Path $base -Force
        $file = Join-Path $base 'regular-file'
        [System.IO.File]::WriteAllText($file, 'not-a-directory')

        foreach ($candidate in $file, (Join-Path $file 'child')) {
            foreach ($dry in $true, $false) {
                $r = Get-Item1 (Invoke-Script @{ protectedDirectories = @($candidate) } $dry) 'ProtectedDirectories'
                $r.status | Should -Be 'Failed'
                $r.error | Should -BeLike '*non-directory entry*'
            }
        }
    }

    It 'rejects invalid protected directory paths (<Case>)' -ForEach @(
        @{ Case = 'drive root'; Path = 'C:\'; Expected = '*Invalid protected directory path*' }
        @{ Case = 'relative path'; Path = 'relative\subdir'; Expected = '*Invalid protected directory path*' }
        @{ Case = 'parent traversal'; Path = 'C:\cts\..\Windows'; Expected = '*contains invalid segments*' }
    ) {
        foreach ($dry in $true, $false) {
            $r = Get-Item1 (Invoke-Script @{ protectedDirectories = @($Path) } $dry) 'ProtectedDirectories'
            $r.status | Should -Be 'Failed'
            $r.error | Should -BeLike $Expected
        }
    }

    It 'does not create tools/dumps/runs inside a junction target when Get-CtsGuestConfiguration-shaped protectedDirectories and directories both target a junction root' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-dir-junction-' + [guid]::NewGuid().ToString('n'))))
        $target = Join-Path $base 'real-target'
        $root = Join-Path $base 'junction-root'
        $null = New-Item -ItemType Directory -Path $target -Force
        $targetAclBefore = (Get-TestDirAcl $target).Sddl

        try {
            & cmd.exe /c mklink /J $root $target 2>&1 | Out-Null
            $LASTEXITCODE | Should -Be 0
            (([System.IO.File]::GetAttributes($root)) -band [System.IO.FileAttributes]::ReparsePoint) | Should -Not -Be 0

            $tools = Join-Path $root 'tools'
            $dumps = Join-Path $root 'dumps'
            $runs = Join-Path $root 'runs'
            $cfg = @{
                directories          = @($root, $tools, $dumps, $runs)
                protectedDirectories = @($root, $tools, $dumps, $runs)
            }

            foreach ($dry in $true, $false) {
                $res = Invoke-Script $cfg $dry
                $prot = Get-Item1 $res 'ProtectedDirectories'
                $prot.status | Should -Be 'Failed'
                $prot.error | Should -BeLike '*reparse point*'
                @($res.items | Where-Object item -eq 'Directories').Count | Should -Be 0
            }

            foreach ($sub in 'tools', 'dumps', 'runs') {
                Test-Path -LiteralPath (Join-Path $target $sub) | Should -BeFalse
            }
            (Get-TestDirAcl $target).Sddl | Should -Be $targetAclBefore
        }
        finally {
            if (Test-Path -LiteralPath $root) {
                [System.IO.Directory]::Delete($root)
            }
        }
    }

    It 'fails uncovered sibling directories without creating them when ProtectedDirectories fails' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-dir-sibling-' + [guid]::NewGuid().ToString('n'))))
        $target = Join-Path $base 'real-target'
        $junctionRoot = Join-Path $base 'junction-root'
        $siblingDir = Join-Path $base 'sibling-dir'
        $prefixSiblingDir = Join-Path $base 'junction-root-sibling'
        $null = New-Item -ItemType Directory -Path $target -Force
        $targetAclBefore = (Get-TestDirAcl $target).Sddl

        try {
            & cmd.exe /c mklink /J $junctionRoot $target 2>&1 | Out-Null
            $LASTEXITCODE | Should -Be 0
            (([System.IO.File]::GetAttributes($junctionRoot)) -band [System.IO.FileAttributes]::ReparsePoint) | Should -Not -Be 0

            $cfg = @{
                protectedDirectories = @($junctionRoot)
                directories          = @($junctionRoot, (Join-Path $junctionRoot 'tools'), $siblingDir, $prefixSiblingDir)
            }

            foreach ($dry in $true, $false) {
                $res = Invoke-Script $cfg $dry
                $prot = Get-Item1 $res 'ProtectedDirectories'
                $prot.status | Should -Be 'Failed'
                $prot.error | Should -BeLike '*reparse point*'

                $dirs = Get-Item1 $res 'Directories'
                $dirs.status | Should -Be 'Failed'
                $dirs.error | Should -BeLike 'Cannot configure directories because ProtectedDirectories did not succeed (Failed):*reparse point*'
            }

            Test-Path -LiteralPath $siblingDir | Should -BeFalse
            Test-Path -LiteralPath $prefixSiblingDir | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $target 'tools') | Should -BeFalse
            (Get-TestDirAcl $target).Sddl | Should -Be $targetAclBefore
        }
        finally {
            if (Test-Path -LiteralPath $junctionRoot) {
                [System.IO.Directory]::Delete($junctionRoot)
            }
        }
    }

    It 'still configures standalone directories when protectedDirectories is absent' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('dir-standalone-' + [guid]::NewGuid().ToString('n'))))
        $dirA = Join-Path $base 'tools'
        $dirB = Join-Path $base 'nested\runs'
        $cfg = @{ directories = @($dirA, $dirB) }

        $dry = Invoke-Script $cfg $true
        @($dry.items | Where-Object item -eq 'ProtectedDirectories').Count | Should -Be 0
        $dryDirs = Get-Item1 $dry 'Directories'
        $dryDirs.status | Should -Be 'WouldChange'
        Test-Path -LiteralPath $dirA | Should -BeFalse
        Test-Path -LiteralPath $dirB | Should -BeFalse

        $applied = Invoke-Script $cfg $false
        @($applied.items | Where-Object item -eq 'ProtectedDirectories').Count | Should -Be 0
        $appliedDirs = Get-Item1 $applied 'Directories'
        $appliedDirs.status | Should -Be 'Changed'
        Test-Path -LiteralPath $dirA -PathType Container | Should -BeTrue
        Test-Path -LiteralPath $dirB -PathType Container | Should -BeTrue

        (Get-Item1 (Invoke-Script $cfg $true) 'Directories').status | Should -Be 'Compliant'
        (Get-Item1 (Invoke-Script $cfg $false) 'Directories').status | Should -Be 'Compliant'
    }

    It 'creates unlisted child directories under a valid ProtectedDirectories parent without skipping them' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('prot-dir-child-' + [guid]::NewGuid().ToString('n'))))
        $root = Join-Path $base 'root'
        $protectedChild = Join-Path $root 'tools'
        $unlistedChild = Join-Path $root 'extra\child'
        $cfg = @{
            protectedDirectories = @($root, $protectedChild)
            directories          = @($root, ($protectedChild.ToUpperInvariant() + '\'), $unlistedChild)
        }

        $dry = Invoke-Script $cfg $true
        (Get-Item1 $dry 'ProtectedDirectories').status | Should -Be 'WouldChange'
        $dryDirs = Get-Item1 $dry 'Directories'
        $dryDirs.status | Should -Be 'WouldChange'
        @($dryDirs.before) | Should -Be @($unlistedChild)
        Test-Path -LiteralPath $root | Should -BeFalse
        Test-Path -LiteralPath $unlistedChild | Should -BeFalse

        $applied = Invoke-Script $cfg $false
        (Get-Item1 $applied 'ProtectedDirectories').status | Should -Be 'Changed'
        $appliedDirs = Get-Item1 $applied 'Directories'
        $appliedDirs.status | Should -Be 'Changed'
        Test-Path -LiteralPath $root -PathType Container | Should -BeTrue
        Test-Path -LiteralPath $protectedChild -PathType Container | Should -BeTrue
        Test-Path -LiteralPath $unlistedChild -PathType Container | Should -BeTrue
        Assert-ProtectedDirectoryAcl $root
        Assert-ProtectedDirectoryAcl $protectedChild

        $second = Invoke-Script $cfg $false
        (Get-Item1 $second 'ProtectedDirectories').status | Should -Be 'Compliant'
        (Get-Item1 $second 'Directories').status | Should -Be 'Compliant'

        $laterChild = Join-Path $root 'later\sub'
        $cfgLater = @{
            protectedDirectories = @($root, $protectedChild)
            directories          = @($root, $protectedChild, $unlistedChild, $laterChild)
        }
        $laterApplied = Invoke-Script $cfgLater $false
        (Get-Item1 $laterApplied 'ProtectedDirectories').status | Should -Be 'Compliant'
        (Get-Item1 $laterApplied 'Directories').status | Should -Be 'Changed'
        Test-Path -LiteralPath $laterChild -PathType Container | Should -BeTrue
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
        $c = Get-CtsGuestConfiguration -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A'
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

    It 'treats a rule as <Expected> when Windows reports the ICMP types <Reported> for a rule with icmpType 8' -ForEach @(
        @{ Reported = @('8'); Expected = 'Compliant' }
        @{ Reported = @('8:*'); Expected = 'Compliant' }
        @{ Reported = @('8:*', '13:*'); Expected = 'drifted' }
        @{ Reported = @('13:*'); Expected = 'drifted' }
    ) {
        $icmpRule = [pscustomobject]@{ name = 'ctsRel-ICMPv4-Echo-AB'; displayName = 'ICMPv4 echo'; group = 'ctsTraffic Reliability'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'
            protocol = 'ICMPv4'; localPort = $null; icmpType = '8'; localAddress = @('192.168.1.1'); remoteAddress = @('192.168.1.0/24') }
        $script:IcmpReported = $Reported
        $script:LocalFilter = @('192.168.1.1')
        $script:RemoteFilter = @('192.168.1.0/255.255.255.0')
        $script:Fw = [pscustomobject]@{ Enabled = 'True'; Group = 'ctsTraffic Reliability'; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any' }
        Mock Get-NetFirewallPortFilter { [pscustomobject]@{ Protocol = 'ICMPv4'; LocalPort = 'Any'; IcmpType = $script:IcmpReported } } -RemoveParameterType AssociatedNetFirewallRule
        $r = Get-Item1 (Invoke-Script @{ firewall = @{ rules = @($icmpRule); disableBuiltinWinRMRules = $false } } $true) 'Firewall:ctsRel-ICMPv4-Echo-AB'
        if ($Expected -eq 'Compliant') { $r.status | Should -Be 'Compliant' }
        else { $r.status | Should -Not -Be 'Compliant' -Because 'the reported set is not exactly the rule icmpType' }
    }

    It 'disables enabled built-in WinRM rules' {
        Mock Get-NetFirewallRule { [pscustomobject]@{ Name = 'WINRM-HTTP-In-TCP'; Enabled = 'True' } } -ParameterFilter { $Group -eq '@FirewallAPI.dll,-30267' }
        Mock Disable-NetFirewallRule { }
        $r = Get-Item1 (Invoke-Script @{ firewall = @{ rules = @(); disableBuiltinWinRMRules = $true } } $false) 'Firewall:BuiltinWinRMRulesDisabled'
        Should -Invoke Disable-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Name -eq 'WINRM-HTTP-In-TCP' }
        $r.status | Should -Be 'Failed' -Because 'the mock keeps reporting the rule as enabled'
    }
}

Describe 'Firewall rule generation per link (S5)' {
    BeforeAll {
        # Independent oracle: the spec's address scheme 192.168.L.V and fd00:L::V (L = link number, V = VM number).
        $script:LinkNumber = @{ AB = 1; AC = 2; BC = 3 }
        $script:VmNumber = @{ A = 1; B = 2; C = 3 }
        $script:VmLinks = @{ A = @('AB', 'AC'); B = @('AB', 'BC'); C = @('AC', 'BC') }
        $script:Lab = 'ctsTraffic Reliability'
        function Get-LinkPrefixes([string]$Link) { $n = $script:LinkNumber[$Link]; return @("192.168.$n.0/24", "fd00:${n}::/64") }
        function Copy-Deep($Object) { return ($Object | ConvertTo-Json -Depth 20 | ConvertFrom-Json) }
        function Sort-Ordinal([string[]]$Values) { $list = [string[]]@($Values); [Array]::Sort($list, [System.StringComparer]::Ordinal); return $list }
        function Get-Line($Rule) {
            return ('{0}|{1}|{2}|{3}|{4}|{5}' -f $Rule.name, $Rule.protocol, $Rule.localPort, $Rule.icmpType, (@($Rule.localAddress) -join ','), (@($Rule.remoteAddress) -join ','))
        }
        function Get-RuleByName($Rules, [string]$Name) { return , @($Rules | Where-Object { $_.name -ceq $Name }) }
        $script:Def3N = New-CtsTestLab -VmCount 3 -Ipv4Count 2 -Ipv6Count 2
        $script:Top3N = Get-CtsLabTopology -Definition $script:Def3N -VmCount 3
        $script:WinRmLine = 'ctsRel-WinRM-HTTP|TCP|5985||192.168.250.1|192.168.250.0/24'
    }

    It 'exports the six new public functions' {
        foreach ($name in 'Get-CtsGuestFirewallRules', 'Test-CtsGuestFirewallPortSpec', 'ConvertTo-CtsGuestFirewallPortSpec', 'Test-CtsOwnedFirewallRuleName', 'Get-CtsGuestFirewallStaleRuleNames', 'Get-CtsGuestNicAddresses') {
            Get-Command -Name $name -Module CtsReliability -ErrorAction SilentlyContinue | Should -Not -BeNullOrEmpty -Because "$name must be exported"
        }
    }

    It 'generates, for the two-VM lab, exactly the one-link rule set (semantically the old rules; the names carry the link)' {
        $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A')
        @($rules | ForEach-Object { Get-Line $_ }) | Should -BeExactly @(
            'ctsRel-ICMPv4-Echo-AB|ICMPv4||8|192.168.1.1|192.168.1.0/24'
            'ctsRel-ICMPv6-Echo-AB|ICMPv6||128|fd00:1::1|fd00:1::/64'
            'ctsRel-ctsTraffic-TCP-4444-AB|TCP|4444||192.168.1.1,fd00:1::1|192.168.1.0/24,fd00:1::/64'
            $script:WinRmLine)
        foreach ($rule in $rules) {
            $rule.group | Should -BeExactly $script:Lab
            $rule.direction | Should -BeExactly 'Inbound'
            $rule.action | Should -BeExactly 'Allow'
            $rule.profile | Should -BeExactly 'Any'
            $rule.Contains('program') | Should -BeFalse
            $rule.Contains('interfaceAlias') | Should -BeFalse
        }
    }

    It 'uses test.ctsTrafficPort as the default TCP port' {
        $d = New-CtsTestLab -VmCount 2 -Mutate { param($x) $x.test.ctsTrafficPort = 5151 }
        $t = Get-CtsLabTopology -Definition $d -VmCount 2
        $rules = @(Get-CtsGuestFirewallRules -Definition $d -Topology $t -VmName 'ctsRel-A')
        @($rules | Where-Object name -like 'ctsRel-ctsTraffic-*' | ForEach-Object { Get-Line $_ }) | Should -BeExactly @('ctsRel-ctsTraffic-TCP-5151-AB|TCP|5151||192.168.1.1,fd00:1::1|192.168.1.0/24,fd00:1::/64')
    }

    Context 'F1 pairing: a link''s rule never admits another link''s addresses' {
        It 'gives VM <Vm> of the three-VM lab one traffic, one ICMPv4 and one ICMPv6 rule per attached link, sorted by name, WinRM last' -ForEach @(@{ Vm = 'A' }, @{ Vm = 'B' }, @{ Vm = 'C' }) {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3 -Topology $script:Top3 -VmName "ctsRel-$Vm")
            $l1, $l2 = $script:VmLinks[$Vm]
            @($rules.name) | Should -BeExactly @("ctsRel-ICMPv4-Echo-$l1", "ctsRel-ICMPv4-Echo-$l2", "ctsRel-ICMPv6-Echo-$l1", "ctsRel-ICMPv6-Echo-$l2", "ctsRel-ctsTraffic-TCP-4444-$l1", "ctsRel-ctsTraffic-TCP-4444-$l2", 'ctsRel-WinRM-HTTP')
        }

        It 'pairs each link''s local addresses with only that link''s two prefixes, for VM <Vm> (no cross-product)' -ForEach @(@{ Vm = 'A' }, @{ Vm = 'B' }, @{ Vm = 'C' }) {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3 -Topology $script:Top3 -VmName "ctsRel-$Vm")
            $v = $script:VmNumber[$Vm]
            foreach ($link in $script:VmLinks[$Vm]) {
                $n = $script:LinkNumber[$link]
                $rule = Get-RuleByName $rules "ctsRel-ctsTraffic-TCP-4444-$link"
                $rule.Count | Should -Be 1
                @($rule[0].localAddress) | Should -BeExactly @("192.168.$n.$v", "fd00:${n}::$v")
                @($rule[0].remoteAddress) | Should -BeExactly (Get-LinkPrefixes $link)
                foreach ($other in ($script:LinkNumber.Keys | Where-Object { $_ -ne $link })) {
                    $on = $script:LinkNumber[$other]
                    foreach ($prefix in (Get-LinkPrefixes $other)) { @($rule[0].remoteAddress) | Should -Not -Contain $prefix }
                    @($rule[0].localAddress | Where-Object { $_ -like "192.168.$on.*" -or $_ -like "fd00:${on}::*" }).Count | Should -Be 0
                }
                # ICMP is per family and per link too.
                $v4 = Get-RuleByName $rules "ctsRel-ICMPv4-Echo-$link"
                @($v4[0].localAddress) | Should -BeExactly @("192.168.$n.$v")
                @($v4[0].remoteAddress) | Should -BeExactly @("192.168.$n.0/24")
                $v6 = Get-RuleByName $rules "ctsRel-ICMPv6-Echo-$link"
                @($v6[0].localAddress) | Should -BeExactly @("fd00:${n}::$v")
                @($v6[0].remoteAddress) | Should -BeExactly @("fd00:${n}::/64")
            }
        }

        It 'keeps the union of the per-link scopes equal to the old single-rule scope without letting any one rule span links' {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A')
            $traffic = @($rules | Where-Object name -like 'ctsRel-ctsTraffic-*')
            @(Sort-Ordinal @($traffic | ForEach-Object { $_.localAddress })) | Should -BeExactly @('192.168.1.1', '192.168.2.1', 'fd00:1::1', 'fd00:2::1')
            @(Sort-Ordinal @($traffic | ForEach-Object { $_.remoteAddress })) | Should -BeExactly @('192.168.1.0/24', '192.168.2.0/24', 'fd00:1::/64', 'fd00:2::/64')
            foreach ($rule in $traffic) { @($rule.localAddress).Count | Should -Be 2; @($rule.remoteAddress).Count | Should -Be 2 }
        }

        It 'carries only its own family in ICMP rules with the right type and protocol' {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $script:Top3N -VmName 'ctsRel-A')
            foreach ($rule in @($rules | Where-Object name -like 'ctsRel-ICMPv4-Echo-*')) {
                $rule.protocol | Should -BeExactly 'ICMPv4'; $rule.icmpType | Should -Be '8'; $rule.localPort | Should -BeNullOrEmpty
                @($rule.localAddress | Where-Object { $_ -match ':' }).Count | Should -Be 0
                @($rule.remoteAddress | Where-Object { $_ -match ':' }).Count | Should -Be 0
            }
            foreach ($rule in @($rules | Where-Object name -like 'ctsRel-ICMPv6-Echo-*')) {
                $rule.protocol | Should -BeExactly 'ICMPv6'; $rule.icmpType | Should -Be '128'; $rule.localPort | Should -BeNullOrEmpty
                @($rule.localAddress | Where-Object { $_ -notmatch ':' }).Count | Should -Be 0
                @($rule.remoteAddress | Where-Object { $_ -notmatch ':' }).Count | Should -Be 0
            }
        }

        It 'pairs a link''s own addresses when the families have different counts (IPv4 x<V4>, IPv6 x<V6>)' -ForEach @(@{ V4 = 3; V6 = 1 }, @{ V4 = 1; V6 = 3 }, @{ V4 = 2; V6 = 2 }) {
            $d = New-CtsTestLab -VmCount 3 -Ipv4Count $V4 -Ipv6Count $V6
            $t = Get-CtsLabTopology -Definition $d -VmCount 3
            $plan = Get-CtsTestAddressPlan -Definition $d -Topology $t
            $rules = @(Get-CtsGuestFirewallRules -Definition $d -Topology $t -VmName 'ctsRel-B' -AddressPlan $plan)
            foreach ($link in 'AB', 'BC') {
                $n = $script:LinkNumber[$link]
                $want4 = @($plan.Entries | Where-Object { $_.Vm -ceq 'B' -and $_.Link -ceq $link -and $_.Family -ceq 'IPv4' } | ForEach-Object Address)
                $want6 = @($plan.Entries | Where-Object { $_.Vm -ceq 'B' -and $_.Link -ceq $link -and $_.Family -ceq 'IPv6' } | ForEach-Object Address)
                $want4.Count | Should -Be $V4
                $want6.Count | Should -Be $V6
                $traffic = (Get-RuleByName $rules "ctsRel-ctsTraffic-TCP-4444-$link")[0]
                @($traffic.localAddress) | Should -BeExactly (Sort-Ordinal ($want4 + $want6))
                @($traffic.remoteAddress) | Should -BeExactly (Get-LinkPrefixes $link)
                @($traffic.localAddress | Where-Object { $_ -notlike "192.168.$n.*" -and $_ -notlike "fd00:${n}::*" }).Count | Should -Be 0
                $icmp4 = (Get-RuleByName $rules "ctsRel-ICMPv4-Echo-$link")[0]
                @($icmp4.localAddress) | Should -BeExactly (Sort-Ordinal $want4)
                @($icmp4.remoteAddress) | Should -BeExactly @("192.168.$n.0/24")
                $icmp6 = (Get-RuleByName $rules "ctsRel-ICMPv6-Echo-$link")[0]
                @($icmp6.localAddress) | Should -BeExactly (Sort-Ordinal $want6)
                @($icmp6.remoteAddress) | Should -BeExactly @("fd00:${n}::/64")
            }
        }
    }

    Context 'protocols, ports and link-local' {
        It 'emits a UDP rule per link for a UDP port, normalising the protocol case, and no TCP rule' {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A' -Ports @(@{ Protocol = 'udp'; Port = 5000 }))
            @($rules | Where-Object name -like 'ctsRel-ctsTraffic-*' | ForEach-Object { Get-Line $_ }) | Should -BeExactly @(
                'ctsRel-ctsTraffic-UDP-5000-AB|UDP|5000||192.168.1.1,fd00:1::1|192.168.1.0/24,fd00:1::/64'
                'ctsRel-ctsTraffic-UDP-5000-AC|UDP|5000||192.168.2.1,fd00:2::1|192.168.2.0/24,fd00:2::/64')
            @($rules | Where-Object { $_.protocol -ceq 'TCP' -and $_.localPort -ne '5985' }).Count | Should -Be 0
        }

        It 'emits ports x links traffic rules (no cross-product beyond that), merging duplicate ports' {
            $ports = @(@{ Protocol = 'UDP'; Port = 5000 }, @{ Protocol = 'TCP'; Port = 4445 }, @{ Protocol = 'tcp'; Port = 4444 }, @{ Protocol = 'TCP'; Port = 4444 })
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A' -Ports $ports)
            @($rules.name | Where-Object { $_ -like 'ctsRel-ctsTraffic-*' }) | Should -BeExactly @(
                'ctsRel-ctsTraffic-TCP-4444-AB', 'ctsRel-ctsTraffic-TCP-4444-AC', 'ctsRel-ctsTraffic-TCP-4445-AB', 'ctsRel-ctsTraffic-TCP-4445-AC',
                'ctsRel-ctsTraffic-UDP-5000-AB', 'ctsRel-ctsTraffic-UDP-5000-AC')
            @($rules.name | Select-Object -Unique).Count | Should -Be @($rules).Count
        }

        It 'emits no traffic rule for an empty or null port list but keeps ICMP and WinRM' -ForEach @(@{ Case = 'empty'; Ports = @() }, @{ Case = 'null'; Ports = $null }) {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports $Ports)
            @($rules.name) | Should -BeExactly @('ctsRel-ICMPv4-Echo-AB', 'ctsRel-ICMPv6-Echo-AB', 'ctsRel-WinRM-HTTP')
        }

        It 'throws for an invalid port list instead of skipping the entry' {
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports @(@{ Protocol = 'TCP'; Port = 0 }) } | Should -Throw '*Unsupported firewall port list*'
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports @(@{ Protocol = 'ICMP'; Port = 7 }) } | Should -Throw '*Unsupported firewall port list*'
        }

        It 'adds exactly one -LL rule per VM (local = remote = fe80::/64) for a LinkLocal port, even with two links' {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A' -Ports @(@{ Protocol = 'TCP'; Port = 4444; LinkLocal = $true }, @{ Protocol = 'UDP'; Port = 5000 }))
            @($rules | Where-Object name -like '*-LL' | ForEach-Object { Get-Line $_ }) | Should -BeExactly @('ctsRel-ctsTraffic-TCP-4444-LL|TCP|4444||fe80::/64|fe80::/64')
            @($rules.name) | Should -Not -Contain 'ctsRel-ctsTraffic-UDP-5000-LL'
            # Routable rules never carry the link-local prefix.
            foreach ($rule in @($rules | Where-Object { $_.name -notlike '*-LL' })) {
                @($rule.localAddress + $rule.remoteAddress | Where-Object { $_ -like 'fe80:*' }).Count | Should -Be 0
            }
        }

        It 'adds the ICMPv6 -LL rule only with -IcmpLinkLocal' {
            $without = @(Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A')
            @($without.name) | Should -Not -Contain 'ctsRel-ICMPv6-Echo-LL'
            $with = @(Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -IcmpLinkLocal)
            @($with | Where-Object name -ceq 'ctsRel-ICMPv6-Echo-LL' | ForEach-Object { Get-Line $_ }) | Should -BeExactly @('ctsRel-ICMPv6-Echo-LL|ICMPv6||128|fe80::/64|fe80::/64')
            @($with.name | Where-Object { $_ -like '*ICMPv4*-LL' }).Count | Should -Be 0
        }

        It 'passes -Ports, -IcmpLinkLocal and -AddressPlan through Get-CtsGuestConfiguration' {
            $plan = Get-CtsTestAddressPlan -Definition $script:Def -Topology $script:Top2
            $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports @(@{ Protocol = 'UDP'; Port = 7000; LinkLocal = $true }) -IcmpLinkLocal -AddressPlan $plan
            @($c.firewall.rules.name) | Should -BeExactly @('ctsRel-ICMPv4-Echo-AB', 'ctsRel-ICMPv6-Echo-AB', 'ctsRel-ICMPv6-Echo-LL', 'ctsRel-ctsTraffic-UDP-7000-AB', 'ctsRel-ctsTraffic-UDP-7000-LL', 'ctsRel-WinRM-HTTP')
            $other = Get-CtsTestAddressPlan -Definition $script:Def3N -Topology $script:Top3N
            { Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -AddressPlan $other } | Should -Throw '*different address plan*'
        }
    }

    Context 'the WinRM management rule is preserved and never owned' {
        It 'is always last and identical whatever the traffic, ICMP and link-local settings (<Case>)' -ForEach @(
            @{ Case = 'default'; Splat = @{} }
            @{ Case = 'no ports'; Splat = @{ Ports = @() } }
            @{ Case = 'udp+ll'; Splat = @{ Ports = @(@{ Protocol = 'UDP'; Port = 5000; LinkLocal = $true }); IcmpLinkLocal = $true } }
            @{ Case = 'many ports'; Splat = @{ Ports = @(@{ Protocol = 'TCP'; Port = 1 }, @{ Protocol = 'TCP'; Port = 65535 }, @{ Protocol = 'UDP'; Port = 1 }) } }
        ) {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' @Splat)
            $rules[-1].name | Should -BeExactly 'ctsRel-WinRM-HTTP'
            @($rules | Where-Object name -ceq 'ctsRel-WinRM-HTTP').Count | Should -Be 1
            Get-Line $rules[-1] | Should -BeExactly $script:WinRmLine
            $rules[-1].group | Should -BeExactly $script:Lab
            $rules[-1].direction | Should -BeExactly 'Inbound'
            $rules[-1].action | Should -BeExactly 'Allow'
            $rules[-1].profile | Should -BeExactly 'Any'
            @($rules | Where-Object { $_.localPort -eq '5985' }).Count | Should -Be 1 -Because 'only the management rule opens 5985'
        }

        It 'is not an owned name and never appears in the stale list, with any ports or extras' {
            Test-CtsOwnedFirewallRuleName -Name 'ctsRel-WinRM-HTTP' | Should -BeFalse
            $c = Get-CtsGuestConfiguration -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A' -Ports @() -StaleRuleNames @('ctsRel-ctsTraffic-TCP-4444-AB')
            @($c.firewall.staleRuleNames) | Should -Not -Contain 'ctsRel-WinRM-HTTP'
            { Get-CtsGuestFirewallStaleRuleNames -ExtraNames @('ctsRel-WinRM-HTTP') } | Should -Throw '*not an owned*'
            { Get-CtsGuestFirewallStaleRuleNames -ExtraNames @('ctsrel-winrm-http') } | Should -Throw '*not an owned*'
            @(Get-CtsGuestFirewallStaleRuleNames -PlannedRuleNames @('ctsRel-WinRM-HTTP')) | Should -Not -Contain 'ctsRel-WinRM-HTTP'
        }
    }

    Context 'refuses a topology that does not match the address plan' {
        It 'throws when the supplied plan is not the plan the topology was derived from' {
            $other = Get-CtsTestAddressPlan -Definition $script:Def3N -Topology $script:Top3N
            { Get-CtsGuestFirewallRules -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A' -AddressPlan $other } | Should -Throw '*different address plan*'
        }

        It 'throws when the topology carries a different plan hash than the plan' {
            $t = Copy-Deep $script:Top2
            $t.AddressPlanSha256 = ('0' * 64)
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $t -VmName 'ctsRel-A' } | Should -Throw '*different address plan*'
        }

        It 'throws when a NIC address differs from the plan (<Case>)' -ForEach @(
            @{ Case = 'changed address'; Mutate = { param($nic) $nic.Addresses[0].Address = '192.168.1.99' } }
            @{ Case = 'address of another link'; Mutate = { param($nic) $nic.Addresses[0].Address = '192.168.2.1' } }
            @{ Case = 'changed prefix length'; Mutate = { param($nic) $nic.Addresses[0].PrefixLength = [int]$nic.Addresses[0].PrefixLength - 1 } }
            @{ Case = 'address removed'; Mutate = { param($nic) $nic.Addresses = @($nic.Addresses[0]) } }
            @{ Case = 'extra address'; Mutate = { param($nic) $extra = Copy-Deep $nic.Addresses[0]; $extra.Address = '192.168.1.77'; $extra.Index = 5; $nic.Addresses = @($nic.Addresses) + $extra } }
        ) {
            $t = Copy-Deep $script:Top2
            & $Mutate $t.Vms[0].TestNics[0]
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $t -VmName 'ctsRel-A' } | Should -Throw '*differ from the address plan*'
            { Get-CtsGuestConfiguration -Definition $script:Def -Topology $t -VmName 'ctsRel-A' } | Should -Throw
        }

        It 'throws when a NIC has no planned addresses (absent, null or empty)' -ForEach @(@{ Case = 'absent' }, @{ Case = 'null' }, @{ Case = 'empty' }) {
            $t = Copy-Deep $script:Top2
            $nic = $t.Vms[0].TestNics[0]
            switch ($Case) {
                'absent' { $nic.PSObject.Properties.Remove('Addresses') }
                'null' { $nic.Addresses = $null }
                'empty' { $nic.Addresses = @() }
            }
            $pattern = if ($Case -eq 'null') { '*' } else { '*no planned addresses*' }
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $t -VmName 'ctsRel-A' } | Should -Throw $pattern
        }

        It 'throws for a NIC on a link that is not in the plan and for an unknown VM' {
            $t = Copy-Deep $script:Top2
            $t.Vms[0].TestNics[0].Link = 'ZZ'
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $t -VmName 'ctsRel-A' } | Should -Throw '*not in the address plan*'
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-Z' } | Should -Throw '*not in the topology*'
        }
    }

    Context 'forged address plans are rejected before any rule is generated (SEC-S5-05)' {
        BeforeAll {
            $script:Sha = {
                param([string]$Text)
                $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Text)
                return ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
            }
            $script:Plan3 = Get-CtsTestAddressPlan -Definition $script:Def3N -Topology $script:Top3N
            # Copies the plan and the topology, changes link AB's prefix in the Links, the canonical JSON (written as the JSON
            # text the caller gives) and re-hashes both, so only the validation can reject the result. Rebase maps an old address
            # to a new one in the plan's entries, its canonical JSON and the topology's NIC addresses, so the entries follow a moved prefix.
            $script:Forge = {
                param([string]$Family, [string]$NewLinkValue, [string]$NewJsonText, [hashtable]$Rebase = @{})
                $plan = Copy-Deep $script:Plan3
                $topology = Copy-Deep $script:Top3N
                $key = if ($Family -eq 'v4') { 'ipv4Prefix' } else { 'ipv6Prefix' }
                $old = if ($Family -eq 'v4') { '"ipv4Prefix":"192.168.1.0/24"' } else { '"ipv6Prefix":"fd00:1::/64"' }
                $plan.CanonicalJson.Contains($old) | Should -BeTrue -Because 'the oracle prefix must be in the plan'
                $plan.CanonicalJson = $plan.CanonicalJson.Replace($old, ('"{0}":"{1}"' -f $key, $NewJsonText))
                $link = @($plan.Links | Where-Object Pair -ceq 'AB')[0]
                if ($Family -eq 'v4') { $link.IPv4Prefix = $NewLinkValue } else { $link.IPv6Prefix = $NewLinkValue }
                foreach ($old in $Rebase.Keys) {
                    $new = $Rebase[$old]
                    $plan.CanonicalJson.Contains(('"address":"{0}"' -f $old)) | Should -BeTrue -Because 'the address to move must be in the plan'
                    $plan.CanonicalJson = $plan.CanonicalJson.Replace(('"address":"{0}"' -f $old), ('"address":"{0}"' -f $new))
                    foreach ($entry in @($plan.Entries | Where-Object Address -ceq $old)) { $entry.Address = $new }
                }
                if ($Rebase.Count -gt 0) {
                    $text = $topology | ConvertTo-Json -Depth 20
                    foreach ($old in $Rebase.Keys) { $text = $text.Replace(('"{0}"' -f $old), ('"{0}"' -f $Rebase[$old])) }
                    $topology = $text | ConvertFrom-Json
                }
                $plan.AddressPlanSha256 = (& $script:Sha $plan.CanonicalJson)
                $topology.AddressPlanSha256 = $plan.AddressPlanSha256
                return @{ Plan = $plan; Topology = $topology }
            }
            $script:Generate = { param($Forged) Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $Forged.Topology -VmName 'ctsRel-A' -AddressPlan $Forged.Plan }
        }

        It 'accepts a valid re-hashed plan and uses its prefix (the oracle of this test is a plan that is valid)' {
            # The entries (and the NIC addresses) move into the new prefix with the link, as a real plan would have them.
            $forged = & $script:Forge 'v4' '10.77.1.0/24' '10.77.1.0/24' @{ '192.168.1.1' = '10.77.1.1'; '192.168.1.11' = '10.77.1.11'; '192.168.1.2' = '10.77.1.2'; '192.168.1.12' = '10.77.1.12' }
            $rules = @(& $script:Generate $forged)
            $rule = @($rules | Where-Object name -ceq 'ctsRel-ctsTraffic-TCP-4444-AB')[0]
            @($rule.localAddress) | Should -Be @('10.77.1.1', '10.77.1.11', 'fd00:1::1', 'fd00:1::1:1')
            @($rule.remoteAddress) | Should -Be @('10.77.1.0/24', 'fd00:1::/64')
        }

        It 'rejects the IPv4 prefix <Value> (<Why>)' -ForEach @(
            @{ Value = '192.168.1.0/0'; Json = '192.168.1.0/0'; Why = 'a /0'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = '0.0.0.0/0'; Json = '0.0.0.0/0'; Why = 'the whole IPv4 space'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = 'any'; Json = 'any'; Why = 'any'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = 'Any'; Json = 'Any'; Why = 'Any in another case'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = ''; Json = ''; Why = 'empty'; Message = '*Link ''AB'' IPv4 prefix*' }
            @{ Value = '*'; Json = '*'; Why = 'a wildcard'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = '192.168.1.0'; Json = '192.168.1.0'; Why = 'no prefix length'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = "192.168.1.0/24`n"; Json = '192.168.1.0/24\u000a'; Why = 'a trailing newline'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = '192.168.1.0/24 '; Json = '192.168.1.0/24 '; Why = 'a trailing space'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = '192.168.1.5/24'; Json = '192.168.1.5/24'; Why = 'host bits set'; Message = '*has host bits set*' }
            @{ Value = '192.168.1.1/32'; Json = '192.168.1.1/32'; Why = 'a canonical /32 that does not hold the link''s four addresses'; Message = '*address ''192.168.1.11'' is not inside the link prefix ''192.168.1.1/32''*' }
            @{ Value = 'fd00:1::/64'; Json = 'fd00:1::/64'; Why = 'an IPv6 prefix in the IPv4 slot'; Message = '*is not an IPv4 prefix*' }
            @{ Value = '192.168.1.0/33'; Json = '192.168.1.0/33'; Why = 'a length above 32'; Message = '*prefix length out of range*' }
            @{ Value = '192.168.01.0/24'; Json = '192.168.01.0/24'; Why = 'a leading zero'; Message = '*Link ''AB'' IPv4 prefix*' }
            @{ Value = '192.168.1.0%5/24'; Json = '192.168.1.0%5/24'; Why = 'a scope id'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = '192.168.250.0/24'; Json = '192.168.250.0/24'; Why = 'the management subnet'; Message = '*overlaps management.subnet*' }
            @{ Value = '192.168.0.0/16'; Json = '192.168.0.0/16'; Why = 'a superset of the management subnet'; Message = '*overlaps management.subnet*' }
            @{ Value = '192.168.250.128/25'; Json = '192.168.250.128/25'; Why = 'a subset of the management subnet'; Message = '*overlaps management.subnet*' }
            @{ Value = '128.0.0.0/1'; Json = '128.0.0.0/1'; Why = 'a huge range containing the management subnet'; Message = '*overlaps management.subnet*' }
            @{ Value = '192.168.249.0/24'; Json = '192.168.249.0/24'; Why = 'the neighbour of the management subnet, entries left in the old prefix'; Message = '*Link ''AB'' IPv4 address ''192.168.1.1'' is not inside the link prefix ''192.168.249.0/24''*' }
        ) {
            $forged = & $script:Forge 'v4' $Value $Json
            if ($Message) { { & $script:Generate $forged } | Should -Throw $Message }
            else { { & $script:Generate $forged } | Should -Not -Throw }
        }

        It 'rejects the IPv6 prefix <Value> (<Why>)' -ForEach @(
            @{ Value = 'fd00:1::/0'; Json = 'fd00:1::/0'; Why = 'a /0'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = '::/0'; Json = '::/0'; Why = 'the whole IPv6 space'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = 'any'; Json = 'any'; Why = 'any'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = ''; Json = ''; Why = 'empty'; Message = '*Link ''AB'' IPv6 prefix*' }
            @{ Value = '*'; Json = '*'; Why = 'a wildcard'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = "fd00:1::/64`n"; Json = 'fd00:1::/64\u000a'; Why = 'a trailing newline'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = 'fd00:1::5/64'; Json = 'fd00:1::5/64'; Why = 'host bits set'; Message = '*has host bits set*' }
            @{ Value = '192.168.1.0/24'; Json = '192.168.1.0/24'; Why = 'an IPv4 prefix in the IPv6 slot'; Message = '*is not an IPv6 prefix*' }
            @{ Value = '::ffff:192.168.1.0/120'; Json = '::ffff:192.168.1.0/120'; Why = 'an IPv4-mapped prefix'; Message = '*is not an IPv6 prefix*' }
            @{ Value = 'fd00:1::%5/64'; Json = 'fd00:1::%5/64'; Why = 'a scope id'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = 'FD00:1::/64'; Json = 'FD00:1::/64'; Why = 'upper case'; Message = '*is not in canonical address form*' }
            @{ Value = 'fd00:0001::/64'; Json = 'fd00:0001::/64'; Why = 'leading zeros in a group'; Message = '*is not in canonical address form*' }
            @{ Value = 'fd00:1::/129'; Json = 'fd00:1::/129'; Why = 'a length above 128'; Message = '*prefix length out of range*' }
            @{ Value = 'fd00:1::/064'; Json = 'fd00:1::/064'; Why = 'a leading zero in the length'; Message = '*is not an address/prefix-length CIDR*' }
            @{ Value = 'fd00:9::/64'; Json = 'fd00:9::/64'; Why = 'a different but valid prefix, entries left in the old prefix'; Message = '*Link ''AB'' IPv6 address ''fd00:1::1'' is not inside the link prefix ''fd00:9::/64''*' }
        ) {
            $forged = & $script:Forge 'v6' $Value $Json
            if ($Message) { { & $script:Generate $forged } | Should -Throw $Message }
            else { { & $script:Generate $forged } | Should -Not -Throw }
        }

        It 'rejects an unvalidated plan edit: <Case>' -ForEach @(
            @{ Case = 'canonical JSON changed, hash not'; Message = '*do not match its canonical JSON*' }
            @{ Case = 'canonical JSON changed and re-hashed but entries and links not'; Message = '*do not match its canonical JSON*' }
            @{ Case = 'an entry address changed'; Message = '*do not match its canonical JSON*' }
            @{ Case = 'a link prefix changed'; Message = '*do not match its canonical JSON*' }
            @{ Case = 'the hash changed in plan and topology'; Message = '*hash does not match its canonical JSON*' }
            @{ Case = 'the hash changed in the plan only'; Message = '*different address plan*' }
            @{ Case = 'the hash upper-cased'; Message = '*hash does not match its canonical JSON*' }
            @{ Case = 'canonical JSON missing'; Message = '*address plan is incomplete*' }
            @{ Case = 'hash missing'; Message = '*address plan is incomplete*' }
            @{ Case = 'entries empty'; Message = '*address plan is incomplete*' }
            @{ Case = 'links empty'; Message = '*address plan is incomplete*' }
        ) {
            $plan = Copy-Deep $script:Plan3
            $topology = Copy-Deep $script:Top3N
            switch ($Case) {
                'canonical JSON changed, hash not' { $plan.CanonicalJson = $plan.CanonicalJson.Replace('"192.168.1.0/24"', '"192.168.9.0/24"') }
                'canonical JSON changed and re-hashed but entries and links not' {
                    $plan.CanonicalJson = $plan.CanonicalJson.Replace('"192.168.1.0/24"', '"192.168.9.0/24"')
                    $plan.AddressPlanSha256 = (& $script:Sha $plan.CanonicalJson); $topology.AddressPlanSha256 = $plan.AddressPlanSha256
                }
                'an entry address changed' { $plan.Entries[0].Address = '192.168.1.200' }
                'a link prefix changed' { @($plan.Links | Where-Object Pair -ceq 'AB')[0].IPv4Prefix = '192.168.9.0/24' }
                'the hash changed in plan and topology' { $plan.AddressPlanSha256 = ('a' * 64); $topology.AddressPlanSha256 = ('a' * 64) }
                'the hash changed in the plan only' { $plan.AddressPlanSha256 = ('a' * 64) }
                'the hash upper-cased' { $plan.AddressPlanSha256 = $plan.AddressPlanSha256.ToUpperInvariant(); $topology.AddressPlanSha256 = $plan.AddressPlanSha256 }
                'canonical JSON missing' { $plan.CanonicalJson = $null }
                'hash missing' { $plan.AddressPlanSha256 = $null; $topology.AddressPlanSha256 = $null }
                'entries empty' { $plan.Entries = @() }
                'links empty' { $plan.Links = @() }
            }
            { Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $topology -VmName 'ctsRel-A' -AddressPlan $plan } | Should -Throw $Message
        }

        It 'applies the same validation through Get-CtsGuestConfiguration' {
            $forged = & $script:Forge 'v4' '0.0.0.0/0' '0.0.0.0/0'
            { Get-CtsGuestConfiguration -Definition $script:Def3N -Topology $forged.Topology -VmName 'ctsRel-A' -AddressPlan $forged.Plan } | Should -Throw '*Link ''AB'' IPv4 prefix*'
        }

        It 'checks a plan that is not supplied by the same rules (the plan derived from the topology is accepted)' {
            { Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $script:Top3N -VmName 'ctsRel-A' } | Should -Not -Throw
        }
    }
    Context 'every plan address lies inside its own link prefix (SEC-S5-10)' {
        BeforeAll {
            $script:Sha10 = {
                param([string]$Text)
                $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Text)
                return ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)) -replace '-', '').ToLowerInvariant()
            }
            $script:Plan10 = Get-CtsTestAddressPlan -Definition $script:Def3N -Topology $script:Top3N
            $script:EntryA0 = '{"address":"192.168.1.1","family":"IPv4","index":0,"link":"AB","prefixLength":24,"source":"Derived","vm":"A"}'
            $script:Forge10 = {
                # Replaces exact text in the canonical JSON, applies the matching edit to the plan objects, re-hashes plan and topology.
                param([string]$Old, [string]$New, [scriptblock]$Edit)
                $plan = Copy-Deep $script:Plan10
                $topology = Copy-Deep $script:Top3N
                $plan.CanonicalJson.Contains($Old) | Should -BeTrue -Because 'the text to forge must be in the canonical JSON'
                $plan.CanonicalJson = $plan.CanonicalJson.Replace($Old, $New)
                & $Edit $plan
                $plan.AddressPlanSha256 = (& $script:Sha10 $plan.CanonicalJson)
                $topology.AddressPlanSha256 = $plan.AddressPlanSha256
                return @{ Plan = $plan; Topology = $topology }
            }
            $script:Rules10 = { param($Forged) Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $Forged.Topology -VmName 'ctsRel-A' -AddressPlan $Forged.Plan }
        }

        It 'rejects an address that moved to another link''s prefix: <Case>' -ForEach @(
            @{ Case = 'IPv4 in the AC prefix'; Family = 'v4'; Old = '192.168.1.2'; New = '192.168.2.2'; Message = '*Link ''AB'' IPv4 address ''192.168.2.2'' is not inside the link prefix ''192.168.1.0/24''; refusing to generate firewall rules.*' }
            @{ Case = 'IPv4 outside every link'; Family = 'v4'; Old = '192.168.1.12'; New = '10.0.0.12'; Message = '*Link ''AB'' IPv4 address ''10.0.0.12'' is not inside the link prefix ''192.168.1.0/24''*' }
            @{ Case = 'IPv4 in the management subnet'; Family = 'v4'; Old = '192.168.1.12'; New = '192.168.250.12'; Message = '*Link ''AB'' IPv4 address ''192.168.250.12'' is not inside the link prefix ''192.168.1.0/24''*' }
            @{ Case = 'IPv6 in the AC prefix'; Family = 'v6'; Old = 'fd00:1::2'; New = 'fd00:2::2'; Message = '*Link ''AB'' IPv6 address ''fd00:2::2'' is not inside the link prefix ''fd00:1::/64''; refusing to generate firewall rules.*' }
            @{ Case = 'IPv6 outside every link'; Family = 'v6'; Old = 'fd00:1::1:2'; New = 'fd01:1::1:2'; Message = '*Link ''AB'' IPv6 address ''fd01:1::1:2'' is not inside the link prefix ''fd00:1::/64''*' }
            @{ Case = 'the neighbouring IPv4 address of a /25'; Family = 'v4p25'; Old = '192.168.1.2'; New = '192.168.1.200'; Message = '*Link ''AB'' IPv4 address ''192.168.1.200'' is not inside the link prefix ''192.168.1.0/25''*' }
            @{ Case = 'a non-canonical IPv4 form (leading zero)'; Family = 'v4'; Old = '192.168.1.2'; New = '192.168.01.2'; Message = '*Link ''AB'' IPv4 address ''192.168.01.2'' is not inside the link prefix*' }
            @{ Case = 'upper-case IPv6'; Family = 'v6'; Old = 'fd00:1::2'; New = 'FD00:1::2'; Message = '*Link ''AB'' IPv6 address ''FD00:1::2'' is not inside the link prefix*' }
            @{ Case = 'expanded IPv6'; Family = 'v6'; Old = 'fd00:1::2'; New = 'fd00:1:0:0:0:0:0:2'; Message = '*address ''fd00:1:0:0:0:0:0:2'' is not inside the link prefix ''fd00:1::/64''*' }
            @{ Case = 'an IPv4-mapped IPv6 address'; Family = 'v6'; Old = 'fd00:1::2'; New = '::ffff:192.168.1.2'; Message = '*Link ''AB'' IPv6 address ''::ffff:192.168.1.2'' is not inside the link prefix ''fd00:1::/64''*' }
            @{ Case = 'an address with a trailing space'; Family = 'v4'; Old = '192.168.1.2'; New = '192.168.1.2 '; Message = '*address ''192.168.1.2 '' is not inside the link prefix*' }
            @{ Case = 'an empty address'; Family = 'v4'; Old = '192.168.1.2'; New = ''; Message = '*Link ''AB'' IPv4 address '''' is not inside the link prefix*' }
            @{ Case = 'an IPv6 address with a zone id'; Family = 'v6'; Old = 'fd00:1::2'; New = 'fd00:1::2%3'; Message = '*Link ''AB'' IPv6 address ''fd00:1::2%3'' is not inside the link prefix ''fd00:1::/64''*' }
            @{ Case = 'an IPv4 address with a zone id'; Family = 'v4'; Old = '192.168.1.2'; New = '192.168.1.2%3'; Message = '*Link ''AB'' IPv4 address ''192.168.1.2%3'' is not inside the link prefix ''192.168.1.0/24''*' }
        ) {
            $prefix = if ($Family -eq 'v4p25') { '192.168.1.0/25' } elseif ($Family -eq 'v4') { '192.168.1.0/24' } else { 'fd00:1::/64' }
            $forged = $null
            $oldPrefix = if ($Family -eq 'v6') { 'fd00:1::/64' } else { '192.168.1.0/24' }
            $key = if ($Family -eq 'v6') { 'ipv6Prefix' } else { 'ipv4Prefix' }
            $forged = & $script:Forge10 ('"{0}":"{1}"' -f $key, $oldPrefix) ('"{0}":"{1}"' -f $key, $prefix) {
                param($plan)
                $link = @($plan.Links | Where-Object Pair -ceq 'AB')[0]
                if ($key -eq 'ipv4Prefix') { $link.IPv4Prefix = $prefix } else { $link.IPv6Prefix = $prefix }
            }
            # A second pass moves the address itself, so the prefix text and the address text are each forged exactly once.
            $plan = $forged.Plan
            $token = '"address":"{0}"' -f $Old
            $plan.CanonicalJson.Contains($token) | Should -BeTrue
            $plan.CanonicalJson = $plan.CanonicalJson.Replace($token, ('"address":"{0}"' -f ($New.Replace('\', '\\'))))
            foreach ($entry in @($plan.Entries | Where-Object Address -ceq $Old)) { $entry.Address = $New }
            $plan.AddressPlanSha256 = (& $script:Sha10 $plan.CanonicalJson)
            $forged.Topology.AddressPlanSha256 = $plan.AddressPlanSha256
            { & $script:Rules10 $forged } | Should -Throw $Message
        }

        It 'rejects an entry whose link is not exactly one plan link: <Case>' -ForEach @(
            @{ Case = 'an unknown link'; NewLink = 'ZZ'; Message = '*names link ''ZZ'', which is not exactly one plan link; refusing to generate firewall rules.*' }
            @{ Case = 'the link in another case'; NewLink = 'ab'; Message = '*names link ''ab'', which is not exactly one plan link*' }
            @{ Case = 'an empty link'; NewLink = ''; Message = '*names link '''', which is not exactly one plan link*' }
        ) {
            $new = $script:EntryA0.Replace('"link":"AB"', ('"link":"{0}"' -f $NewLink))
            $forged = & $script:Forge10 $script:EntryA0 $new { param($plan) @($plan.Entries | Where-Object { $_.Address -ceq '192.168.1.1' })[0].Link = $NewLink }
            { & $script:Rules10 $forged } | Should -Throw $Message
        }

        It 'rejects a plan that lists the same link twice' {
            $dup = ',{"ipv4Prefix":"192.168.1.0/24","ipv6Prefix":"fd00:1::/64","link":"AB","number":1}'
            $forged = & $script:Forge10 '"number":3}],"schema"' ('"number":3}' + $dup + '],"schema"') { param($plan) $plan.Links = @($plan.Links) + @($plan.Links[0]) }
            { & $script:Rules10 $forged } | Should -Throw '*names link ''AB'', which is not exactly one plan link*'
        }

        It 'rejects an entry whose family is not IPv4 or IPv6: <Family>' -ForEach @(
            @{ Family = 'IPv5' }
            @{ Family = 'ipv4' }
            @{ Family = '' }
        ) {
            $new = $script:EntryA0.Replace('"family":"IPv4"', ('"family":"{0}"' -f $Family))
            $forged = & $script:Forge10 $script:EntryA0 $new { param($plan) @($plan.Entries | Where-Object { $_.Address -ceq '192.168.1.1' })[0].Family = $Family }
            { & $script:Rules10 $forged } | Should -Throw ('*Address plan entry for link ''AB'' has family ''{0}''; refusing to generate firewall rules.*' -f $Family)
        }

        It 'rejects an IPv4-mapped address labelled IPv4' {
            $new = $script:EntryA0.Replace('"address":"192.168.1.1"', '"address":"::ffff:192.168.1.1"')
            $forged = & $script:Forge10 $script:EntryA0 $new { param($plan) @($plan.Entries | Where-Object { $_.Address -ceq '192.168.1.1' })[0].Address = '::ffff:192.168.1.1' }
            { & $script:Rules10 $forged } | Should -Throw '*Link ''AB'' IPv4 address ''::ffff:192.168.1.1'' is not inside the link prefix ''192.168.1.0/24''*'
        }

        It 'rejects an IPv6 address labelled IPv4 and an IPv4 address labelled IPv6' {
            $v4InV6 = '{"address":"fd00:1::1","family":"IPv6","index":0,"link":"AB","prefixLength":64,"source":"Derived","vm":"A"}'
            $forged = & $script:Forge10 $v4InV6 $v4InV6.Replace('"family":"IPv6"', '"family":"IPv4"') { param($plan) @($plan.Entries | Where-Object { $_.Address -ceq 'fd00:1::1' })[0].Family = 'IPv4' }
            { & $script:Rules10 $forged } | Should -Throw '*Link ''AB'' IPv4 address ''fd00:1::1'' is not inside the link prefix ''192.168.1.0/24''*'
            $forged = & $script:Forge10 $script:EntryA0 $script:EntryA0.Replace('"family":"IPv4"', '"family":"IPv6"') { param($plan) @($plan.Entries | Where-Object { $_.Address -ceq '192.168.1.1' })[0].Family = 'IPv6' }
            { & $script:Rules10 $forged } | Should -Throw '*Link ''AB'' IPv6 address ''192.168.1.1'' is not inside the link prefix ''fd00:1::/64''*'
        }

        It 'accepts a plan whose entries moved into a new valid prefix with the link: <Case>' -ForEach @(
            @{ Case = 'IPv4 10.77.1.0/24'; Family = 'v4'; NewPrefix = '10.77.1.0/24'; Rebase = @{ '192.168.1.1' = '10.77.1.1'; '192.168.1.11' = '10.77.1.11'; '192.168.1.2' = '10.77.1.2'; '192.168.1.12' = '10.77.1.12' }; Local = @('10.77.1.1', '10.77.1.11', 'fd00:1::1', 'fd00:1::1:1'); Remote = @('10.77.1.0/24', 'fd00:1::/64') }
            @{ Case = 'IPv4 neighbour of the management subnet'; Family = 'v4'; NewPrefix = '192.168.249.0/24'; Rebase = @{ '192.168.1.1' = '192.168.249.1'; '192.168.1.11' = '192.168.249.11'; '192.168.1.2' = '192.168.249.2'; '192.168.1.12' = '192.168.249.12' }; Local = @('192.168.249.1', '192.168.249.11', 'fd00:1::1', 'fd00:1::1:1'); Remote = @('192.168.249.0/24', 'fd00:1::/64') }
            @{ Case = 'IPv6 fd00:9::/64'; Family = 'v6'; NewPrefix = 'fd00:9::/64'; Rebase = @{ 'fd00:1::1' = 'fd00:9::1'; 'fd00:1::1:1' = 'fd00:9::1:1'; 'fd00:1::2' = 'fd00:9::2'; 'fd00:1::1:2' = 'fd00:9::1:2' }; Local = @('192.168.1.1', '192.168.1.11', 'fd00:9::1', 'fd00:9::1:1'); Remote = @('192.168.1.0/24', 'fd00:9::/64') }
        ) {
            $forged = & $script:Forge $Family $NewPrefix $NewPrefix $Rebase
            $rule = @(@(& $script:Generate $forged) | Where-Object name -ceq 'ctsRel-ctsTraffic-TCP-4444-AB')[0]
            @($rule.localAddress) | Should -Be $Local
            @($rule.remoteAddress) | Should -Be $Remote
        }

        It 'accepts the last address of a narrower prefix and rejects the first address after it' {
            $edge = & $script:Forge 'v4' '192.168.1.0/25' '192.168.1.0/25' @{ '192.168.1.2' = '192.168.1.127' }
            { & $script:Generate $edge } | Should -Not -Throw
            $past = & $script:Forge 'v4' '192.168.1.0/25' '192.168.1.0/25' @{ '192.168.1.2' = '192.168.1.128' }
            { & $script:Generate $past } | Should -Throw '*address ''192.168.1.128'' is not inside the link prefix ''192.168.1.0/25''*'
        }

        It 'still accepts the default plan of a <Count>-VM lab for every VM' -ForEach @(
            @{ Count = 2 }, @{ Count = 3 }, @{ Count = 4 }, @{ Count = 5 }
        ) {
            $definition = New-CtsTestLab -VmCount $Count -Ipv4Count 2 -Ipv6Count 2
            $topology = Get-CtsLabTopology -Definition $definition -VmCount $Count
            $names = @($topology.Vms | ForEach-Object { $_.Name })
            $names.Count | Should -Be $Count
            foreach ($name in $names) {
                { Get-CtsGuestFirewallRules -Definition $definition -Topology $topology -VmName $name } | Should -Not -Throw
            }
        }

        Context 'Test-CtsFirewallAddressInPrefix' {
            It 'answers <Expected> for address <Address> in prefix <Prefix> and never throws' -ForEach @(
                @{ Address = '192.168.1.5'; Prefix = '192.168.1.0/24'; Expected = $true }
                @{ Address = '192.168.1.255'; Prefix = '192.168.1.0/24'; Expected = $true }
                @{ Address = '192.168.2.5'; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = '192.168.1.127'; Prefix = '192.168.1.0/25'; Expected = $true }
                @{ Address = '192.168.1.128'; Prefix = '192.168.1.0/25'; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = '192.168.1.5/32'; Expected = $true }
                @{ Address = '192.168.1.6'; Prefix = '192.168.1.5/32'; Expected = $false }
                @{ Address = 'fd00:1::5'; Prefix = 'fd00:1::/64'; Expected = $true }
                @{ Address = 'fd00:1:0:1::5'; Prefix = 'fd00:1::/64'; Expected = $false }
                @{ Address = 'fd00:2::5'; Prefix = 'fd00:1::/64'; Expected = $false }
                @{ Address = 'fd00:1::5'; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = 'fd00:1::/64'; Expected = $false }
                @{ Address = '::ffff:192.168.1.5'; Prefix = '::ffff:192.168.1.0/120'; Expected = $false }
                @{ Address = '::ffff:192.168.1.5'; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = 'FD00:1::5'; Prefix = 'fd00:1::/64'; Expected = $false }
                @{ Address = '192.168.01.5'; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = '192.168.1.5 '; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = '192.168.1.5%2'; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = 'fd00:1::2%3'; Prefix = 'fd00:1::/64'; Expected = $false }
                @{ Address = 'fd00:1::2'; Prefix = 'fd00:1::/64'; Expected = $true }
                @{ Address = 'fd00:1::2%0'; Prefix = 'fd00:1::/64'; Expected = $false }
                @{ Address = 'fd00:1::2%'; Prefix = 'fd00:1::/64'; Expected = $false }
                @{ Address = 'fe80::1%12'; Prefix = 'fe80::/64'; Expected = $false }
                @{ Address = 'fe80::1'; Prefix = 'fe80::/64'; Expected = $true }
                @{ Address = 'fd00:1::2%eth0'; Prefix = 'fd00:1::/64'; Expected = $false }
                @{ Address = ''; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = '192.168.1.0/0'; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = '192.168.1.0/33'; Expected = $false }
                @{ Address = 'fd00:1::5'; Prefix = 'fd00:1::/129'; Expected = $false }
                @{ Address = 'fd00:1::'; Prefix = 'fd00:1::/129'; Expected = $false }
                @{ Address = '192.168.1.0'; Prefix = '192.168.1.0/33'; Expected = $false }
                @{ Address = '0.0.0.5'; Prefix = '::/8'; Expected = $false }
                @{ Address = '::5'; Prefix = '0.0.0.0/8'; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = "192.168.1.0/24`n"; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = 'garbage'; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = ''; Expected = $false }
                @{ Address = $null; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = $null; Expected = $false }
                @{ Address = 5; Prefix = '192.168.1.0/24'; Expected = $false }
                @{ Address = '192.168.1.5'; Prefix = 24; Expected = $false }
            ) {
                $result = InModuleScope CtsReliability -Parameters @{ A = $Address; P = $Prefix } { param($A, $P) Test-CtsFirewallAddressInPrefix $A $P }
                $result | Should -BeOfType ([bool])
                $result | Should -Be $Expected
            }
        }
    }
    Context 'determinism' {
        It 'gives byte-identical output for the same inputs and for any input ordering' {
            $ports = @(@{ Protocol = 'UDP'; Port = 5000; LinkLocal = $true }, @{ Protocol = 'TCP'; Port = 4445 }, @{ Protocol = 'tcp'; Port = 4444 }, @{ Protocol = 'TCP'; Port = 4444; LinkLocal = $true })
            $reverse = @($ports[3], $ports[2], $ports[1], $ports[0])
            $a = Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $script:Top3N -VmName 'ctsRel-A' -Ports $ports -IcmpLinkLocal | ConvertTo-Json -Depth 6
            $b = Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $script:Top3N -VmName 'ctsRel-A' -Ports $ports -IcmpLinkLocal | ConvertTo-Json -Depth 6
            $b | Should -BeExactly $a
            (Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $script:Top3N -VmName 'ctsRel-A' -Ports $reverse -IcmpLinkLocal | ConvertTo-Json -Depth 6) | Should -BeExactly $a

            $shuffled = Copy-Deep $script:Top3N
            $shuffled.Vms = @($shuffled.Vms[2], $shuffled.Vms[0], $shuffled.Vms[1])
            foreach ($vm in $shuffled.Vms) {
                $nics = @($vm.TestNics); [Array]::Reverse($nics); $vm.TestNics = $nics
                foreach ($nic in $vm.TestNics) { $addresses = @($nic.Addresses); [Array]::Reverse($addresses); $nic.Addresses = $addresses }
            }
            (Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $shuffled -VmName 'ctsRel-A' -Ports $reverse -IcmpLinkLocal | ConvertTo-Json -Depth 6) | Should -BeExactly $a
        }

        It 'sorts rules by name ordinally, and addresses ordinally within a rule' {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $script:Top3N -VmName 'ctsRel-C' -Ports @(@{ Protocol = 'UDP'; Port = 9; LinkLocal = $true }, @{ Protocol = 'TCP'; Port = 10 }, @{ Protocol = 'TCP'; Port = 9 }) -IcmpLinkLocal)
            $names = @($rules.name | Where-Object { $_ -ne 'ctsRel-WinRM-HTTP' })
            $names | Should -BeExactly (Sort-Ordinal $names)
            $rules[-1].name | Should -BeExactly 'ctsRel-WinRM-HTTP'
            foreach ($rule in $rules) {
                @($rule.localAddress) | Should -BeExactly (Sort-Ordinal $rule.localAddress)
                @($rule.remoteAddress) | Should -BeExactly (Sort-Ordinal $rule.remoteAddress)
            }
        }

        It 'only generates names that the owned-name grammar accepts, except WinRM' {
            $rules = @(Get-CtsGuestFirewallRules -Definition $script:Def3N -Topology $script:Top3N -VmName 'ctsRel-B' -Ports @(@{ Protocol = 'UDP'; Port = 65535; LinkLocal = $true }, @{ Protocol = 'TCP'; Port = 1 }) -IcmpLinkLocal)
            foreach ($rule in $rules) { Test-CtsOwnedFirewallRuleName -Name $rule.name | Should -Be ($rule.name -cne 'ctsRel-WinRM-HTTP') -Because $rule.name }
        }
    }
}

Describe 'Test-CtsGuestFirewallPortSpec and ConvertTo-CtsGuestFirewallPortSpec' {
    It 'accepts <Case>' -ForEach @(
        @{ Case = 'an empty list'; Ports = @() }
        @{ Case = 'a null list'; Ports = $null }
        @{ Case = 'TCP and UDP, any case'; Ports = @(@{ Protocol = 'TCP'; Port = 4444 }, @{ Protocol = 'udp'; Port = 5000 }, @{ Protocol = 'Tcp'; Port = 1 }) }
        @{ Case = 'the port range ends'; Ports = @(@{ Protocol = 'TCP'; Port = 1 }, @{ Protocol = 'TCP'; Port = 65535 }) }
        @{ Case = 'canonical digit strings'; Ports = @(@{ Protocol = 'TCP'; Port = '4444' }, @{ Protocol = 'TCP'; Port = '65535' }) }
        @{ Case = 'a long port'; Ports = @(@{ Protocol = 'TCP'; Port = [long]4444 }) }
        @{ Case = 'LinkLocal booleans'; Ports = @(@{ Protocol = 'TCP'; Port = 4444; LinkLocal = $true }, @{ Protocol = 'UDP'; Port = 4444; LinkLocal = $false }) }
        @{ Case = 'objects as well as dictionaries'; Ports = @([pscustomobject]@{ Protocol = 'TCP'; Port = 4444; LinkLocal = $true }) }
    ) {
        @(Test-CtsGuestFirewallPortSpec -Ports $Ports).Count | Should -Be 0
        { ConvertTo-CtsGuestFirewallPortSpec -Ports $Ports } | Should -Not -Throw
    }

    It 'reports a problem naming <Expect> for <Case>, and never throws' -ForEach @(
        @{ Case = 'port 0'; Ports = @(@{ Protocol = 'TCP'; Port = 0 }); Expect = 'Ports[0].Port' }
        @{ Case = 'port 65536'; Ports = @(@{ Protocol = 'TCP'; Port = 65536 }); Expect = 'Ports[0].Port' }
        @{ Case = 'port -1'; Ports = @(@{ Protocol = 'TCP'; Port = -1 }); Expect = 'Ports[0].Port' }
        @{ Case = 'a fractional port'; Ports = @(@{ Protocol = 'TCP'; Port = 4444.5 }); Expect = 'Ports[0].Port' }
        @{ Case = 'a string port with a leading zero'; Ports = @(@{ Protocol = 'TCP'; Port = '04444' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a string port with a trailing newline'; Ports = @(@{ Protocol = 'TCP'; Port = "4444`n" }); Expect = 'Ports[0].Port' }
        @{ Case = 'a string port with a space'; Ports = @(@{ Protocol = 'TCP'; Port = ' 4444' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a hex string port'; Ports = @(@{ Protocol = 'TCP'; Port = '0x115C' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a six-digit string port'; Ports = @(@{ Protocol = 'TCP'; Port = '100000' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a string port just over the range'; Ports = @(@{ Protocol = 'TCP'; Port = '65536' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a five-digit string port over the range'; Ports = @(@{ Protocol = 'TCP'; Port = '99999' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a wildcard port'; Ports = @(@{ Protocol = 'TCP'; Port = '*' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a non-numeric port'; Ports = @(@{ Protocol = 'TCP'; Port = 'abc' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a null port'; Ports = @(@{ Protocol = 'TCP'; Port = $null }); Expect = 'Ports[0].Port' }
        @{ Case = 'a missing port'; Ports = @(@{ Protocol = 'TCP' }); Expect = 'Ports[0].Port' }
        @{ Case = 'a boolean port'; Ports = @(@{ Protocol = 'TCP'; Port = $true }); Expect = 'Ports[0].Port' }
        @{ Case = 'protocol ICMP'; Ports = @(@{ Protocol = 'ICMP'; Port = 7 }); Expect = 'Ports[0].Protocol' }
        @{ Case = 'protocol TCPX'; Ports = @(@{ Protocol = 'TCPX'; Port = 7 }); Expect = 'Ports[0].Protocol' }
        @{ Case = 'a padded protocol'; Ports = @(@{ Protocol = ' TCP'; Port = 7 }); Expect = 'Ports[0].Protocol' }
        @{ Case = 'an empty protocol'; Ports = @(@{ Protocol = ''; Port = 7 }); Expect = 'Ports[0].Protocol' }
        @{ Case = 'a null protocol'; Ports = @(@{ Protocol = $null; Port = 7 }); Expect = 'Ports[0].Protocol' }
        @{ Case = 'a missing protocol'; Ports = @(@{ Port = 7 }); Expect = 'Ports[0].Protocol' }
        @{ Case = 'a numeric protocol'; Ports = @(@{ Protocol = 6; Port = 7 }); Expect = 'Ports[0].Protocol' }
        @{ Case = 'a non-boolean LinkLocal string'; Ports = @(@{ Protocol = 'TCP'; Port = 7; LinkLocal = 'yes' }); Expect = 'Ports[0].LinkLocal' }
        @{ Case = 'a non-boolean LinkLocal number'; Ports = @(@{ Protocol = 'TCP'; Port = 7; LinkLocal = 1 }); Expect = 'Ports[0].LinkLocal' }
        @{ Case = 'an unknown member'; Ports = @(@{ Protocol = 'TCP'; Port = 7; Extra = 1 }); Expect = 'unknown member' }
        @{ Case = 'a member with the wrong case'; Ports = @(@{ protocol = 'TCP'; port = 7 }); Expect = 'unknown member' }
        @{ Case = 'a null entry'; Ports = @($null); Expect = 'Ports[0] must be an object' }
        @{ Case = 'a string entry'; Ports = @('TCP:4444'); Expect = 'Ports[0] must be an object' }
        @{ Case = 'a number entry'; Ports = @(4444); Expect = 'Ports[0] must be an object' }
    ) {
        $problems = @(Test-CtsGuestFirewallPortSpec -Ports $Ports)
        $problems.Count | Should -BeGreaterThan 0
        ($problems -join ' ') | Should -Match ([regex]::Escape($Expect))
        { ConvertTo-CtsGuestFirewallPortSpec -Ports $Ports } | Should -Throw '*Unsupported firewall port list*'
    }

    It 'reports every bad entry with its own index' {
        $problems = @(Test-CtsGuestFirewallPortSpec -Ports @(@{ Protocol = 'TCP'; Port = 4444 }, @{ Protocol = 'TCP'; Port = 0 }, $null, @{ Protocol = 'ICMP'; Port = 7 }))
        ($problems -join ' ') | Should -Match ([regex]::Escape('Ports[1].Port'))
        ($problems -join ' ') | Should -Match ([regex]::Escape('Ports[2] must be an object'))
        ($problems -join ' ') | Should -Match ([regex]::Escape('Ports[3].Protocol'))
        ($problems -join ' ') | Should -Not -Match ([regex]::Escape('Ports[0]'))
    }

    It 'keeps control characters of a bad value out of the problem text' {
        $problems = @(Test-CtsGuestFirewallPortSpec -Ports @(@{ Protocol = "TC$([char]27)[31mP`r`nforged"; Port = "4`t4" }))
        $problems.Count | Should -BeGreaterThan 0
        foreach ($problem in $problems) { $problem | Should -Not -Match '[\x00-\x1F\x7F]' }
    }

    It 'returns distinct entries sorted by protocol then numeric port with LinkLocal OR-merged' {
        $result = @(ConvertTo-CtsGuestFirewallPortSpec -Ports @(
                @{ Protocol = 'udp'; Port = '100' }, @{ Protocol = 'TCP'; Port = 100 }, @{ Protocol = 'tcp'; Port = 10; LinkLocal = $true }, @{ Protocol = 'TCP'; Port = 9 },
                @{ Protocol = 'TCP'; Port = 10; LinkLocal = $false }, @{ Protocol = 'UDP'; Port = 100; LinkLocal = $true }, @{ Protocol = 'UDP'; Port = 100 }, @{ Protocol = 'TCP'; Port = 9; LinkLocal = $false }))
        @($result | ForEach-Object { '{0}/{1}/{2}' -f $_.Protocol, $_.Port, $_.LinkLocal }) | Should -BeExactly @('TCP/9/False', 'TCP/10/True', 'TCP/100/False', 'UDP/100/True')
        $result[0].Port | Should -BeOfType [int]
        $result[0].Protocol | Should -BeOfType [string]
        $result[0].LinkLocal | Should -BeOfType [bool]
        @($result[0].PSObject.Properties.Name) | Should -BeExactly @('Protocol', 'Port', 'LinkLocal')
    }

    It 'returns nothing for an empty or null list' {
        @(ConvertTo-CtsGuestFirewallPortSpec -Ports @()).Count | Should -Be 0
        @(ConvertTo-CtsGuestFirewallPortSpec -Ports $null).Count | Should -Be 0
    }

    It 'does not depend on the input order' {
        $items = @(@{ Protocol = 'UDP'; Port = 5000; LinkLocal = $true }, @{ Protocol = 'TCP'; Port = 4445 }, @{ Protocol = 'TCP'; Port = 4444 }, @{ Protocol = 'tcp'; Port = 4444; LinkLocal = $true })
        $reverse = @($items[3], $items[2], $items[1], $items[0])
        (ConvertTo-CtsGuestFirewallPortSpec -Ports $reverse | ConvertTo-Json -Compress) | Should -BeExactly (ConvertTo-CtsGuestFirewallPortSpec -Ports $items | ConvertTo-Json -Compress)
    }

    Context 'the 64-entry cap (SEC-S5-06)' {
        It 'accepts 64 entries and rejects 65 in every entry point, counting duplicates' {
            $ok = @(1..64 | ForEach-Object { @{ Protocol = 'TCP'; Port = 5000 + $_ } })
            $tooMany = @(1..65 | ForEach-Object { @{ Protocol = 'TCP'; Port = 5000 + $_ } })
            $duplicates = @(1..65 | ForEach-Object { @{ Protocol = 'TCP'; Port = 4444 } })
            @(Test-CtsGuestFirewallPortSpec -Ports $ok).Count | Should -Be 0
            @(ConvertTo-CtsGuestFirewallPortSpec -Ports $ok).Count | Should -Be 64
            @(Test-CtsGuestFirewallPortSpec -Ports $tooMany) | Should -Contain 'Ports has 65 entries; the limit is 64.'
            @(Test-CtsGuestFirewallPortSpec -Ports $duplicates) | Should -Contain 'Ports has 65 entries; the limit is 64.'
            { ConvertTo-CtsGuestFirewallPortSpec -Ports $tooMany } | Should -Throw '*Unsupported firewall port list*the limit is 64*'
            { ConvertTo-CtsGuestFirewallPortSpec -Ports $duplicates } | Should -Throw '*the limit is 64*'
            @(Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports $ok | Where-Object name -like 'ctsRel-ctsTraffic-*').Count | Should -Be 64
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports $tooMany } | Should -Throw '*the limit is 64*'
            { Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports $tooMany } | Should -Throw '*the limit is 64*'
        }

        It 'reports the exact count' {
            @(Test-CtsGuestFirewallPortSpec -Ports @(1..100 | ForEach-Object { @{ Protocol = 'UDP'; Port = $_ } })) | Should -Contain 'Ports has 100 entries; the limit is 64.'
        }
    }
    Context 'bounded validation of hostile port items (SEC-S5-11)' {
        It 'rejects an item with 50,000 keys quickly, without listing them' {
            $big = @{ Protocol = 'TCP'; Port = 4444 }
            foreach ($i in 1..50000) { $big["Key$i"] = $i }
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $problems = @(Test-CtsGuestFirewallPortSpec -Ports @($big))
            $watch.Stop()
            $problems | Should -Be @('Ports[0] has 50002 members; the limit is 8.')
            $watch.ElapsedMilliseconds | Should -BeLessThan 1000
        }

        It 'rejects an object with more than 8 properties the same way' {
            $object = [pscustomobject]@{ Protocol = 'TCP'; Port = 4444 }
            foreach ($i in 1..500) { Add-Member -InputObject $object -NotePropertyName "Extra$i" -NotePropertyValue $i }
            @(Test-CtsGuestFirewallPortSpec -Ports @($object)) | Should -Be @('Ports[0] has 502 members; the limit is 8.')
        }

        It 'refuses the oversized item in every entry point' {
            $big = @{ Protocol = 'TCP'; Port = 4444 }
            foreach ($i in 1..1000) { $big["Key$i"] = $i }
            { ConvertTo-CtsGuestFirewallPortSpec -Ports @($big) } | Should -Throw '*Unsupported firewall port list*Ports[[]0[]] has 1002 members; the limit is 8.*'
            { Get-CtsGuestFirewallRules -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports @($big) } | Should -Throw '*has 1002 members; the limit is 8*'
            { Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A' -Ports @($big) } | Should -Throw '*has 1002 members; the limit is 8*'
        }

        It 'lists the members of an item at the limit of 8 and rejects an item with 9 without listing them' {
            $eight = @{ Protocol = 'TCP'; Port = 4444; LinkLocal = $true; E1 = 1; E2 = 2; E3 = 3; E4 = 4; E5 = 5 }
            $nine = @{ Protocol = 'TCP'; Port = 4444; LinkLocal = $true; E1 = 1; E2 = 2; E3 = 3; E4 = 4; E5 = 5; E6 = 6 }
            @(Test-CtsGuestFirewallPortSpec -Ports @($eight) | Sort-Object) | Should -Be @(
                "Ports[0] has unknown member 'E1'.", "Ports[0] has unknown member 'E2'.", "Ports[0] has unknown member 'E3'.",
                "Ports[0] has unknown member 'E4'.", "Ports[0] has unknown member 'E5'.")
            @(Test-CtsGuestFirewallPortSpec -Ports @($nine)) | Should -Be @('Ports[0] has 9 members; the limit is 8.')
        }

        It 'treats a property named Count as an unknown member of the item' {
            $property = [pscustomobject]@{ Protocol = 'TCP'; Port = 4444; Count = 100 }
            @(Test-CtsGuestFirewallPortSpec -Ports @($property)) | Should -Be @("Ports[0] has unknown member 'Count'.")
        }

        It 'counts the members of a dictionary, not the value of a key named Count' {
            $keyed = @{ Protocol = 'TCP'; Port = 4444; Count = 100 }
            @(Test-CtsGuestFirewallPortSpec -Ports @($keyed)) | Should -Be @("Ports[0] has unknown member 'Count'.")
            $hostile = @{ Protocol = 'TCP'; Port = 4444; Count = 1 }
            foreach ($i in 1..50000) { $hostile["Key$i"] = $i }
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $problems = @(Test-CtsGuestFirewallPortSpec -Ports @($hostile))
            $watch.Stop()
            $problems | Should -Be @('Ports[0] has 50003 members; the limit is 8.')
            $watch.ElapsedMilliseconds | Should -BeLessThan 1000
            $text = @{ Protocol = 'TCP'; Port = 4444; Count = 'x' }
            foreach ($i in 1..20) { $text["Key$i"] = $i }
            @(Test-CtsGuestFirewallPortSpec -Ports @($text)) | Should -Be @('Ports[0] has 23 members; the limit is 8.')
        }

        It 'reports a key named Keys as an unknown member, not as the key list' {
            @(Test-CtsGuestFirewallPortSpec -Ports @(@{ Protocol = 'TCP'; Port = 4444; Keys = 'x' })) | Should -Be @("Ports[0] has unknown member 'Keys'.")
            @(Test-CtsGuestFirewallPortSpec -Ports @(@{ Protocol = 'TCP'; Port = 4444; Keys = @('Protocol', 'Port') })) | Should -Be @("Ports[0] has unknown member 'Keys'.")
            @(Test-CtsGuestFirewallPortSpec -Ports @(@{ Protocol = 'TCP'; Port = 4444; Keys = 1; Count = 1 }) | Sort-Object) | Should -Be @("Ports[0] has unknown member 'Count'.", "Ports[0] has unknown member 'Keys'.")
            @(ConvertTo-CtsGuestFirewallPortSpec -Ports @(@{ Protocol = 'TCP'; Port = 4444 })).Count | Should -Be 1
            { ConvertTo-CtsGuestFirewallPortSpec -Ports @(@{ Protocol = 'TCP'; Port = 4444; Keys = 'x' }) } | Should -Throw "*unknown member 'Keys'*"
        }

        It 'rejects a <Kind> with 50,000 keys plus keys named Count and Keys quickly, whatever those keys hold' -ForEach @(
            @{ Kind = 'hashtable'; Count = 1; Keys = 1 }
            @{ Kind = 'ordered dictionary'; Count = 3; Keys = 'x' }
            @{ Kind = 'generic Dictionary[string,object]'; Count = 'x'; Keys = @('Protocol') }
            @{ Kind = 'hashtable'; Count = $null; Keys = $null }
            @{ Kind = 'ordered dictionary'; Count = 100000; Keys = 0 }
        ) {
            $big = switch ($Kind) {
                'hashtable' { @{} }
                'ordered dictionary' { [ordered]@{} }
                default { [System.Collections.Generic.Dictionary[string, object]]::new() }
            }
            $big['Protocol'] = 'TCP'
            $big['Port'] = 4444
            $big['Count'] = $Count
            $big['Keys'] = $Keys
            foreach ($i in 1..50000) { $big["Key$i"] = $i }
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $problems = @(Test-CtsGuestFirewallPortSpec -Ports @($big))
            $watch.Stop()
            $problems | Should -Be @('Ports[0] has 50004 members; the limit is 8.')
            $watch.ElapsedMilliseconds | Should -BeLessThan 1000
            { ConvertTo-CtsGuestFirewallPortSpec -Ports @($big) } | Should -Throw '*Ports[[]0[]] has 50004 members; the limit is 8.*'
        }

        It 'counts the properties of an object that has members named Count and Keys' {
            $object = [pscustomobject]@{ Protocol = 'TCP'; Port = 4444; Count = 1; Keys = 'x' }
            @(Test-CtsGuestFirewallPortSpec -Ports @($object) | Sort-Object) | Should -Be @("Ports[0] has unknown member 'Count'.", "Ports[0] has unknown member 'Keys'.")
            $many = [pscustomobject]@{ Protocol = 'TCP'; Port = 4444; Count = 1; Keys = 'x' }
            foreach ($i in 1..300) { Add-Member -InputObject $many -NotePropertyName "P$i" -NotePropertyValue $i }
            @(Test-CtsGuestFirewallPortSpec -Ports @($many)) | Should -Be @('Ports[0] has 304 members; the limit is 8.')
        }

        It 'still reports the entries after an oversized one' {
            $big = @{ Protocol = 'TCP'; Port = 4444 }
            foreach ($i in 1..20) { $big["Key$i"] = $i }
            @(Test-CtsGuestFirewallPortSpec -Ports @($big, @{ Protocol = 'ICMP'; Port = 1 })) | Should -Be @(
                'Ports[0] has 22 members; the limit is 8.',
                "Ports[1].Protocol 'ICMP' must be TCP or UDP.")
        }

        It 'lists at most 16 problems, then one line with the number left out' {
            $problems = @(Test-CtsGuestFirewallPortSpec -Ports @(1..10 | ForEach-Object { @{} }))
            $problems.Count | Should -Be 17
            $problems[0] | Should -Be "Ports[0].Protocol '' must be TCP or UDP."
            $problems[15] | Should -Be "Ports[7].Port '' must be an integer from 1 through 65535."
            $problems[16] | Should -Be '+4 more problems.'
        }

        It 'adds no extra line at exactly 16 problems and counts one over' {
            @(Test-CtsGuestFirewallPortSpec -Ports @(1..16 | ForEach-Object { 'x' })).Count | Should -Be 16
            @(Test-CtsGuestFirewallPortSpec -Ports @(1..16 | ForEach-Object { 'x' })) | Should -Not -Contain '+0 more problems.'
            $over = @(Test-CtsGuestFirewallPortSpec -Ports @(1..17 | ForEach-Object { 'x' }))
            $over.Count | Should -Be 17
            $over[16] | Should -Be '+1 more problems.'
            $over[15] | Should -Be 'Ports[15] must be an object with Protocol and Port.'
        }

        It 'caps the problems of a 64-entry list and counts the rest' {
            $problems = @(Test-CtsGuestFirewallPortSpec -Ports @(1..64 | ForEach-Object { 'x' }))
            $problems.Count | Should -Be 17
            $problems[16] | Should -Be '+48 more problems.'
        }

        It 'does not let a thrown error or a huge problem list leak into the translator message beyond the cap' {
            $message = ''
            try { ConvertTo-CtsGuestFirewallPortSpec -Ports @(1..64 | ForEach-Object { 'x' }) } catch { $message = $_.Exception.Message }
            $message | Should -BeLike '*+48 more problems.'
            ([regex]::Matches($message, 'must be an object')).Count | Should -Be 16
        }
    }
}

Describe 'Test-CtsOwnedFirewallRuleName' {
    It 'owns <Name>' -ForEach @(
        @{ Name = 'ctsRel-ctsTraffic-TCP-4444-AB' }
        @{ Name = 'ctsRel-ctsTraffic-UDP-1-BC' }
        @{ Name = 'ctsRel-ctsTraffic-TCP-65535-AE' }
        @{ Name = 'ctsRel-ctsTraffic-UDP-5000-LL' }
        @{ Name = 'ctsRel-ctsTraffic-TCP-4444' }
        @{ Name = 'ctsRel-ICMPv4-Echo-AB' }
        @{ Name = 'ctsRel-ICMPv6-Echo-AC' }
        @{ Name = 'ctsRel-ICMPv6-Echo-LL' }
        @{ Name = 'ctsRel-ctsTraffic-TCP' }
        @{ Name = 'ctsRel-ICMPv4-Echo' }
        @{ Name = 'ctsRel-ICMPv6-Echo' }
    ) {
        Test-CtsOwnedFirewallRuleName -Name $Name | Should -BeTrue
    }

    It 'does not own <Why>' -ForEach @(
        @{ Why = 'the management rule'; Name = 'ctsRel-WinRM-HTTP' }
        @{ Why = 'port 0'; Name = 'ctsRel-ctsTraffic-TCP-0-AB' }
        @{ Why = 'port 65536'; Name = 'ctsRel-ctsTraffic-TCP-65536-AB' }
        @{ Why = 'a six-digit port'; Name = 'ctsRel-ctsTraffic-TCP-100000-AB' }
        @{ Why = 'a port with a leading zero'; Name = 'ctsRel-ctsTraffic-TCP-04444-AB' }
        @{ Why = 'a lower-case prefix'; Name = 'ctsrel-ctsTraffic-TCP-4444-AB' }
        @{ Why = 'a lower-case protocol'; Name = 'ctsRel-ctsTraffic-tcp-4444-AB' }
        @{ Why = 'a lower-case link'; Name = 'ctsRel-ctsTraffic-TCP-4444-ab' }
        @{ Why = 'a prefix before an ICMPv6 name'; Name = 'xctsRel-ICMPv6-Echo-AB' }
        @{ Why = 'a prefix before an ICMPv4 name'; Name = 'xctsRel-ICMPv4-Echo-AB' }
        @{ Why = 'a prefix before a traffic name'; Name = 'xctsRel-ctsTraffic-TCP-4444-AB' }
        @{ Why = 'a lower-case ICMPv6 name'; Name = 'ctsRel-icmpv6-echo-AB' }
        @{ Why = 'a lower-case ICMPv6 prefix'; Name = 'ctsrel-ICMPv6-Echo-AB' }
        @{ Why = 'a lower-case ICMPv4 name'; Name = 'ctsRel-icmpv4-echo-AB' }
        @{ Why = 'port 65536 with -LL'; Name = 'ctsRel-ctsTraffic-UDP-65536-LL' }
        @{ Why = 'a lower-case ICMPv6 link-local suffix'; Name = 'ctsRel-ICMPv6-Echo-ll' }
        @{ Why = 'a link outside A..E'; Name = 'ctsRel-ctsTraffic-TCP-4444-AF' }
        @{ Why = 'a three-letter link'; Name = 'ctsRel-ctsTraffic-TCP-4444-ABC' }
        @{ Why = 'a trailing space'; Name = 'ctsRel-ctsTraffic-TCP-4444-AB ' }
        @{ Why = 'a leading space'; Name = ' ctsRel-ctsTraffic-TCP-4444-AB' }
        @{ Why = 'a trailing newline'; Name = "ctsRel-ctsTraffic-TCP-4444-AB`n" }
        @{ Why = 'an embedded newline'; Name = "ctsRel-ICMPv4-Echo`nOther-Rule" }
        @{ Why = 'a prefix only'; Name = 'ctsRel-ctsTraffic-' }
        @{ Why = 'a suffix after -LL'; Name = 'ctsRel-ctsTraffic-TCP-4444-LL-x' }
        @{ Why = 'ICMPv4 link-local'; Name = 'ctsRel-ICMPv4-Echo-LL' }
        @{ Why = 'ICMPv6 link plus -LL'; Name = 'ctsRel-ICMPv6-Echo-AB-LL' }
        @{ Why = 'an unknown protocol'; Name = 'ctsRel-ctsTraffic-ICMP-4444-AB' }
        @{ Why = 'a bare wildcard'; Name = '*' }
        @{ Why = 'a prefix wildcard'; Name = 'ctsRel-*' }
        @{ Why = 'a trailing wildcard'; Name = 'ctsRel-ctsTraffic-TCP-*' }
        @{ Why = 'a single-character wildcard'; Name = 'ctsRel-ICMPv?-Echo' }
        @{ Why = 'a character class'; Name = 'ctsRel-ctsTraffic-TCP-[0-9]' }
        @{ Why = 'a semicolon'; Name = 'ctsRel-ICMPv4-Echo;calc' }
        @{ Why = 'a pipe'; Name = 'ctsRel-ICMPv4-Echo|x' }
        @{ Why = 'a subexpression'; Name = 'ctsRel-ICMPv4-Echo$(calc)' }
        @{ Why = 'a quote'; Name = "ctsRel-ICMPv4-Echo'" }
        @{ Why = 'a backtick'; Name = 'ctsRel-ICMPv4-Echo`n' }
        @{ Why = 'non-ASCII digits'; Name = ('ctsRel-ctsTraffic-TCP-' + ([string][char]0x0664 * 4) + '-AB') }
        @{ Why = 'an empty name'; Name = '' }
        @{ Why = 'an unrelated rule'; Name = 'Core Networking - Echo Request' }
    ) {
        Test-CtsOwnedFirewallRuleName -Name $Name | Should -BeFalse
    }

    It 'returns false, never throws, for a non-string name (<Case>)' -ForEach @(
        @{ Case = 'null'; Value = $null }
        @{ Case = 'number'; Value = 4444 }
        @{ Case = 'array'; Value = @('ctsRel-ICMPv4-Echo') }
        @{ Case = 'object'; Value = [pscustomobject]@{ Name = 'ctsRel-ICMPv4-Echo' } }
    ) {
        { Test-CtsOwnedFirewallRuleName -Name $Value } | Should -Not -Throw
        Test-CtsOwnedFirewallRuleName -Name $Value | Should -BeFalse
    }
}

Describe 'Get-CtsGuestFirewallStaleRuleNames' {
    It 'returns the three legacy names, ordinal-sorted, when nothing else is given' {
        @(Get-CtsGuestFirewallStaleRuleNames) | Should -BeExactly @('ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo', 'ctsRel-ctsTraffic-TCP')
        @(Get-CtsGuestFirewallStaleRuleNames -PlannedRuleNames $null -ExtraNames $null) | Should -BeExactly @('ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo', 'ctsRel-ctsTraffic-TCP')
    }

    It 'adds validated extras, drops duplicates (case-insensitively), sorts ordinally and ignores input order' {
        $extras = @('ctsRel-ctsTraffic-UDP-5000-AB', 'ctsRel-ICMPv6-Echo-LL', 'ctsRel-ctsTraffic-TCP-4444-AB', 'ctsRel-ctsTraffic-UDP-5000-AB', 'ctsRel-ICMPv4-Echo')
        $expected = @('ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo', 'ctsRel-ICMPv6-Echo-LL', 'ctsRel-ctsTraffic-TCP', 'ctsRel-ctsTraffic-TCP-4444-AB', 'ctsRel-ctsTraffic-UDP-5000-AB')
        @(Get-CtsGuestFirewallStaleRuleNames -ExtraNames $extras) | Should -BeExactly $expected
        @(Get-CtsGuestFirewallStaleRuleNames -ExtraNames @($extras[4], $extras[3], $extras[2], $extras[1], $extras[0])) | Should -BeExactly $expected
    }

    It 'never lists a planned rule, whatever the case, whether legacy or an extra' {
        $stale = @(Get-CtsGuestFirewallStaleRuleNames -PlannedRuleNames @('CTSREL-CTSTRAFFIC-TCP', 'ctsRel-ctsTraffic-TCP-4444-AB') -ExtraNames @('ctsRel-ctsTraffic-TCP-4444-AB', 'ctsRel-ctsTraffic-TCP-4445-AB'))
        $stale | Should -BeExactly @('ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo', 'ctsRel-ctsTraffic-TCP-4445-AB')
    }

    It 'throws for an extra outside the owned grammar: <Name>' -ForEach @(
        @{ Name = '*' }, @{ Name = 'ctsRel-*' }, @{ Name = 'ctsRel-ctsTraffic-TCP-*' }, @{ Name = 'ctsRel-WinRM-HTTP' }, @{ Name = 'Block-All' }, @{ Name = '' }
        @{ Name = 'ctsrel-ctsTraffic-tcp-4444-AB' }, @{ Name = "ctsRel-ICMPv4-Echo`n" }, @{ Name = 'ctsRel-ctsTraffic-TCP-65536-AB' }
    ) {
        { Get-CtsGuestFirewallStaleRuleNames -ExtraNames @('ctsRel-ICMPv4-Echo-AB', $Name) } | Should -Throw '*not an owned ctsRel rule name*'
    }

    It 'is not widened by the planned list: an unowned planned name does not become removable' {
        @(Get-CtsGuestFirewallStaleRuleNames -PlannedRuleNames @('Block-All', '*')) | Should -BeExactly @('ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo', 'ctsRel-ctsTraffic-TCP')
    }

    It 'lists no planned or WinRM rule in a configuration, and adds the extras' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A' -StaleRuleNames @('ctsRel-ctsTraffic-UDP-5000-AB', 'ctsRel-ctsTraffic-TCP-4444-AB')
        @($c.firewall.staleRuleNames) | Should -BeExactly @('ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo', 'ctsRel-ctsTraffic-TCP', 'ctsRel-ctsTraffic-UDP-5000-AB')
        foreach ($name in $c.firewall.staleRuleNames) { @($c.firewall.rules.name) | Should -Not -Contain $name }
        { Get-CtsGuestConfiguration -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A' -StaleRuleNames @('ctsRel-*') } | Should -Throw '*not an owned*'
    }
}

Describe 'Get-CtsGuestNicAddresses and the configuration address lists' {
    It 'returns the addresses sorted by family then index, whatever the order given' {
        $entries = @(
            [pscustomobject]@{ Family = 'IPv6'; Index = 1; Address = 'fd00:1::1:1' }, [pscustomobject]@{ Family = 'IPv4'; Index = 10; Address = '192.168.1.10' }
            [pscustomobject]@{ Family = 'IPv6'; Index = 0; Address = 'fd00:1::1' }, [pscustomobject]@{ Family = 'IPv4'; Index = 2; Address = '192.168.1.2' }, [pscustomobject]@{ Family = 'IPv4'; Index = 0; Address = '192.168.1.1' })
        $nic = [pscustomobject]@{ Name = 'NIC-AB'; Addresses = $entries }
        @(Get-CtsGuestNicAddresses -Nic $nic | ForEach-Object Address) | Should -BeExactly @('192.168.1.1', '192.168.1.2', '192.168.1.10', 'fd00:1::1', 'fd00:1::1:1')
    }

    It 'throws when the Addresses property is <Case>' -ForEach @(
        @{ Case = 'absent'; Nic = [pscustomobject]@{ Name = 'NIC-X' } }
        @{ Case = 'null'; Nic = [pscustomobject]@{ Name = 'NIC-X'; Addresses = $null } }
        @{ Case = 'empty'; Nic = [pscustomobject]@{ Name = 'NIC-X'; Addresses = @() } }
    ) {
        { Get-CtsGuestNicAddresses -Nic $Nic } | Should -Throw '*no planned addresses*'
    }

    It 'adds ipv4Addresses and ipv6Addresses to the adapters and keeps the scalar fields' {
        $d = New-CtsTestLab -VmCount 2 -Ipv4Count 2 -Ipv6Count 2
        $t = Get-CtsLabTopology -Definition $d -VmCount 2
        $c = Get-CtsGuestConfiguration -Definition $d -Topology $t -VmName 'ctsRel-A'
        $mgmt = $c.adapters[0]
        @($mgmt.ipv4Addresses) | Should -BeExactly @('192.168.250.1/24')
        @($mgmt.ipv6Addresses).Count | Should -Be 0
        $mgmt.ipv4 | Should -Be '192.168.250.1'
        $test = $c.adapters[1]
        @($test.ipv4Addresses).Count | Should -Be 2
        @($test.ipv6Addresses).Count | Should -Be 2
        $test.ipv4Addresses[0] | Should -BeExactly '192.168.1.1/24'
        $test.ipv6Addresses[0] | Should -BeExactly 'fd00:1::1/64'
        foreach ($a in $test.ipv4Addresses) { $a | Should -Match '^192\.168\.1\.\d+/24$' }
        foreach ($a in $test.ipv6Addresses) { $a | Should -Match '^fd00:1::[0-9a-f:]+/64$' }
        $test.ipv4 | Should -Be '192.168.1.1'
        $test.ipv6 | Should -Be 'fd00:1::1'
        $test.ipv4Prefix | Should -Be 24
        $test.ipv6Prefix | Should -Be 64
    }

    It 'shapes firewall as exactly group, rules, staleRuleNames and disableBuiltinWinRMRules and survives JSON' {
        $c = Get-CtsGuestConfiguration -Definition $script:Def -Topology $script:Top2 -VmName 'ctsRel-A'
        @($c.firewall.Keys) | Should -BeExactly @('group', 'rules', 'staleRuleNames', 'disableBuiltinWinRMRules')
        $c.firewall.group | Should -BeExactly 'ctsTraffic Reliability'
        $c.firewall.disableBuiltinWinRMRules | Should -BeTrue
        $j = $c | ConvertTo-Json -Depth 8 | ConvertFrom-Json
        @($j.firewall.staleRuleNames) | Should -BeExactly @('ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo', 'ctsRel-ctsTraffic-TCP')
        @($j.firewall.rules.name) | Should -BeExactly @($c.firewall.rules.name)
        @($j.adapters[1].ipv4Addresses) | Should -BeExactly @('192.168.1.1/24')
    }
}

Describe 'Guest script: stale and unplanned firewall rules (mocked NetSecurity)' {
    BeforeAll {
        $script:Lab = 'ctsTraffic Reliability'
        $script:Winrm = 'ctsRel-WinRM-HTTP'
        function New-FakeRule([string]$Name, [string]$Group = $script:Lab, [string]$Protocol = 'TCP', [string]$LocalPort = '4444', [string[]]$Local = @('192.168.1.1'), [string[]]$Remote = @('192.168.1.0/24')) {
            return [pscustomobject]@{ Name = $Name; Enabled = 'True'; Group = $Group; Direction = 'Inbound'; Action = 'Allow'; Profile = 'Any'
                Protocol = $Protocol; LocalPort = $LocalPort; IcmpType = ''; LocalAddress = $Local; RemoteAddress = $Remote }
        }
        function New-RuleDefinition([string]$Name) {
            return [pscustomobject]@{ name = $Name; displayName = $Name; group = $script:Lab; direction = 'Inbound'; action = 'Allow'; profile = 'Any'
                protocol = 'TCP'; localPort = '4444'; icmpType = $null; localAddress = @('192.168.1.1'); remoteAddress = @('192.168.1.0/24') }
        }
        function Add-Fake([string]$Name, [string]$Group = $script:Lab) { $script:Fw[$Name] = New-FakeRule -Name $Name -Group $Group }
    }

    BeforeEach {
        $script:Fw = [ordered]@{}
        $script:WildcardSeen = [System.Collections.Generic.List[string]]::new()
        $script:QueriedNames = [System.Collections.Generic.List[string]]::new()
        Mock Get-NetFirewallRule {
            if ($Group) { return @($script:Fw.Values | Where-Object { $_.Group -eq $Group }) }
            if ($Name) {
                $key = [string]@($Name)[0]
                $script:QueriedNames.Add($key)
                if ($key -match '[*?\[]') { $script:WildcardSeen.Add($key) }
                if ($script:Fw.Contains($key)) { return $script:Fw[$key] }
                return $null
            }
        }
        Mock Get-NetFirewallPortFilter { $e = $AssociatedNetFirewallRule; [pscustomobject]@{ Protocol = $e.Protocol; LocalPort = $(if ($e.LocalPort) { $e.LocalPort } else { 'Any' }); IcmpType = $(if ($e.IcmpType) { $e.IcmpType } else { 'Any' }) } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Get-NetFirewallApplicationFilter { [pscustomobject]@{ Program = 'Any'; Package = $null } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Get-NetFirewallServiceFilter { [pscustomobject]@{ Service = 'Any' } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Get-NetFirewallInterfaceFilter { [pscustomobject]@{ InterfaceAlias = 'Any' } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Get-NetFirewallAddressFilter { $e = $AssociatedNetFirewallRule; [pscustomobject]@{ LocalAddress = $e.LocalAddress; RemoteAddress = $e.RemoteAddress } } -RemoveParameterType AssociatedNetFirewallRule
        Mock Remove-NetFirewallRule { foreach ($n in $Name) { $script:Fw.Remove($n) } }
        Mock Disable-NetFirewallRule { }
        Mock New-NetFirewallRule {
            $script:Fw[$Name] = [pscustomobject]@{ Name = $Name; Enabled = 'True'; Group = $Group; Direction = $Direction; Action = $Action; Profile = $Profile
                Protocol = $Protocol; LocalPort = $LocalPort; IcmpType = $IcmpType; LocalAddress = @($LocalAddress); RemoteAddress = @($RemoteAddress) }
        }
    }

    Context 'Firewall:StaleRules' {
        It 'removes only the exactly listed rules that are in the lab group, by name, and is then Compliant' {
            Add-Fake 'ctsRel-ctsTraffic-TCP'
            Add-Fake 'ctsRel-ICMPv4-Echo'
            Add-Fake 'ctsRel-ICMPv6-Echo' -Group 'Some Other Group'
            Add-Fake $script:Winrm
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @('ctsRel-ctsTraffic-TCP', 'ctsRel-ICMPv6-Echo', 'ctsRel-ctsTraffic-UDP-1-AB') } }
            $r = Get-Item1 (Invoke-Script $cfg $false) 'Firewall:StaleRules'
            $r.status | Should -Be 'Changed'
            @($r.before) | Should -BeExactly @('ctsRel-ctsTraffic-TCP')
            @($script:Fw.Keys) | Should -BeExactly @('ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo', $script:Winrm)
            Should -Invoke Remove-NetFirewallRule -Times 1 -Exactly
            Should -Invoke Remove-NetFirewallRule -Times 1 -Exactly -ParameterFilter { $Name -ceq 'ctsRel-ctsTraffic-TCP' }
            (Get-Item1 (Invoke-Script $cfg $false) 'Firewall:StaleRules').status | Should -Be 'Compliant'
        }

        It 'does not remove a listed rule whose group differs only by case or by an invisible character' -ForEach @(@{ Group = 'CTSTRAFFIC RELIABILITY' }, @{ Group = ('ctsTraffic' + [char]0x200B + ' Reliability') }) {
            Add-Fake 'ctsRel-ctsTraffic-TCP' -Group $Group
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @('ctsRel-ctsTraffic-TCP') } }
            (Get-Item1 (Invoke-Script $cfg $false) 'Firewall:StaleRules').status | Should -Be 'Compliant'
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
        }

        It 'changes nothing in a dry run' {
            Add-Fake 'ctsRel-ctsTraffic-TCP'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @('ctsRel-ctsTraffic-TCP') } }
            (Get-Item1 (Invoke-Script $cfg $true) 'Firewall:StaleRules').status | Should -Be 'WouldChange'
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            @($script:Fw.Keys) | Should -BeExactly @('ctsRel-ctsTraffic-TCP')
        }

        It 'does not touch a rule that is not in the lab group even when it is listed' {
            Add-Fake 'ctsRel-ICMPv4-Echo' -Group 'Core Networking'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @('ctsRel-ICMPv4-Echo') } }
            (Get-Item1 (Invoke-Script $cfg $false) 'Firewall:StaleRules').status | Should -Be 'Compliant'
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            @($script:Fw.Keys) | Should -BeExactly @('ctsRel-ICMPv4-Echo')
        }

        It 'refuses wildcard name <Pattern>: Failed, nothing removed (also a legitimate name listed before it), nothing queried with the pattern' -ForEach @(
            @{ Pattern = '*' }, @{ Pattern = 'ctsRel-*' }, @{ Pattern = 'ctsRel-ctsTraffic-TCP*' }, @{ Pattern = 'ctsRel-ICMPv?-Echo' }, @{ Pattern = 'ctsRel-ctsTraffic-TCP-[0-9]*' }
        ) {
            Add-Fake 'ctsRel-ctsTraffic-TCP'
            Add-Fake 'ctsRel-ICMPv4-Echo'
            Add-Fake $script:Winrm
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @('ctsRel-ctsTraffic-TCP', $Pattern) } }
            foreach ($dryRun in $true, $false) {
                $r = Get-Item1 (Invoke-Script $cfg $dryRun) 'Firewall:StaleRules'
                $r.status | Should -Be 'Failed'
                $r.error | Should -BeLike '*wildcard*'
            }
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            @($script:Fw.Keys) | Should -BeExactly @('ctsRel-ctsTraffic-TCP', 'ctsRel-ICMPv4-Echo', $script:Winrm)
            $script:WildcardSeen.Count | Should -Be 0 -Because 'a wildcard name must never reach Get-NetFirewallRule'
        }

        It 'never removes a planned rule or the management rule even when they are listed (<Listed>)' -ForEach @(
            @{ Listed = 'exact case'; WinrmCase = 'ctsRel-WinRM-HTTP' }
            @{ Listed = 'other case'; WinrmCase = 'CTSREL-WINRM-HTTP' }
        ) {
            $planned = 'ctsRel-ctsTraffic-TCP-4444-AB'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition $planned), (New-RuleDefinition $script:Winrm)); staleRuleNames = @($planned, $WinrmCase, 'ctsRel-ctsTraffic-TCP') } }
            Add-Fake 'ctsRel-ctsTraffic-TCP'
            $items = Invoke-Script $cfg $false
            @($script:Fw.Keys) | Should -Contain $planned
            @($script:Fw.Keys) | Should -Contain $script:Winrm
            @($script:Fw.Keys) | Should -Not -Contain 'ctsRel-ctsTraffic-TCP'
            Should -Invoke Remove-NetFirewallRule -Times 0 -ParameterFilter { $Name -ieq 'ctsRel-ctsTraffic-TCP-4444-AB' -or $Name -ieq 'ctsRel-WinRM-HTTP' }
            (Get-Item1 $items 'Firewall:StaleRules').status | Should -Be 'Changed'
            $second = Invoke-Script $cfg $false
            (Get-Item1 $second 'Firewall:StaleRules').status | Should -Be 'Compliant'
            @($second.items | Where-Object { $_.item -like 'Firewall:ctsRel-*' -and $_.status -ne 'Compliant' }).Count | Should -Be 0
        }

        It 'protects the management rule when only the stale list names it' {
            Add-Fake $script:Winrm
            foreach ($listed in 'ctsRel-WinRM-HTTP', 'ctsrel-winrm-http') {
                $cfg = @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @($listed) } }
                (Get-Item1 (Invoke-Script $cfg $false) 'Firewall:StaleRules').status | Should -Be 'Compliant'
            }
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            @($script:Fw.Keys) | Should -BeExactly @($script:Winrm)
        }

        It 'adds no stale item for an absent or empty list' {
            foreach ($cfg in @{ firewall = @{ group = $script:Lab; rules = @() } }, @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @() } }) {
                @((Invoke-Script $cfg $false).items | ForEach-Object item) | Should -Not -Contain 'Firewall:StaleRules'
            }
        }

        It 'runs after the rule items so a rule is created before an old one is removed' {
            Add-Fake 'ctsRel-ctsTraffic-TCP'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition 'ctsRel-ctsTraffic-TCP-4444-AB')); staleRuleNames = @('ctsRel-ctsTraffic-TCP') } }
            $names = @((Invoke-Script $cfg $true).items | ForEach-Object item)
            $names.IndexOf('Firewall:ctsRel-ctsTraffic-TCP-4444-AB') | Should -BeLessThan $names.IndexOf('Firewall:StaleRules')
            $names.IndexOf('Firewall:StaleRules') | Should -BeLessThan $names.IndexOf('Firewall:UnplannedRules')
        }
    }

    Context 'Firewall:UnplannedRules' {
        It 'lists lab-group rules that are neither planned nor stale-listed as Blocked, in dry run and apply, and removes nothing' {
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition 'ctsRel-ctsTraffic-TCP-4444-AB')); staleRuleNames = @('ctsRel-ICMPv4-Echo') } }
            Add-Fake 'ctsRel-ctsTraffic-TCP-4444-AB'
            Add-Fake 'ctsRel-ICMPv4-Echo'
            Add-Fake 'ctsRel-ctsTraffic-TCP-9999-AB'
            Add-Fake 'Hand-Made-Rule'
            Add-Fake 'Foreign-Rule' -Group 'Another Group'
            foreach ($dryRun in $true, $false) {
                $r = Get-Item1 (Invoke-Script $cfg $dryRun) 'Firewall:UnplannedRules'
                $r.status | Should -Be 'Blocked'
                $r.error | Should -BeLike '*ctsRel-ctsTraffic-TCP-9999-AB*'
                $r.error | Should -BeLike '*Hand-Made-Rule*'
                $r.error | Should -Not -BeLike '*Foreign-Rule*'
                $r.error | Should -Not -BeLike '*ctsRel-ctsTraffic-TCP-4444-AB*'
                $r.error | Should -Not -BeLike '*ctsRel-ICMPv4-Echo*'
            }
            Should -Invoke Remove-NetFirewallRule -Times 0 -ParameterFilter { @($Name | Where-Object { $_ -in @('ctsRel-ctsTraffic-TCP-9999-AB', 'Hand-Made-Rule', 'Foreign-Rule') }).Count -gt 0 }
            @($script:Fw.Keys) | Should -Contain 'ctsRel-ctsTraffic-TCP-9999-AB'
            @($script:Fw.Keys) | Should -Contain 'Hand-Made-Rule'
            @($script:Fw.Keys) | Should -Contain 'Foreign-Rule'
        }

        It 'is Compliant when every lab-group rule is planned or stale-listed' {
            Add-Fake 'ctsRel-ctsTraffic-TCP-4444-AB'
            Add-Fake 'ctsRel-ICMPv4-Echo'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition 'ctsRel-ctsTraffic-TCP-4444-AB')); staleRuleNames = @('ctsRel-ICMPv4-Echo') } }
            (Get-Item1 (Invoke-Script $cfg $true) 'Firewall:UnplannedRules').status | Should -Be 'Compliant'
        }

        It 'shows at most ten names, then says there are more, and strips control characters' {
            1..12 | ForEach-Object { Add-Fake ('Extra-{0:d2}' -f $_) }
            Add-Fake "Bad$([char]27)[31m-Name"
            $r = Get-Item1 (Invoke-Script @{ firewall = @{ group = $script:Lab; rules = @() } } $true) 'Firewall:UnplannedRules'
            $r.status | Should -Be 'Blocked'
            $r.error | Should -BeLike '*Extra-10*'
            $r.error | Should -Not -BeLike '*Extra-11*'
            $r.error | Should -BeLike '*(and more)*'
            $r.error | Should -Not -Match '[\x00-\x1F\x7F]'
        }

        It 'replaces control characters in a listed name with a question mark' {
            Add-Fake "Bad$([char]27)[31m-Name"
            $r = Get-Item1 (Invoke-Script @{ firewall = @{ group = $script:Lab; rules = @() } } $true) 'Firewall:UnplannedRules'
            $r.status | Should -Be 'Blocked'
            $r.error | Should -Not -Match '[\x00-\x1F\x7F]'
            $r.error | Should -BeLike '*Bad?[[]31m-Name*'
        }

        It 'is not run without a group and never creates, removes or disables anything' {
            @((Invoke-Script @{ firewall = @{ rules = @() } } $false).items | ForEach-Object item) | Should -Not -Contain 'Firewall:UnplannedRules'
            Add-Fake 'Hand-Made-Rule'
            $null = Invoke-Script @{ firewall = @{ group = $script:Lab; rules = @() } } $false
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            Should -Invoke New-NetFirewallRule -Times 0 -Exactly
            Should -Invoke Disable-NetFirewallRule -Times 0 -Exactly
        }
    }

    Context 'end to end from Get-CtsGuestConfiguration (rename migration, WinRM untouched)' {
        It 'migrates the legacy rules to per-link rules and leaves the WinRM rule and foreign rules alone' {
            # Only the firewall section is applied: the full configuration also changes the host (power, Defender, WinRM, time).
            $cfg = @{ firewall = (Get-CtsGuestConfiguration -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A').firewall }
            Add-Fake 'ctsRel-ctsTraffic-TCP'
            Add-Fake 'ctsRel-ICMPv4-Echo'
            Add-Fake 'ctsRel-ICMPv6-Echo'
            Add-Fake 'Foreign-Rule' -Group 'Another Group'
            Add-Fake 'ctsRel-ctsTraffic-TCP-9999-AB'
            $apply = Invoke-Script $cfg $false
            @($apply.items | Where-Object status -eq 'Failed').Count | Should -Be 0 -Because ((@($apply.items | Where-Object status -eq 'Failed') | ForEach-Object { "$($_.item): $($_.error)" }) -join '; ')
            foreach ($rule in $cfg.firewall.rules) { @($script:Fw.Keys) | Should -Contain $rule.name }
            foreach ($legacy in 'ctsRel-ctsTraffic-TCP', 'ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo') { @($script:Fw.Keys) | Should -Not -Contain $legacy }
            @($script:Fw.Keys) | Should -Contain 'Foreign-Rule'
            @($script:Fw.Keys) | Should -Contain 'ctsRel-ctsTraffic-TCP-9999-AB'
            (Get-Item1 $apply 'Firewall:UnplannedRules').status | Should -Be 'Blocked'
            (Get-Item1 $apply 'Firewall:UnplannedRules').error | Should -BeLike '*ctsRel-ctsTraffic-TCP-9999-AB*'
            $script:Fw['ctsRel-ctsTraffic-TCP-4444-AC'].LocalAddress | Should -Be @('192.168.2.1', 'fd00:2::1')
            $script:Fw['ctsRel-ctsTraffic-TCP-4444-AC'].RemoteAddress | Should -Be @('192.168.2.0/24', 'fd00:2::/64')

            $winrm = $script:Fw[$script:Winrm]
            $winrmScope = (@($winrm.LocalAddress) + @($winrm.RemoteAddress) + $winrm.LocalPort) -join ','
            $second = Invoke-Script $cfg $false
            @($second.items | Where-Object { $_.status -in 'Changed', 'WouldChange', 'Failed' }).Count | Should -Be 0
            [object]::ReferenceEquals($script:Fw[$script:Winrm], $winrm) | Should -BeTrue -Because 'the compliant management rule is not re-created'

            # Every traffic rule removed by name: the management rule stays, exists and unchanged.
            $stale = @($cfg.firewall.rules.name | Where-Object { $_ -like 'ctsRel-ctsTraffic-*' })
            $none = @{ firewall = (Get-CtsGuestConfiguration -Definition $script:Def3 -Topology $script:Top3 -VmName 'ctsRel-A' -Ports @() -StaleRuleNames $stale).firewall }
            $removal = Invoke-Script $none $false
            (Get-Item1 $removal 'Firewall:StaleRules').status | Should -Be 'Changed'
            foreach ($name in $stale) { @($script:Fw.Keys) | Should -Not -Contain $name }
            [object]::ReferenceEquals($script:Fw[$script:Winrm], $winrm) | Should -BeTrue
            ((@($script:Fw[$script:Winrm].LocalAddress) + @($script:Fw[$script:Winrm].RemoteAddress) + $script:Fw[$script:Winrm].LocalPort) -join ',') | Should -BeExactly $winrmScope
            $winrmScope | Should -BeExactly '192.168.250.1,192.168.250.0/24,5985'
        }
    }

    Context 'planned rule names the guest refuses (SEC-S5-02)' {
        It 'refuses planned name <Case>: Failed item, no query or create or remove with it, a good rule alongside is still created' -ForEach @(
            @{ Case = 'with a star'; Name = 'ctsRel-ctsTraffic-TCP-*'; Shown = 'ctsRel-ctsTraffic-TCP-*' }
            @{ Case = 'with a question mark'; Name = 'ctsRel-ctsTraffic-TCP-44?4-AB'; Shown = 'ctsRel-ctsTraffic-TCP-44?4-AB' }
            @{ Case = 'with a bracket'; Name = 'ctsRel-ctsTraffic-TCP-[4]444-AB'; Shown = 'ctsRel-ctsTraffic-TCP-[4]444-AB' }
            @{ Case = 'only a star'; Name = '*'; Shown = '*' }
            @{ Case = 'outside the grammar'; Name = 'Some-Other-Rule'; Shown = 'Some-Other-Rule' }
            @{ Case = 'with a trailing space'; Name = 'ctsRel-ctsTraffic-TCP-4444-AB '; Shown = 'ctsRel-ctsTraffic-TCP-4444-AB ' }
            @{ Case = 'with a leading-zero port'; Name = 'ctsRel-ctsTraffic-TCP-04444-AB'; Shown = 'ctsRel-ctsTraffic-TCP-04444-AB' }
            @{ Case = 'with a lowercase prefix'; Name = 'ctsrel-ctsTraffic-TCP-4444-AB'; Shown = 'ctsrel-ctsTraffic-TCP-4444-AB' }
            @{ Case = 'with a lowercase management name'; Name = 'ctsrel-winrm-http'; Shown = 'ctsrel-winrm-http' }
            @{ Case = 'with a zero-width space in the protocol'; Name = ('ctsRel-ctsTraffic-T' + [char]0x200B + 'CP-4444-AB'); Shown = 'ctsRel-ctsTraffic-T?CP-4444-AB' }
            @{ Case = 'with a soft hyphen in the protocol'; Name = ('ctsRel-ctsTraffic-TC' + [char]0x00AD + 'P-4444-AB'); Shown = 'ctsRel-ctsTraffic-TC?P-4444-AB' }
            @{ Case = 'with a word joiner'; Name = ('ctsRel-ctsTraffic-TCP-4444' + [char]0x2060 + '-AB'); Shown = 'ctsRel-ctsTraffic-TCP-4444?-AB' }
            @{ Case = 'with a newline'; Name = "ctsRel-ctsTraffic-TCP-4444-AB`n"; Shown = 'ctsRel-ctsTraffic-TCP-4444-AB?' }
        ) {
            $good = 'ctsRel-ctsTraffic-TCP-4444-AC'
            $bad = New-RuleDefinition $Name
            $script:BadPlannedName = $Name
            foreach ($dryRun in $true, $false) {
                $script:Fw.Clear()
                $script:WildcardSeen.Clear()
                $cfg = @{ firewall = @{ group = $script:Lab; rules = @($bad, (New-RuleDefinition $good)) } }
                $result = Invoke-Script $cfg $dryRun
                $item = Get-Item1 $result "Firewall:$Shown"
                $item.status | Should -Be 'Failed'
                $item.error | Should -BeLike 'Refusing a planned firewall rule name that is not an owned ctsRel name*'
                (Get-Item1 $result "Firewall:$good").status | Should -Be $(if ($dryRun) { 'WouldChange' } else { 'Changed' })
                $result.counts.failed | Should -Be 1
                $script:WildcardSeen.Count | Should -Be 0
            }
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            $script:QueriedNames | Should -Not -Contain $Name
            Should -Invoke New-NetFirewallRule -Times 0 -Exactly -ParameterFilter { $Name -ceq $script:BadPlannedName }
            @($script:Fw.Keys) | Should -BeExactly @($good)
        }

        It 'does not remove an existing rule that matches a refused wildcard planned name' {
            Add-Fake 'ctsRel-ctsTraffic-TCP-4444-AB'
            Add-Fake 'ctsRel-ICMPv4-Echo-AB'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition 'ctsRel-*')) } }
            (Get-Item1 (Invoke-Script $cfg $false) 'Firewall:ctsRel-*').status | Should -Be 'Failed'
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            Should -Invoke New-NetFirewallRule -Times 0 -Exactly
            @($script:Fw.Keys) | Should -BeExactly @('ctsRel-ctsTraffic-TCP-4444-AB', 'ctsRel-ICMPv4-Echo-AB')
        }

        It 'accepts the management rule name exactly and every grammar name for TCP, UDP and ICMP' {
            foreach ($name in $script:Winrm, 'ctsRel-ctsTraffic-TCP-4444-AB', 'ctsRel-ctsTraffic-UDP-65535-BC', 'ctsRel-ctsTraffic-TCP-4444-AB-LL', 'ctsRel-ICMPv4-Echo-AB', 'ctsRel-ICMPv6-Echo-AB') {
                $script:Fw.Clear()
                $r = Invoke-Script @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition $name)) } } $false
                (Get-Item1 $r "Firewall:$name").status | Should -Be 'Changed' -Because $name
            }
        }
    }

    Context 'a same-name rule in another group is drift, never replaced (SEC-S5-02)' {
        It 'reports <Case> as Blocked in dry run and apply and neither removes nor creates anything' -ForEach @(
            @{ Case = 'a rule in a foreign group'; Name = 'ctsRel-ctsTraffic-TCP-4444-AB'; Group = 'Some Other Group'; Shown = 'Some Other Group' }
            @{ Case = 'a rule in the empty group'; Name = 'ctsRel-ctsTraffic-TCP-4444-AB'; Group = ''; Shown = '' }
            @{ Case = 'a rule in a group that differs only by case'; Name = 'ctsRel-ctsTraffic-TCP-4444-AB'; Group = 'CTSTRAFFIC RELIABILITY'; Shown = 'CTSTRAFFIC RELIABILITY' }
            @{ Case = 'a rule in a group that differs by a zero-width space'; Name = 'ctsRel-ctsTraffic-TCP-4444-AB'; Group = ('ctsTraffic' + [char]0x200B + ' Reliability'); Shown = 'ctsTraffic? Reliability' }
            @{ Case = 'a management-named rule in a foreign group'; Name = 'ctsRel-WinRM-HTTP'; Group = 'Windows Remote Management'; Shown = 'Windows Remote Management' }
        ) {
            foreach ($dryRun in $true, $false) {
                $script:Fw.Clear()
                $script:Fw[$Name] = New-FakeRule -Name $Name -Group $Group
                $original = $script:Fw[$Name]
                $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition $Name)) } }
                $item = Get-Item1 (Invoke-Script $cfg $dryRun) "Firewall:$Name"
                $item.status | Should -Be 'Blocked'
                $item.error | Should -BeLike "Firewall rule '$Name' already exists in group '$Shown', not '$($script:Lab)'*"
                [object]::ReferenceEquals($script:Fw[$Name], $original) | Should -BeTrue
            }
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            Should -Invoke New-NetFirewallRule -Times 0 -Exactly
            Should -Invoke Disable-NetFirewallRule -Times 0 -Exactly
        }

        It 'still creates a missing planned rule and keeps a compliant one when another planned rule is drifted' {
            $script:Fw['ctsRel-ctsTraffic-TCP-4444-AB'] = New-FakeRule -Name 'ctsRel-ctsTraffic-TCP-4444-AB' -Group 'Some Other Group'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition 'ctsRel-ctsTraffic-TCP-4444-AB'), (New-RuleDefinition 'ctsRel-ctsTraffic-TCP-4444-AC')) } }
            $r = Invoke-Script $cfg $false
            (Get-Item1 $r 'Firewall:ctsRel-ctsTraffic-TCP-4444-AB').status | Should -Be 'Blocked'
            (Get-Item1 $r 'Firewall:ctsRel-ctsTraffic-TCP-4444-AC').status | Should -Be 'Changed'
            $script:Fw['ctsRel-ctsTraffic-TCP-4444-AB'].Group | Should -Be 'Some Other Group'
        }

        It 'does not call a rule in the lab group drift' {
            Add-Fake 'ctsRel-ctsTraffic-TCP-4444-AB'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition 'ctsRel-ctsTraffic-TCP-4444-AB')) } }
            (Get-Item1 (Invoke-Script $cfg $false) 'Firewall:ctsRel-ctsTraffic-TCP-4444-AB').status | Should -Be 'Compliant'
        }
    }

    Context 'Firewall:StaleRules names outside the grammar (SEC-S5-02)' {
        It 'refuses stale name <Case> that has no wildcard: Failed, nothing queried or removed, a listed legitimate name is not removed either' -ForEach @(
            @{ Case = 'outside the grammar'; Name = 'Some-Other-Rule' }
            @{ Case = 'a core networking rule'; Name = 'CoreNet-ICMP4-EchoRequest-In' }
            @{ Case = 'a zero-width-space protocol'; Name = ('ctsRel-ctsTraffic-T' + [char]0x200B + 'CP-4444-AB') }
            @{ Case = 'a trailing newline'; Name = "ctsRel-ctsTraffic-TCP-4444-AB`n" }
            @{ Case = 'a lowercase prefix'; Name = 'ctsrel-ctsTraffic-TCP-4444-AB' }
        ) {
            Add-Fake 'ctsRel-ctsTraffic-TCP'
            Add-Fake $Name.Trim()
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @('ctsRel-ctsTraffic-TCP', $Name) } }
            foreach ($dryRun in $true, $false) {
                $r = Get-Item1 (Invoke-Script $cfg $dryRun) 'Firewall:StaleRules'
                $r.status | Should -Be 'Failed'
                $r.error | Should -BeLike 'Refusing a firewall rule name that is not an owned ctsRel name*'
            }
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            @($script:Fw.Keys) | Should -Contain 'ctsRel-ctsTraffic-TCP'
        }

        It 'ignores an empty stale entry without removing or failing' {
            Add-Fake 'ctsRel-ctsTraffic-TCP'
            $r = Invoke-Script @{ firewall = @{ group = $script:Lab; rules = @(); staleRuleNames = @('') } } $false
            @($r.items | Where-Object status -eq 'Failed').Count | Should -Be 0
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
        }

        It 'skips a planned name and the management name in the stale list before the grammar check, even in another case' {
            $planned = 'ctsRel-ctsTraffic-TCP-4444-AB'
            $cfg = @{ firewall = @{ group = $script:Lab; rules = @((New-RuleDefinition $planned)); staleRuleNames = @($planned.ToUpperInvariant(), 'ctsrel-winrm-http', 'ctsRel-WinRM-HTTP') } }
            Add-Fake $planned
            Add-Fake $script:Winrm
            $r = Invoke-Script $cfg $false
            $stale = @($r.items | Where-Object item -eq 'Firewall:StaleRules')
            @($stale | Where-Object status -eq 'Failed').Count | Should -Be 0
            Should -Invoke Remove-NetFirewallRule -Times 0 -Exactly
            @($script:Fw.Keys) | Should -Contain $planned
            @($script:Fw.Keys) | Should -Contain $script:Winrm
        }
    }
    Context 'guest script text' {
        It 'removes rules only by an exact name variable, never by group, display name or wildcard' {
            $text = Get-CtsGuestConfigScript
            @([regex]::Matches($text, 'Remove-NetFirewallRule')).Count | Should -BeGreaterThan 0
            [regex]::Matches($text, 'Remove-NetFirewallRule(?! -Name \$(rule\.name|n)\b)').Count | Should -Be 0
            $text | Should -Not -Match 'Remove-NetFirewallRule[^\r\n]*-(Group|DisplayName|DisplayGroup|All|Description|PolicyStore)\b'
        }

        It 'refuses wildcard names and protects planned and management rules before querying a stale name' {
            $text = Get-CtsGuestConfigScript
            $start = $text.IndexOf("Name 'Firewall:StaleRules'")
            $start | Should -BeGreaterThan 0
            $block = $text.Substring($start, [Math]::Min(900, $text.Length - $start))
            $block | Should -Match 'ContainsWildcardCharacters'
            $block | Should -Match 'staleProtected'
            $block.IndexOf('ContainsWildcardCharacters') | Should -BeLessThan $block.IndexOf('Get-NetFirewallRule')
            $block.IndexOf('staleProtected') | Should -BeLessThan $block.IndexOf('Get-NetFirewallRule')
            $block | Should -Match '\.Group'
            $text | Should -Match "'ctsRel-WinRM-HTTP'"
        }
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

    It 'fails closed in dry run and apply when ProtectedDirectories fails, without invoking Get-MpPreference or Add-MpPreference' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('def-prot-fail-' + [guid]::NewGuid().ToString('n'))))
        $target = Join-Path $base 'real-target'
        $junction = Join-Path $base 'junction-root'
        $validRoot = Join-Path $base 'valid'
        $null = New-Item -ItemType Directory -Path $target -Force
        & cmd.exe /c mklink /J $junction $target 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 0
        (([System.IO.File]::GetAttributes($junction)) -band [System.IO.FileAttributes]::ReparsePoint) | Should -Not -Be 0

        try {
            $cfg = @{
                protectedDirectories = @($junction)
                defender             = @{
                    exclusionPaths     = @((Join-Path $validRoot 'tools'), (Join-Path $validRoot 'dumps'), (Join-Path $validRoot 'runs'))
                    exclusionProcesses = @((Join-Path $validRoot 'tools\ctsTraffic.exe'))
                }
            }
            foreach ($dry in $true, $false) {
                $res = Invoke-Script $cfg $dry
                $prot = Get-Item1 $res 'ProtectedDirectories'
                $prot.status | Should -Be 'Failed'
                $prot.error | Should -BeLike '*reparse point*'

                $def = Get-Item1 $res 'DefenderExclusions'
                $def.status | Should -Be 'Failed'
                $def.error | Should -BeLike 'Cannot configure Defender exclusions because ProtectedDirectories did not succeed (Failed):*reparse point*'
            }
            Should -Invoke Get-MpPreference -Times 0
            Should -Invoke Add-MpPreference -Times 0
            @($script:MpPaths).Count | Should -Be 0
            @($script:MpProcesses).Count | Should -Be 0
        }
        finally {
            if (Test-Path -LiteralPath $junction) {
                [System.IO.Directory]::Delete($junction)
            }
        }
    }

    It 'fails closed for WerLocalDumps and DefenderExclusions together in dry run and apply when ProtectedDirectories fails, without writing HKCU or invoking Add-MpPreference' {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('wer-def-prot-fail-' + [guid]::NewGuid().ToString('n'))))
        $target = Join-Path $base 'real-target'
        $junctionRoot = Join-Path $base 'junction-root'
        $werRegBase = "HKCU:\Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))"
        $null = New-Item -ItemType Directory -Path $target -Force
        & cmd.exe /c mklink /J $junctionRoot $target 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 0
        (([System.IO.File]::GetAttributes($junctionRoot)) -band [System.IO.FileAttributes]::ReparsePoint) | Should -Not -Be 0

        try {
            $tools = Join-Path $junctionRoot 'tools'
            $dumps = Join-Path $junctionRoot 'dumps'
            $runs = Join-Path $junctionRoot 'runs'
            $cfg = @{
                protectedDirectories = @($junctionRoot, $tools, $dumps, $runs)
                werLocalDumps        = @(
                    @{ registryPath = "$werRegBase\ctsTraffic.exe"; image = 'ctsTraffic.exe'; folder = $dumps; dumpType = 2; dumpCount = 10 }
                    @{ registryPath = "$werRegBase\svchost.exe"; image = 'svchost.exe'; folder = $dumps; dumpType = 2; dumpCount = 10 }
                    @{ registryPath = "$werRegBase\ctstraffic_verifier.exe"; image = 'ctstraffic_verifier.exe'; folder = $dumps; dumpType = 2; dumpCount = 10 }
                )
                defender             = @{
                    exclusionPaths     = @($tools, $dumps, $runs)
                    exclusionProcesses = @((Join-Path $tools 'ctsTraffic.exe'))
                }
            }
            foreach ($dry in $true, $false) {
                $res = Invoke-Script $cfg $dry
                $prot = Get-Item1 $res 'ProtectedDirectories'
                $prot.status | Should -Be 'Failed'
                $prot.error | Should -BeLike '*reparse point*'

                foreach ($img in 'ctsTraffic.exe', 'svchost.exe', 'ctstraffic_verifier.exe') {
                    $werItem = Get-Item1 $res "WerLocalDumps:$img"
                    $werItem.status | Should -Be 'Failed'
                    $werItem.error | Should -BeLike 'Cannot configure WER LocalDumps because ProtectedDirectories did not succeed (Failed):*reparse point*'
                    Test-Path -LiteralPath "$werRegBase\$img" | Should -BeFalse
                }

                $def = Get-Item1 $res 'DefenderExclusions'
                $def.status | Should -Be 'Failed'
                $def.error | Should -BeLike 'Cannot configure Defender exclusions because ProtectedDirectories did not succeed (Failed):*reparse point*'
            }
            Test-Path -LiteralPath $werRegBase | Should -BeFalse
            Should -Invoke Get-MpPreference -Times 0
            Should -Invoke Add-MpPreference -Times 0
            @($script:MpPaths).Count | Should -Be 0
            @($script:MpProcesses).Count | Should -Be 0
            foreach ($sub in 'tools', 'dumps', 'runs') {
                Test-Path -LiteralPath (Join-Path $target $sub) | Should -BeFalse
            }
        }
        finally {
            Remove-Item -LiteralPath $werRegBase -Recurse -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $junctionRoot) {
                [System.IO.Directory]::Delete($junctionRoot)
            }
        }
    }

    It 'fails closed for standalone DefenderExclusions in dry run and apply when <Kind> targets a junction or child under a junction' -ForEach @(
        @{ Kind = 'exclusionPaths (junction itself)'; PathSubdir = ''; ProcessUnderJunction = $false }
        @{ Kind = 'exclusionPaths (child under junction)'; PathSubdir = 'dumps'; ProcessUnderJunction = $false }
        @{ Kind = 'exclusionProcesses (parent is junction)'; PathSubdir = ''; ProcessUnderJunction = $true }
        @{ Kind = 'exclusionProcesses (parent is child under junction)'; PathSubdir = 'tools'; ProcessUnderJunction = $true }
    ) {
        $base = [System.IO.Path]::GetFullPath((Join-Path $TestDrive ('def-standalone-junc-' + [guid]::NewGuid().ToString('n'))))
        $target = Join-Path $base 'real-target'
        $junction = Join-Path $base 'junction-dir'
        $validRoot = Join-Path $base 'valid'
        $null = New-Item -ItemType Directory -Path $target -Force
        & cmd.exe /c mklink /J $junction $target 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 0
        (([System.IO.File]::GetAttributes($junction)) -band [System.IO.FileAttributes]::ReparsePoint) | Should -Not -Be 0

        try {
            $juncCandidate = if ($PathSubdir) { Join-Path $junction $PathSubdir } else { $junction }
            $cfg = if ($ProcessUnderJunction) {
                @{
                    defender = @{
                        exclusionPaths     = @((Join-Path $validRoot 'tools'))
                        exclusionProcesses = @((Join-Path $juncCandidate 'ctsTraffic.exe'))
                    }
                }
            }
            else {
                @{
                    defender = @{
                        exclusionPaths     = @($juncCandidate)
                        exclusionProcesses = @((Join-Path $validRoot 'tools\ctsTraffic.exe'))
                    }
                }
            }

            foreach ($dry in $true, $false) {
                $res = Invoke-Script $cfg $dry
                @($res.items | Where-Object item -eq 'ProtectedDirectories').Count | Should -Be 0
                $def = Get-Item1 $res 'DefenderExclusions'
                $def.status | Should -Be 'Failed'
                $def.error | Should -BeLike '*reparse point*'
            }
            Should -Invoke Get-MpPreference -Times 0
            Should -Invoke Add-MpPreference -Times 0
            @($script:MpPaths).Count | Should -Be 0
            @($script:MpProcesses).Count | Should -Be 0
        }
        finally {
            if (Test-Path -LiteralPath $junction) {
                [System.IO.Directory]::Delete($junction)
            }
        }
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
        function Get-TsKind([string]$Sub, [string]$Name) {
            $k = $script:TsHive.OpenSubKey("$script:TsRel\$Sub")
            if (-not $k) { return $null }
            try { $k.GetValueKind($Name) } finally { $k.Close() }
        }
        function Test-TsKey([string]$Sub) {
            $k = $script:TsHive.OpenSubKey("$script:TsRel\$Sub")
            if (-not $k) { return $false }
            $k.Close()
            return $true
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
                $script:Ts.MarkerAtFirstChange = (Test-TsKey 'Activation\CurrentBoot') -and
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

    It 'S5-A4: every registry path the TimeSync tests hand to the guest script is an HKCU test key, so the .NET marker write cannot reach HKLM' {
        $script:TsHive | Should -Be ([Microsoft.Win32.Registry]::CurrentUser)
        foreach ($activation in 'Activation', 'Other', 'A\B') {
            $time = (Get-TsConfig $activation).timeSync
            foreach ($name in 'w32TimeRegistryPath', 'policyRegistryPath', 'activationRegistryPath') {
                $time[$name] | Should -Match '\AHKCU:\\Software\\ctsReliabilityPester-[0-9a-f]{32}\\' -Because "$name must stay under an HKCU test key"
                $time[$name] | Should -Not -Match '(?i)HKLM|HKEY_LOCAL_MACHINE|Registry::'
            }
        }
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
        Get-TsKind 'W32Time\Config' 'UtilizeSslTimeData' | Should -Be 'DWord'
    }

    It 'repairs a string local NtpClient Enabled to DWORD 0' {
        Set-TsCompliant
        Set-TsValues 'W32Time\TimeProviders\NtpClient' @{ Enabled = '1' }
        (Invoke-TimeSync $true).status | Should -Be 'WouldChange'
        (Invoke-TimeSync $false).status | Should -Be 'Changed'
        Get-TsKind 'W32Time\TimeProviders\NtpClient' 'Enabled' | Should -Be 'DWord'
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
        # The function only ever touches the owned marker path, so these tests redirect that constant to an HKCU test key (never
        # HKLM) and treat this machine as a guest. Both are restored in AfterEach, which also proves the real constant is intact.
        Mock Test-CtsGuestIsHyperVHost { $false } -ModuleName CtsReliability
        InModuleScope CtsReliability -Parameters @{ P = $script:ClrPath } {
            param($P)
            $script:ClrSavedOwnedPath = $script:CtsTimeSyncActivationRegistryPath
            $script:CtsTimeSyncActivationRegistryPath = $P
            if ($script:CtsTimeSyncActivationRegistryPath -notmatch '^HKCU:\\Software\\ctsReliabilityPester-') { throw 'TRIPWIRE: the owned marker path is not redirected to an HKCU test key.' }
        }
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
    AfterEach {
        InModuleScope CtsReliability { $script:CtsTimeSyncActivationRegistryPath = $script:ClrSavedOwnedPath }
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($script:ClrRel, $false)
        $owned = InModuleScope CtsReliability { $script:CtsTimeSyncActivationRegistryPath }
        if ($owned -cne 'HKLM:\SOFTWARE\ctsReliability\TimeSyncActivation') { throw "The owned marker path was not restored: $owned" }
    }

    It 'S5-A4: the marker path of the Clear tests is an HKCU test key, the module constant is redirected to it, and the real constant is HKLM only outside the test body' {
        $script:ClrPath | Should -Match '\AHKCU:\\Software\\ctsReliabilityPester-[0-9a-f]{32}\\Activation\z'
        (InModuleScope CtsReliability { $script:CtsTimeSyncActivationRegistryPath }) | Should -BeExactly $script:ClrPath
    }

    It 'can never reach the real HKLM marker: removal and writes under HKLM throw inside the module' {
        $hklm = 'HKLM:\SOFTWARE\ctsReliability\TimeSyncActivation'
        InModuleScope CtsReliability -Parameters @{ K = $hklm } {
            param($K)
            { Remove-Item -LiteralPath $K -Recurse -Force -WhatIf } | Should -Throw 'TRIPWIRE*'
            { New-Item -Path $K -Force -WhatIf } | Should -Throw 'TRIPWIRE*'
            { New-ItemProperty -LiteralPath $K -Name Pending -Value 1 -WhatIf } | Should -Throw 'TRIPWIRE*'
            { Set-ItemProperty -LiteralPath $K -Name Pending -Value 1 -WhatIf } | Should -Throw 'TRIPWIRE*'
            $script:CtsTimeSyncActivationRegistryPath | Should -Not -BeLike 'HKLM:*'
        }
    }

    It 'refuses a path other than the owned marker before running anything: <Case>' -ForEach @(
        @{ Case = 'a different HKCU key'; Path = 'HKCU:\Software\ctsReliabilityPester-other\Activation' }
        @{ Case = 'a case variant of the owned path'; Path = '<UPPER>' }
        @{ Case = 'a case variant of the real HKLM path'; Path = 'hklm:\software\ctsreliability\timesyncactivation' }
        @{ Case = 'the owned path with a trailing backslash'; Path = '<SLASH>' }
        @{ Case = 'the owned path with a trailing space'; Path = '<SPACE>' }
        @{ Case = 'a parent key'; Path = 'HKLM:\SOFTWARE\ctsReliability' }
        @{ Case = 'a wildcard'; Path = 'HKLM:\SOFTWARE\*' }
        @{ Case = 'an empty path'; Path = '' }
        @{ Case = 'the owned path with a zero-width space'; Path = ('HKLM:\SOFTWARE\ctsReliability\TimeSync' + [char]0x200B + 'Activation') }
    ) {
        $Path = switch ($Path) { '<UPPER>' { $script:ClrPath.ToUpperInvariant() } '<SLASH>' { $script:ClrPath + '\' } '<SPACE>' { $script:ClrPath + ' ' } default { $Path } }
        & $script:ClrSet 'PendingRebooted'
        Mock Invoke-CtsGuestCommand { throw 'the guest must not be reached' } -ModuleName CtsReliability
        $verify = & $script:ClrVerify
        # Any path other than the (redirected) owned constant must be refused before a Remove-Item could run.
        { InModuleScope CtsReliability -Parameters @{ V = $verify; P = $Path } { param($V, $P) Clear-CtsGuestTimeSyncActivation -VerifyResult $V -ActivationRegistryPath $P } } |
            Should -Throw '*Refusing to clear*only the owned time-sync activation marker*'
        Should -Invoke Remove-Item -ModuleName CtsReliability -Times 0 -Exactly
        Should -Invoke Invoke-CtsGuestCommand -ModuleName CtsReliability -Times 0 -Exactly
        & $script:ClrState | Should -Be 'PendingRebooted'
    }

    It 'refuses before the Hyper-V check and the verify check' {
        Mock Test-CtsGuestIsHyperVHost { throw 'must not be asked' } -ModuleName CtsReliability
        { InModuleScope CtsReliability { Clear-CtsGuestTimeSyncActivation -VerifyResult ([pscustomobject]@{ items = @() }) -ActivationRegistryPath 'HKCU:\Software\x' } } | Should -Throw '*Refusing to clear*'
        Should -Invoke Test-CtsGuestIsHyperVHost -ModuleName CtsReliability -Times 0 -Exactly
    }

    It 'is Blocked on a Hyper-V host before any removal, and keeps the marker (<Case>)' -ForEach @(
        @{ Case = 'host'; Body = { $true } }
        @{ Case = 'probe throws'; Body = { throw 'probe failed' } }
        @{ Case = 'probe returns nothing'; Body = { } }
        @{ Case = 'probe returns a non-boolean'; Body = { 'False' } }
        @{ Case = 'probe returns two values'; Body = { $false; $false } }
    ) {
        & $script:ClrSet 'PendingRebooted'
        Mock Test-CtsGuestIsHyperVHost -MockWith $Body -ModuleName CtsReliability
        { & $script:ClrClear (& $script:ClrVerify) } | Should -Throw '*Blocked*Hyper-V host*not cleared*'
        Should -Invoke Remove-Item -ModuleName CtsReliability -Times 0 -Exactly
        & $script:ClrState | Should -Be 'PendingRebooted'
    }

    It 'clears the marker on a Hyper-V host only with -AllowHyperVHost' {
        & $script:ClrSet 'PendingRebooted'
        Mock Test-CtsGuestIsHyperVHost { $true } -ModuleName CtsReliability
        $r = InModuleScope CtsReliability -Parameters @{ V = (& $script:ClrVerify) } { param($V) Clear-CtsGuestTimeSyncActivation -VerifyResult $V -AllowHyperVHost }
        $r.cleared | Should -BeTrue
        & $script:ClrState | Should -Be 'None'
        Should -Invoke Test-CtsGuestIsHyperVHost -ModuleName CtsReliability -Times 0 -Exactly
    }

    It 'does not ask a guest session for the override unless it is given, and embeds the fixed path with no path parameter' {
        Mock Invoke-CtsGuestCommand { [pscustomobject]@{ cleared = $false } } -ModuleName CtsReliability
        $verify = & $script:ClrVerify
        $session = [pscustomobject]@{ Name = 'guest' }
        $null = InModuleScope CtsReliability -Parameters @{ V = $verify; S = $session } { param($V, $S) Clear-CtsGuestTimeSyncActivation -GuestSession $S -VerifyResult $V }
        Should -Invoke Invoke-CtsGuestCommand -ModuleName CtsReliability -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'ClearTimeSyncActivation' -and @($ArgumentList).Count -eq 1 -and $ArgumentList[0] -is [bool] -and $ArgumentList[0] -eq $false -and
            $ScriptBlock.ToString().Contains("`$Path = '$($script:ClrPath)'") -and $ScriptBlock.ToString() -match 'param\(\[bool\]\$AllowHyperVHost = \$false\)'
        }
        $null = InModuleScope CtsReliability -Parameters @{ V = $verify; S = $session } { param($V, $S) Clear-CtsGuestTimeSyncActivation -GuestSession $S -VerifyResult $V -AllowHyperVHost }
        Should -Invoke Invoke-CtsGuestCommand -ModuleName CtsReliability -Times 1 -Exactly -ParameterFilter { $ArgumentList[0] -is [bool] -and $ArgumentList[0] -eq $true }
    }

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

Describe 'Test tripwire: no apply test can change this machine' {
    It 'mocks every mutating command in force for the file: <Command>' -ForEach @(
        foreach ($name in @('Set-Service', 'Start-Service', 'Stop-Service', 'Restart-Service', 'Add-MpPreference', 'Set-MpPreference', 'Remove-MpPreference',
                'New-NetFirewallRule', 'Remove-NetFirewallRule', 'Disable-NetFirewallRule', 'Enable-NetFirewallRule', 'Set-NetFirewallRule',
                'Enable-PSRemoting', 'Set-CimInstance', 'Rename-NetAdapter', 'Set-NetIPInterface', 'Set-DnsClient',
                'Enable-NetAdapterBinding', 'Disable-NetAdapterBinding', 'Remove-NetIPAddress', 'New-NetIPAddress',
                'New-ItemProperty', 'Set-ItemProperty', 'New-Item', 'Remove-Item', 'powercfg.exe', 'w32tm.exe', 'Test-CtsGuestIsHyperVHost')) { @{ Command = $name } }
    ) {
        (Get-Command -Name $Command | Select-Object -First 1).CommandType | Should -BeIn 'Function', 'Alias' -Because 'a Pester mock resolves as a function or alias; a cmdlet or application here means the real command would run'
    }

    It 'throws from the unmocked default of <Command>' -ForEach @(
        @{ Command = 'Set-Service'; Run = { Set-Service -Name ctsRelNoSuchService -StartupType Manual } }
        @{ Command = 'Start-Service'; Run = { Start-Service -Name ctsRelNoSuchService } }
        @{ Command = 'Add-MpPreference'; Run = { Add-MpPreference -ExclusionPath 'C:\ctsRelNoSuch\dir' } }
        @{ Command = 'New-NetFirewallRule'; Run = { New-NetFirewallRule -Name ctsRel-NoSuch -DisplayName x } }
        @{ Command = 'Remove-NetFirewallRule'; Run = { Remove-NetFirewallRule -Name ctsRel-NoSuch } }
        @{ Command = 'Disable-NetFirewallRule'; Run = { Disable-NetFirewallRule -Name ctsRel-NoSuch } }
        @{ Command = 'Enable-PSRemoting'; Run = { Enable-PSRemoting -Force } }
        @{ Command = 'Set-NetIPInterface'; Run = { Set-NetIPInterface -InterfaceIndex 99999 -Dhcp Disabled } }
        @{ Command = 'New-NetIPAddress'; Run = { New-NetIPAddress -InterfaceIndex 99999 -IPAddress 192.0.2.1 -PrefixLength 24 } }
    ) {
        $thrown = $null
        try { & $Run } catch { $thrown = $_.Exception.Message }
        $thrown | Should -BeLike 'TRIPWIRE:*'
        $thrown | Should -BeLike "*$Command*"
    }

    It 'throws for a write to HKLM, a removal under HKLM, powercfg changes and w32tm changes' {
        # -WhatIf keeps these harmless even if the tripwire were missing.
        { New-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\ctsRelTripwire' -Name A -Value 1 -WhatIf } | Should -Throw 'TRIPWIRE*'
        { Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\ctsRelTripwire' -Name A -Value 1 -WhatIf } | Should -Throw 'TRIPWIRE*'
        { New-Item -Path 'HKLM:\SOFTWARE\ctsRelTripwire' -WhatIf } | Should -Throw 'TRIPWIRE*'
        { Remove-Item -LiteralPath 'HKLM:\SOFTWARE\ctsRelTripwire' -Recurse -WhatIf } | Should -Throw 'TRIPWIRE*'
        { Remove-Item -LiteralPath (Join-Path $env:WINDIR 'Panther\ctsRelTripwire.xml') -WhatIf } | Should -Throw 'TRIPWIRE*'
        { powercfg.exe /setactive 00000000-0000-0000-0000-000000000000 } | Should -Throw 'TRIPWIRE*'
        { powercfg.exe /hibernate off } | Should -Throw 'TRIPWIRE*'
        { w32tm.exe /resync } | Should -Throw 'TRIPWIRE*'
        { w32tm.exe /config /update } | Should -Throw 'TRIPWIRE*'
    }

    It 'lets the HKCU test keys and TestDrive work for real' {
        $key = "HKCU:\Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))"
        try {
            $null = New-Item -Path $key -Force
            $null = New-ItemProperty -LiteralPath $key -Name A -Value 1 -PropertyType DWord -Force
            (Get-ItemProperty -LiteralPath $key).A | Should -Be 1
        }
        finally { Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue }
        Test-Path -LiteralPath $key | Should -BeFalse
        $file = Join-Path $TestDrive 'tripwire.txt'
        Set-Content -LiteralPath $file -Value x
        Remove-Item -LiteralPath $file
        Test-Path -LiteralPath $file | Should -BeFalse
    }

    It 'covers every mutating command the guest script can run (a new one in src must be tripwired here)' {
        $ast = [System.Management.Automation.Language.Parser]::ParseInput((Get-CtsGuestConfigScript), [ref]$null, [ref]$null)
        $defined = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object Name)
        $used = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
        $readOnly = '^(Get|Test|Join|Where|ForEach|Select|Sort|Measure|Format|ConvertTo|ConvertFrom|Out|Write|Compare|Split|Resolve)-'
        $candidates = @($used | Where-Object { $_ -notin $defined -and $_ -notmatch $readOnly })
        $tripwired = @($script:TripwireCommands) + 'New-ItemProperty', 'Set-ItemProperty', 'New-Item', 'Remove-Item', 'powercfg.exe', 'w32tm.exe'
        # Set-StrictMode and Start-Sleep change nothing on the machine; sc.exe is only used to read trigger information.
        $harmless = 'Set-StrictMode', 'Start-Sleep', 'sc.exe'
        @($candidates | Where-Object { $_ -notin $tripwired -and $_ -notin $harmless }) | Should -BeNullOrEmpty -Because 'every other command that can change the machine needs a file-level tripwire'
    }
}

Describe 'Guest script: Hyper-V host guard (mocked)' {
    BeforeAll {
        function New-GuardConfig([string]$Dir, [string]$RegKey) {
            [pscustomobject]@{
                directories  = @($Dir)
                crashControl = @{ registryPath = $RegKey; values = [ordered]@{ CrashDumpEnabled = 1 } }
                winrm        = @{ enable = $true }
                firewall     = @{
                    group = 'ctsRel-Guard'; staleRuleNames = @('ctsRel-ICMPv4-Echo')
                    rules = @(@{ name = 'ctsRel-ICMPv4-Echo-AB'; displayName = 'x'; group = 'ctsRel-Guard'; direction = 'Inbound'; action = 'Allow'; profile = 'Any'; protocol = 'ICMPv4'
                            icmpType = '8'; localAddress = @('192.168.1.1'); remoteAddress = @('192.168.1.0/24') })
                }
                defender     = @{ exclusionPaths = @('C:\ctsGuard\a\b'); exclusionProcesses = @() }
                pageFile     = @{ path = 'C:\pagefile.sys'; initialMB = 1; maximumMB = 2 }
                power        = @{ schemeGuid = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'; hibernate = $false }
            }
        }
        function Assert-NoMutatingCommandRan {
            foreach ($name in $script:TripwireCommands) { Should -Invoke -CommandName $name -Times 0 -Exactly -Scope It }
        }
    }

    BeforeEach {
        $script:GuardDir = Join-Path $TestDrive "guard-$([guid]::NewGuid().ToString('n'))"
        $script:GuardKey = "HKCU:\Software\ctsReliabilityPester-$([guid]::NewGuid().ToString('n'))"
        $script:GuardConfig = New-GuardConfig $script:GuardDir $script:GuardKey
    }
    AfterEach { Remove-Item -LiteralPath $script:GuardKey -Recurse -Force -ErrorAction SilentlyContinue }

    It 'refuses an apply on a Hyper-V host with one Blocked Guard:HyperVHost item and changes nothing' {
        Mock Test-CtsGuestIsHyperVHost { $true }
        $r = & $script:GuestScript -Config $script:GuardConfig -DryRun $false
        $r.dryRun | Should -BeFalse
        @($r.items).Count | Should -Be 1
        $r.items[0].item | Should -BeExactly 'Guard:HyperVHost'
        $r.items[0].status | Should -Be 'Blocked'
        $r.items[0].error | Should -BeLike '*Hyper-V host*'
        $r.items[0].error | Should -BeLike '*Nothing was changed*'
        $r.items[0].rebootRequired | Should -BeFalse
        $r.rebootRequired | Should -BeFalse
        $r.counts.blocked | Should -Be 1
        $r.counts.compliant | Should -Be 0
        $r.counts.changed | Should -Be 0
        $r.counts.wouldChange | Should -Be 0
        $r.counts.failed | Should -Be 0
        Test-Path -LiteralPath $script:GuardDir | Should -BeFalse
        Test-Path -LiteralPath $script:GuardKey | Should -BeFalse
        Assert-NoMutatingCommandRan
        Should -Invoke New-ItemProperty -Times 0 -Exactly -Scope It
        Should -Invoke New-Item -Times 0 -Exactly -Scope It
        Should -Invoke powercfg.exe -Times 0 -Exactly -Scope It
    }

    It 'refuses before any item reads the machine' {
        Mock Test-CtsGuestIsHyperVHost { $true }
        Mock Get-NetFirewallRule { throw 'read before the guard' }
        Mock Get-MpPreference { throw 'read before the guard' }
        Mock Get-Service { throw 'read before the guard' }
        $r = & $script:GuestScript -Config $script:GuardConfig -DryRun $false
        @($r.items | ForEach-Object item) | Should -BeExactly @('Guard:HyperVHost')
        Should -Invoke Get-NetFirewallRule -Times 0 -Exactly -Scope It
        Should -Invoke Get-MpPreference -Times 0 -Exactly -Scope It
        Should -Invoke Get-Service -Times 0 -Exactly -Scope It
    }

    It 'still runs a dry run on a Hyper-V host' {
        Mock Test-CtsGuestIsHyperVHost { $true }
        $r = & $script:GuestScript -Config ([pscustomobject]@{ directories = @($script:GuardDir) }) -DryRun $true
        $r.dryRun | Should -BeTrue
        @($r.items | ForEach-Object item) | Should -Not -Contain 'Guard:HyperVHost'
        (Get-Item1 $r 'Directories').status | Should -Be 'WouldChange'
        Test-Path -LiteralPath $script:GuardDir | Should -BeFalse
    }

    It 'defaults to a dry run, which the guard never blocks' {
        Mock Test-CtsGuestIsHyperVHost { $true }
        $r = & $script:GuestScript -Config ([pscustomobject]@{ directories = @($script:GuardDir) })
        (Get-Item1 $r 'Directories').status | Should -Be 'WouldChange'
    }

    It 'applies on a Hyper-V host only with an explicit -AllowHyperVHost $true' {
        Mock Test-CtsGuestIsHyperVHost { $true }
        $cfg = [pscustomobject]@{ directories = @($script:GuardDir) }
        $r = & $script:GuestScript -Config $cfg -DryRun $false -AllowHyperVHost $true
        @($r.items | ForEach-Object item) | Should -Not -Contain 'Guard:HyperVHost'
        (Get-Item1 $r 'Directories').status | Should -Be 'Changed'
        Test-Path -LiteralPath $script:GuardDir | Should -BeTrue
        Should -Invoke Test-CtsGuestIsHyperVHost -Times 0 -Exactly -Scope It
    }

    It 'does not let -AllowHyperVHost $false, or a missing value, bypass the guard' {
        Mock Test-CtsGuestIsHyperVHost { $true }
        $cfg = [pscustomobject]@{ directories = @($script:GuardDir) }
        foreach ($r in @((& $script:GuestScript -Config $cfg -DryRun $false -AllowHyperVHost $false), (& $script:GuestScript -Config $cfg -DryRun $false))) {
            @($r.items | ForEach-Object item) | Should -BeExactly @('Guard:HyperVHost')
        }
        Test-Path -LiteralPath $script:GuardDir | Should -BeFalse
    }

    It 'fails closed when the probe throws' {
        Mock Test-CtsGuestIsHyperVHost { throw 'probe failed' }
        $r = & $script:GuestScript -Config $script:GuardConfig -DryRun $false
        @($r.items | ForEach-Object item) | Should -BeExactly @('Guard:HyperVHost')
        $r.items[0].status | Should -Be 'Blocked'
        $r.counts.blocked | Should -Be 1
        Test-Path -LiteralPath $script:GuardDir | Should -BeFalse
        Assert-NoMutatingCommandRan
    }

    It 'applies normally when the probe says this is not a Hyper-V host' {
        Mock Test-CtsGuestIsHyperVHost { $false }
        $r = & $script:GuestScript -Config ([pscustomobject]@{ directories = @($script:GuardDir) }) -DryRun $false
        (Get-Item1 $r 'Directories').status | Should -Be 'Changed'
        Should -Invoke Test-CtsGuestIsHyperVHost -Times 1 -Exactly -Scope It
    }

    It 'places the guard before the first configuration item in the script text' {
        $text = Get-CtsGuestConfigScript
        $guard = $text.IndexOf('Guard:HyperVHost', [System.StringComparison]::Ordinal)
        $guard | Should -BeGreaterThan 0
        $text.IndexOf('Invoke-ConfigItem -Name', [System.StringComparison]::Ordinal) | Should -BeGreaterThan $guard
        $text | Should -Match '(?s)if \(-not \$DryRun -and -not \$AllowHyperVHost\)'
        $text | Should -Match '\[bool\]\$AllowHyperVHost = \$false'
    }
}

Describe 'Hyper-V host probe' {
    BeforeAll {
        # What Get-Service -ErrorAction Stop really throws for an absent service, produced by the real cmdlet.
        $script:NoServiceBody = { & (Get-Command -Name Get-Service -CommandType Cmdlet) -Name 'ctsRelNoSuchService-0d1c' -ErrorAction Stop }
        $script:OtherServiceFaultBody = {
            $exception = [Microsoft.PowerShell.Commands.ServiceCommandException]::new('Cannot open Service Control Manager on computer.')
            throw [System.Management.Automation.ErrorRecord]::new($exception, 'CouldNotGetServiceController', [System.Management.Automation.ErrorCategory]::PermissionDenied, 'vmms')
        }
        $script:ProbeCases = @(
            @{ Case = 'vmms exists'; Body = { [pscustomobject]@{ Name = 'vmms' } }; Expected = 'true' }
            @{ Case = 'the service manager says there is no such service'; Body = $script:NoServiceBody; Expected = 'false' }
            @{ Case = 'a service manager fault that is not NoServiceFound'; Body = $script:OtherServiceFaultBody; Expected = 'throws' }
            @{ Case = 'an access error'; Body = { throw [System.UnauthorizedAccessException]::new('Access is denied.') }; Expected = 'throws' }
            @{ Case = 'a plain error'; Body = { throw 'service control manager unavailable' }; Expected = 'throws' }
            @{ Case = 'nothing returned'; Body = { }; Expected = 'false' }
        )
    }

    It 'in the module: <Case>' -ForEach @(
        @{ Case = 'vmms exists'; Expected = 'true'; Index = 0 }
        @{ Case = 'the service manager says there is no such service'; Expected = 'false'; Index = 1 }
        @{ Case = 'a service manager fault that is not NoServiceFound'; Expected = 'throws'; Index = 2 }
        @{ Case = 'an access error'; Expected = 'throws'; Index = 3 }
        @{ Case = 'a plain error'; Expected = 'throws'; Index = 4 }
        @{ Case = 'nothing returned'; Expected = 'false'; Index = 5 }
    ) {
        Mock Get-Service -MockWith $script:ProbeCases[$Index].Body -ModuleName CtsReliability
        if ($Expected -eq 'throws') { { InModuleScope CtsReliability { Test-CtsGuestIsHyperVHost } } | Should -Throw }
        else { InModuleScope CtsReliability { Test-CtsGuestIsHyperVHost } | Should -Be ($Expected -eq 'true') }
    }

    It 'asks for the vmms service by name and stops on error' {
        Mock Get-Service { [pscustomobject]@{ Name = 'vmms' } } -ModuleName CtsReliability
        $null = InModuleScope CtsReliability { Test-CtsGuestIsHyperVHost }
        Should -Invoke Get-Service -ModuleName CtsReliability -Times 1 -Exactly -ParameterFilter { $Name -eq 'vmms' -and $ErrorAction -eq 'Stop' }
    }

    It 'the guard treats a throwing probe as a host (and a service manager fault is not mistaken for an absent service)' {
        Mock Get-Service -MockWith $script:OtherServiceFaultBody -ModuleName CtsReliability
        InModuleScope CtsReliability { Test-CtsGuestApplyBlockedByHyperVHost } | Should -BeTrue
        Mock Get-Service -MockWith $script:NoServiceBody -ModuleName CtsReliability
        InModuleScope CtsReliability { Test-CtsGuestApplyBlockedByHyperVHost } | Should -BeFalse
        Mock Get-Service { [pscustomobject]@{ Name = 'vmms' } } -ModuleName CtsReliability
        InModuleScope CtsReliability { Test-CtsGuestApplyBlockedByHyperVHost } | Should -BeTrue
    }

    It 'has the same definition embedded in the guest script: <Case>' -ForEach @(
        @{ Case = 'vmms exists'; Expected = 'true'; Index = 0 }
        @{ Case = 'the service manager says there is no such service'; Expected = 'false'; Index = 1 }
        @{ Case = 'a service manager fault that is not NoServiceFound'; Expected = 'throws'; Index = 2 }
        @{ Case = 'a plain error'; Expected = 'throws'; Index = 4 }
    ) {
        $ast = [System.Management.Automation.Language.Parser]::ParseInput((Get-CtsGuestConfigScript), [ref]$null, [ref]$null)
        $function = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-CtsGuestIsHyperVHost' }, $true))
        $function.Count | Should -Be 1
        # Renamed so it does not collide with the file-level mock of the real name.
        . ([scriptblock]::Create($function[0].Extent.Text.Replace('Test-CtsGuestIsHyperVHost', 'Test-EmbeddedHyperVProbe')))
        Mock Get-Service -MockWith $script:ProbeCases[$Index].Body
        if ($Expected -eq 'throws') { { Test-EmbeddedHyperVProbe } | Should -Throw }
        else { Test-EmbeddedHyperVProbe | Should -Be ($Expected -eq 'true') }
    }
}

Describe 'Hyper-V apply guard: only a single [bool] $false proceeds' {
    BeforeAll {
        $script:GuardCases = @(
            @{ Case = '$null'; Body = { $null }; Proceeds = $false }
            @{ Case = 'nothing'; Body = { }; Proceeds = $false }
            @{ Case = 'an empty array'; Body = { , @() }; Proceeds = $false }
            @{ Case = '0'; Body = { 0 }; Proceeds = $false }
            @{ Case = 'an empty string'; Body = { '' }; Proceeds = $false }
            @{ Case = "the string 'false'"; Body = { 'false' }; Proceeds = $false }
            @{ Case = "the string 'False'"; Body = { 'False' }; Proceeds = $false }
            @{ Case = 'two $false values'; Body = { $false; $false }; Proceeds = $false }
            @{ Case = '$false then $true'; Body = { $false; $true }; Proceeds = $false }
            @{ Case = 'a $false array'; Body = { , @($false) }; Proceeds = $false }
            @{ Case = 'a non-terminating error'; Body = { Write-Error 'probe warning' -ErrorAction Continue }; Proceeds = $false }
            @{ Case = 'a non-terminating error then $false'; Body = { Write-Error 'probe warning' -ErrorAction Continue; $false }; Proceeds = $false }
            @{ Case = 'a throw'; Body = { throw 'probe failed' }; Proceeds = $false }
            @{ Case = '$true'; Body = { $true }; Proceeds = $false }
            @{ Case = 'a single [bool] $false'; Body = { $false }; Proceeds = $true }
            @{ Case = 'a single [bool] $false from an expression'; Body = { [bool]0 }; Proceeds = $true }
        )
    }
    BeforeEach {
        $script:MatrixDir = Join-Path $TestDrive "matrix-$([guid]::NewGuid().ToString('n'))"
    }

    It 'the guest script on an apply: <Case>' -ForEach @(
        @{ Case = '$null'; Index = 0 }, @{ Case = 'nothing'; Index = 1 }, @{ Case = 'an empty array'; Index = 2 }, @{ Case = '0'; Index = 3 }
        @{ Case = 'an empty string'; Index = 4 }, @{ Case = "the string 'false'"; Index = 5 }, @{ Case = "the string 'False'"; Index = 6 }
        @{ Case = 'two $false values'; Index = 7 }, @{ Case = '$false then $true'; Index = 8 }, @{ Case = 'a $false array'; Index = 9 }
        @{ Case = 'a non-terminating error'; Index = 10 }, @{ Case = 'a non-terminating error then $false'; Index = 11 }
        @{ Case = 'a throw'; Index = 12 }, @{ Case = '$true'; Index = 13 }
        @{ Case = 'a single [bool] $false'; Index = 14 }, @{ Case = 'a single [bool] $false from an expression'; Index = 15 }
    ) {
        $case = $script:GuardCases[$Index]
        Mock Test-CtsGuestIsHyperVHost -MockWith $case.Body
        $r = & $script:GuestScript -Config ([pscustomobject]@{ directories = @($script:MatrixDir) }) -DryRun $false
        if ($case.Proceeds) {
            @($r.items | ForEach-Object item) | Should -BeExactly @('Directories')
            $r.items[0].status | Should -Be 'Changed'
            Test-Path -LiteralPath $script:MatrixDir | Should -BeTrue
        }
        else {
            @($r.items | ForEach-Object item) | Should -BeExactly @('Guard:HyperVHost')
            $r.items[0].status | Should -Be 'Blocked'
            $r.counts.blocked | Should -Be 1
            Test-Path -LiteralPath $script:MatrixDir | Should -BeFalse
        }
    }

    It 'the module guard: <Case>' -ForEach @(
        @{ Case = '$null'; Index = 0 }, @{ Case = 'nothing'; Index = 1 }, @{ Case = 'an empty array'; Index = 2 }, @{ Case = '0'; Index = 3 }
        @{ Case = 'an empty string'; Index = 4 }, @{ Case = "the string 'false'"; Index = 5 }, @{ Case = "the string 'False'"; Index = 6 }
        @{ Case = 'two $false values'; Index = 7 }, @{ Case = '$false then $true'; Index = 8 }, @{ Case = 'a $false array'; Index = 9 }
        @{ Case = 'a non-terminating error'; Index = 10 }, @{ Case = 'a non-terminating error then $false'; Index = 11 }
        @{ Case = 'a throw'; Index = 12 }, @{ Case = '$true'; Index = 13 }
        @{ Case = 'a single [bool] $false'; Index = 14 }, @{ Case = 'a single [bool] $false from an expression'; Index = 15 }
    ) {
        $case = $script:GuardCases[$Index]
        Mock Test-CtsGuestIsHyperVHost -MockWith $case.Body -ModuleName CtsReliability
        InModuleScope CtsReliability { Test-CtsGuestApplyBlockedByHyperVHost } | Should -Be (-not $case.Proceeds)
    }

    It 'never asks the probe on a dry run, whatever it would say' {
        Mock Test-CtsGuestIsHyperVHost { $true }
        $r = & $script:GuestScript -Config ([pscustomobject]@{ directories = @($script:MatrixDir) }) -DryRun $true
        @($r.items | ForEach-Object item) | Should -BeExactly @('Directories')
        Should -Invoke Test-CtsGuestIsHyperVHost -Times 0 -Exactly
    }
}
Describe 'Invoke-CtsGuestConfiguration and the Hyper-V host guard (mocked)' {
    BeforeEach {
        $script:ApplyDir = Join-Path $TestDrive "invoke-$([guid]::NewGuid().ToString('n'))"
        $script:ApplyCfg = [pscustomobject]@{ directories = @($script:ApplyDir) }
        Mock Test-CtsGuestIsHyperVHost { $true } -ModuleName CtsReliability
    }

    It 'refuses -Apply on a Hyper-V host by default and changes nothing' {
        $r = Invoke-CtsGuestConfiguration -Configuration $script:ApplyCfg -Apply
        @($r.items | ForEach-Object item) | Should -BeExactly @('Guard:HyperVHost')
        $r.items[0].status | Should -Be 'Blocked'
        Test-Path -LiteralPath $script:ApplyDir | Should -BeFalse
    }

    It 'runs a dry run on a Hyper-V host' {
        $r = Invoke-CtsGuestConfiguration -Configuration $script:ApplyCfg
        (Get-Item1 $r 'Directories').status | Should -Be 'WouldChange'
    }

    It 'applies on a Hyper-V host only when -AllowHyperVHost is given' {
        $r = Invoke-CtsGuestConfiguration -Configuration $script:ApplyCfg -Apply -AllowHyperVHost
        (Get-Item1 $r 'Directories').status | Should -Be 'Changed'
    }

    It 'does not pass the override to a guest session unless asked (apply, verify, and explicit override)' {
        Mock Invoke-CtsGuestCommand { [pscustomobject]@{ items = @() } } -ModuleName CtsReliability
        $session = [pscustomobject]@{ Name = 'guest' }
        $null = Invoke-CtsGuestConfiguration -Configuration $script:ApplyCfg -GuestSession $session -Apply
        Should -Invoke Invoke-CtsGuestCommand -ModuleName CtsReliability -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'GuestConfigApply' -and @($ArgumentList).Count -eq 3 -and $ArgumentList[1] -is [bool] -and $ArgumentList[1] -eq $false -and $ArgumentList[2] -is [bool] -and $ArgumentList[2] -eq $false }
        $null = Invoke-CtsGuestConfiguration -Configuration $script:ApplyCfg -GuestSession $session
        Should -Invoke Invoke-CtsGuestCommand -ModuleName CtsReliability -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'GuestConfigDryRun' -and $ArgumentList[1] -is [bool] -and $ArgumentList[1] -eq $true -and $ArgumentList[2] -is [bool] -and $ArgumentList[2] -eq $false }
        $null = Invoke-CtsGuestConfiguration -Configuration $script:ApplyCfg -GuestSession $session -Apply -AllowHyperVHost
        Should -Invoke Invoke-CtsGuestCommand -ModuleName CtsReliability -Times 1 -Exactly -ParameterFilter {
            $Operation -eq 'GuestConfigApply' -and $ArgumentList[1] -eq $false -and $ArgumentList[2] -is [bool] -and $ArgumentList[2] -eq $true }
    }

    It 'declares -AllowHyperVHost as a switch with no default' {
        $parameter = (Get-Command Invoke-CtsGuestConfiguration).Parameters['AllowHyperVHost']
        $parameter.ParameterType | Should -Be ([switch])
    }
}

Describe 'The time-sync tests never point a registry path at HKLM (S5-A4, source check)' {
    BeforeAll {
        $script:OwnSource = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot 'GuestConfig.Tests.ps1'))
    }

    It 'reads its own source, so the check is not vacuous' {
        @($script:OwnSource | Where-Object { $_ -match 'activationRegistryPath' }).Count | Should -BeGreaterThan 3
    }

    It 'never assigns an HKLM or Registry:: literal to a time-sync registry path' {
        $assign = '(?i)(w32TimeRegistryPath|policyRegistryPath|activationRegistryPath|CtsTimeSyncActivationRegistryPath)\s*=\s*[''"]\s*(HKLM|HKEY_LOCAL_MACHINE|Registry::)'
        @($script:OwnSource | Where-Object { $_ -match $assign }) | Should -BeNullOrEmpty
    }

    It 'every assignment of the owned marker path constant takes a variable, never a literal' {
        $lines = @($script:OwnSource | Where-Object { $_ -match 'CtsTimeSyncActivationRegistryPath\s*=(?!=)' -and $_ -notmatch '^\s*#' })
        $lines.Count | Should -BeGreaterThan 0
        foreach ($line in $lines) { $line | Should -Match 'CtsTimeSyncActivationRegistryPath\s*=\s*(\$|\[string\]\$)' }
    }
}

Describe 'No provisioning or runner code passes -AllowHyperVHost (source check)' {
    BeforeAll {
        $script:ReliabilityRoot = Split-Path -Parent $PSScriptRoot
        $script:ProductionFiles = @(Get-ChildItem -LiteralPath $script:ReliabilityRoot -Recurse -File -Include '*.ps1', '*.psm1' |
                Where-Object { $_.FullName -notmatch '[\\/]Tests[\\/]' })
    }

    It 'finds the production sources, so the check is not vacuous' {
        @($script:ProductionFiles | Where-Object Name -eq 'Provision.ps1').Count | Should -Be 1
        @($script:ProductionFiles | Where-Object Name -eq 'GuestConfig.ps1').Count | Should -Be 1
        @($script:ProductionFiles | Where-Object Name -eq 'CtsReliability.psm1').Count | Should -Be 1
    }

    It 'mentions AllowHyperVHost only in src\GuestConfig.ps1' {
        $hits = @($script:ProductionFiles | Where-Object { Select-String -LiteralPath $_.FullName -Pattern 'AllowHyperVHost' -Quiet } | ForEach-Object Name)
        $hits | Should -BeExactly @('GuestConfig.ps1')
    }

    It 'never defaults or passes the override as true in src\GuestConfig.ps1' {
        $text = Get-Content -LiteralPath (Join-Path $script:ReliabilityRoot 'src\GuestConfig.ps1') -Raw
        $text | Should -Not -Match '\$AllowHyperVHost\s*=\s*\$true'
        $text | Should -Not -Match '-AllowHyperVHost\s+(\$true|:\$true|1)\b'
        $text | Should -Match '\[switch\]\$AllowHyperVHost\r?\n'
    }

    It 'has the provisioning apply call without any override' {
        $provision = Get-Content -LiteralPath (Join-Path $script:ReliabilityRoot 'src\Provision.ps1') -Raw
        $provision | Should -Match 'Invoke-CtsGuestConfiguration -Configuration \$config -GuestSession \$session -Apply \}'
    }
}

# Skipped when not elevated: the HKLM TimeSync activation key is unreadable, so the dry run reports a Blocked item (requires elevation).
Describe 'Guest script: live dry run on this machine' -Tag 'Live' -Skip:(-not $script:IsElevated) {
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
        @($r.items | ForEach-Object item) | Should -Contain 'Firewall:ctsRel-ctsTraffic-TCP-4444-AB'
        foreach ($f in @($r.items | Where-Object { $_.status -eq 'Failed' -and $_.item -ne 'DefenderExclusions' })) { $f.item | Should -BeLike 'Adapter:*' -Because 'only the lab MACs are absent on the host' }
    }
}
