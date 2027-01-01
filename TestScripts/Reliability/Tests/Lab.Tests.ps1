#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
Purpose:
    Offline Pester unit tests for src\Lab.ps1: lab.v1.json schema defaults,
    lab.local.json merge and validation, dynamic/static memory parameter bounds,
    guest.rootPath canonicalization, IPv4 subnet helpers, and derived topology.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester >= 5.0.
    - Imports ..\CtsReliability.psm1; reads ..\lab.v1.json and writes temporary
      definition files only under Pester $TestDrive.
    - No elevation, Hyper-V cmdlets, or host lab files are required.

Post-conditions:
    - Executes purely in memory and $TestDrive without modifying host state,
      network interfaces, or repository files.
#>

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:LabJson = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\lab.v1.json') -Raw

    function New-TestDefinitionFile {
        param([scriptblock]$Mutate)
        $definition = $script:LabJson | ConvertFrom-Json
        & $Mutate $definition
        $path = Join-Path $TestDrive ("lab-{0}.json" -f [guid]::NewGuid())
        $definition | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path -Encoding UTF8
        return $path
    }
}

Describe 'Get-CtsLabDefinition' {
    It 'loads the checked-in lab.v1.json (a nonexistent local override path keeps the host lab.local.json out)' {
        $d = Get-CtsLabDefinition -LocalPath (Join-Path $TestDrive 'none.json')
        $d.labId | Should -Be 'ctsrel-v1'
        $d.management.subnet | Should -Be '192.168.250.0/24'
    }

    It 'loads lab.v1.json with dynamic memory defaults (4 GiB min/startup, 8 GiB max)' {
        $d = Get-CtsLabDefinition -LocalPath (Join-Path $TestDrive 'none.json')
        $d.vm.dynamicMemoryEnabled | Should -BeTrue
        $d.vm.minimumMemoryGB | Should -Be 4
        $d.vm.startupMemoryGB | Should -Be 4
        $d.vm.memoryGB | Should -Be 8
        $spec = InModuleScope CtsReliability -Parameters @{ Definition = $d } {
            param($Definition)
            Get-CtsProvisionMemorySpec -Definition $Definition
        }
        $spec.DynamicMemoryEnabled | Should -BeTrue
        $spec.MinimumGB | Should -Be 4
        $spec.StartupGB | Should -Be 4
        $spec.MaximumGB | Should -Be 8
    }

    It 'accepts dynamicMemoryEnabled = false over lab.v1.json and selects static 8 GB in Get-CtsProvisionMemorySpec' {
        $local = Join-Path $TestDrive 'static-override.local.json'
        '{ "vm": { "dynamicMemoryEnabled": false } }' | Set-Content -LiteralPath $local -Encoding UTF8
        $d = Get-CtsLabDefinition -LocalPath $local
        $d.vm.dynamicMemoryEnabled | Should -BeFalse
        $d.vm.minimumMemoryGB | Should -Be 4
        $d.vm.startupMemoryGB | Should -Be 4
        $d.vm.memoryGB | Should -Be 8
        $spec = InModuleScope CtsReliability -Parameters @{ Definition = $d } {
            param($Definition)
            Get-CtsProvisionMemorySpec -Definition $Definition
        }
        $spec.DynamicMemoryEnabled | Should -BeFalse
        $spec.StartupGB | Should -Be 8
        $spec.MinimumGB | Should -Be 0
        $spec.MaximumGB | Should -Be 0
    }

    It 'accepts startupMemoryGB below minimumMemoryGB when dynamicMemoryEnabled is false' {
        $path = New-TestDefinitionFile -Mutate {
            param($d)
            $d.vm.dynamicMemoryEnabled = $false
            $d.vm.minimumMemoryGB = 6
            $d.vm.startupMemoryGB = 4
            $d.vm.memoryGB = 8
        }
        $d = Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json')
        $spec = InModuleScope CtsReliability -Parameters @{ Definition = $d } {
            param($Definition)
            Get-CtsProvisionMemorySpec -Definition $Definition
        }
        $spec.DynamicMemoryEnabled | Should -BeFalse
        $spec.StartupGB | Should -Be 8
    }

    It 'keeps internal paths out of the checked-in definition' {
        $d = $script:LabJson | ConvertFrom-Json
        $d.debugger.sources.amd64 | Should -BeNullOrEmpty
        $d.debugger.sources.arm64 | Should -BeNullOrEmpty
    }

    It 'applies values from the local override file' {
        $local = Join-Path $TestDrive 'lab.local.json'
        '{ "debugger": { "sources": { "arm64": "\\\\server\\share\\dbg_arm64.msi" } }, "vm": { "memoryGB": 4 } }' | Set-Content -LiteralPath $local
        $d = Get-CtsLabDefinition -LocalPath $local
        $d.debugger.sources.arm64 | Should -Be '\\server\share\dbg_arm64.msi'
        $d.debugger.sources.amd64 | Should -BeNullOrEmpty
        $d.vm.memoryGB | Should -Be 4
        $d.vm.processorCount | Should -Be 4
    }

    It 'validates the merged definition and refuses a labRoot override' {
        $bad = Join-Path $TestDrive 'bad.local.json'
        '{ "vm": { "count": 9 } }' | Set-Content -LiteralPath $bad
        { Get-CtsLabDefinition -LocalPath $bad } | Should -Throw -ExpectedMessage '*vm.count*'
        '{ "labRoot": "D:\\elsewhere" }' | Set-Content -LiteralPath $bad
        { Get-CtsLabDefinition -LocalPath $bad } | Should -Throw -ExpectedMessage '*labRoot cannot be set*'
    }

    It 'rejects <Case>' -ForEach @(
        @{ Case = 'a missing field'; Mutate = { param($d) $d.PSObject.Properties.Remove('guest') }; Message = "*missing field 'guest'*" }
        @{ Case = 'an unsupported schemaVersion'; Mutate = { param($d) $d.schemaVersion = 2 }; Message = '*unsupported schemaVersion*' }
        @{ Case = 'vm.count above 5'; Mutate = { param($d) $d.vm.count = 6 }; Message = '*vm.count must be 2 through 5*' }
        @{ Case = 'vm.count below 2'; Mutate = { param($d) $d.vm.count = 1 }; Message = '*vm.count must be 2 through 5*' }
        @{ Case = 'an unknown diskMode'; Mutate = { param($d) $d.vm.diskMode = 'Fixed' }; Message = '*diskMode*' }
        @{ Case = 'an invalid namePrefix'; Mutate = { param($d) $d.namePrefix = '1bad_name' }; Message = '*namePrefix*' }
        @{ Case = 'a malformed management subnet'; Mutate = { param($d) $d.management.subnet = '192.168.250.0' }; Message = '*management.subnet*' }
        @{ Case = 'a host address outside the subnet'; Mutate = { param($d) $d.management.hostAddress = '192.168.1.254' }; Message = '*hostAddress is not inside*' }
        @{ Case = 'a malformed ISO SHA-256'; Mutate = { param($d) $d.goldenImage.iso.sha256.arm64 = 'abc' }; Message = '*goldenImage.iso.sha256*' }
        @{ Case = 'an ISO SHA-256 not keyed by architecture'; Mutate = { param($d) $d.goldenImage.iso.sha256 = 'a' * 64 }; Message = '*amd64 and arm64 keys*' }
        @{ Case = 'an ISO SHA-256 for an unknown architecture'; Mutate = { param($d) $d.goldenImage.iso.sha256 | Add-Member x86 ('a' * 64) }; Message = '*amd64 and arm64 keys*' }
        @{ Case = 'an ISO file name with a path'; Mutate = { param($d) $d.goldenImage.iso.fileName = '..\x.iso' }; Message = '*goldenImage.iso.fileName*' }
        @{ Case = 'a golden image file name with a path'; Mutate = { param($d) $d.goldenImage.fileName = '..\{arch}.vhdx' }; Message = '*goldenImage.fileName*' }
        @{ Case = 'a test IPv4 prefix other than 24'; Mutate = { param($d) $d.test.ipv4Prefix = 16 }; Message = '*test.ipv4Prefix must be 24*' }
        @{ Case = 'a missing test IPv4 prefix'; Mutate = { param($d) $d.test.PSObject.Properties.Remove('ipv4Prefix') }; Message = '*test.ipv4Prefix must be 24*' }
        @{ Case = 'a test IPv6 prefix other than 64'; Mutate = { param($d) $d.test.ipv6Prefix = 48 }; Message = '*test.ipv6Prefix must be 64*' }
        @{ Case = 'a missing test IPv6 prefix'; Mutate = { param($d) $d.test.PSObject.Properties.Remove('ipv6Prefix') }; Message = '*test.ipv6Prefix must be 64*' }
        @{ Case = 'non-boolean dynamicMemoryEnabled (string)'; Mutate = { param($d) $d.vm.dynamicMemoryEnabled = 'true' }; Message = '*vm.dynamicMemoryEnabled must be a boolean*' }
        @{ Case = 'non-boolean dynamicMemoryEnabled (int)'; Mutate = { param($d) $d.vm.dynamicMemoryEnabled = 1 }; Message = '*vm.dynamicMemoryEnabled must be a boolean*' }
        @{ Case = 'non-boolean dynamicMemoryEnabled (null)'; Mutate = { param($d) $d.vm.dynamicMemoryEnabled = $null }; Message = '*vm.dynamicMemoryEnabled must be a boolean*' }
        @{ Case = 'minimumMemoryGB exceeding memoryGB'; Mutate = { param($d) $d.vm.minimumMemoryGB = 9; $d.vm.memoryGB = 8 }; Message = '*vm.minimumMemoryGB must not exceed vm.memoryGB*' }
        @{ Case = 'startupMemoryGB exceeding memoryGB'; Mutate = { param($d) $d.vm.startupMemoryGB = 9; $d.vm.memoryGB = 8 }; Message = '*vm.startupMemoryGB must not exceed vm.memoryGB*' }
        @{ Case = 'startupMemoryGB below minimumMemoryGB when dynamicMemoryEnabled is true'; Mutate = { param($d) $d.vm.dynamicMemoryEnabled = $true; $d.vm.minimumMemoryGB = 6; $d.vm.startupMemoryGB = 4; $d.vm.memoryGB = 8 }; Message = '*vm.startupMemoryGB must be at least vm.minimumMemoryGB when dynamicMemoryEnabled is true*' }
    ) {
        $path = New-TestDefinitionFile -Mutate $Mutate
        { Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json') } | Should -Throw -ExpectedMessage $Message
    }

    It 'rejects invalid <Field> value (<Label>)' -ForEach @(
        @{ Field = 'processorCount'; Label = 'string 8'; Value = '8'; Message = '*vm.processorCount must be an integer of at least 1*' }
        @{ Field = 'processorCount'; Label = 'float 4.5'; Value = 4.5; Message = '*vm.processorCount must be an integer of at least 1*' }
        @{ Field = 'processorCount'; Label = 'bool true'; Value = $true; Message = '*vm.processorCount must be an integer of at least 1*' }
        @{ Field = 'processorCount'; Label = '0'; Value = 0; Message = '*vm.processorCount must be an integer of at least 1*' }
        @{ Field = 'memoryGB'; Label = 'string 8'; Value = '8'; Message = '*vm.memoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'memoryGB'; Label = 'float 4.5'; Value = 4.5; Message = '*vm.memoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'memoryGB'; Label = 'bool true'; Value = $true; Message = '*vm.memoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'memoryGB'; Label = '0'; Value = 0; Message = '*vm.memoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'memoryGB'; Label = '1025'; Value = 1025; Message = '*vm.memoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'minimumMemoryGB'; Label = 'string 8'; Value = '8'; Message = '*vm.minimumMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'minimumMemoryGB'; Label = 'float 4.5'; Value = 4.5; Message = '*vm.minimumMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'minimumMemoryGB'; Label = 'bool true'; Value = $true; Message = '*vm.minimumMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'minimumMemoryGB'; Label = '0'; Value = 0; Message = '*vm.minimumMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'minimumMemoryGB'; Label = '1025'; Value = 1025; Message = '*vm.minimumMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'startupMemoryGB'; Label = 'string 8'; Value = '8'; Message = '*vm.startupMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'startupMemoryGB'; Label = 'float 4.5'; Value = 4.5; Message = '*vm.startupMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'startupMemoryGB'; Label = 'bool true'; Value = $true; Message = '*vm.startupMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'startupMemoryGB'; Label = '0'; Value = 0; Message = '*vm.startupMemoryGB must be an integer from 1 through 1024*' }
        @{ Field = 'startupMemoryGB'; Label = '1025'; Value = 1025; Message = '*vm.startupMemoryGB must be an integer from 1 through 1024*' }
    ) {
        $path = New-TestDefinitionFile -Mutate { param($d) $d.vm.$Field = $Value }
        { Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json') } | Should -Throw -ExpectedMessage $Message
    }

    It 'accepts guest.rootPath <Root> as <Expected>' -ForEach @(
        @{ Root = 'C:\ctsReliability'; Expected = 'C:\ctsReliability' }
        @{ Root = 'c:\ctsReliability\'; Expected = 'C:\ctsReliability' }
        @{ Root = 'D:\lab\cts\\'; Expected = 'D:\lab\cts' }
        @{ Root = 'C:\Windows.old.cts'; Expected = 'C:\Windows.old.cts' }
    ) {
        $path = New-TestDefinitionFile -Mutate { param($d) $d.guest.rootPath = $Root }
        (Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json')).guest.rootPath | Should -BeExactly $Expected
    }

    # The root's tools, dumps and runs folders become Defender exclusions, so a broad root must not load.
    It 'rejects guest.rootPath <Root> (<Case>)' -ForEach @(
        @{ Case = 'drive root'; Root = 'C:\' }
        @{ Case = 'drive-relative'; Root = 'C:' }
        @{ Case = 'drive-relative folder'; Root = 'C:cts' }
        @{ Case = 'UNC'; Root = '\\server\share\cts' }
        @{ Case = 'device path'; Root = '\\?\C:\cts' }
        @{ Case = 'relative'; Root = 'relative\cts' }
        @{ Case = 'rooted without a drive'; Root = '\cts' }
        @{ Case = 'dot-dot segment'; Root = 'C:\cts\..\Windows' }
        @{ Case = 'dot segment'; Root = 'C:\cts\.\x' }
        @{ Case = 'empty segment'; Root = 'C:\cts\\x' }
        @{ Case = 'wildcard *'; Root = 'C:\cts*' }
        @{ Case = 'wildcard ?'; Root = 'C:\cts?' }
        @{ Case = 'environment variable'; Root = 'C:\%TEMP%\cts' }
        @{ Case = 'dollar folder'; Root = 'C:\$Recycle.Bin\cts' }
        @{ Case = '8.3 alias'; Root = 'C:\PROGRA~1\cts' }
        @{ Case = 'forward slash'; Root = 'C:\cts/x' }
        @{ Case = 'stream colon'; Root = 'C:\cts:x' }
        @{ Case = 'trailing dot'; Root = 'C:\cts.' }
        @{ Case = 'trailing space'; Root = 'C:\cts ' }
        @{ Case = 'Windows'; Root = 'C:\Windows' }
        @{ Case = 'under Windows, other case'; Root = 'C:\windows\Temp\cts' }
        @{ Case = 'under Program Files'; Root = 'C:\Program Files\cts' }
        @{ Case = 'under Program Files (x86)'; Root = 'C:\Program Files (x86)\cts' }
        @{ Case = 'under ProgramData'; Root = 'C:\ProgramData\cts' }
        @{ Case = 'under Users'; Root = 'C:\Users\Public\cts' }
        @{ Case = 'under System Volume Information on another drive'; Root = 'D:\System Volume Information\cts' }
        @{ Case = 'empty'; Root = '' }
        @{ Case = 'missing'; Root = $null }
    ) {
        $path = New-TestDefinitionFile -Mutate {
            param($d)
            if ($null -eq $Root) { $d.guest.PSObject.Properties.Remove('rootPath') } else { $d.guest.rootPath = $Root }
        }
        { Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json') } | Should -Throw -ExpectedMessage '*guest.rootPath*must be a dedicated folder below a drive root*'
    }
}

Describe 'IPv4 helpers' {
    It 'computes the network and mask for /<Prefix>' -ForEach @(
        @{ Cidr = '10.1.2.3/0'; Prefix = 0; Mask = [uint32]0; Network = [uint32]0 }
        @{ Cidr = '192.168.250.7/24'; Prefix = 24; Mask = [uint32]4294967040; Network = [uint32]3232299520 }
        @{ Cidr = '192.168.250.7/32'; Prefix = 32; Mask = [uint32]4294967295; Network = [uint32]3232299527 }
    ) {
        InModuleScope CtsReliability -Parameters @{ Cidr = $Cidr; Mask = $Mask; Network = $Network } {
            param($Cidr, $Mask, $Network)
            $n = ConvertTo-CtsIPv4Network $Cidr
            $n.Mask | Should -Be $Mask
            $n.Network | Should -Be $Network
        }
    }

    It 'rejects <Cidr>' -ForEach @(@{ Cidr = '192.168.1.0' }, @{ Cidr = 'fd00::/64' }, @{ Cidr = '192.168.1.0/33' }) {
        InModuleScope CtsReliability -Parameters @{ Cidr = $Cidr } { param($Cidr) { ConvertTo-CtsIPv4Network $Cidr } | Should -Throw }
    }

    It 'detects subnet overlap and ignores non-IPv4 entries' {
        $existing = @(
            [pscustomobject]@{ IPAddress = '192.168.1.80'; PrefixLength = 24 }
            [pscustomobject]@{ IPAddress = '172.24.208.1'; PrefixLength = 20 }
            [pscustomobject]@{ IPAddress = 'fe80::1'; PrefixLength = 64 }
        )
        @(Test-CtsSubnetOverlap -Cidr '192.168.250.0/24' -Existing $existing).Count | Should -Be 0
        @(Test-CtsSubnetOverlap -Cidr '192.168.0.0/16' -Existing $existing).IPAddress | Should -Be '192.168.1.80'
        @(Test-CtsSubnetOverlap -Cidr '172.24.210.0/24' -Existing $existing).IPAddress | Should -Be '172.24.208.1'
    }
}

Describe 'Get-CtsLabTopology' {
    BeforeAll { $script:Definition = Get-CtsLabDefinition -LocalPath (Join-Path $TestDrive 'none.json') }

    It 'derives <Links> links and <NicsPerVm> test NICs per VM for <Count> VMs' -ForEach @(
        @{ Count = 2; Links = 1; NicsPerVm = 1 }
        @{ Count = 3; Links = 3; NicsPerVm = 2 }
        @{ Count = 5; Links = 10; NicsPerVm = 4 }
    ) {
        $t = Get-CtsLabTopology -Definition $script:Definition -VmCount $Count
        $t.Vms.Count | Should -Be $Count
        $t.Links.Count | Should -Be $Links
        foreach ($vm in $t.Vms) { $vm.TestNics.Count | Should -Be $NicsPerVm }
    }

    It 'numbers links as documented in topologies.md' {
        $t = Get-CtsLabTopology -Definition $script:Definition -VmCount 5
        ($t.Links | ForEach-Object { "$($_.Pair)=$($_.Number)" }) -join ',' |
            Should -Be 'AB=1,AC=2,BC=3,AD=4,BD=5,CD=6,AE=7,BE=8,CE=9,DE=10'
    }

    It 'assigns names, management addresses, and static MACs' {
        $t = Get-CtsLabTopology -Definition $script:Definition -VmCount 5
        $a = $t.Vms[0]
        $a.Name | Should -Be 'ctsRel-A'
        $a.ComputerName | Should -Be 'CTSREL-A'
        $a.MgmtNic.IPv4Address | Should -Be '192.168.250.1'
        $a.MgmtNic.MacAddress | Should -Be '00155DCE01FE'
        $e = $t.Vms[4]
        $de = $e.TestNics | Where-Object Link -eq 'DE'
        $de.Name | Should -Be 'NIC-ED'
        $de.MacAddress | Should -Be '00155DCE050A'
        $de.IPv4Address | Should -Be '192.168.10.5'
        $de.IPv6Address | Should -Be 'fd00:10::5'
        $de.PeerIPv4 | Should -Be '192.168.10.4'
        $de.SwitchName | Should -Be 'ctsRel-Private-DE'
    }

    It 'gives every NIC a unique MAC and pairs peers symmetrically' {
        $t = Get-CtsLabTopology -Definition $script:Definition -VmCount 5
        $macs = @($t.Vms | ForEach-Object { $_.MgmtNic.MacAddress; $_.TestNics.MacAddress })
        ($macs | Sort-Object -Unique).Count | Should -Be $macs.Count
        foreach ($vm in $t.Vms) {
            foreach ($nic in $vm.TestNics) {
                $peer = ($t.Vms | Where-Object Name -eq $nic.PeerVm).TestNics | Where-Object Link -eq $nic.Link
                $peer.PeerIPv4 | Should -Be $nic.IPv4Address
                $peer.SwitchName | Should -Be $nic.SwitchName
            }
        }
    }

    It 'defaults to vm.count from the definition' {
        (Get-CtsLabTopology -Definition $script:Definition).VmCount | Should -Be $script:Definition.vm.count
    }
}

Describe 'IPv4 prefix parsing and operator-value escaping (no raw control characters, no cast errors)' {
    BeforeAll {
        function Assert-CleanMessage([string]$Message, [string]$Escaped) {
            $Message | Should -Match 'invalid prefix length' -Because "message: $Message"
            $Message | Should -Not -Match 'Cannot convert' -Because "a cast error must not leak: $Message"
            @($Message.ToCharArray() | Where-Object { [int]$_ -lt 0x20 -or ([int]$_ -ge 0x7f -and [int]$_ -le 0x9f) -or [int]$_ -eq 0x202E }).Count | Should -Be 0 -Because "a raw control character reached the message: $Message"
            if ($Escaped) { $Message.Contains($Escaped) | Should -BeTrue -Because "expected $Escaped in: $Message" }
        }
    }

    It 'ConvertTo-CtsIPv4Network refuses a <Name> prefix with the fixed text and no raw control character' -ForEach @(
        @{ Name = 'non-numeric'; Prefix = 'abc'; Escaped = $null }
        @{ Name = 'ESC'; Prefix = "$([char]27)"; Escaped = '\u001b' }
        @{ Name = 'LF'; Prefix = "`n"; Escaped = '\u000a' }
        @{ Name = 'trailing LF'; Prefix = "24`n"; Escaped = '\u000a' }
        @{ Name = 'CR LF'; Prefix = "24`r`n"; Escaped = '\u000d\u000a' }
        @{ Name = 'empty'; Prefix = ''; Escaped = $null }
        @{ Name = 'leading space'; Prefix = ' 24'; Escaped = $null }
        @{ Name = 'trailing space'; Prefix = '24 '; Escaped = $null }
        @{ Name = 'plus sign'; Prefix = '+24'; Escaped = $null }
        @{ Name = 'minus sign'; Prefix = '-1'; Escaped = $null }
        @{ Name = 'above 32'; Prefix = '33'; Escaped = $null }
        @{ Name = 'int32 overflow'; Prefix = '99999999999'; Escaped = $null }
        @{ Name = 'a decimal'; Prefix = '24.5'; Escaped = $null }
        @{ Name = 'a hex number'; Prefix = '0x18'; Escaped = $null }
        @{ Name = 'a bidi override'; Prefix = "$([char]0x202E)24"; Escaped = '\u202e' }
    ) {
        $message = InModuleScope CtsReliability -Parameters @{ Cidr = "192.168.250.0/$Prefix" } {
            param($Cidr)
            try { $null = ConvertTo-CtsIPv4Network $Cidr; 'NO ERROR' } catch { $_.Exception.Message }
        }
        $message | Should -Not -Be 'NO ERROR'
        Assert-CleanMessage $message $Escaped
    }

    It 'ConvertTo-CtsIPv4Network accepts /<Prefix> and returns the exact mask and network' -ForEach (0..32 | ForEach-Object { @{ Prefix = $_ } }) {
        $n = InModuleScope CtsReliability -Parameters @{ Cidr = "10.171.205.77/$Prefix" } { param($Cidr) ConvertTo-CtsIPv4Network $Cidr }
        $expectedMask = if ($Prefix -eq 0) { [uint64]0 } else { ([uint64]4294967295 -shl (32 - $Prefix)) -band [uint64]4294967295 }
        $address = [uint64](10 * 16777216 + 171 * 65536 + 205 * 256 + 77)
        $n.Prefix | Should -Be $Prefix
        [uint64]$n.Mask | Should -Be $expectedMask
        [uint64]$n.Network | Should -Be ($address -band $expectedMask)
    }

    It 'Test-CtsSubnetOverlap refuses a <Name> prefix in the subnet it is asked about, escaped and without a cast error' -ForEach @(
        @{ Name = 'non-numeric'; Prefix = 'abc'; Escaped = $null }
        @{ Name = 'ESC'; Prefix = "$([char]27)"; Escaped = '\u001b' }
        @{ Name = 'LF'; Prefix = "`n"; Escaped = '\u000a' }
        @{ Name = 'empty'; Prefix = ''; Escaped = $null }
        @{ Name = 'leading space'; Prefix = ' 24'; Escaped = $null }
        @{ Name = 'plus sign'; Prefix = '+24'; Escaped = $null }
        @{ Name = 'int32 overflow'; Prefix = '99999999999'; Escaped = $null }
    ) {
        $message = try { $null = Test-CtsSubnetOverlap -Cidr "192.168.1.0/$Prefix" -Existing @(); 'NO ERROR' } catch { $_.Exception.Message }
        $message | Should -Not -Be 'NO ERROR'
        Assert-CleanMessage $message $Escaped
    }

    It 'Test-CtsSubnetOverlap refuses a malformed prefix length on an existing host address (<Name>)' -ForEach @(
        @{ Name = 'ESC'; Prefix = "$([char]27)"; Escaped = '\u001b' }
        @{ Name = 'non-numeric'; Prefix = 'abc'; Escaped = $null }
        @{ Name = 'overflow'; Prefix = '99999999999'; Escaped = $null }
    ) {
        $existing = @([pscustomobject]@{ IPAddress = '192.168.1.80'; PrefixLength = $Prefix })
        $message = try { $null = Test-CtsSubnetOverlap -Cidr '192.168.1.0/24' -Existing $existing; 'NO ERROR' } catch { $_.Exception.Message }
        $message | Should -Not -Be 'NO ERROR'
        Assert-CleanMessage $message $Escaped
    }

    It 'Test-CtsSubnetOverlap still accepts every /0../32 subnet and a valid existing prefix' {
        foreach ($prefix in 0..32) {
            { Test-CtsSubnetOverlap -Cidr "192.168.1.0/$prefix" -Existing @([pscustomobject]@{ IPAddress = '192.168.1.80'; PrefixLength = $prefix }) } | Should -Not -Throw
        }
        @(Test-CtsSubnetOverlap -Cidr '192.168.1.0/32' -Existing @([pscustomobject]@{ IPAddress = '192.168.1.80'; PrefixLength = 32 })).Count | Should -Be 0
        @(Test-CtsSubnetOverlap -Cidr '0.0.0.0/0' -Existing @([pscustomobject]@{ IPAddress = '192.168.1.80'; PrefixLength = 32 })).Count | Should -Be 1
    }

    It 'the lab loader reports a <Name> management.subnet prefix as management.subnet: ... invalid prefix length' -ForEach @(
        @{ Name = 'non-numeric'; Prefix = 'abc'; Escaped = $null }
        @{ Name = 'ESC'; Prefix = "$([char]27)"; Escaped = '\u001b' }
        @{ Name = 'LF'; Prefix = "`n"; Escaped = '\u000a' }
        @{ Name = 'empty'; Prefix = ''; Escaped = $null }
        @{ Name = 'leading space'; Prefix = ' 24'; Escaped = $null }
        @{ Name = 'plus sign'; Prefix = '+24'; Escaped = $null }
        @{ Name = 'int32 overflow'; Prefix = '99999999999'; Escaped = $null }
        @{ Name = 'above 32'; Prefix = '33'; Escaped = $null }
    ) {
        $subnet = "192.168.250.0/$Prefix"
        $path = New-TestDefinitionFile -Mutate { param($d) $d.management.subnet = $subnet }.GetNewClosure()
        $message = try { $null = Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json'); 'NO ERROR' } catch { $_.Exception.Message }
        $message | Should -Not -Be 'NO ERROR'
        $message | Should -Match 'management\.subnet: '
        Assert-CleanMessage $message $Escaped
    }

    It 'the lab loader still accepts a /25 management subnet that contains the host address' {
        $path = New-TestDefinitionFile -Mutate { param($d) $d.management.subnet = '192.168.250.128/25' }
        (Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json')).management.subnet | Should -BeExactly '192.168.250.128/25'
    }

    It 'escapes an unsupported schemaVersion value (<Name>) in the message' -ForEach @(
        @{ Name = 'trailing LF'; Value = "2`n"; Expected = "unsupported schemaVersion '2\u000a'" }
        @{ Name = 'ESC'; Value = "2$([char]27)[0m"; Expected = "unsupported schemaVersion '2\u001b[0m'" }
        @{ Name = 'CR LF'; Value = "x`r`ny"; Expected = "unsupported schemaVersion 'x\u000d\u000ay'" }
        @{ Name = 'a bidi override'; Value = "$([char]0x202E)2"; Expected = "unsupported schemaVersion '\u202e2'" }
        @{ Name = 'a plain number'; Value = 2; Expected = "unsupported schemaVersion '2'" }
    ) {
        $version = $Value
        $path = New-TestDefinitionFile -Mutate { param($d) $d.schemaVersion = $version }.GetNewClosure()
        $message = try { $null = Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json'); 'NO ERROR' } catch { $_.Exception.Message }
        $message.Contains($Expected) | Should -BeTrue -Because "expected [$Expected] in: $message"
        @($message.ToCharArray() | Where-Object { [int]$_ -lt 0x20 -or [int]$_ -eq 0x202E }).Count | Should -Be 0 -Because "raw control character in: $message"
    }
}

Describe 'Lab definition: diskMode and management subnet contracts' {
    It 'rejects diskMode Copy because provisioning always creates a differencing disk (BS16)' {
        $path = New-TestDefinitionFile -Mutate { param($d) $d.vm.diskMode = 'Copy' }
        { Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json') } | Should -Throw -ExpectedMessage '*diskMode*'
    }

    It 'still accepts diskMode Differencing' {
        $path = New-TestDefinitionFile -Mutate { param($d) $d.vm.diskMode = 'Differencing' }
        { Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json') } | Should -Not -Throw
    }

    It 'never derives a management address outside a non-/24 management subnet: <Subnet> (BS17)' -ForEach @(
        @{ Subnet = '192.168.250.64/26'; HostAddress = '192.168.250.65' }
        @{ Subnet = '192.168.250.128/25'; HostAddress = '192.168.250.129' }
    ) {
        $path = New-TestDefinitionFile -Mutate {
            param($d)
            $d.management.subnet = $Subnet
            $d.management.hostAddress = $HostAddress
        }.GetNewClosure()
        $d = $null
        $rejected = $false
        try { $d = Get-CtsLabDefinition -Path $path -LocalPath (Join-Path $TestDrive 'none.json') } catch { $rejected = $true }
        if (-not $rejected) {
            # A fix may either require /24 in the validator or compute the addresses from the network address.
            $topology = Get-CtsLabTopology -Definition $d
            $network = [System.Net.IPAddress]::Parse($Subnet.Split('/')[0]).GetAddressBytes()
            foreach ($vm in $topology.Vms) {
                $ip = [System.Net.IPAddress]::Parse($vm.MgmtNic.IPv4Address).GetAddressBytes()
                $inside = ($ip[0] -eq $network[0]) -and ($ip[1] -eq $network[1]) -and ($ip[2] -eq $network[2]) -and ($ip[3] -ge $network[3])
                $inside | Should -BeTrue -Because "$($vm.Name) management address $($vm.MgmtNic.IPv4Address) must be inside $Subnet"
            }
        }
    }
}