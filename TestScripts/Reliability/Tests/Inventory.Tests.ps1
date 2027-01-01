#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Tests for src\Inventory.ps1. 'Live' tests read (never change) the local machine; Hyper-V cmdlets are mocked
# in the unit tests, and the full Hyper-V capture is tagged 'Elevated'.

BeforeDiscovery {
    $script:IsElevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:ExpectedSections = @(
        'identity', 'compute', 'storage', 'adapters', 'ipAddresses', 'ipInterfaces', 'routes', 'neighbors', 'dns',
        'networkProfiles', 'firewall', 'verifier', 'crashControl', 'power', 'windowsUpdate', 'defender',
        'networkDrivers', 'tools', 'debuggers', 'timeSync', 'health'
    )
}

Describe 'Get-CtsDeviceInventory (local machine)' -Tag 'Live' {
    BeforeAll {
        $script:Inventory = Get-CtsDeviceInventory -RootPath (Join-Path $TestDrive 'root')
    }

    It 'reports schema ctsReliability.deviceInventory/1 with all 21 sections in order' {
        $script:Inventory.schema | Should -Be 'ctsReliability.deviceInventory/1'
        @($script:Inventory.sections.Keys) | Should -Be $script:ExpectedSections
    }

    It 'gives every section a status, source, and capture time; unavailable sections carry a reason' {
        foreach ($name in $script:ExpectedSections) {
            $s = $script:Inventory.sections[$name]
            $s.status | Should -BeIn 'ok', 'unavailable' -Because $name
            $s.source | Should -Not -BeNullOrEmpty -Because $name
            [DateTime]::Parse($s.capturedUtc) | Should -BeOfType [DateTime]
            if ($s.status -eq 'unavailable') { $s.reason | Should -Not -BeNullOrEmpty -Because $name }
        }
    }

    It 'captures identity of this machine' {
        $script:Inventory.sections.identity.status | Should -Be 'ok'
        $script:Inventory.sections.identity.data.computerName | Should -Be $env:COMPUTERNAME
    }

    # Skipped when not elevated: the IFEO/verifier registry read is denied, so status is 'unavailable' (requires elevation).
    It 'captures both configured and active driver verifier output' -Skip:(-not $script:IsElevated) {
        $verifier = $script:Inventory.sections.verifier
        $verifier.status | Should -Be 'ok' -Because $verifier.reason
        @($verifier.data.driverVerifierSettings).Count | Should -BeGreaterThan 0
        @($verifier.data.driverVerifierActive).Count | Should -BeGreaterThan 0
    }

    # Skipped when not elevated: the IFEO scan throws before the mocked verifier.exe call, so the reason differs (requires elevation).
    It 'marks verifier evidence unavailable when the native query fails' -Skip:(-not $script:IsElevated) {
        Mock -ModuleName CtsReliability verifier.exe { $global:LASTEXITCODE = 1; 'simulated failure' }
        $inventory = Get-CtsDeviceInventory -RootPath (Join-Path $TestDrive 'root')
        $inventory.sections.verifier.status | Should -Be 'unavailable'
        $inventory.sections.verifier.reason | Should -BeLike '*querysettings*'
    }

    It 'keeps full route detail for all interfaces by default' {
        $routes = $script:Inventory.sections.routes.data
        @($routes.detailInterfaceFilter) | Should -Be @('*')
        @($routes.routes).Count | Should -BeGreaterThan 0
        @($routes.otherInterfaceRouteCounts).Count | Should -Be 0
    }

    It 'summarizes routes as per-interface counts outside -RouteDetailInterface' {
        $filtered = Get-CtsDeviceInventory -RootPath (Join-Path $TestDrive 'root') -RouteDetailInterface 'NoSuchInterface*'
        $routes = $filtered.sections.routes.data
        @($routes.routes).Count | Should -Be 0
        $total = (@($routes.otherInterfaceRouteCounts) | ForEach-Object { $_.routeCount } | Measure-Object -Sum).Sum
        $total | Should -Be @($script:Inventory.sections.routes.data.routes).Count
    }

    It 'is self-contained: the script runs in a fresh runspace without the module' {
        $ps = [powershell]::Create()
        try {
            $null = $ps.AddScript((Get-CtsDeviceInventoryScript).ToString()).AddArgument((Join-Path $TestDrive 'root'))
            $result = @($ps.Invoke())
            $ps.HadErrors | Should -BeFalse
            $result[0].schema | Should -Be 'ctsReliability.deviceInventory/1'
            $result[0].sections.Count | Should -Be 21
        }
        finally { $ps.Dispose() }
    }
}

Describe 'Inventory defender section (mocked Defender)' {
    BeforeAll {
        # Runs only the Section helper and the defender section of the inventory script, so nothing else on
        # this machine is read. Defender cmdlets are mocked in the test scope.
        $ast = (Get-CtsDeviceInventoryScript).Ast
        $sectionFn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Section' }, $true)
        $script:InvAssignments = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -like '$sections.*' }, $true))
        $defender = @($script:InvAssignments | Where-Object { $_.Left.Extent.Text -eq '$sections.defender' })[0]
        $script:InvDefender = [scriptblock]::Create(
            "param([string]`$RootPath)`n`$ErrorActionPreference = 'Stop'`n$($sectionFn.Extent.Text)`n`$sections = [ordered]@{}`n$($defender.Extent.Text)`n`$sections.defender")
        $script:InvStatus = [pscustomobject]@{ RealTimeProtectionEnabled = $true; AntivirusEnabled = $true; IsTamperProtected = $true; AMProductVersion = '4.18.1' }
        function Set-InvMp($Paths, $Processes) { $script:InvPaths = $Paths; $script:InvProcesses = $Processes }
    }

    BeforeEach {
        Mock Get-MpComputerStatus { $script:InvStatus }
        Mock Get-MpPreference { [pscustomobject]@{ ExclusionPath = $script:InvPaths; ExclusionProcess = $script:InvProcesses } }
    }

    It 'still assigns the same 21 sections in order' {
        @($script:InvAssignments | ForEach-Object { $_.Left.Extent.Text -replace '^\$sections\.', '' }) | Should -Be $script:ExpectedSections
    }

    It 'keeps only lab entries, sorted, and drops unrelated and sibling-prefix entries before they leave the section' {
        Set-InvMp @('C:\ctsReliability\tools', 'D:\secret-unrelated', 'C:\CTSRELIABILITY\Runs', 'C:\ctsReliabilityOther', 'C:\ctsReliability\dumps') `
            @('C:\ctsReliabilityOther\other.exe', 'C:\ctsReliability\tools\ctsTraffic.exe', 'unrelated-proc.exe')
        $s = & $script:InvDefender 'C:\ctsReliability'
        $s.status | Should -Be 'ok'
        $ex = $s.data.exclusions
        $ex.readStatus | Should -Be 'ok'
        $ex.reason | Should -BeNullOrEmpty
        @($ex.labPaths) | Should -Be @('C:\ctsReliability\dumps', 'C:\CTSRELIABILITY\Runs', 'C:\ctsReliability\tools')
        @($ex.labProcesses) | Should -Be @('C:\ctsReliability\tools\ctsTraffic.exe')
        $json = $s | ConvertTo-Json -Depth 6
        foreach ($text in 'ctsReliabilityOther', 'secret-unrelated', 'unrelated-proc') { $json | Should -Not -Match $text }
    }

    It 'reports a readable empty list as ok with empty arrays, not null' {
        Set-InvMp @() @()
        $ex = (& $script:InvDefender 'C:\ctsReliability').data.exclusions
        $ex.readStatus | Should -Be 'ok'
        $null -eq $ex.labPaths | Should -BeFalse
        $null -eq $ex.labProcesses | Should -BeFalse
        @($ex.labPaths).Count | Should -Be 0
        ($ex | ConvertTo-Json -Compress) | Should -Match '"labPaths":\[\],"labProcesses":\[\]'
    }

    It 'reports N/A entries as notReadable with null lists and keeps the status fields' {
        Set-InvMp @('N/A: Must be an administrator to view exclusions') @('N/A: Must be an administrator to view exclusions')
        $s = & $script:InvDefender 'C:\ctsReliability'
        $s.status | Should -Be 'ok'
        $s.data.exclusions.readStatus | Should -Be 'notReadable'
        $s.data.exclusions.reason | Should -Match 'not readable'
        $null -eq $s.data.exclusions.labPaths | Should -BeTrue
        $null -eq $s.data.exclusions.labProcesses | Should -BeTrue
        $s.data.realTimeProtectionEnabled | Should -BeTrue
        $s.data.isTamperProtected | Should -BeTrue
    }

    It 'reports a Get-MpPreference failure as unavailable with the reason, and the section stays ok with the status fields' {
        Mock Get-MpPreference { throw 'simulated preference failure' }
        $s = & $script:InvDefender 'C:\ctsReliability'
        $s.status | Should -Be 'ok'
        $s.data.exclusions.readStatus | Should -Be 'unavailable'
        $s.data.exclusions.reason | Should -Match 'simulated preference failure'
        $null -eq $s.data.exclusions.labPaths | Should -BeTrue
        $s.data.amProductVersion | Should -Be '4.18.1'
    }
}

Describe 'Inventory windowsUpdate section (mocked registry and service)' {
    BeforeAll {
        # Runs only the Section and RegValues helpers and the windowsUpdate section; the registry and the
        # service query are mocked in the test scope and answer only for the exact policy keys.
        $ast = (Get-CtsDeviceInventoryScript).Ast
        $fnText = foreach ($name in 'Section', 'RegValues') {
            $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }.GetNewClosure(), $true).Extent.Text
        }
        $wu = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$sections.windowsUpdate' }, $true))
        $wu.Count | Should -Be 1
        $script:InvWindowsUpdate = [scriptblock]::Create(
            "`$ErrorActionPreference = 'Stop'`n$($fnText -join "`n")`n`$sections = [ordered]@{}`n$($wu[0].Extent.Text)`n`$sections.windowsUpdate")
        $script:InvReg = @{
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'     = [ordered]@{ NoAutoUpdate = 1 }
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'        = [ordered]@{ ConfigureDeadlineForQualityUpdates = 2; PauseQualityUpdatesStartTime = '2026-12-01' }
            'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization' = [ordered]@{ DODownloadMode = 99 }
        }
    }

    BeforeEach {
        Mock Test-Path { $script:InvReg.ContainsKey([string]$LiteralPath) }
        Mock Get-ItemProperty {
            $values = $script:InvReg[[string]$LiteralPath]
            if ($null -eq $values) { throw "unexpected registry read: $LiteralPath" }
            $o = [ordered]@{ PSPath = "Microsoft.PowerShell.Core\Registry::$LiteralPath"; PSChildName = 'leaf'; PSProvider = 'Registry' }
            foreach ($k in $values.Keys) { $o[$k] = $values[$k] }
            [pscustomobject]$o
        }
        Mock Get-CimInstance { [pscustomobject]@{ Name = 'wuauserv'; StartMode = 'Manual'; State = 'Running' } } -ParameterFilter { $Filter -eq "Name='wuauserv'" }
    }

    # I1
    It 'records the AU policy, the policy root, the Delivery Optimization policy and the start mode separately' {
        $s = & $script:InvWindowsUpdate
        $s.status | Should -Be 'ok'
        $d = $s.data
        @($d.policy.Keys) | Should -Be @('NoAutoUpdate')
        $d.policy.NoAutoUpdate | Should -Be 1
        @($d.updatePolicy.Keys) | Should -Be @('ConfigureDeadlineForQualityUpdates', 'PauseQualityUpdatesStartTime')
        $d.updatePolicy.ConfigureDeadlineForQualityUpdates | Should -Be 2
        $d.updatePolicy.PauseQualityUpdatesStartTime | Should -Be '2026-12-01'
        $d.updatePolicy.Contains('NoAutoUpdate') | Should -BeFalse
        @($d.deliveryOptimizationPolicy.Keys) | Should -Be @('DODownloadMode')
        $d.deliveryOptimizationPolicy.DODownloadMode | Should -Be 99
        $d.wuauservStartMode | Should -Be 'Manual'
        Should -Invoke Get-CimInstance -Times 1 -Exactly
    }
}

Describe 'Inventory verifier section (mocked IFEO registry and verifier.exe)' {
    BeforeAll {
        # Runs only the Section and RegValues helpers and the verifier section under StrictMode, as the module
        # does. The IFEO enumeration, the registry reads and verifier.exe are mocked in the test scope.
        $ast = (Get-CtsDeviceInventoryScript).Ast
        $fnText = foreach ($name in 'Section', 'RegValues') {
            $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }.GetNewClosure(), $true).Extent.Text
        }
        $v = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$sections.verifier' }, $true))
        $v.Count | Should -Be 1
        $script:InvVerifier = [scriptblock]::Create(
            "Set-StrictMode -Version Latest`n`$ErrorActionPreference = 'Stop'`n$($fnText -join "`n")`n`$sections = [ordered]@{}`n$($v[0].Extent.Text)`n`$sections.verifier")
        $script:InvIfeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    }

    BeforeEach {
        # Subkey name -> values; $null means the subkey has no values, so Get-ItemProperty returns nothing.
        $script:InvIfeoKeys = [ordered]@{
            'empty.exe'    = $null
            'verified.exe' = [ordered]@{ VerifierDlls = 'afd.sys'; GlobalFlag = 0x100 }
        }
        $script:InvIfeoThrow = $null
        $script:InvIfeoEnumerationError = $false
        Mock Get-ChildItem {
            foreach ($k in $script:InvIfeoKeys.Keys) { [pscustomobject]@{ PSPath = "IFEO::$k"; PSChildName = $k } }
            if ($script:InvIfeoEnumerationError) {
                $ea = if ($PesterBoundParameters.ContainsKey('ErrorAction')) { $PesterBoundParameters['ErrorAction'] } else { 'Stop' }
                Write-Error 'simulated partial IFEO enumeration: access denied' -Category PermissionDenied -ErrorAction $ea
            }
        } -ParameterFilter { $LiteralPath -eq $script:InvIfeo }
        Mock Get-ItemProperty {
            $k = ([string]$LiteralPath) -replace '^IFEO::', ''
            if (-not $script:InvIfeoKeys.Contains($k)) { throw "unexpected registry read: $LiteralPath" }
            if ($k -eq $script:InvIfeoThrow) { throw "simulated registry read failure: $k" }
            $values = $script:InvIfeoKeys[$k]
            if ($null -ne $values) {
                $o = [ordered]@{ PSPath = [string]$LiteralPath; PSChildName = $k }
                foreach ($name in $values.Keys) { $o[$name] = $values[$name] }
                [pscustomobject]$o
            }
        }
        Mock Test-Path { $false } -ParameterFilter { $LiteralPath -like 'HKLM:\SYSTEM\*' }
        Mock verifier.exe { $global:LASTEXITCODE = 0; 'simulated verifier output' }
    }

    It 'treats an IFEO subkey with no values as having no verifier settings and keeps the section ok' {
        $s = & $script:InvVerifier
        $s.status | Should -Be 'ok' -Because $s.reason
        @($s.data.applicationVerifierImages | ForEach-Object { $_.image }) | Should -Be @('verified.exe')
        $s.data.applicationVerifierImages[0].verifierDlls | Should -Be 'afd.sys'
        Should -Invoke Get-ItemProperty -Times 2 -Exactly -ParameterFilter { $LiteralPath -like 'IFEO::*' }
    }

    It 'BH-G1B-02: attests a successful empty IFEO enumeration with a Boolean marker' {
        $script:InvIfeoKeys = [ordered]@{}
        $s = & $script:InvVerifier
        $s.status | Should -Be 'ok' -Because $s.reason
        ($s.data.applicationVerifierImages -is [array]) | Should -BeTrue
        $s.data.applicationVerifierImages.Count | Should -Be 0
        ($s.data.applicationVerifierScanComplete -is [bool]) | Should -BeTrue
        $s.data.applicationVerifierScanComplete | Should -BeTrue
    }

    It 'BH-G1B-02: publishes no verifier data when IFEO enumeration succeeds only in part' {
        $script:InvIfeoKeys = [ordered]@{ 'empty.exe' = $null }
        $script:InvIfeoEnumerationError = $true
        $s = & $script:InvVerifier
        $s.status | Should -Be 'unavailable'
        $s.reason | Should -Match 'simulated partial IFEO enumeration: access denied'
        $s.data | Should -BeNullOrEmpty
    }

    # Control: passes before and after the value-less subkey fix, so its fixture has no value-less subkey.
    It 'control: still marks the section unavailable when an IFEO registry read fails' {
        $script:InvIfeoKeys = [ordered]@{ 'verified.exe' = [ordered]@{ VerifierDlls = 'afd.sys' } }
        $script:InvIfeoThrow = 'verified.exe'
        $s = & $script:InvVerifier
        $s.status | Should -Be 'unavailable'
        $s.reason | Should -Match 'simulated registry read failure: verified\.exe'
        $s.data | Should -BeNullOrEmpty
    }
}

Describe 'Inventory debuggers section (scratch ProgramFiles)' {
    BeforeAll {
        # Runs only the Section and FileInfo helpers and the debuggers section, with $env:ProgramFiles pointed
        # at a scratch tree holding the debugger MSI's install folder.
        $ast = (Get-CtsDeviceInventoryScript).Ast
        $fnText = foreach ($name in 'Section', 'FileInfo') {
            $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }.GetNewClosure(), $true).Extent.Text
        }
        $d = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$sections.debuggers' }, $true))
        $d.Count | Should -Be 1
        $script:InvDebuggers = [scriptblock]::Create(
            "Set-StrictMode -Version Latest`n`$ErrorActionPreference = 'Stop'`n$($fnText -join "`n")`n`$sections = [ordered]@{}`n$($d[0].Extent.Text)`n`$sections.debuggers")
        $script:InvProgramFiles = Join-Path $TestDrive 'ProgramFiles'
        $script:InvCdb = Join-Path $script:InvProgramFiles 'Debugging Tools for Windows (x64)\cdb.exe'
        $null = New-Item -ItemType Directory -Path (Split-Path $script:InvCdb) -Force
        Set-Content -LiteralPath $script:InvCdb -Value 'not a real cdb' -Encoding Ascii
    }

    BeforeEach { $script:InvSavedProgramFiles = $env:ProgramFiles }
    AfterEach { $env:ProgramFiles = $script:InvSavedProgramFiles }

    It 'finds cdb.exe under Program Files\Debugging Tools for Windows (x64)' {
        $env:ProgramFiles = $script:InvProgramFiles
        $s = & $script:InvDebuggers
        $s.status | Should -Be 'ok' -Because $s.reason
        $cdb = @($s.data | Where-Object { $_.path -like '*cdb.exe' })
        $cdb.Count | Should -Be 1
        $cdb[0].present | Should -BeTrue
        $cdb[0].path | Should -Be $script:InvCdb
        $cdb[0].sha256 | Should -Be (Get-FileHash -LiteralPath $script:InvCdb -Algorithm SHA256).Hash
    }
}

Describe 'Get-CtsHyperVInventory (mocked Hyper-V)' {
    It 'returns unavailable with the reason when Hyper-V access is denied' {
        Mock -ModuleName CtsReliability Get-VMHost { throw 'You do not have the required permission to complete this task.' }
        $r = Get-CtsHyperVInventory -VMName 'ctsRel-A'
        $r.status | Should -Be 'unavailable'
        $r.reason | Should -BeLike '*required permission*'
        $r.data | Should -BeNullOrEmpty
    }

    It 'lists requested VMs that do not exist and other VMs by name only' {
        Mock -ModuleName CtsReliability Get-VMHost { [pscustomobject]@{ Name = 'HOST'; VirtualMachinePath = 'C:\vms'; VirtualHardDiskPath = 'C:\vhd' } }
        Mock -ModuleName CtsReliability Get-VMSwitch { }
        Mock -ModuleName CtsReliability Get-VMNetworkAdapter { }
        Mock -ModuleName CtsReliability Get-VM { [pscustomobject]@{ Name = 'SomeoneElsesVm' } }
        $r = Get-CtsHyperVInventory -VMName 'ctsRel-A', 'ctsRel-B'
        $r.status | Should -Be 'ok'
        @($r.data.missingVms) | Should -Be @('ctsRel-A', 'ctsRel-B')
        @($r.data.otherVmNames) | Should -Be @('SomeoneElsesVm')
        @($r.data.vms).Count | Should -Be 0
    }

    It 'handles a host with no VMs at all' {
        Mock -ModuleName CtsReliability Get-VMHost { [pscustomobject]@{ Name = 'HOST'; VirtualMachinePath = 'C:\vms'; VirtualHardDiskPath = 'C:\vhd' } }
        Mock -ModuleName CtsReliability Get-VMSwitch { }
        Mock -ModuleName CtsReliability Get-VMNetworkAdapter { }
        Mock -ModuleName CtsReliability Get-VM { }
        $r = Get-CtsHyperVInventory -VMName 'ctsRel-A'
        $r.status | Should -Be 'ok'
        @($r.data.missingVms) | Should -Be @('ctsRel-A')
        @($r.data.otherVmNames).Count | Should -Be 0
    }
}

Describe 'Get-CtsHyperVInventory (real Hyper-V)' -Tag 'Live', 'Elevated' {
    It 'captures host, switches, and VM names' -Skip:(-not $script:IsElevated) {
        $r = Get-CtsHyperVInventory -VMName 'ctsRel-A'
        $r.status | Should -Be 'ok' -Because $r.reason
        $r.data.host.name | Should -Not -BeNullOrEmpty
    }
}
