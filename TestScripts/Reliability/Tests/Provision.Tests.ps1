#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
Purpose:
    Offline Pester unit tests for src\Provision.ps1: Get-CtsProvisionPlan (Create,
    Keep, Drift, and Collision planning for switches, host address, disks, static
    and dynamic memory VM configs, and clean checkpoints), Set-CtsVmDiskDirectoryAcl,
    ownership journal persistence, Get-CtsHyperVState capture, and
    Invoke-CtsLabProvision -Apply host/guest orchestration under Hyper-V mocks.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester >= 5.0.
    - Imports ..\CtsReliability.psm1; uses synthetic state and Pester $TestDrive.
    - Get-CtsHyperVState and Invoke-CtsLabProvision blocks require Hyper-V module
      cmdlets to be discoverable for mocking (-Skip when absent) and mock all
      Hyper-V, disk, and guest-session cmdlets so no live VMs are touched.

Post-conditions:
    - Executes offline without creating Hyper-V objects or altering host state;
      temporary files, journals, and directory ACL checks remain confined to $TestDrive.
#>

BeforeDiscovery {
    $script:HasHyperV = [bool](Get-Command -Name New-VMSwitch -ErrorAction SilentlyContinue)
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force
    $script:Def = Get-CtsLabDefinition
    $script:Top = Get-CtsLabTopology -Definition $script:Def -VmCount 2
    $script:Credential = [pscredential]::new('ctsadmin', (ConvertTo-SecureString 'unused-Pw1' -AsPlainText -Force))

    function New-State {
        param($Switches = @(), $Vms = @(), $HostAddresses = @(), $Files = @(), $Journal = @(), [bool]$Golden = $true, [bool]$Metadata = $Golden)
        [pscustomobject]@{
            Switches = @($Switches); Vms = @($Vms); HostAddresses = @($HostAddresses); ExistingFiles = @($Files)
            Journal = [pscustomobject]@{ schemaVersion = 1; labId = 'ctsrel-v1'; resources = @($Journal) }
            GoldenImage = [pscustomobject]@{ Path = 'C:\ctsReliability\vhdx\golden-win11-arm64.vhdx'; Exists = $Golden; MetadataExists = $Metadata }
        }
    }
    function New-StaticDefinition {
        $d = $script:Def | ConvertTo-Json -Depth 10 | ConvertFrom-Json
        $d.vm.dynamicMemoryEnabled = $false
        return $d
    }
    function Get-DiskPath($vmName, [string]$LabRoot = $script:Def.labRoot) { Join-Path $LabRoot "vhdx\vms\$vmName.vhdx" }
    function New-LiveVm($vm, [string]$Id = [guid]::NewGuid().ToString(), [string]$LabRoot = $script:Def.labRoot, [switch]$Static) {
        [pscustomobject]@{
            Name = $vm.Name; Id = $Id; State = 'Running'; Notes = ''; Generation = 2; ProcessorCount = 4
            MemoryStartupBytes = $(if ($Static) { 8GB } else { 4GB })
            MemoryMinimumBytes = $(if ($Static) { $null } else { 4GB })
            MemoryMaximumBytes = $(if ($Static) { $null } else { 8GB })
            DynamicMemoryEnabled = (-not $Static)
            AutomaticCheckpointsEnabled = $false; Disks = @(Get-DiskPath $vm.Name $LabRoot); Checkpoints = @()
            Adapters = @(@($vm.MgmtNic) + @($vm.TestNics) | ForEach-Object { [pscustomobject]@{ Name = $_.Name; SwitchName = $_.SwitchName; MacAddress = $_.MacAddress; DynamicMacAddressEnabled = $false; DeviceNaming = 'On' } })
        }
    }
    # A fully provisioned, fully owned two-VM lab (disk paths under -LabRoot).
    function New-OwnedState([string]$LabRoot = $script:Def.labRoot, [switch]$Static) {
        $switches = @([pscustomobject]@{ Name = 'ctsRel-Mgmt'; Id = [guid]::NewGuid().ToString(); SwitchType = 'Internal'; Notes = '' }) +
        @($script:Top.Links | ForEach-Object { [pscustomobject]@{ Name = $_.SwitchName; Id = [guid]::NewGuid().ToString(); SwitchType = 'Private'; Notes = '' } })
        $vms = @($script:Top.Vms | ForEach-Object { New-LiveVm $_ -LabRoot $LabRoot -Static:$Static })
        foreach ($v in $vms) { $v.Checkpoints = @([pscustomobject]@{ Name = 'ctsReliability-clean'; Id = [guid]::NewGuid().ToString() }) }
        $journal = @($switches | ForEach-Object { [pscustomobject]@{ kind = 'Switch'; name = $_.Name; id = $_.Id } }) +
        @($vms | ForEach-Object { [pscustomobject]@{ kind = 'VM'; name = $_.Name; id = $_.Id }; [pscustomobject]@{ kind = 'Disk'; name = (Get-DiskPath $_.Name $LabRoot); id = (Get-DiskPath $_.Name $LabRoot) }; [pscustomobject]@{ kind = 'Checkpoint'; name = "$($_.Name)/ctsReliability-clean"; id = $_.Checkpoints[0].Id } })
        New-State -Switches $switches -Vms $vms -Journal $journal -Files @($vms | ForEach-Object { Get-DiskPath $_.Name $LabRoot }) `
            -HostAddresses @([pscustomobject]@{ InterfaceAlias = 'vEthernet (ctsRel-Mgmt)'; IPAddress = '192.168.250.254'; PrefixLength = 24 })
    }
    # Changes ctsRel-A's clean checkpoint in an owned state so that it is no longer Keep.
    function Set-CheckpointCase($State, [string]$Case) {
        $a = $State.Vms[0]
        switch ($Case) {
            'unrecorded' { $State.Journal.resources = @($State.Journal.resources | Where-Object { -not ($_.kind -eq 'Checkpoint' -and $_.name -eq 'ctsRel-A/ctsReliability-clean') }) }
            'Id mismatch' { $a.Checkpoints[0].Id = [guid]::NewGuid().ToString() }
            'duplicate name' { $a.Checkpoints = @($a.Checkpoints) + @([pscustomobject]@{ Name = 'ctsReliability-clean'; Id = [guid]::NewGuid().ToString() }) }
            'recorded but missing' { $a.Checkpoints = @() }
            'VM missing' { $State.Vms = @($State.Vms | Where-Object Name -ne 'ctsRel-A') }
            default { throw "Unknown checkpoint case '$Case'." }
        }
    }
    function Get-Plan($State, $Topology = $script:Top, $Definition = $script:Def) { Get-CtsProvisionPlan -Definition $Definition -Topology $Topology -State $State }
    function Get-PlanItem($Plan, $Kind, $Name) { @($Plan.Items | Where-Object { $_.Kind -eq $Kind -and $_.Name -eq $Name })[0] }
    function Assert-VmDisksDirectoryAcl([string]$Path) {
        $acl = Get-Acl -LiteralPath $Path
        $expectedHvRights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
            [System.Security.AccessControl.FileSystemRights]::WriteData -bor
            [System.Security.AccessControl.FileSystemRights]::AppendData
        $hvAce = @($acl.Access | Where-Object {
            try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-83-0' } catch { $false }
        })
        $hvAce.Count | Should -BeGreaterOrEqual 1
        $hvAce[0].AccessControlType | Should -Be 'Allow'
        $hvAce[0].InheritanceFlags | Should -Be ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit)
        $hvAce[0].PropagationFlags | Should -Be ([System.Security.AccessControl.PropagationFlags]::None)
        ($hvAce[0].FileSystemRights -band $expectedHvRights) | Should -Be $expectedHvRights

        $coSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::CreatorOwnerSid, $null).Value
        $coAce = @($acl.Access | Where-Object {
            try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $coSid } catch { $false }
        })
        $coAce.Count | Should -BeGreaterOrEqual 1
        $coAce[0].AccessControlType | Should -Be 'Allow'
        $coAce[0].InheritanceFlags | Should -Be ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)
        $coAce[0].PropagationFlags | Should -Be ([System.Security.AccessControl.PropagationFlags]::InheritOnly)
        ($coAce[0].FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) | Should -Be ([System.Security.AccessControl.FileSystemRights]::FullControl)
    }
}

Describe 'Get-CtsProvisionPlan' {
    It 'plans every resource as Create for an empty host, in dependency order' {
        $plan = Get-Plan (New-State)
        $plan.Blocked | Should -BeFalse
        $plan.Counts.Create | Should -Be 9
        @($plan.Items | ForEach-Object Kind) | Should -Be @('Switch', 'Switch', 'HostAddress', 'Disk', 'VM', 'Checkpoint', 'Disk', 'VM', 'Checkpoint')
        (Get-PlanItem $plan 'Switch' 'ctsRel-Mgmt').Desired.SwitchType | Should -Be 'Internal'
        (Get-PlanItem $plan 'Switch' 'ctsRel-Private-AB').Desired.SwitchType | Should -Be 'Private'
    }

    It 'plans one Internal and three Private switches for three VMs' {
        $plan = Get-Plan (New-State) (Get-CtsLabTopology -Definition $script:Def -VmCount 3)
        @($plan.Items | Where-Object Kind -eq 'Switch').Count | Should -Be 4
        @($plan.Items | Where-Object Kind -eq 'VM').Count | Should -Be 3
    }

    It 'blocks when disks must be created but the golden image is missing' {
        $plan = Get-Plan (New-State -Golden $false)
        $plan.Blocked | Should -BeTrue
        $plan.Reasons -join ' ' | Should -Match 'New-CtsGoldenImage'
    }

    It 'blocks when the golden image has no recorded metadata' {
        (Get-Plan (New-State -Golden $true -Metadata $false)).Reasons -join ' ' | Should -Match 'metadata is missing'
    }

    It 'keeps everything for a matching, owned lab and does not need the golden image' {
        $state = New-OwnedState
        $state.GoldenImage.Exists = $false
        $plan = Get-Plan $state
        $plan.Blocked | Should -BeFalse
        $plan.Counts.Keep | Should -Be 9
        $plan.Counts.Create | Should -Be 0
    }

    It 'keeps an owned VM whose checkpoint disk descends from its recorded disk' {
        $state = New-OwnedState
        $state.Vms[0].Disks = @('C:\checkpoint.avhdx')
        $state.Vms[0] | Add-Member -NotePropertyName DiskAncestors -NotePropertyValue @((Get-DiskPath 'ctsRel-A'))
        $plan = Get-Plan $state
        $plan.Blocked | Should -BeFalse
        $plan.Counts.Keep | Should -Be 9
    }

    It 'blocks a checkpoint disk whose ancestry does not include the owned VM disk' {
        $state = New-OwnedState
        $state.Vms[0].Disks = @('C:\checkpoint.avhdx')
        $state.Vms[0] | Add-Member -NotePropertyName DiskAncestors -NotePropertyValue @('C:\other.vhdx')
        $plan = Get-Plan $state
        $plan.Blocked | Should -BeTrue
        (Get-PlanItem $plan 'VM' 'ctsRel-A').Detail | Should -Match 'not attached'
    }

    It 'reports a same-named switch that is not in the journal as a Collision' {
        $state = New-State -Switches @([pscustomobject]@{ Name = 'ctsRel-Mgmt'; Id = 'someone-else'; SwitchType = 'Internal' })
        $plan = Get-Plan $state
        (Get-PlanItem $plan 'Switch' 'ctsRel-Mgmt').Action | Should -Be 'Collision'
        $plan.Blocked | Should -BeTrue
    }

    It 'reports a Collision when the live ID differs from the journal (replaced object)' {
        $state = New-OwnedState
        $state.Vms[0].Id = [guid]::NewGuid().ToString()
        (Get-PlanItem (Get-Plan $state) 'VM' 'ctsRel-A').Action | Should -Be 'Collision'
    }

    It 'reports duplicate names as a Collision' {
        $state = New-OwnedState
        $state.Vms = @($state.Vms) + @(New-LiveVm $script:Top.Vms[0])
        (Get-PlanItem (Get-Plan $state) 'VM' 'ctsRel-A').Detail | Should -Match '2 objects'
    }

    It 'reports owned VM differences as Drift, lists them, and blocks without repairing' {
        $state = New-OwnedState
        $state.Vms[1].ProcessorCount = 2
        $state.Vms[1].DynamicMemoryEnabled = $false
        $state.Vms[1].Adapters[1].DynamicMacAddressEnabled = $true
        $plan = Get-Plan $state
        $item = Get-PlanItem $plan 'VM' 'ctsRel-B'
        $item.Action | Should -Be 'Drift'
        $item.Detail | Should -Match 'processorCount 2'
        $item.Detail | Should -Match 'dynamic memory disabled'
        $item.Detail | Should -Match 'dynamic'
        $plan.Blocked | Should -BeTrue
    }

    It 'reports dynamic memory drift for <Case>' -ForEach @(
        @{ Case = 'DynamicMemoryEnabled = false'; Mutate = { param($v) $v.DynamicMemoryEnabled = $false }; Expected = 'dynamic memory disabled' }
        @{ Case = 'MemoryStartupBytes mismatch'; Mutate = { param($v) $v.MemoryStartupBytes = 8GB }; Expected = 'memoryStartupBytes 8589934592' }
        @{ Case = 'MemoryMinimumBytes mismatch'; Mutate = { param($v) $v.MemoryMinimumBytes = 2GB }; Expected = 'memoryMinimumBytes 2147483648' }
        @{ Case = 'MemoryMinimumBytes null'; Mutate = { param($v) $v.MemoryMinimumBytes = $null }; Expected = 'memoryMinimumBytes missing' }
        @{ Case = 'MemoryMaximumBytes mismatch'; Mutate = { param($v) $v.MemoryMaximumBytes = 12GB }; Expected = 'memoryMaximumBytes 12884901888' }
        @{ Case = 'MemoryMaximumBytes null'; Mutate = { param($v) $v.MemoryMaximumBytes = $null }; Expected = 'memoryMaximumBytes missing' }
    ) {
        $state = New-OwnedState
        & $Mutate $state.Vms[0]
        $plan = Get-Plan $state
        $item = Get-PlanItem $plan 'VM' 'ctsRel-A'
        $item.Action | Should -Be 'Drift'
        $item.Detail | Should -Match $Expected
        $plan.Blocked | Should -BeTrue
    }

    It 'keeps an owned static VM when dynamicMemoryEnabled is false' {
        $staticDef = New-StaticDefinition
        $state = New-OwnedState -Static
        $plan = Get-Plan $state $script:Top $staticDef
        $plan.Blocked | Should -BeFalse
        $plan.Counts.Keep | Should -Be 9
    }

    It 'reports static memory drift when dynamicMemoryEnabled is false (<Case>)' -ForEach @(
        @{ Case = 'MemoryStartupBytes mismatch'; Mutate = { param($v) $v.MemoryStartupBytes = 4GB }; Expected = 'memoryStartupBytes 4294967296' }
        @{ Case = 'DynamicMemoryEnabled = true'; Mutate = { param($v) $v.DynamicMemoryEnabled = $true }; Expected = 'dynamic memory enabled' }
    ) {
        $staticDef = New-StaticDefinition
        $state = New-OwnedState -Static
        & $Mutate $state.Vms[0]
        $plan = Get-Plan $state $script:Top $staticDef
        $item = Get-PlanItem $plan 'VM' 'ctsRel-A'
        $item.Action | Should -Be 'Drift'
        $item.Detail | Should -Match $Expected
        $plan.Blocked | Should -BeTrue
    }

    It 'reports a switch of the wrong type as Drift' {
        $state = New-OwnedState
        $state.Switches[1].SwitchType = 'Internal'
        (Get-PlanItem (Get-Plan $state) 'Switch' 'ctsRel-Private-AB').Detail | Should -Match 'expected Private'
    }

    It 'recreates an owned resource that has disappeared and says so' {
        $state = New-OwnedState
        $state.Vms = @($state.Vms | Where-Object Name -ne 'ctsRel-B')
        $item = Get-PlanItem (Get-Plan $state) 'VM' 'ctsRel-B'
        $item.Action | Should -Be 'Create'
        $item.Detail | Should -Match 'recreated'
    }

    It 'reports an existing, unowned disk file as a Collision and never overwrites it' {
        $state = New-State -Files @(Get-DiskPath 'ctsRel-A')
        (Get-PlanItem (Get-Plan $state) 'Disk' (Get-DiskPath 'ctsRel-A')).Action | Should -Be 'Collision'
    }

    It 'blocks when another host adapter overlaps the management subnet, ignoring the lab vNIC itself' {
        $state = New-OwnedState
        (Get-Plan $state).Blocked | Should -BeFalse
        $state.HostAddresses = @($state.HostAddresses) + @([pscustomobject]@{ InterfaceAlias = 'Wi-Fi'; IPAddress = '192.168.250.7'; PrefixLength = 24 })
        (Get-Plan $state).Reasons -join ' ' | Should -Match "'Wi-Fi' overlaps"
    }

    It 'keeps a clean checkpoint only when it is recorded with the live Id' {
        $plan = Get-Plan (New-OwnedState)
        foreach ($vm in 'ctsRel-A', 'ctsRel-B') {
            $item = Get-PlanItem $plan 'Checkpoint' "$vm/ctsReliability-clean"
            $item.Action | Should -Be 'Keep'
            $item.Desired.VmName | Should -Be $vm
            $item.Desired.Name | Should -Be 'ctsReliability-clean'
        }
    }

    It 'reports a <Case> clean checkpoint as a Collision that blocks and is never adopted' -ForEach @(
        @{ Case = 'unrecorded'; Detail = 'not recorded as owned' }
        @{ Case = 'Id mismatch'; Detail = 'not recorded as owned' }
        @{ Case = 'duplicate name'; Detail = '2 objects' }
    ) {
        $state = New-OwnedState
        Set-CheckpointCase $state $Case
        $plan = Get-Plan $state
        $item = Get-PlanItem $plan 'Checkpoint' 'ctsRel-A/ctsReliability-clean'
        $item.Action | Should -Be 'Collision'
        $item.Detail | Should -Match $Detail
        (Get-PlanItem $plan 'Checkpoint' 'ctsRel-B/ctsReliability-clean').Action | Should -Be 'Keep'
        $plan.Blocked | Should -BeTrue
        $plan.Reasons -join ' ' | Should -Match "Checkpoint 'ctsRel-A/ctsReliability-clean': Collision"
    }

    It 'plans the clean checkpoint as Create when <Case>' -ForEach @(
        @{ Case = 'absent'; VmAction = 'Create'; Detail = $null }
        @{ Case = 'recorded but missing'; VmAction = 'Keep'; Detail = 'recreated' }
        @{ Case = 'VM missing'; VmAction = 'Create'; Detail = 'recreated' }
    ) {
        if ($Case -eq 'absent') { $state = New-State }
        else { $state = New-OwnedState; Set-CheckpointCase $state $Case }
        $plan = Get-Plan $state
        (Get-PlanItem $plan 'VM' 'ctsRel-A').Action | Should -Be $VmAction
        $item = Get-PlanItem $plan 'Checkpoint' 'ctsRel-A/ctsReliability-clean'
        $item.Action | Should -Be 'Create'
        if ($Detail) { $item.Detail | Should -Match $Detail } else { $item.Detail | Should -BeNullOrEmpty }
        $plan.Blocked | Should -BeFalse
    }

    It 'plans the host address when the owned switch exists but the address is missing' {
        $state = New-OwnedState
        $state.HostAddresses = @()
        (@((Get-Plan $state).Items | Where-Object Kind -eq 'HostAddress')[0]).Action | Should -Be 'Create'
    }
}

Describe 'Ownership journal' {
    BeforeEach {
        $script:JDef = Get-CtsLabDefinition
        $script:JDef.labRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
    }

    It 'returns an empty journal for a new lab' {
        @((Get-CtsOwnershipJournal -Definition $script:JDef).resources).Count | Should -Be 0
    }

    It 'adds records, replaces a record of the same kind and name, and leaves no temp file' {
        InModuleScope CtsReliability -Parameters @{ D = $script:JDef } {
            param($D)
            Add-CtsOwnershipRecord -Definition $D -Kind Switch -Name 'ctsRel-Mgmt' -Id 'one'
            Add-CtsOwnershipRecord -Definition $D -Kind VM -Name 'ctsRel-A' -Id 'vm'
            Add-CtsOwnershipRecord -Definition $D -Kind Switch -Name 'ctsRel-Mgmt' -Id 'two'
            $j = Get-CtsOwnershipJournal -Definition $D
            @($j.resources).Count | Should -Be 2
            @($j.resources | Where-Object kind -eq 'Switch')[0].id | Should -Be 'two'
            Test-Path -LiteralPath (Join-Path $D.labRoot 'lab\ownership.json.tmp') | Should -BeFalse
        }
    }

    It 'refuses a journal that belongs to another lab' {
        $dir = Join-Path $script:JDef.labRoot 'lab'
        $null = New-Item -ItemType Directory -Path $dir -Force
        '{"schemaVersion":1,"labId":"other-lab","resources":[]}' | Set-Content -LiteralPath (Join-Path $dir 'ownership.json')
        { Get-CtsOwnershipJournal -Definition $script:JDef } | Should -Throw "*belongs to lab 'other-lab'*"
    }
}

Describe 'Set-CtsVmDiskDirectoryAcl' {
    It 'grants S-1-5-83-0 and CREATOR OWNER ACEs on a newly created directory in TestDrive' {
        $dir = Join-Path $TestDrive ("vm-disks-{0}" -f [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $dir -Force
        InModuleScope CtsReliability -Parameters @{ Path = $dir } {
            param($Path)
            Set-CtsVmDiskDirectoryAcl -Path $Path
        }
        Assert-VmDisksDirectoryAcl $dir
    }
}

Describe 'Get-CtsHyperVState' -Skip:(-not $script:HasHyperV) {
    It 'turns a Hyper-V access failure into a clear rights message' {
        Mock -ModuleName CtsReliability Get-VMSwitch { throw 'You do not have the required permission' }
        { Get-CtsHyperVState -Definition $script:Def -Topology $script:Top } | Should -Throw '*Hyper-V Administrators*'
    }

    It 'captures lab-prefixed resources, all four memory fields, and disk ancestry without hiding the attached disk (<DiskPath>)' -TestCases @(
        @{ DiskPath = 'C:\d.vhdx'; Parents = @() }
        @{ DiskPath = 'C:\checkpoint2.avhdx'; Parents = @('C:\checkpoint1.avhdx', 'C:\d.vhdx') }
    ) {
        param($DiskPath, $Parents)
        Mock -ModuleName CtsReliability Get-VMSwitch { @([pscustomobject]@{ Name = 'ctsRel-Mgmt'; Id = [guid]::Empty; SwitchType = 'Internal'; Notes = 'n' }, [pscustomobject]@{ Name = 'Default Switch'; Id = [guid]::Empty; SwitchType = 'Internal'; Notes = '' }) }
        Mock -ModuleName CtsReliability Get-VM { @([pscustomobject]@{ Name = 'ctsRel-A'; Id = [guid]::Empty; State = 'Off'; Notes = ''; Generation = 2; ProcessorCount = 4; MemoryStartup = 4GB; MemoryMinimum = 4GB; MemoryMaximum = 8GB; DynamicMemoryEnabled = $true; AutomaticCheckpointsEnabled = $false }, [pscustomobject]@{ Name = 'Unrelated'; Id = [guid]::Empty }) }
        Mock -ModuleName CtsReliability Get-VMHardDiskDrive { [pscustomobject]@{ Path = $DiskPath } } -RemoveParameterType VM
        Mock -ModuleName CtsReliability Get-VHD {
            [pscustomobject]@{ ParentPath = if ($Path -eq 'C:\checkpoint2.avhdx') { 'C:\checkpoint1.avhdx' } else { 'C:\d.vhdx' } }
        }
        Mock -ModuleName CtsReliability Get-VMSnapshot { } -RemoveParameterType VM
        Mock -ModuleName CtsReliability Get-VMNetworkAdapter { [pscustomobject]@{ Name = 'NIC-Mgmt'; SwitchName = 'ctsRel-Mgmt'; MacAddress = '00155DCE01FE'; DynamicMacAddressEnabled = $false; DeviceNaming = 'On' } } -RemoveParameterType VM
        $s = Get-CtsHyperVState -Definition $script:Def -Topology $script:Top
        @($s.Switches).Name | Should -Be @('ctsRel-Mgmt')
        @($s.Vms).Name | Should -Be @('ctsRel-A')
        $s.Vms[0].MemoryStartupBytes | Should -Be 4GB
        $s.Vms[0].MemoryMinimumBytes | Should -Be 4GB
        $s.Vms[0].MemoryMaximumBytes | Should -Be 8GB
        $s.Vms[0].DynamicMemoryEnabled | Should -BeTrue
        $s.Vms[0].Disks | Should -Be @($DiskPath)
        @($s.Vms[0].DiskAncestors).Count | Should -Be @($Parents).Count
        if ($Parents.Count -gt 0) { $s.Vms[0].DiskAncestors | Should -Be $Parents }
        $s.Vms[0].Adapters[0].MacAddress | Should -Be '00155DCE01FE'
    }

    It 'captures null MemoryMinimumBytes and MemoryMaximumBytes when Get-VM omits or returns null' {
        Mock -ModuleName CtsReliability Get-VMSwitch { @() }
        Mock -ModuleName CtsReliability Get-VM { @([pscustomobject]@{ Name = 'ctsRel-A'; Id = [guid]::Empty; State = 'Off'; Notes = ''; Generation = 2; ProcessorCount = 4; MemoryStartup = 8GB; MemoryMinimum = $null; DynamicMemoryEnabled = $false; AutomaticCheckpointsEnabled = $false }) }
        Mock -ModuleName CtsReliability Get-VMHardDiskDrive { @() } -RemoveParameterType VM
        Mock -ModuleName CtsReliability Get-VMSnapshot { @() } -RemoveParameterType VM
        Mock -ModuleName CtsReliability Get-VMNetworkAdapter { @() } -RemoveParameterType VM
        $s = Get-CtsHyperVState -Definition $script:Def -Topology $script:Top
        $s.Vms[0].MemoryStartupBytes | Should -Be 8GB
        $s.Vms[0].DynamicMemoryEnabled | Should -BeFalse
        $s.Vms[0].MemoryMinimumBytes | Should -BeNullOrEmpty
        $s.Vms[0].MemoryMaximumBytes | Should -BeNullOrEmpty
    }
}

Describe 'Invoke-CtsLabProvision' -Skip:(-not $script:HasHyperV) {
    BeforeEach {
        $script:PDef = Get-CtsLabDefinition
        $script:PDef.labRoot = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        Mock -ModuleName CtsReliability Get-CtsHyperVState { New-State }
        Mock -ModuleName CtsReliability Test-CtsElevated { $true }
        Mock -ModuleName CtsReliability Get-CtsStoredCredential { $script:Credential }
        Mock -ModuleName CtsReliability New-VMSwitch { [pscustomobject]@{ Id = [guid]::NewGuid() } }
        Mock -ModuleName CtsReliability New-NetIPAddress { }
        Mock -ModuleName CtsReliability New-VHD { }
        Mock -ModuleName CtsReliability Set-CtsVhdUnattend { }
        Mock -ModuleName CtsReliability New-VM { [pscustomobject]@{ Id = [guid]::NewGuid(); Name = $Name } }
        Mock -ModuleName CtsReliability Set-VM { } -RemoveParameterType VM
        Mock -ModuleName CtsReliability Set-VMFirmware { } -RemoveParameterType VM
        Mock -ModuleName CtsReliability Get-VMNetworkAdapter { [pscustomobject]@{ Name = 'Network Adapter' } } -RemoveParameterType VM
        Mock -ModuleName CtsReliability Rename-VMNetworkAdapter { } -RemoveParameterType VMNetworkAdapter
        Mock -ModuleName CtsReliability Set-VMNetworkAdapter { } -RemoveParameterType VMNetworkAdapter
        Mock -ModuleName CtsReliability Add-VMNetworkAdapter { } -RemoveParameterType VM
    }

    It 'returns the plan and changes nothing without -Apply' {
        $plan = Invoke-CtsLabProvision -Definition $script:PDef
        $plan.Counts.Create | Should -Be 9
        Should -Invoke -ModuleName CtsReliability New-VMSwitch -Times 0
        Test-Path -LiteralPath $script:PDef.labRoot | Should -BeFalse
    }

    It 'refuses to apply a blocked plan' {
        Mock -ModuleName CtsReliability Get-CtsHyperVState { New-State -Golden $false }
        { Invoke-CtsLabProvision -Definition $script:PDef -Apply } | Should -Throw '*blocked*'
        Should -Invoke -ModuleName CtsReliability New-VMSwitch -Times 0
    }

    It 'refuses to apply when not elevated' {
        Mock -ModuleName CtsReliability Test-CtsElevated { $false }
        { Invoke-CtsLabProvision -Definition $script:PDef -Apply } | Should -Throw '*elevated*'
    }

    It 'creates switches, host address, differencing disks with unattend, and VMs with static MACs, journaling each' {
        $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipGuestConfiguration
        @($r.Results | Where-Object { -not $_.success }).Count | Should -Be 0
        Should -Invoke -ModuleName CtsReliability New-VMSwitch -Times 1 -Exactly -ParameterFilter { $Name -eq 'ctsRel-Mgmt' -and $SwitchType -eq 'Internal' }
        Should -Invoke -ModuleName CtsReliability New-VMSwitch -Times 1 -Exactly -ParameterFilter { $Name -eq 'ctsRel-Private-AB' -and $SwitchType -eq 'Private' }
        Should -Invoke -ModuleName CtsReliability New-NetIPAddress -Times 1 -Exactly -ParameterFilter { $IPAddress -eq '192.168.250.254' -and $InterfaceAlias -eq 'vEthernet (ctsRel-Mgmt)' }
        Should -Invoke -ModuleName CtsReliability New-VHD -Times 2 -Exactly -ParameterFilter { $Differencing -and $ParentPath -like "*golden-win11-$(Get-CtsHostArchitecture).vhdx" }
        Should -Invoke -ModuleName CtsReliability Set-CtsVhdUnattend -Times 1 -Exactly -ParameterFilter { $UnattendXml -match '<ComputerName>CTSREL-A</ComputerName>' -and $UnattendXml -notmatch 'unused-Pw1' }
        Should -Invoke -ModuleName CtsReliability New-VM -Times 2 -Exactly -ParameterFilter { $SwitchName -eq 'ctsRel-Mgmt' -and $MemoryStartupBytes -eq 4GB }
        Should -Invoke -ModuleName CtsReliability Set-VM -Times 2 -Exactly -ParameterFilter { $DynamicMemory -and $MemoryMinimumBytes -eq 4GB -and $MemoryStartupBytes -eq 4GB -and $MemoryMaximumBytes -eq 8GB -and $AutomaticCheckpointsEnabled -eq $false -and $ProcessorCount -eq 4 }
        Assert-VmDisksDirectoryAcl (Join-Path $script:PDef.labRoot 'vhdx\vms')
        Should -Invoke -ModuleName CtsReliability Set-VMNetworkAdapter -Times 1 -Exactly -ParameterFilter { $StaticMacAddress -eq '00155DCE01FE' -and $DeviceNaming -eq 'On' }
        Should -Invoke -ModuleName CtsReliability Add-VMNetworkAdapter -Times 1 -Exactly -ParameterFilter { $Name -eq 'NIC-BA' -and $StaticMacAddress -eq '00155DCE0201' -and $SwitchName -eq 'ctsRel-Private-AB' }
        $journal = Get-CtsOwnershipJournal -Definition $script:PDef
        @($journal.resources | Group-Object kind | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) | Should -Be @('Disk=2', 'HostAddress=1', 'Switch=2', 'VM=2')
        foreach ($f in 'plan.json', 'state-before.json', 'results.json') { Test-Path -LiteralPath (Join-Path $r.Evidence $f) | Should -BeTrue }
    }

    It 'creates static-memory VMs when dynamicMemoryEnabled is false' {
        $staticDef = New-StaticDefinition
        $staticDef.labRoot = $script:PDef.labRoot
        $r = Invoke-CtsLabProvision -Definition $staticDef -Apply -SkipGuestConfiguration
        @($r.Results | Where-Object { -not $_.success }).Count | Should -Be 0
        Should -Invoke -ModuleName CtsReliability New-VM -Times 2 -Exactly -ParameterFilter { $SwitchName -eq 'ctsRel-Mgmt' -and $MemoryStartupBytes -eq 8GB }
        Should -Invoke -ModuleName CtsReliability Set-VM -Times 2 -Exactly -ParameterFilter { $StaticMemory -and -not $DynamicMemory -and $AutomaticCheckpointsEnabled -eq $false -and $ProcessorCount -eq 4 }
    }

    It 'cleans up newly created empty VmDisks directory and stops when Set-CtsVmDiskDirectoryAcl fails' {
        $vmDisks = Join-Path $script:PDef.labRoot 'vhdx\vms'
        Mock -ModuleName CtsReliability Set-CtsVmDiskDirectoryAcl { throw 'simulated acl failure' }
        { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipGuestConfiguration } | Should -Throw '*CreateDisk:ctsRel-A*simulated acl failure*'
        Test-Path -LiteralPath $vmDisks | Should -BeFalse
        Should -Invoke -ModuleName CtsReliability New-VHD -Times 0
    }

    It 'does not alter existing VmDisks directory ACL when existing disks are Keep' {
        $vmDisks = Join-Path $script:PDef.labRoot 'vhdx\vms'
        $null = New-Item -ItemType Directory -Path $vmDisks -Force
        $sddlBefore = (Get-Acl -LiteralPath $vmDisks).Sddl
        $state = New-OwnedState $script:PDef.labRoot
        # Recreate only VM ctsRel-B while both disks are Keep.
        $state.Vms = @($state.Vms | Where-Object Name -ne 'ctsRel-B')
        Mock -ModuleName CtsReliability Get-CtsHyperVState { $state }
        Mock -ModuleName CtsReliability Set-CtsVmDiskDirectoryAcl { throw 'must not modify existing disk directory ACL' }
        $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipGuestConfiguration
        @($r.Results | Where-Object { -not $_.success }).Count | Should -Be 0
        Should -Invoke -ModuleName CtsReliability Set-CtsVmDiskDirectoryAcl -Times 0
        $aclAfter = Get-Acl -LiteralPath $vmDisks
        $aclAfter.Sddl | Should -BeExactly $sddlBefore
        @($aclAfter.Access | Where-Object {
            try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq 'S-1-5-83-0' } catch { $false }
        }).Count | Should -Be 0
    }

    It 'stops at the first failure, keeps what it created in the journal, and records the failed step' {
        Mock -ModuleName CtsReliability New-VM { if ($Name -eq 'ctsRel-B') { throw 'simulated New-VM failure' }; [pscustomobject]@{ Id = [guid]::NewGuid(); Name = $Name } }
        { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipGuestConfiguration } | Should -Throw "*CreateVM:ctsRel-B*simulated New-VM failure*rerun to continue*"
        $journal = Get-CtsOwnershipJournal -Definition $script:PDef
        @($journal.resources | Where-Object kind -eq 'VM').name | Should -Be @('ctsRel-A')
        $evidence = @(Get-ChildItem -LiteralPath (Join-Path $script:PDef.labRoot 'lab') -Directory -Filter 'provision-*')[0].FullName
        $results = Get-Content -LiteralPath (Join-Path $evidence 'results.json') -Raw | ConvertFrom-Json
        @($results)[-1].step | Should -Be 'CreateVM:ctsRel-B'
        @($results)[-1].success | Should -BeFalse
    }

    Context 'guest phase: reboot, verify, time-source activation and clean checkpoint' {
        BeforeEach {
            # Records the guest-phase steps in order; each mock below adds "<step>:<vm>".
            $script:ProvLog = [System.Collections.Generic.List[string]]::new()
            $script:ProvCheckpoints = [System.Collections.Generic.List[string]]::new()
            $script:ProvCheckpointName = InModuleScope CtsReliability { $script:CtsCleanCheckpointName }
            $script:ProvVerifyStatus = @{}
            $script:ProvRebootRequired = $false
            # Stateful fake guest marker: apply writes it for the current boot, a reboot ages it, the clear removes it.
            $script:ProvMarker = 'None'
            $script:ProvApplyCompliant = $false
            $script:ProvCheckpointMarker = @{}
            Mock -ModuleName CtsReliability Update-CtsDebuggerCache { }
            Mock -ModuleName CtsReliability Get-VM { [pscustomobject]@{ Name = $Name; State = 'Running' } }
            Mock -ModuleName CtsReliability Start-VM { }
            Mock -ModuleName CtsReliability Wait-CtsGuestReady { }
            Mock -ModuleName CtsReliability New-CtsGuestSession { [pscustomobject]@{ VmName = $VMName; Session = [pscustomobject]@{ VmName = $VMName } } }
            Mock -ModuleName CtsReliability Remove-PSSession { } -RemoveParameterType Session
            Mock -ModuleName CtsReliability Invoke-CtsGuestConfiguration {
                $vm = $Configuration.vmName
                if ($Apply) {
                    $script:ProvLog.Add("Apply:$vm")
                    if ($script:ProvMarker -eq 'None' -and -not $script:ProvApplyCompliant) { $script:ProvMarker = 'PendingSameBoot' }
                    return [pscustomobject]@{ rebootRequired = $script:ProvRebootRequired; items = @() }
                }
                $script:ProvLog.Add("Verify:$vm")
                # TimeSync and DefenderExclusions always, plus any other item a case gives a status.
                $names = @('TimeSync', 'DefenderExclusions') + @($script:ProvVerifyStatus.Keys | Where-Object { $_ -notin 'TimeSync', 'DefenderExclusions' })
                $items = foreach ($name in $names) {
                    $status = if ($script:ProvVerifyStatus.ContainsKey($name)) { $script:ProvVerifyStatus[$name] } else { 'Compliant' }
                    [pscustomobject]@{ item = $name; status = $status; error = $null }
                }
                [pscustomobject]@{ rebootRequired = $false; items = @($items) }
            }
            Mock -ModuleName CtsReliability Install-CtsDebuggerPackage { $script:ProvLog.Add("Debugger:$($GuestSession.VmName)"); [pscustomobject]@{ missingTools = @() } }
            # Fake guest boot clock: each restart produces a later boot time.
            $script:ProvBoots = 0
            Mock -ModuleName CtsReliability Get-CtsGuestBootTime { [DateTime]::new(2026, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddMinutes($script:ProvBoots) }
            Mock -ModuleName CtsReliability Restart-VM {
                $script:ProvLog.Add("Reboot:$Name"); $script:ProvBoots++
                if ($script:ProvMarker -eq 'PendingSameBoot') { $script:ProvMarker = 'PendingRebooted' }
            }
            Mock -ModuleName CtsReliability Clear-CtsGuestTimeSyncActivation {
                $script:ProvLog.Add("Clear:$($GuestSession.VmName)")
                if ($script:ProvMarker -eq 'PendingSameBoot') { throw 'marker is from the current boot' }
                $before = $script:ProvMarker
                $script:ProvMarker = 'None'
                [pscustomobject]@{ before = $before; cleared = $before -ne 'None'; after = 'None' }
            }
            Mock -ModuleName CtsReliability Get-VMSnapshot {
                if ($script:ProvCheckpoints -contains $VMName) { [pscustomobject]@{ VMName = $VMName; Name = $script:ProvCheckpointName; Id = [guid]::NewGuid() } }
            }
            Mock -ModuleName CtsReliability Checkpoint-VM {
                $script:ProvLog.Add("Checkpoint:$Name"); $script:ProvCheckpoints.Add($Name)
                $script:ProvCheckpointMarker[[string]$Name] = $script:ProvMarker
                [pscustomobject]@{ VMName = $Name; Name = $SnapshotName; Id = [guid]::NewGuid() }
            }
            $script:ProvVmSteps = {
                param([string]$Vm)
                @("Apply:$Vm", "Debugger:$Vm", "Reboot:$Vm", "Verify:$Vm", "Clear:$Vm", "Checkpoint:$Vm")
            }
        }

        It 'reboots exactly once per guest, then verifies, clears the activation and checkpoints (rebootRequired <RebootRequired>)' -ForEach @(
            @{ RebootRequired = $false }
            @{ RebootRequired = $true }
        ) {
            $script:ProvRebootRequired = $RebootRequired
            $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
            @($script:ProvLog) | Should -Be (@(& $script:ProvVmSteps 'ctsRel-A') + @(& $script:ProvVmSteps 'ctsRel-B'))
            Should -Invoke -ModuleName CtsReliability Restart-VM -Times 2 -Exactly -ParameterFilter { $Force -and $Wait -and $For -eq 'Heartbeat' }
            Should -Invoke -ModuleName CtsReliability Clear-CtsGuestTimeSyncActivation -Times 2 -Exactly -ParameterFilter { $ActivationRegistryPath -and $VerifyResult }
            @($r.Results | Where-Object { -not $_.success }).Count | Should -Be 0
            $script:ProvCheckpointMarker['ctsRel-A'] | Should -Be 'None'
            $script:ProvCheckpointMarker['ctsRel-B'] | Should -Be 'None'
            (Get-Content -LiteralPath (Join-Path $r.Evidence 'guestconfig-apply-ctsRel-A.json') -Raw | ConvertFrom-Json).rebootRequired |
                Should -Be $RebootRequired
        }

        It 'does not verify, clear or checkpoint when the reboot fails' {
            Mock -ModuleName CtsReliability Restart-VM { $script:ProvLog.Add("Reboot:$Name"); throw 'simulated reboot timeout' }
            { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                Should -Throw "*Reboot:ctsRel-A*simulated reboot timeout*"
            @($script:ProvLog) | Should -Be @('Apply:ctsRel-A', 'Debugger:ctsRel-A', 'Reboot:ctsRel-A')
            Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 0
        }

        It 'does not clear or checkpoint when <Case> fails after the reboot' -ForEach @(
            @{ Case = 'the guest-ready wait'; Step = 'Reboot'; Log = @('Apply:ctsRel-A', 'Debugger:ctsRel-A', 'Reboot:ctsRel-A') }
            @{ Case = 'the verify run'; Step = 'GuestConfigVerify'; Log = @('Apply:ctsRel-A', 'Debugger:ctsRel-A', 'Reboot:ctsRel-A', 'Verify:ctsRel-A') }
        ) {
            if ($Step -eq 'Reboot') {
                Mock -ModuleName CtsReliability Wait-CtsGuestReady { if ($script:ProvLog -contains "Reboot:$VMName") { throw 'simulated post-reboot failure' } }
            }
            else {
                Mock -ModuleName CtsReliability Invoke-CtsGuestConfiguration {
                    if ($Apply) { $script:ProvLog.Add("Apply:$($Configuration.vmName)"); $script:ProvMarker = 'PendingSameBoot'; return [pscustomobject]@{ rebootRequired = $true; items = @() } }
                    $script:ProvLog.Add("Verify:$($Configuration.vmName)"); throw 'simulated post-reboot failure'
                }
            }
            { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                Should -Throw "*$($Step):ctsRel-A*simulated post-reboot failure*"
            @($script:ProvLog) | Should -Be $Log
            Should -Invoke -ModuleName CtsReliability Clear-CtsGuestTimeSyncActivation -Times 0
            Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 0
            $script:ProvMarker | Should -Be 'PendingRebooted' -Because 'the marker stays until a verified clear'
        }

        It 'reboots on the retry of a run interrupted before its reboot, even when apply then reports nothing to change' {
            Mock -ModuleName CtsReliability Install-CtsDebuggerPackage { $script:ProvLog.Add("Debugger:$($GuestSession.VmName)"); throw 'simulated debugger failure' }
            { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                Should -Throw "*InstallDebugger:ctsRel-A*simulated debugger failure*"
            @($script:ProvLog) | Should -Be @('Apply:ctsRel-A', 'Debugger:ctsRel-A')
            Should -Invoke -ModuleName CtsReliability Restart-VM -Times 0
            Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 0
            $script:ProvMarker | Should -Be 'PendingSameBoot'

            # Retry in the same boot: TimeSync is already Compliant, so apply reports no reboot requirement.
            Mock -ModuleName CtsReliability Install-CtsDebuggerPackage { $script:ProvLog.Add("Debugger:$($GuestSession.VmName)"); [pscustomobject]@{ missingTools = @() } }
            $script:ProvApplyCompliant = $true
            $script:ProvLog.Clear()
            $null = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
            @($script:ProvLog) | Should -Be (@(& $script:ProvVmSteps 'ctsRel-A') + @(& $script:ProvVmSteps 'ctsRel-B'))
            $script:ProvCheckpointMarker['ctsRel-A'] | Should -Be 'None'
        }

        It 'treats TimeSync <Status> at verify as fatal: no activation clear and no checkpoint' -ForEach @(
            @{ Status = 'Blocked' }
            @{ Status = 'Failed' }
            @{ Status = 'WouldChange' }
        ) {
            $script:ProvVerifyStatus = @{ TimeSync = $Status }
            { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                Should -Throw "*GuestConfigVerified:ctsRel-A*not compliant: TimeSync*"
            @($script:ProvLog) | Should -Be @('Apply:ctsRel-A', 'Debugger:ctsRel-A', 'Reboot:ctsRel-A', 'Verify:ctsRel-A')
            Should -Invoke -ModuleName CtsReliability Clear-CtsGuestTimeSyncActivation -Times 0
            Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 0
            @((Get-CtsOwnershipJournal -Definition $script:PDef).resources | Where-Object kind -eq 'Checkpoint').Count | Should -Be 0
        }

        It 'treats DefenderExclusions <Status> at verify as fatal: no activation clear, no checkpoint and no checkpoint record' -ForEach @(
            @{ Status = 'Blocked' }
            @{ Status = 'Failed' }
            @{ Status = 'WouldChange' }
        ) {
            $script:ProvVerifyStatus = @{ DefenderExclusions = $Status }
            { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                Should -Throw "*GuestConfigVerified:ctsRel-A*not compliant: DefenderExclusions*"
            @($script:ProvLog) | Should -Be @('Apply:ctsRel-A', 'Debugger:ctsRel-A', 'Reboot:ctsRel-A', 'Verify:ctsRel-A')
            Should -Invoke -ModuleName CtsReliability Clear-CtsGuestTimeSyncActivation -Times 0
            Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 0
            @((Get-CtsOwnershipJournal -Definition $script:PDef).resources | Where-Object kind -eq 'Checkpoint').Count | Should -Be 0
        }

        It 'records a Blocked item that is not in the fatal list as a finding and still clears and checkpoints' {
            $script:ProvVerifyStatus = @{ NeutralTestItem = 'Blocked' }
            $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
            @($script:ProvLog) | Should -Be (@(& $script:ProvVmSteps 'ctsRel-A') + @(& $script:ProvVmSteps 'ctsRel-B'))
            @($r.Findings) | Should -Contain 'ctsRel-A NeutralTestItem: Blocked '
        }

        It 'does not checkpoint when clearing the activation fails, and a rerun reboots again before checkpointing' {
            Mock -ModuleName CtsReliability Clear-CtsGuestTimeSyncActivation {
                $script:ProvLog.Add("Clear:$($GuestSession.VmName)"); throw 'simulated activation still PendingSameBoot'
            }
            { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                Should -Throw "*ClearTimeSyncActivation:ctsRel-A*PendingSameBoot*"
            @($script:ProvLog) | Should -Be @('Apply:ctsRel-A', 'Debugger:ctsRel-A', 'Reboot:ctsRel-A', 'Verify:ctsRel-A', 'Clear:ctsRel-A')
            Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 0

            Mock -ModuleName CtsReliability Clear-CtsGuestTimeSyncActivation {
                $script:ProvLog.Add("Clear:$($GuestSession.VmName)"); [pscustomobject]@{ before = 'PendingRebooted'; cleared = $true; after = 'None' }
            }
            $script:ProvLog.Clear()
            $null = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
            @($script:ProvLog) | Should -Be (@(& $script:ProvVmSteps 'ctsRel-A') + @(& $script:ProvVmSteps 'ctsRel-B'))
        }

        Context 'clean checkpoint ownership' {
            BeforeEach {
                $script:ProvState = $null
                $script:ProvCheckpointIds = @{}
                $script:ProvJournalCheckpoints = {
                    @((Get-CtsOwnershipJournal -Definition $script:PDef).resources | Where-Object kind -eq 'Checkpoint')
                }
                Mock -ModuleName CtsReliability Start-Sleep { }
                # Checkpoint-VM -Passthru returns one checkpoint with a known Id per VM; Get-VMSnapshot finds nothing
                # unless a case sets it up.
                Mock -ModuleName CtsReliability Checkpoint-VM {
                    $script:ProvLog.Add("Checkpoint:$Name")
                    $script:ProvCheckpointIds[[string]$Name] = [guid]::NewGuid()
                    [pscustomobject]@{ VMName = [string]$Name; Name = $SnapshotName; Id = $script:ProvCheckpointIds[[string]$Name] }
                }
                Mock -ModuleName CtsReliability Get-VMSnapshot { }
            }

            It 'blocks -Apply before touching any VM when the clean checkpoint is <Case>' -ForEach @(
                @{ Case = 'unrecorded' }
                @{ Case = 'Id mismatch' }
                @{ Case = 'duplicate name' }
            ) {
                $script:ProvState = New-OwnedState $script:PDef.labRoot
                Set-CheckpointCase $script:ProvState $Case
                Mock -ModuleName CtsReliability Get-CtsHyperVState { $script:ProvState }
                { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                    Should -Throw "*blocked*Checkpoint 'ctsRel-A/ctsReliability-clean': Collision*"
                @($script:ProvLog).Count | Should -Be 0
                foreach ($c in 'Start-VM', 'Invoke-CtsGuestConfiguration', 'Restart-VM', 'Checkpoint-VM') { Should -Invoke -ModuleName CtsReliability $c -Times 0 }
                Test-Path -LiteralPath $script:PDef.labRoot | Should -BeFalse
            }

            It 'resumes a lab whose first VM has its recorded checkpoint: that VM is only started and verified' {
                $script:ProvState = New-OwnedState $script:PDef.labRoot
                $script:ProvState.Vms[1].Checkpoints = @()
                $script:ProvState.Journal.resources = @($script:ProvState.Journal.resources | Where-Object { -not ($_.kind -eq 'Checkpoint' -and $_.name -eq 'ctsRel-B/ctsReliability-clean') })
                Mock -ModuleName CtsReliability Get-CtsHyperVState { $script:ProvState }
                Mock -ModuleName CtsReliability Get-VM { [pscustomobject]@{ Name = $Name; State = 'Off' } }
                Mock -ModuleName CtsReliability Start-VM { $script:ProvLog.Add("Start:$Name") }
                Mock -ModuleName CtsReliability Wait-CtsGuestReady { $script:ProvLog.Add("Wait:$VMName") }
                $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
                @($script:ProvLog) | Should -Be @(
                    'Start:ctsRel-A', 'Wait:ctsRel-A', 'Verify:ctsRel-A'
                    'Start:ctsRel-B', 'Wait:ctsRel-B', 'Apply:ctsRel-B', 'Debugger:ctsRel-B', 'Reboot:ctsRel-B', 'Wait:ctsRel-B', 'Verify:ctsRel-B', 'Clear:ctsRel-B', 'Checkpoint:ctsRel-B')
                Should -Invoke -ModuleName CtsReliability Get-CtsGuestBootTime -Times 0 -ParameterFilter { $VMName -eq 'ctsRel-A' }
                Should -Invoke -ModuleName CtsReliability Restart-VM -Times 1 -Exactly
                @($r.Results | Where-Object { -not $_.success }).Count | Should -Be 0
                @($r.Results | ForEach-Object step | Where-Object { $_ -like '*:ctsRel-A' }) | Should -Be @('StartVM:ctsRel-A', 'WaitGuest:ctsRel-A', 'GuestConfigVerify:ctsRel-A')
                @(& $script:ProvJournalCheckpoints | ForEach-Object { "$($_.name)=$($_.id)" }) | Should -Be @("ctsRel-B/ctsReliability-clean=$($script:ProvCheckpointIds['ctsRel-B'])")
            }

            It 'stops a VM with a recorded checkpoint that is no longer compliant and says a change needs separate approval' {
                $script:ProvState = New-OwnedState $script:PDef.labRoot
                Mock -ModuleName CtsReliability Get-CtsHyperVState { $script:ProvState }
                $script:ProvVerifyStatus = @{ TimeSync = 'WouldChange' }
                { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                    Should -Throw "*GuestConfigVerified:ctsRel-A*not compliant: TimeSync*already has its recorded clean checkpoint*separate approval*"
                @($script:ProvLog) | Should -Be @('Verify:ctsRel-A')
                foreach ($c in 'Install-CtsDebuggerPackage', 'Restart-VM', 'Clear-CtsGuestTimeSyncActivation', 'Checkpoint-VM') { Should -Invoke -ModuleName CtsReliability $c -Times 0 }
                @(& $script:ProvJournalCheckpoints).Count | Should -Be 0
            }

            It 'stops a VM with a recorded checkpoint whose DefenderExclusions are WouldChange and changes nothing' {
                $script:ProvState = New-OwnedState $script:PDef.labRoot
                Mock -ModuleName CtsReliability Get-CtsHyperVState { $script:ProvState }
                $script:ProvVerifyStatus = @{ DefenderExclusions = 'WouldChange' }
                { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                    Should -Throw "*GuestConfigVerified:ctsRel-A*not compliant: DefenderExclusions*already has its recorded clean checkpoint*separate approval*"
                @($script:ProvLog) | Should -Be @('Verify:ctsRel-A')
                foreach ($c in 'Install-CtsDebuggerPackage', 'Restart-VM', 'Clear-CtsGuestTimeSyncActivation', 'Checkpoint-VM') { Should -Invoke -ModuleName CtsReliability $c -Times 0 }
            }

            It 'replaces recorded-but-missing checkpoints, records the new Ids in place, and then keeps them' {
                $script:ProvState = New-OwnedState $script:PDef.labRoot
                foreach ($v in $script:ProvState.Vms) { $v.Checkpoints = @() }
                $oldIds = @($script:ProvState.Journal.resources | Where-Object kind -eq 'Checkpoint' | ForEach-Object id)
                $labDir = Join-Path $script:PDef.labRoot 'lab'
                $null = New-Item -ItemType Directory -Path $labDir -Force
                [pscustomobject]@{ schemaVersion = 1; labId = $script:PDef.labId; resources = @($script:ProvState.Journal.resources) } |
                    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $labDir 'ownership.json') -Encoding UTF8
                $journalCount = @($script:ProvState.Journal.resources).Count
                Mock -ModuleName CtsReliability Get-CtsHyperVState { $script:ProvState }

                $plan = Invoke-CtsLabProvision -Definition $script:PDef
                $plan.Counts.Create | Should -Be 2
                $plan.Counts.Keep | Should -Be 7
                @($plan.Items | Where-Object Kind -eq 'VM' | ForEach-Object Action) | Should -Be @('Keep', 'Keep')

                $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
                @($r.Results | Where-Object { -not $_.success }).Count | Should -Be 0
                @($script:ProvLog) | Should -Be (@(& $script:ProvVmSteps 'ctsRel-A') + @(& $script:ProvVmSteps 'ctsRel-B'))
                $journal = Get-CtsOwnershipJournal -Definition $script:PDef
                @($journal.resources).Count | Should -Be $journalCount
                @($journal.resources | Where-Object kind -eq 'Checkpoint' | Sort-Object name | ForEach-Object { "$($_.name)=$($_.id)" }) | Should -Be @(
                    "ctsRel-A/ctsReliability-clean=$($script:ProvCheckpointIds['ctsRel-A'])"
                    "ctsRel-B/ctsReliability-clean=$($script:ProvCheckpointIds['ctsRel-B'])")
                foreach ($old in $oldIds) { @($journal.resources | ForEach-Object id) | Should -Not -Contain $old }

                # The host now has the new checkpoints; the next plan keeps everything and -Apply only verifies.
                foreach ($v in $script:ProvState.Vms) { $v.Checkpoints = @([pscustomobject]@{ Name = 'ctsReliability-clean'; Id = $script:ProvCheckpointIds[$v.Name].ToString() }) }
                $script:ProvState.Journal = $journal
                $plan = Invoke-CtsLabProvision -Definition $script:PDef
                @($plan.Items | Where-Object Kind -eq 'Checkpoint' | ForEach-Object Action) | Should -Be @('Keep', 'Keep')
                $plan.Counts.Create | Should -Be 0
                $plan.Counts.Keep | Should -Be 9
                $script:ProvLog.Clear()
                $null = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
                @($script:ProvLog) | Should -Be @('Verify:ctsRel-A', 'Verify:ctsRel-B')
                Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 2 -Exactly
                Should -Invoke -ModuleName CtsReliability Restart-VM -Times 2 -Exactly
            }

            It 'records the Passthru checkpoint Id even when Get-VMSnapshot does not list it yet' {
                $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
                @($r.Results | Where-Object { -not $_.success }).Count | Should -Be 0
                Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 2 -Exactly -ParameterFilter { $Passthru -and $SnapshotName -eq 'ctsReliability-clean' }
                @(& $script:ProvJournalCheckpoints | ForEach-Object { "$($_.name)=$($_.id)" }) | Should -Be @(
                    "ctsRel-A/ctsReliability-clean=$($script:ProvCheckpointIds['ctsRel-A'])"
                    "ctsRel-B/ctsReliability-clean=$($script:ProvCheckpointIds['ctsRel-B'])")
                Should -Invoke -ModuleName CtsReliability Start-Sleep -Times 0
            }

            It 'looks the checkpoint up by name when Checkpoint-VM returns no object, and records the one it finds' {
                $script:ProvPolls = @{}
                Mock -ModuleName CtsReliability Checkpoint-VM {
                    $script:ProvLog.Add("Checkpoint:$Name")
                    $script:ProvCheckpointIds[[string]$Name] = [guid]::NewGuid()
                    $script:ProvPolls[[string]$Name] = 0
                }
                # Listed only on the third lookup after Checkpoint-VM.
                Mock -ModuleName CtsReliability Get-VMSnapshot {
                    $n = [string]$VMName
                    if ($script:ProvPolls.ContainsKey($n) -and ++$script:ProvPolls[$n] -ge 3) {
                        [pscustomobject]@{ VMName = $n; Name = 'ctsReliability-clean'; Id = $script:ProvCheckpointIds[$n] }
                    }
                }
                $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60
                @($r.Results | Where-Object { -not $_.success }).Count | Should -Be 0
                @(& $script:ProvJournalCheckpoints | ForEach-Object { "$($_.name)=$($_.id)" }) | Should -Be @(
                    "ctsRel-A/ctsReliability-clean=$($script:ProvCheckpointIds['ctsRel-A'])"
                    "ctsRel-B/ctsReliability-clean=$($script:ProvCheckpointIds['ctsRel-B'])")
                Should -Invoke -ModuleName CtsReliability Start-Sleep -Times 4 -Exactly -ParameterFilter { $Seconds -eq 1 }
            }

            It 'records nothing when the lookup after an empty Passthru finds <Found> checkpoints' -ForEach @(
                @{ Found = 0 }
                @{ Found = 2 }
            ) {
                $script:ProvFound = $Found
                $script:ProvCheckpointed = $false
                Mock -ModuleName CtsReliability Checkpoint-VM { $script:ProvLog.Add("Checkpoint:$Name"); $script:ProvCheckpointed = $true }
                Mock -ModuleName CtsReliability Get-VMSnapshot {
                    if ($script:ProvCheckpointed -and $script:ProvFound -gt 0) { 1..$script:ProvFound | ForEach-Object { [pscustomobject]@{ VMName = [string]$VMName; Name = 'ctsReliability-clean'; Id = [guid]::NewGuid() } } }
                }
                # Bounded wait: a short lookup window and a real (short) sleep so the deadline passes.
                Mock -ModuleName CtsReliability Start-Sleep { [Threading.Thread]::Sleep(50) }
                $saved = InModuleScope CtsReliability { $script:CtsCheckpointLookupSeconds }
                InModuleScope CtsReliability { $script:CtsCheckpointLookupSeconds = 1 }
                try {
                    { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                        Should -Throw "*CleanCheckpoint:ctsRel-A*returned no object and $Found checkpoints named 'ctsReliability-clean' were found on 'ctsRel-A' within 1 seconds*nothing was recorded*"
                }
                finally { InModuleScope CtsReliability -Parameters @{ S = $saved } { param($S) $script:CtsCheckpointLookupSeconds = $S } }
                Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 1 -Exactly
                if ($Found -eq 0) { Should -Invoke -ModuleName CtsReliability Start-Sleep -Times 1 -ParameterFilter { $Seconds -eq 1 } }
                else { Should -Invoke -ModuleName CtsReliability Start-Sleep -Times 0 }
                @(& $script:ProvJournalCheckpoints).Count | Should -Be 0
            }

            It 'fails at once when Checkpoint-VM returns more than one object, and records where the step failed' {
                Mock -ModuleName CtsReliability Checkpoint-VM {
                    $script:ProvLog.Add("Checkpoint:$Name")
                    1..2 | ForEach-Object { [pscustomobject]@{ VMName = [string]$Name; Name = $SnapshotName; Id = [guid]::NewGuid() } }
                }
                $throwLine = @(Select-String -LiteralPath (Join-Path $PSScriptRoot '..\src\Provision.ps1') -SimpleMatch 'throw "Checkpoint-VM returned $($created.Count) objects')[0].LineNumber
                $err = { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                    Should -Throw "*CleanCheckpoint:ctsRel-A*returned 2 objects*nothing was recorded*" -PassThru
                $err.Exception.Message | Should -BeLike "*(Provision.ps1:$throwLine). Evidence:*"
                Should -Invoke -ModuleName CtsReliability Get-VMSnapshot -Times 1 -Exactly
                Should -Invoke -ModuleName CtsReliability Start-Sleep -Times 0
                @(& $script:ProvJournalCheckpoints).Count | Should -Be 0

                $evidence = @(Get-ChildItem -LiteralPath (Join-Path $script:PDef.labRoot 'lab') -Directory -Filter 'provision-*')[0].FullName
                $logged = @(Get-Content -LiteralPath (Join-Path $evidence 'provision.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object operation -eq 'CleanCheckpoint:ctsRel-A')
                $results = Get-Content -LiteralPath (Join-Path $evidence 'results.json') -Raw | ConvertFrom-Json
                $result = @($results)[-1]
                $result.step | Should -Be 'CleanCheckpoint:ctsRel-A'
                foreach ($entry in @($logged[-1], $result)) {
                    $entry.success | Should -BeFalse
                    $entry.scriptName | Should -Be 'Provision.ps1'
                    $entry.scriptLine | Should -Be $throwLine
                    $entry.positionMessage | Should -Match 'Checkpoint-VM returned'
                    $entry.scriptStackTrace | Should -Match 'Provision\.ps1'
                }
            }

            It 'stops the checkpoint step when Get-VMSnapshot fails <Phase>, without reporting the checkpoint as missing' -ForEach @(
                @{ Phase = 'before Checkpoint-VM'; Checkpoints = 0 }
                @{ Phase = 'during the lookup'; Checkpoints = 1 }
            ) {
                $script:ProvCheckpointed = $false
                $script:ProvFailFirst = $Checkpoints -eq 0
                Mock -ModuleName CtsReliability Checkpoint-VM { $script:ProvLog.Add("Checkpoint:$Name"); $script:ProvCheckpointed = $true }
                # A non-terminating error that honours the caller's -ErrorAction, as a Hyper-V cmdlet's does.
                Mock -ModuleName CtsReliability Get-VMSnapshot {
                    if ($script:ProvFailFirst -or $script:ProvCheckpointed) {
                        $ea = if ($PesterBoundParameters.ContainsKey('ErrorAction')) { $PesterBoundParameters['ErrorAction'] } else { 'Continue' }
                        Write-Error 'simulated checkpoint query failure' -ErrorAction $ea
                    }
                }
                $err = { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                    Should -Throw "*CleanCheckpoint:ctsRel-A*simulated checkpoint query failure*" -PassThru
                $err.Exception.Message | Should -Not -BeLike '*checkpoints named*'
                $err.Exception.Message | Should -Not -BeLike '*already exists*'
                Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times $Checkpoints -Exactly
                Should -Invoke -ModuleName CtsReliability Start-Sleep -Times 0
                @(& $script:ProvJournalCheckpoints).Count | Should -Be 0
            }

            It 'refuses a clean checkpoint that appeared after planning and does not take another' {
                Mock -ModuleName CtsReliability Get-VMSnapshot { [pscustomobject]@{ VMName = [string]$VMName; Name = 'ctsReliability-clean'; Id = [guid]::NewGuid() } }
                { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                    Should -Throw "*CleanCheckpoint:ctsRel-A*already exists on 'ctsRel-A' but is not recorded*does not adopt*"
                Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 0
                @(& $script:ProvJournalCheckpoints).Count | Should -Be 0
            }

            It 'plans a Collision after the checkpoint record failed to write, and a rerun does not adopt it' {
                # Only the checkpoint record fails; every other record is written by the real function.
                $script:ProvRealAddRecord = InModuleScope CtsReliability { ${function:Add-CtsOwnershipRecord} }
                Mock -ModuleName CtsReliability Add-CtsOwnershipRecord {
                    if ($Kind -eq 'Checkpoint') { throw 'simulated journal write failure' }
                    & $script:ProvRealAddRecord -Definition $Definition -Kind $Kind -Name $Name -Id $Id -Detail $Detail
                }
                { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } |
                    Should -Throw "*CleanCheckpoint:ctsRel-A*simulated journal write failure*"
                @(& $script:ProvJournalCheckpoints).Count | Should -Be 0
                @((Get-CtsOwnershipJournal -Definition $script:PDef).resources | Where-Object kind -eq 'VM').Count | Should -Be 2

                # Rerun against the host as it now is: ctsRel-A has the unrecorded checkpoint, ctsRel-B has none.
                $script:ProvState = New-OwnedState $script:PDef.labRoot
                Set-CheckpointCase $script:ProvState 'unrecorded'
                $script:ProvState.Vms[0].Checkpoints[0].Id = $script:ProvCheckpointIds['ctsRel-A'].ToString()
                $script:ProvState.Vms[1].Checkpoints = @()
                $script:ProvState.Journal.resources = @($script:ProvState.Journal.resources | Where-Object kind -ne 'Checkpoint')
                Mock -ModuleName CtsReliability Get-CtsHyperVState { $script:ProvState }
                $plan = Invoke-CtsLabProvision -Definition $script:PDef
                (Get-PlanItem $plan 'Checkpoint' 'ctsRel-A/ctsReliability-clean').Action | Should -Be 'Collision'
                (Get-PlanItem $plan 'Checkpoint' 'ctsRel-B/ctsReliability-clean').Action | Should -Be 'Create'
                $plan.Blocked | Should -BeTrue
                { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 60 } | Should -Throw '*blocked*Collision*'
                Should -Invoke -ModuleName CtsReliability Checkpoint-VM -Times 1 -Exactly
                Should -Invoke -ModuleName CtsReliability Restart-VM -Times 1 -Exactly
                Should -Invoke -ModuleName CtsReliability Add-CtsOwnershipRecord -Times 1 -Exactly -ParameterFilter { $Kind -eq 'Checkpoint' }
                @(& $script:ProvJournalCheckpoints).Count | Should -Be 0
            }

            It 'restarts the guest with -Type Reboot and fails without a new boot, never resetting, verifying or checkpointing' {
                Mock -ModuleName CtsReliability Get-CtsGuestBootTime { [DateTime]::new(2026, 1, 1, 0, 0, 0, [DateTimeKind]::Utc) }
                Mock -ModuleName CtsReliability Start-Sleep { [Threading.Thread]::Sleep(50) }
                { Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipSnapshot -GuestReadyTimeoutSeconds 1 } |
                    Should -Throw "*Reboot:ctsRel-A*did not report a new boot within 1 seconds*never falls back to a hard reset*"
                @($script:ProvLog) | Should -Be @('Apply:ctsRel-A', 'Debugger:ctsRel-A', 'Reboot:ctsRel-A')
                Should -Invoke -ModuleName CtsReliability Restart-VM -Times 1 -Exactly
                Should -Invoke -ModuleName CtsReliability Restart-VM -Times 1 -Exactly -ParameterFilter { $Type -eq 'Reboot' -and $Name -eq 'ctsRel-A' }
                foreach ($c in 'Start-VM', 'Clear-CtsGuestTimeSyncActivation', 'Checkpoint-VM') { Should -Invoke -ModuleName CtsReliability $c -Times 0 }
            }

            It 'takes no checkpoint with -SkipGuestConfiguration' {
                $r = Invoke-CtsLabProvision -Definition $script:PDef -Apply -SkipGuestConfiguration
                @($r.Plan.Items | Where-Object Kind -eq 'Checkpoint' | ForEach-Object Action) | Should -Be @('Create', 'Create')
                @($r.Results | Where-Object { $_.step -like 'CleanCheckpoint:*' }).Count | Should -Be 0
                foreach ($c in 'Invoke-CtsGuestConfiguration', 'Restart-VM', 'Get-VMSnapshot', 'Checkpoint-VM') { Should -Invoke -ModuleName CtsReliability $c -Times 0 }
                @(& $script:ProvJournalCheckpoints).Count | Should -Be 0
            }
        }
    }
}
