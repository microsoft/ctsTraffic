#Requires -Version 5.1
<#
Purpose:
    Dot-sourced library for reading Hyper-V lab state, planning lab resources
    against the lab definition (Get-CtsProvisionPlan), and applying provisioning
    with -Apply (Invoke-CtsLabProvision): switches, host management address,
    differencing VHDs with unattend injection, static/dynamic-memory Hyper-V VMs,
    guest OS configuration, debugger installation, reboot/verify/activation clear,
    clean checkpoints, and post-provision snapshot capture. Ownership is recorded in
    <labRoot>\lab\ownership.json and in each VM's and switch's Notes; unrecorded
    existing objects are collisions and never adopted or deleted.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows, under Set-StrictMode -Version Latest.
    - Hyper-V PowerShell module (Get-VMSwitch, Get-VM, Get-VHD, New-VM, Set-VM, etc.)
      and Hyper-V Administrators rights for Get-CtsHyperVState; elevated host
      session and stored guest credential for Invoke-CtsLabProvision -Apply.
    - Sibling helpers loaded by CtsReliability.psm1 (Lab.ps1, Credential.ps1,
      GoldenImage.ps1, Unattend.ps1, GuestConfig.ps1, DebuggerCache.ps1,
      Snapshot.ps1, Transport.ps1).
    - Golden image and metadata present when any VM disk is planned as Create.
    - For -Apply, the lab root, golden image and ownership journal must be writable only
      by SYSTEM, Administrators or TrustedInstaller (Assert-CtsLabPathTrusted in Lab.ps1).

Post-conditions:
    - Dot-sourcing defines functions and script constants without side effects.
    - Without -Apply, Invoke-CtsLabProvision returns the plan only.
    - With -Apply, stops at the first failure after flushing results.json and
      provision.jsonl under <labRoot>\lab\provision-<utc>; created resources remain
      recorded in <labRoot>\lab\ownership.json.
    - Newly created <labRoot>\vhdx\vms directories receive Hyper-V S-1-5-83-0 and
      CREATOR OWNER ACEs (failing closed if ACL setup fails); existing Keep disks
      are not retroactively altered.
#>


$script:CtsCleanCheckpointName = 'ctsReliability-clean'
# How long to look up the clean checkpoint by name when Checkpoint-VM -Passthru returns no object.
$script:CtsCheckpointLookupSeconds = 30
# Items whose Blocked verify status fails provisioning (other Blocked items are reported as findings only).
$script:CtsGuestConfigFatalWhenBlocked = @('TimeSync', 'DefenderExclusions', 'Guard:HyperVHost')

function Get-CtsProvisionMemorySpec {
    <#
    .SYNOPSIS
    Resolves static or dynamic Hyper-V memory settings (in GiB) from a lab definition.
    #>
    param([Parameter(Mandatory)]$Definition)
    $vmDef = $Definition.vm
    $dynProp = $vmDef.PSObject.Properties['dynamicMemoryEnabled']
    $minProp = $vmDef.PSObject.Properties['minimumMemoryGB']
    $startupProp = $vmDef.PSObject.Properties['startupMemoryGB']
    $maxGB = [long]$vmDef.memoryGB
    if ($null -ne $dynProp -and $null -ne $dynProp.Value -and [bool]$dynProp.Value) {
        $startupGB = if ($null -ne $startupProp -and $null -ne $startupProp.Value) { [long]$startupProp.Value } else { $maxGB }
        $minGB = if ($null -ne $minProp -and $null -ne $minProp.Value) { [long]$minProp.Value } else { $startupGB }
        return [pscustomobject]@{
            DynamicMemoryEnabled = $true
            StartupGB            = $startupGB
            MinimumGB            = $minGB
            MaximumGB            = $maxGB
        }
    }
    return [pscustomobject]@{
        DynamicMemoryEnabled = $false
        StartupGB            = $maxGB
        MinimumGB            = 0L
        MaximumGB            = 0L
    }
}

function Set-CtsVmDiskDirectoryAcl {
    <#
    .SYNOPSIS
    Grants Hyper-V VMMS (S-1-5-83-0) and CREATOR OWNER ACEs on a newly created VM disk directory.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $hvSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-83-0')
    $hvRights = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute -bor
        [System.Security.AccessControl.FileSystemRights]::WriteData -bor
        [System.Security.AccessControl.FileSystemRights]::AppendData
    $hvRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $hvSid,
        $hvRights,
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $coSid = [System.Security.Principal.SecurityIdentifier]::new([System.Security.Principal.WellKnownSidType]::CreatorOwnerSid, $null)
    $coRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
        $coSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
        [System.Security.AccessControl.PropagationFlags]::InheritOnly,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $acl.AddAccessRule($hvRule)
    $acl.AddAccessRule($coRule)
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}

function Get-CtsLabPaths {
    param([Parameter(Mandatory)]$Definition)
    $root = $Definition.labRoot
    return [pscustomobject]@{
        Journal  = Join-Path $root 'lab\ownership.json'
        LabDir   = Join-Path $root 'lab'
        VmConfig = Join-Path $root 'vms'
        VmDisks  = Join-Path $root 'vhdx\vms'
    }
}

function Get-CtsOwnershipJournal {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Definition)
    $path = (Get-CtsLabPaths $Definition).Journal
    if (-not (Test-Path -LiteralPath $path)) {
        return [pscustomobject]@{ schemaVersion = 1; labId = $Definition.labId; resources = @() }
    }
    Assert-CtsLabPathTrusted -Root $Definition.labRoot -Path $path
    $journal = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($journal.labId -ne $Definition.labId) { throw "Ownership journal '$path' belongs to lab '$($journal.labId)', not '$($Definition.labId)'." }
    $journal.resources = @($journal.resources)
    return $journal
}

function Add-CtsOwnershipRecord {
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][ValidateSet('Switch', 'HostAddress', 'Disk', 'VM', 'Checkpoint')][string]$Kind,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Id,
        [string]$Detail
    )
    $paths = Get-CtsLabPaths $Definition
    $journal = Get-CtsOwnershipJournal -Definition $Definition
    $kept = @($journal.resources | Where-Object { -not ($_.kind -eq $Kind -and $_.name -eq $Name) })
    $journal.resources = $kept + @([pscustomobject]@{ kind = $Kind; name = $Name; id = $Id; createdUtc = [DateTime]::UtcNow.ToString('o'); detail = $Detail })
    if (-not (Test-Path -LiteralPath $paths.LabDir)) { $null = New-Item -ItemType Directory -Path $paths.LabDir -Force }
    $temp = "$($paths.Journal).tmp"
    [IO.File]::WriteAllText($temp, ($journal | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temp -Destination $paths.Journal -Force
}

function Get-CtsHyperVState {
    <#
    .SYNOPSIS
    Reads the Hyper-V and host state that provisioning plans against. Read-only. Requires Hyper-V rights.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)]$Topology
    )
    $prefix = "$($Definition.namePrefix)-*"
    try {
        $switches = @(Get-VMSwitch -ErrorAction Stop | Where-Object { $_.Name -like $prefix } |
            ForEach-Object { [pscustomobject]@{ Name = $_.Name; Id = $_.Id.ToString(); SwitchType = [string]$_.SwitchType; Notes = $_.Notes } })
        $vms = @(Get-VM -ErrorAction Stop | Where-Object { $_.Name -like $prefix } | ForEach-Object {
                $vm = $_
                $disks = @(Get-VMHardDiskDrive -VM $vm | ForEach-Object Path)
                $diskAncestors = @(foreach ($path in $disks) {
                    while ([IO.Path]::GetExtension($path) -eq '.avhdx') {
                        $path = (Get-VHD -Path $path -ErrorAction Stop).ParentPath
                        if (-not $path) { throw "Checkpoint disk for '$($vm.Name)' has no parent." }
                        $path
                    }
                })
                [pscustomobject]@{
                    Name                        = $vm.Name
                    Id                          = $vm.Id.ToString()
                    State                       = [string]$vm.State
                    Notes                       = $vm.Notes
                    Generation                  = [int]$vm.Generation
                    ProcessorCount              = [int]$vm.ProcessorCount
                    MemoryStartupBytes          = [long]$vm.MemoryStartup
                    MemoryMinimumBytes          = if ($vm.PSObject.Properties['MemoryMinimum'] -and $null -ne $vm.MemoryMinimum) { [long]$vm.MemoryMinimum } else { $null }
                    MemoryMaximumBytes          = if ($vm.PSObject.Properties['MemoryMaximum'] -and $null -ne $vm.MemoryMaximum) { [long]$vm.MemoryMaximum } else { $null }
                    DynamicMemoryEnabled        = [bool]$vm.DynamicMemoryEnabled
                    AutomaticCheckpointsEnabled = [bool]$vm.AutomaticCheckpointsEnabled
                    Disks                       = $disks
                    DiskAncestors               = $diskAncestors
                    Checkpoints                 = @(Get-VMSnapshot -VM $vm -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Id = $_.Id.ToString() } })
                    Adapters                    = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object {
                            [pscustomobject]@{ Name = $_.Name; SwitchName = $_.SwitchName; MacAddress = $_.MacAddress; DynamicMacAddressEnabled = [bool]$_.DynamicMacAddressEnabled; DeviceNaming = [string]$_.DeviceNaming }
                        })
                }
            })
    }
    catch {
        throw "Cannot read Hyper-V state ($($_.Exception.Message)). Run elevated or as a member of Hyper-V Administrators."
    }
    $paths = Get-CtsLabPaths $Definition
    $golden = Get-CtsGoldenImagePath -Definition $Definition
    return [pscustomobject]@{
        CapturedUtc   = [DateTime]::UtcNow.ToString('o')
        Switches      = $switches
        Vms           = $vms
        HostAddresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ InterfaceAlias = $_.InterfaceAlias; IPAddress = $_.IPAddress; PrefixLength = [int]$_.PrefixLength } })
        ExistingFiles = @($Topology.Vms | ForEach-Object { Join-Path $paths.VmDisks "$($_.Name).vhdx" } | Where-Object { Test-Path -LiteralPath $_ })
        Journal       = Get-CtsOwnershipJournal -Definition $Definition
        GoldenImage   = [pscustomobject]@{ Path = $golden.Vhdx; Exists = (Test-Path -LiteralPath $golden.Vhdx); MetadataExists = (Test-Path -LiteralPath $golden.Metadata) }
    }
}

function Get-CtsProvisionPlan {
    <#
    .SYNOPSIS
    Compares the desired lab with the current state and returns ordered plan items. Pure: no side effects.
    .DESCRIPTION
    Actions: Create (absent; also when an owned resource has disappeared), Keep (owned and matching),
    Drift (owned but different; blocks; no automatic repair), Collision (exists but not owned; blocks).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)]$State
    )
    $paths = Get-CtsLabPaths $Definition
    $items = [System.Collections.Generic.List[object]]::new()
    $reasons = [System.Collections.Generic.List[string]]::new()
    $journal = @($State.Journal.resources)
    $record = { param($kind, $name) @($journal | Where-Object { $_.kind -eq $kind -and $_.name -eq $name }) | Select-Object -First 1 }
    $add = { param($kind, $name, $action, $detail, $desired)
        $items.Add([pscustomobject]@{ Kind = $kind; Name = $name; Action = $action; Detail = $detail; Desired = $desired })
        if ($action -in 'Drift', 'Collision') { $reasons.Add("${kind} '$name': $action - $detail") }
    }
    $classify = { param($kind, $name, $live, $differences)
        $rec = & $record $kind $name
        $live = @($live)
        if ($live.Count -gt 1) { return @('Collision', "$($live.Count) objects share this name") }
        if ($live.Count -eq 0) { return @('Create', $(if ($rec) { 'owned resource is missing; it will be recreated' } else { $null })) }
        if (-not $rec -or $rec.id -ne $live[0].Id) { return @('Collision', 'exists but is not recorded as owned by this lab') }
        if (@($differences).Count -gt 0) { return @('Drift', (@($differences) -join '; ')) }
        return @('Keep', $null)
    }

    $desiredSwitches = @([pscustomobject]@{ Name = $Topology.Management.SwitchName; SwitchType = 'Internal' }) +
    @($Topology.Links | ForEach-Object { [pscustomobject]@{ Name = $_.SwitchName; SwitchType = 'Private' } })
    $switchActions = @{}
    foreach ($s in $desiredSwitches) {
        $live = @($State.Switches | Where-Object { $_.Name -eq $s.Name })
        $diff = @($live | Where-Object { $_.SwitchType -ne $s.SwitchType } | ForEach-Object { "type $($_.SwitchType), expected $($s.SwitchType)" })
        $r = & $classify 'Switch' $s.Name $live $diff
        $switchActions[$s.Name] = $r[0]
        & $add 'Switch' $s.Name $r[0] $r[1] $s
    }

    $mgmtAlias = "vEthernet ($($Topology.Management.SwitchName))"
    $hostAddr = [pscustomobject]@{ InterfaceAlias = $mgmtAlias; IPAddress = $Topology.Management.HostAddress; PrefixLength = $Topology.Management.HostPrefix }
    $present = @($State.HostAddresses | Where-Object { $_.InterfaceAlias -eq $mgmtAlias -and $_.IPAddress -eq $hostAddr.IPAddress -and $_.PrefixLength -eq $hostAddr.PrefixLength })
    $hostAction = if ($switchActions[$Topology.Management.SwitchName] -eq 'Create' -or $present.Count -eq 0) { 'Create' } else { 'Keep' }
    & $add 'HostAddress' "$mgmtAlias $($hostAddr.IPAddress)/$($hostAddr.PrefixLength)" $hostAction $null $hostAddr
    $overlap = @(Test-CtsSubnetOverlap -Cidr $Topology.Management.Subnet -Existing @($State.HostAddresses | Where-Object { $_.InterfaceAlias -ne $mgmtAlias }))
    foreach ($o in $overlap) { $reasons.Add("Host address $($o.IPAddress)/$($o.PrefixLength) on '$($o.InterfaceAlias)' overlaps management subnet $($Topology.Management.Subnet)") }

    $memSpec = Get-CtsProvisionMemorySpec -Definition $Definition
    $needGolden = $false
    foreach ($vm in $Topology.Vms) {
        $diskPath = Join-Path $paths.VmDisks "$($vm.Name).vhdx"
        $liveVm = @($State.Vms | Where-Object { $_.Name -eq $vm.Name })
        $diskRec = & $record 'Disk' $diskPath
        $diskAction = if (@($State.ExistingFiles) -contains $diskPath) {
            if ($diskRec) { 'Keep' } else { 'Collision' }
        }
        else { 'Create' }
        if ($diskAction -eq 'Create') { $needGolden = $true }
        & $add 'Disk' $diskPath $diskAction $(if ($diskAction -eq 'Collision') { 'file exists but is not recorded as owned by this lab' }) ([pscustomobject]@{ Path = $diskPath; VmName = $vm.Name; ComputerName = $vm.ComputerName })

        $nics = @($vm.MgmtNic) + @($vm.TestNics)
        $diff = [System.Collections.Generic.List[string]]::new()
        if ($liveVm.Count -eq 1) {
            $l = $liveVm[0]
            if ($l.Generation -ne [int]$Definition.vm.generation) { $diff.Add("generation $($l.Generation)") }
            if ($l.ProcessorCount -ne [int]$Definition.vm.processorCount) { $diff.Add("processorCount $($l.ProcessorCount)") }
            if ($memSpec.DynamicMemoryEnabled) {
                if (-not $l.DynamicMemoryEnabled) { $diff.Add('dynamic memory disabled') }
                if ($l.MemoryStartupBytes -ne $memSpec.StartupGB * 1GB) { $diff.Add("memoryStartupBytes $($l.MemoryStartupBytes)") }
                $minBytes = Get-CtsProp $l 'MemoryMinimumBytes'
                if ($null -eq $minBytes -or [long]$minBytes -ne $memSpec.MinimumGB * 1GB) { $diff.Add("memoryMinimumBytes $(if ($null -eq $minBytes) { 'missing' } else { $minBytes })") }
                $maxBytes = Get-CtsProp $l 'MemoryMaximumBytes'
                if ($null -eq $maxBytes -or [long]$maxBytes -ne $memSpec.MaximumGB * 1GB) { $diff.Add("memoryMaximumBytes $(if ($null -eq $maxBytes) { 'missing' } else { $maxBytes })") }
            }
            else {
                if ($l.MemoryStartupBytes -ne $memSpec.StartupGB * 1GB) { $diff.Add("memoryStartupBytes $($l.MemoryStartupBytes)") }
                if ($l.DynamicMemoryEnabled) { $diff.Add('dynamic memory enabled') }
            }
            if ($l.AutomaticCheckpointsEnabled) { $diff.Add('automatic checkpoints enabled') }
            $diskChain = @($l.Disks) + @(Get-CtsProp $l 'DiskAncestors')
            if ($diskChain -notcontains $diskPath) { $diff.Add("disk $diskPath not attached") }
            $want = @($nics | ForEach-Object { "$($_.Name)|$($_.SwitchName)|$($_.MacAddress)|static" } | Sort-Object)
            $have = @($l.Adapters | ForEach-Object { "$($_.Name)|$($_.SwitchName)|$($_.MacAddress)|$(if ($_.DynamicMacAddressEnabled) { 'dynamic' } else { 'static' })" } | Sort-Object)
            if (($want -join ',') -ne ($have -join ',')) { $diff.Add("adapters [$($have -join ', ')] expected [$($want -join ', ')]") }
        }
        $r = & $classify 'VM' $vm.Name $liveVm $diff
        & $add 'VM' $vm.Name $r[0] $r[1] ([pscustomobject]@{ Name = $vm.Name; DiskPath = $diskPath; Nics = $nics })

        # The clean checkpoint is created by the guest phase, not by the Create loop. Keep means it is recorded
        # and matches; an unrecorded checkpoint with this name is a Collision and is never adopted.
        $cpName = "$($vm.Name)/$($script:CtsCleanCheckpointName)"
        $liveCp = @(if ($liveVm.Count -eq 1) { @(Get-CtsProp $liveVm[0] 'Checkpoints') | Where-Object { $null -ne $_ -and $_.Name -eq $script:CtsCleanCheckpointName } })
        $r = & $classify 'Checkpoint' $cpName $liveCp @()
        & $add 'Checkpoint' $cpName $r[0] $r[1] ([pscustomobject]@{ VmName = $vm.Name; Name = $script:CtsCleanCheckpointName })
    }
    if ($needGolden -and -not $State.GoldenImage.Exists) { $reasons.Add("Golden image '$($State.GoldenImage.Path)' does not exist. Run New-CtsGoldenImage.ps1 -Apply first.") }
    elseif ($needGolden -and -not $State.GoldenImage.MetadataExists) { $reasons.Add("Golden image metadata is missing next to '$($State.GoldenImage.Path)'; the image is not a recorded build.") }

    return [pscustomobject]@{
        LabId   = $Definition.labId
        VmCount = $Topology.VmCount
        Items   = @($items)
        Blocked = ($reasons.Count -gt 0)
        Reasons = @($reasons)
        Counts  = [pscustomobject]@{
            Create    = @($items | Where-Object Action -eq 'Create').Count
            Keep      = @($items | Where-Object Action -eq 'Keep').Count
            Drift     = @($items | Where-Object Action -eq 'Drift').Count
            Collision = @($items | Where-Object Action -eq 'Collision').Count
        }
    }
}

function Write-CtsJsonFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$InputObject)
    [IO.File]::WriteAllText($Path, ($InputObject | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
}

function Get-CtsGuestBootTime {
    # Returns the guest's last boot time (UTC) over PowerShell Direct. Throws if it cannot be read.
    param([Parameter(Mandatory)][string]$VMName, [Parameter(Mandatory)][pscredential]$Credential)
    $text = @(Invoke-Command -VMName $VMName -Credential $Credential -ErrorAction Stop -ScriptBlock {
            (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
        })
    if ($text.Count -ne 1 -or [string]::IsNullOrEmpty([string]$text[0])) { throw "Guest '$VMName' did not report its last boot time." }
    return [DateTime]::Parse([string]$text[0], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
}

function Invoke-CtsLabProvision {
    <#
    .SYNOPSIS
    Plans (default) or applies (-Apply) lab provisioning. Apply requires elevation and the guest credential.
    .DESCRIPTION
    Apply creates only planned Create items, then for every lab VM starts it and waits for PowerShell Direct.
    A VM whose clean checkpoint is planned as Keep (recorded and matching) only gets a read-only guest
    configuration verify: no apply, reboot or checkpoint, and the checkpoint is never restored; a non-compliant
    result stops provisioning. Any other VM gets the guest configuration applied, the debugger package
    installed, one guest restart (never a hard reset) that must produce a new boot, a verify, and a new clean
    checkpoint, which is recorded in the ownership journal. An existing unrecorded checkpoint with the clean
    name is a Collision and is never adopted. With -SkipGuestConfiguration no checkpoint is taken.
    Evidence goes to <labRoot>\lab\provision-<utc>.
    Stops at the first failure; created resources stay recorded in the ownership journal.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [ValidateRange(2, 5)][int]$VmCount = $Definition.vm.count,
        [switch]$Apply,
        [switch]$SkipGuestConfiguration,
        [switch]$SkipSnapshot,
        [int]$GuestReadyTimeoutSeconds = 1800
    )
    $topology = Get-CtsLabTopology -Definition $Definition -VmCount $VmCount
    $state = Get-CtsHyperVState -Definition $Definition -Topology $topology
    $plan = Get-CtsProvisionPlan -Definition $Definition -Topology $topology -State $state
    if (-not $Apply) { return $plan }
    if ($plan.Blocked) { throw "Provisioning is blocked: $($plan.Reasons -join ' | ')" }
    if (-not (Test-CtsElevated)) { throw 'Applying provisioning requires an elevated PowerShell session.' }
    Initialize-CtsLabRoot -Root $Definition.labRoot
    # The golden image is the parent of every lab disk, including kept disks that are started below.
    $goldenParent = (Get-CtsGoldenImagePath -Definition $Definition).Vhdx
    if (Test-Path -LiteralPath $goldenParent) { Assert-CtsLabPathTrusted -Root $Definition.labRoot -Path $goldenParent }
    $credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget

    $paths = Get-CtsLabPaths $Definition
    $evidence = Join-Path $paths.LabDir ('provision-{0}' -f [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))
    $null = New-Item -ItemType Directory -Path $evidence -Force
    $logPath = Join-Path $evidence 'provision.jsonl'
    Write-CtsJsonFile -Path (Join-Path $evidence 'state-before.json') -InputObject $state
    Write-CtsJsonFile -Path (Join-Path $evidence 'plan.json') -InputObject $plan
    $results = [System.Collections.Generic.List[object]]::new()
    $step = { param($name, [scriptblock]$action)
        $start = [DateTime]::UtcNow
        try {
            $out = & $action
            $results.Add([pscustomobject]@{ step = $name; success = $true; startUtc = $start.ToString('o'); detail = $out })
            Write-CtsLogEntry -LogPath $logPath -Entry ([ordered]@{ startUtc = $start.ToString('o'); endUtc = [DateTime]::UtcNow.ToString('o'); channel = 'Host'; operation = $name; success = $true })
            return $out
        }
        catch {
            $err = $_
            # Where the failure was raised. Never let collecting it fail while handling the original error.
            $where = [ordered]@{ scriptName = $null; scriptLine = $null; positionMessage = $null; scriptStackTrace = $null }
            try {
                $inv = $err.InvocationInfo
                if ($null -ne $inv) {
                    if ($inv.ScriptName) { $where.scriptName = [IO.Path]::GetFileName([string]$inv.ScriptName) }
                    $where.scriptLine = [int]$inv.ScriptLineNumber
                    $where.positionMessage = [string]$inv.PositionMessage
                }
                $where.scriptStackTrace = [string]$err.ScriptStackTrace
            }
            catch { $null = $_ }
            $location = if ($where.scriptName) { " ($($where.scriptName):$($where.scriptLine))" } else { '' }
            $message = $err.Exception.Message
            $results.Add([pscustomobject]@{ step = $name; success = $false; startUtc = $start.ToString('o'); detail = $message; scriptName = $where.scriptName; scriptLine = $where.scriptLine; positionMessage = $where.positionMessage; scriptStackTrace = $where.scriptStackTrace })
            Write-CtsLogEntry -LogPath $logPath -Entry ([ordered]@{ startUtc = $start.ToString('o'); endUtc = [DateTime]::UtcNow.ToString('o'); channel = 'Host'; operation = $name; success = $false; error = $message; scriptName = $where.scriptName; scriptLine = $where.scriptLine; positionMessage = $where.positionMessage; scriptStackTrace = $where.scriptStackTrace })
            Write-CtsJsonFile -Path (Join-Path $evidence 'results.json') -InputObject @($results)
            throw "Provisioning step '$name' failed: $message$location. Evidence: $evidence. Created resources are recorded in $($paths.Journal); rerun to continue."
        }
    }
    $notes = "ctsReliability labId=$($Definition.labId). Owned by TestScripts\Reliability; do not edit."
    $golden = Get-CtsGoldenImagePath -Definition $Definition
    $arch = Get-CtsHostArchitecture
    $memSpec = Get-CtsProvisionMemorySpec -Definition $Definition

    foreach ($item in @($plan.Items | Where-Object Action -eq 'Create')) {
        switch ($item.Kind) {
            'Switch' {
                & $step "CreateSwitch:$($item.Name)" {
                    $sw = New-VMSwitch -Name $item.Name -SwitchType $item.Desired.SwitchType -Notes $notes -ErrorAction Stop
                    Add-CtsOwnershipRecord -Definition $Definition -Kind Switch -Name $item.Name -Id $sw.Id.ToString() -Detail $item.Desired.SwitchType
                    $sw.Id.ToString()
                }
            }
            'HostAddress' {
                & $step "SetHostAddress:$($item.Name)" {
                    $d = $item.Desired
                    $null = New-NetIPAddress -InterfaceAlias $d.InterfaceAlias -IPAddress $d.IPAddress -PrefixLength $d.PrefixLength -ErrorAction Stop
                    Add-CtsOwnershipRecord -Definition $Definition -Kind HostAddress -Name $item.Name -Id "$($d.IPAddress)/$($d.PrefixLength)"
                }
            }
            'Disk' {
                & $step "CreateDisk:$($item.Desired.VmName)" {
                    $d = $item.Desired
                    # Grant Hyper-V directory ACEs when creating a new VmDisks folder; existing Keep disks are not retroactively altered.
                    if (-not (Test-Path -LiteralPath $paths.VmDisks)) {
                        $null = New-Item -ItemType Directory -Path $paths.VmDisks -Force -ErrorAction Stop
                        try {
                            Set-CtsVmDiskDirectoryAcl -Path $paths.VmDisks
                        }
                        catch {
                            Remove-Item -LiteralPath $paths.VmDisks -Force -ErrorAction SilentlyContinue
                            throw
                        }
                    }
                    $null = New-VHD -Path $d.Path -ParentPath $golden.Vhdx -Differencing -ErrorAction Stop
                    # Record ownership only after the unattend injection succeeds, so a half-prepared disk is never replanned as Keep.
                    try {
                        $unattend = New-CtsUnattendXml -ComputerName $d.ComputerName -Credential $credential -Architecture $arch
                        Set-CtsVhdUnattend -VhdPath $d.Path -UnattendXml $unattend -SetupCompleteCmd (New-CtsSetupCompleteCmd -GuestRootPath $Definition.guest.rootPath)
                    }
                    catch {
                        $injectionFailure = $_
                        try {
                            Remove-Item -LiteralPath $d.Path -Force -ErrorAction Stop
                        }
                        catch {
                            # A still-mounted VHD cannot be deleted; tell the operator, since no ownership record exists for it.
                            Write-Warning "The partial disk '$($d.Path)' could not be removed after its unattend injection failed ($($_.Exception.Message)); remove it manually before rerunning."
                        }
                        throw $injectionFailure
                    }
                    Add-CtsOwnershipRecord -Definition $Definition -Kind Disk -Name $d.Path -Id $d.Path -Detail "parent $($golden.Vhdx)"
                }
            }
            'VM' {
                & $step "CreateVM:$($item.Name)" {
                    $d = $item.Desired
                    $vm = New-VM -Name $d.Name -Generation ([int]$Definition.vm.generation) -MemoryStartupBytes ($memSpec.StartupGB * 1GB) -VHDPath $d.DiskPath -SwitchName $topology.Management.SwitchName -Path $paths.VmConfig -ErrorAction Stop
                    Add-CtsOwnershipRecord -Definition $Definition -Kind VM -Name $d.Name -Id $vm.Id.ToString()
                    if ($memSpec.DynamicMemoryEnabled) {
                        Set-VM -VM $vm -ProcessorCount ([int]$Definition.vm.processorCount) -DynamicMemory -MemoryMinimumBytes ($memSpec.MinimumGB * 1GB) -MemoryStartupBytes ($memSpec.StartupGB * 1GB) -MemoryMaximumBytes ($memSpec.MaximumGB * 1GB) -AutomaticCheckpointsEnabled $false -CheckpointType Production -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -Notes $notes -ErrorAction Stop
                    }
                    else {
                        Set-VM -VM $vm -ProcessorCount ([int]$Definition.vm.processorCount) -StaticMemory -AutomaticCheckpointsEnabled $false -CheckpointType Production -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -Notes $notes -ErrorAction Stop
                    }
                    Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate $Definition.vm.secureBootTemplate -ErrorAction Stop
                    $mgmt = @(Get-VMNetworkAdapter -VM $vm)[0]
                    Rename-VMNetworkAdapter -VMNetworkAdapter $mgmt -NewName $d.Nics[0].Name -ErrorAction Stop
                    Set-VMNetworkAdapter -VMNetworkAdapter $mgmt -StaticMacAddress $d.Nics[0].MacAddress -DeviceNaming On -ErrorAction Stop
                    foreach ($nic in @($d.Nics | Select-Object -Skip 1)) {
                        Add-VMNetworkAdapter -VM $vm -Name $nic.Name -SwitchName $nic.SwitchName -StaticMacAddress $nic.MacAddress -DeviceNaming On -ErrorAction Stop
                    }
                    $vm.Id.ToString()
                }
            }
            # Clean checkpoints are taken in the guest phase below, after the guest is verified.
            'Checkpoint' { }
        }
    }
    Write-CtsJsonFile -Path (Join-Path $evidence 'results.json') -InputObject @($results)
    if ($SkipGuestConfiguration) { return [pscustomobject]@{ Plan = $plan; Results = @($results); Evidence = $evidence } }

    & $step "UpdateDebuggerCache:$arch" { Update-CtsDebuggerCache -Definition $Definition -Architecture $arch -LogPath $logPath }
    $findings = [System.Collections.Generic.List[string]]::new()
    # Fail closed on a verify result that cannot prove compliance: null or nothing, more than one result, or an items value
    # that is not a non-empty list (the guest always reports items). Runs before the evidence write so a null result
    # reaches the GuestConfigVerified:<vm> step instead of throwing in Write-CtsJsonFile.
    $checkVerifyShape = { param([string]$vmName, $verify, [string]$advice)
        $verifyResults = @(if ($null -eq $verify) { } else { $verify })
        $verifyProblem = $null
        if ($verifyResults.Count -eq 0) { $verifyProblem = 'the verify returned no result' }
        elseif ($verifyResults.Count -gt 1) { $verifyProblem = 'the verify returned more than one result' }
        else {
            $only = $verifyResults[0]
            # Read the property directly: Get-CtsProp returns the value through the pipeline, which unrolls a list.
            $verifyItems = $null
            if ($only -is [System.Collections.IDictionary]) { if ($only.Contains('items')) { $verifyItems = $only['items'] } }
            elseif ($null -ne $only.PSObject.Properties['items']) { $verifyItems = $only.PSObject.Properties['items'].Value }
            if ($null -eq $verifyItems -or $verifyItems -is [string] -or $verifyItems -isnot [System.Collections.IEnumerable]) { $verifyProblem = 'the verify result has no items list' }
            elseif (@($verifyItems).Count -eq 0) { $verifyProblem = 'the verify result has an empty items list' }
        }
        if ($null -ne $verifyProblem) {
            & $step "GuestConfigVerified:$vmName" { throw "Guest configuration is not compliant: $verifyProblem.$advice" }
        }
    }
    # Records verify findings and stops when an item is non-compliant. Blocked items are fatal only when listed in
    # CtsGuestConfigFatalWhenBlocked. Re-checks the shape so it is safe on its own.
    $assertVerified = { param([string]$vmName, $verify, [string]$advice)
        & $checkVerifyShape $vmName $verify $advice
        # Property reads tolerate a verify item that lacks a member (StrictMode); a missing status is non-compliant and fatal.
        $bad = @(@(Get-CtsProp $verify 'items') | Where-Object { -not (Test-CtsOrdinalEqual (Get-CtsProp $_ 'status') 'Compliant') })
        foreach ($b in $bad) { $findings.Add("$vmName $(Get-CtsProp $b 'item'): $(Get-CtsProp $b 'status') $(Get-CtsProp $b 'error')") }
        $fatal = @($bad | Where-Object {
                $badItem = $_
                -not (Test-CtsOrdinalEqual (Get-CtsProp $badItem 'status') 'Blocked') -or @($script:CtsGuestConfigFatalWhenBlocked | Where-Object { Test-CtsOrdinalEqual (Get-CtsProp $badItem 'item') $_ }).Count -gt 0
            })
        if ($fatal.Count -gt 0) {
            & $step "GuestConfigVerified:$vmName" { throw "Guest configuration is not compliant: $(@($bad | ForEach-Object { Get-CtsProp $_ 'item' }) -join ', ')$advice" }
        }
    }
    foreach ($vm in $topology.Vms) {
        $config = Get-CtsGuestConfiguration -Definition $Definition -Topology $topology -VmName $vm.Name
        Write-CtsJsonFile -Path (Join-Path $evidence "guestconfig-desired-$($vm.Name).json") -InputObject $config
        $cpItems = @($plan.Items | Where-Object { $_.Kind -eq 'Checkpoint' -and $_.Desired.VmName -eq $vm.Name })
        $checkpointKept = ($cpItems.Count -eq 1 -and $cpItems[0].Action -eq 'Keep')
        & $step "StartVM:$($vm.Name)" { if ((Get-VM -Name $vm.Name).State -ne 'Running') { Start-VM -Name $vm.Name -ErrorAction Stop } }
        & $step "WaitGuest:$($vm.Name)" { Wait-CtsGuestReady -VMName $vm.Name -Credential $credential -TimeoutSeconds $GuestReadyTimeoutSeconds -LogPath $logPath }
        $session = New-CtsGuestSession -VMName $vm.Name -Channel Direct -Credential $credential -LogPath $logPath
        try {
            if ($checkpointKept) {
                # Provisioned earlier: verify read-only against today's definition. Never apply, reboot,
                # checkpoint or restore here.
                $verify = & $step "GuestConfigVerify:$($vm.Name)" { Invoke-CtsGuestConfiguration -Configuration $config -GuestSession $session }
                $keptAdvice = ". '$($vm.Name)' already has its recorded clean checkpoint, so provisioning changed nothing; reconfiguring the guest or replacing its checkpoint needs separate approval."
                & $checkVerifyShape $vm.Name $verify $keptAdvice
                Write-CtsJsonFile -Path (Join-Path $evidence "guestconfig-verify-$($vm.Name).json") -InputObject $verify
                & $assertVerified $vm.Name $verify $keptAdvice
                continue
            }
            $applied = & $step "GuestConfigApply:$($vm.Name)" { Invoke-CtsGuestConfiguration -Configuration $config -GuestSession $session -Apply }
            # A refused apply (Hyper-V host guard) changed nothing: stop before the debugger install, reboot and checkpoint.
            # Fail closed (SEC-S5-12): a result that is null, an array element without an items list, or an item without
            # item and status cannot prove there was no refusal, so it stops provisioning too.
            $appliedResults = @(if ($null -eq $applied) { } else { $applied })
            $refusals = [System.Collections.Generic.List[object]]::new()
            $shapeProblem = $null
            if ($appliedResults.Count -eq 0) { $shapeProblem = 'the apply returned no result' }
            foreach ($result in $appliedResults) {
                # Read the property directly: Get-CtsProp returns the value through the pipeline, which unrolls a list.
                $resultItems = $null
                if ($result -is [System.Collections.IDictionary]) { if ($result.Contains('items')) { $resultItems = $result['items'] } }
                elseif ($null -ne $result -and $null -ne $result.PSObject.Properties['items']) { $resultItems = $result.PSObject.Properties['items'].Value }
                if ($null -eq $resultItems -or $resultItems -is [string] -or $resultItems -isnot [System.Collections.IEnumerable]) { $shapeProblem = 'the apply result has no items list'; break }
                foreach ($resultItem in $resultItems) {
                    $itemName = Get-CtsProp $resultItem 'item'
                    $itemStatus = Get-CtsProp $resultItem 'status'
                    if ($itemName -isnot [string] -or $itemStatus -isnot [string]) { $shapeProblem = 'an apply result item has no item name or status'; break }
                    if ((Test-CtsOrdinalEqual $itemName 'Guard:HyperVHost') -and (Test-CtsOrdinalEqual $itemStatus 'Blocked')) { $refusals.Add($resultItem) }
                }
                if ($null -ne $shapeProblem) { break }
            }
            if ($null -ne $shapeProblem) {
                & $step "GuestConfigApplyResult:$($vm.Name)" { throw "The guest configuration apply result has an unexpected shape ($shapeProblem); provisioning stops because a Hyper-V host refusal could be missed." }
            }
            Write-CtsJsonFile -Path (Join-Path $evidence "guestconfig-apply-$($vm.Name).json") -InputObject $applied
            if ($refusals.Count -gt 0) {
                & $step "GuestConfigApplyRefused:$($vm.Name)" { throw "The guest configuration apply was refused (Guard:HyperVHost): $(Format-CtsMessageValue (Get-CtsProp $refusals[0] 'error'))" }
            }
            $debugger = & $step "InstallDebugger:$($vm.Name)" { Install-CtsDebuggerPackage -Definition $Definition -Architecture $arch -GuestSession $session -EvidenceDirectory $evidence }
            foreach ($t in @($debugger.missingTools)) { $findings.Add("$($vm.Name) debugger tool not found after install: $t") }
            # Always restart once after the setup phase, so verify and the clean checkpoint never depend on
            # a reboot requirement reported by an earlier, possibly interrupted, run. rebootRequired stays evidence only.
            # The restart is a guest restart (-Type Reboot), never a hard reset, and must produce a new boot.
            Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue
            $boot = & $step "Reboot:$($vm.Name)" {
                $before = Get-CtsGuestBootTime -VMName $vm.Name -Credential $credential
                Restart-VM -Name $vm.Name -Type Reboot -Force -Wait -For Heartbeat -Timeout $GuestReadyTimeoutSeconds -ErrorAction Stop
                $deadline = [DateTime]::UtcNow.AddSeconds($GuestReadyTimeoutSeconds)
                $last = $null
                $lastError = $null
                while ($true) {
                    $remaining = [int][Math]::Ceiling(($deadline - [DateTime]::UtcNow).TotalSeconds)
                    if ($remaining -le 0) { break }
                    Wait-CtsGuestReady -VMName $vm.Name -Credential $credential -TimeoutSeconds $remaining -LogPath $logPath
                    try {
                        $last = Get-CtsGuestBootTime -VMName $vm.Name -Credential $credential
                        if ($last -gt $before) {
                            return [pscustomobject]@{ bootBeforeUtc = $before.ToString('o'); bootAfterUtc = $last.ToString('o') }
                        }
                    }
                    catch { $lastError = $_.Exception.Message }
                    Start-Sleep -Seconds 5
                }
                $lastText = if ($last) { $last.ToString('o') } else { 'none' }
                throw "Guest '$($vm.Name)' did not report a new boot within $GuestReadyTimeoutSeconds seconds of the restart request (boot before $($before.ToString('o')), last seen $lastText$(if ($lastError) { "; last error: $lastError" })). Provisioning never falls back to a hard reset."
            }
            Write-CtsJsonFile -Path (Join-Path $evidence "reboot-$($vm.Name).json") -InputObject $boot
            $session = New-CtsGuestSession -VMName $vm.Name -Channel Direct -Credential $credential -LogPath $logPath
            $verify = & $step "GuestConfigVerify:$($vm.Name)" { Invoke-CtsGuestConfiguration -Configuration $config -GuestSession $session }
            & $checkVerifyShape $vm.Name $verify ''
            Write-CtsJsonFile -Path (Join-Path $evidence "guestconfig-verify-$($vm.Name).json") -InputObject $verify
            & $assertVerified $vm.Name $verify ''
            if ($config.PSObject.Properties['timeSync'] -and $config.timeSync) {
                $activation = & $step "ClearTimeSyncActivation:$($vm.Name)" { Clear-CtsGuestTimeSyncActivation -GuestSession $session -VerifyResult $verify -ActivationRegistryPath $config.timeSync.activationRegistryPath }
                Write-CtsJsonFile -Path (Join-Path $evidence "timesync-activation-$($vm.Name).json") -InputObject $activation
            }
        }
        finally { Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue }
        & $step "CleanCheckpoint:$($vm.Name)" {
            $cpName = $script:CtsCleanCheckpointName
            $recordName = "$($vm.Name)/$cpName"
            # Lookup errors stop the step: a failed query must never look like "no checkpoint".
            $existing = @(Get-VMSnapshot -VMName $vm.Name -ErrorAction Stop | Where-Object Name -eq $cpName)
            if ($existing.Count -gt 0) {
                throw "Checkpoint '$cpName' already exists on '$($vm.Name)' but is not recorded as owned by this lab; provisioning does not adopt it. Removing it needs separate approval."
            }
            $created = @(Checkpoint-VM -Name $vm.Name -SnapshotName $cpName -Passthru -ErrorAction Stop)
            if ($created.Count -gt 1) {
                throw "Checkpoint-VM returned $($created.Count) objects for '$cpName' on '$($vm.Name)'; nothing was recorded."
            }
            if ($created.Count -eq 0) {
                $deadline = [DateTime]::UtcNow.AddSeconds($script:CtsCheckpointLookupSeconds)
                while ($true) {
                    $created = @(Get-VMSnapshot -VMName $vm.Name -ErrorAction Stop | Where-Object Name -eq $cpName)
                    if ($created.Count -gt 0 -or [DateTime]::UtcNow -ge $deadline) { break }
                    Start-Sleep -Seconds 1
                }
                if ($created.Count -ne 1) {
                    throw "Checkpoint-VM returned no object and $($created.Count) checkpoints named '$cpName' were found on '$($vm.Name)' within $($script:CtsCheckpointLookupSeconds) seconds; nothing was recorded. Check Get-VMSnapshot -VMName '$($vm.Name)': an unrecorded checkpoint blocks the next plan, and removing it needs separate approval."
                }
            }
            $cp = $created[0]
            $cpVm = [string](Get-CtsProp $cp 'VMName')
            $cpLabel = [string](Get-CtsProp $cp 'Name')
            $cpId = [string](Get-CtsProp $cp 'Id')
            $parsedId = [guid]::Empty
            if ($cpVm -ne $vm.Name -or $cpLabel -ne $cpName -or -not [guid]::TryParse($cpId, [ref]$parsedId) -or $parsedId -eq [guid]::Empty) {
                throw "The checkpoint returned for '$($vm.Name)' does not match (VM '$cpVm', name '$cpLabel', Id '$cpId'); nothing was recorded."
            }
            Add-CtsOwnershipRecord -Definition $Definition -Kind Checkpoint -Name $recordName -Id $parsedId.ToString()
            $parsedId.ToString()
        }
    }
    $snapshot = $null
    if (-not $SkipSnapshot) {
        $snapshot = & $step 'PostProvisionSnapshot' { New-CtsSnapshot -Definition $Definition -VmCount $VmCount -Credential $credential -LogPath $logPath }
    }
    Write-CtsJsonFile -Path (Join-Path $evidence 'results.json') -InputObject @($results)
    return [pscustomobject]@{ Plan = $plan; Results = @($results); Findings = @($findings); Evidence = $evidence; Snapshot = $snapshot }
}

function Set-CtsVhdUnattend {
    <#
    .SYNOPSIS
    Mounts a VHDX, writes Windows\Panther\unattend.xml and Windows\Setup\Scripts\SetupComplete.cmd, and dismounts.
    #>
    param(
        [Parameter(Mandatory)][string]$VhdPath,
        [Parameter(Mandatory)][string]$UnattendXml,
        [Parameter(Mandatory)][string]$SetupCompleteCmd
    )
    $mounted = $false
    try {
        $vhd = Mount-VHD -Path $VhdPath -Passthru -ErrorAction Stop
        $mounted = $true
        $disk = $vhd | Get-Disk -ErrorAction Stop
        $data = @(Get-Partition -DiskNumber $disk.Number | Where-Object { $_.GptType -eq '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' })
        foreach ($p in $data) { if (-not $p.DriveLetter) { Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $p.PartitionNumber -AssignDriveLetter -ErrorAction Stop } }
        $windows = @(Get-Partition -DiskNumber $disk.Number | Where-Object { $_.DriveLetter -and (Test-Path -LiteralPath "$($_.DriveLetter):\Windows\System32") })
        if ($windows.Count -ne 1) { throw "Expected one Windows partition in '$VhdPath'; found $($windows.Count)." }
        $letter = $windows[0].DriveLetter
        $panther = "${letter}:\Windows\Panther"
        $scripts = "${letter}:\Windows\Setup\Scripts"
        foreach ($d in $panther, $scripts) { if (-not (Test-Path -LiteralPath $d)) { $null = New-Item -ItemType Directory -Path $d -Force } }
        [IO.File]::WriteAllText((Join-Path $panther 'unattend.xml'), $UnattendXml, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $scripts 'SetupComplete.cmd'), $SetupCompleteCmd, [Text.Encoding]::ASCII)
    }
    finally {
        if ($mounted) { Dismount-VHD -Path $VhdPath -ErrorAction SilentlyContinue }
    }
}
