<#
Purpose:
    Dot-sourced helper library loaded by CtsReliability.psm1 defining the desired
    guest OS configuration per lab VM (Get-CtsGuestConfiguration), the embedded
    idempotent guest-side script ($script:CtsGuestConfigScript /
    Get-CtsGuestConfigScript), the dry-run/apply runner (Invoke-CtsGuestConfiguration),
    and post-reboot time-sync activation cleanup (Clear-CtsGuestTimeSyncActivation).
    Configured sections cover lab directories, protected non-reparse directory ACLs
    (SYSTEM, Administrators, and current user SID with inheritance disabled),
    adapter MAC/IP/DNS settings, interface learning disablement (G5-Cfg),
    unattend password cleanup, WinRM, inbound firewall rules, CrashControl memory
    dumps, static page file, WER LocalDumps (ctsTraffic.exe, svchost.exe, and
    ctstraffic_verifier.exe), High Performance power plan, Windows Update
    policies, Defender folder/process exclusions, and Hyper-V-only W32Time
    configuration. The embedded script runs unchanged inside a guest session or
    locally (unit tests run it locally with mocks and HKCU paths).

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows.
    - Dot-sourced via CtsReliability.psm1 alongside sibling helpers providing
      ConvertTo-CtsGuestRootPath (Lab.ps1), $script:CtsTimeSyncActivationRegistryPath
      and $script:CtsTimeSourceReaderScript (Clock.ps1), and Invoke-CtsGuestCommand
      (Transport.ps1 when -GuestSession is supplied).
    - Running Invoke-CtsGuestConfiguration against a live OS (without mocks)
      requires Windows administrative privileges for HKLM, service, firewall,
      adapter, and Defender changes, matching adapter MAC addresses, and guest
      tooling (NetAdapter, NetTCPIP, NetSecurity, Defender, WSMan, CIM,
      powercfg.exe, w32tm.exe, sc.exe).

Post-conditions:
    - Dot-sourcing defines functions and $script:CtsGuestConfigScript in module
      scope without modifying local or guest state.
    - Get-CtsGuestConfiguration returns a pure JSON-serializable [pscustomobject]
      with no side effects, throwing if VmName is missing from Topology or
      guest.rootPath fails validation.
    - Invoke-CtsGuestConfiguration defaults to dry-run (-DryRun:$true), returning
      per-item status (Compliant, WouldChange, Blocked, Failed) with no changes;
      with -Apply it converges present sections, returns Changed (setting
      rebootRequired for CrashControl, PageFile, and TimeSync) or Blocked/Failed,
      and leaves configured OS settings (and the TimeSync activation marker when
      TimeSync changes) persisted on the target.
    - Clear-CtsGuestTimeSyncActivation deletes the time-sync activation marker
      only when VerifyResult reports TimeSync as Compliant and the marker state is
      PendingRebooted; otherwise throws without removing the marker.
#>


function ConvertTo-CtsMacDisplay {
    param([Parameter(Mandatory)][string]$Mac)
    return (($Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -split '(..)' | Where-Object { $_ }) -join '-'
}

function Get-CtsGuestConfiguration {
    <#
    .SYNOPSIS
    Returns the desired guest configuration for one lab VM. The object is plain data so it can be passed
    to a remote session and recorded as setup evidence.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)][string]$VmName
    )
    $vm = @($Topology.Vms | Where-Object { $_.Name -eq $VmName })
    if ($vm.Count -ne 1) { throw "VM '$VmName' is not in the topology." }
    $vm = $vm[0]
    $root = ConvertTo-CtsGuestRootPath $Definition.guest.rootPath
    $tools = Join-Path $root 'tools'
    $dumps = Join-Path $root 'dumps'
    $runs = Join-Path $root 'runs'
    $group = 'ctsTraffic Reliability'
    $testLocal = @($vm.TestNics | ForEach-Object { $_.IPv4Address; $_.IPv6Address })
    $testRemote = @($vm.TestNics | ForEach-Object { "192.168.$($_.LinkNumber).0/$($_.IPv4Prefix)"; "fd00:$($_.LinkNumber)::/$($_.IPv6Prefix)" })
    $managementLocal = @([string]$vm.MgmtNic.IPv4Address)

    $adapters = @([ordered]@{
            name = $vm.MgmtNic.Name; role = 'Management'; mac = ConvertTo-CtsMacDisplay $vm.MgmtNic.MacAddress
            ipv4 = $vm.MgmtNic.IPv4Address; ipv4Prefix = [int]$vm.MgmtNic.IPv4Prefix; ipv6 = $null; ipv6Prefix = $null; ipv6Enabled = $false
        })
    foreach ($nic in $vm.TestNics) {
        $adapters += [ordered]@{
            name = $nic.Name; role = 'Test'; mac = ConvertTo-CtsMacDisplay $nic.MacAddress
            ipv4 = $nic.IPv4Address; ipv4Prefix = [int]$nic.IPv4Prefix; ipv6 = $nic.IPv6Address; ipv6Prefix = [int]$nic.IPv6Prefix; ipv6Enabled = $true
        }
    }

    # Isolation rule G5-Cfg: no interface may learn routes or addresses (router discovery, DHCPv6), whatever the run's family.
    $learning = @($adapters | ForEach-Object { [ordered]@{ name = $_.name; mac = $_.mac; ipv6 = [bool]$_.ipv6Enabled } })

    $rule = { param($name, $display, $protocol, $port, $icmp, $local, $remote)
        [ordered]@{ name = $name; displayName = $display; group = $group; direction = 'Inbound'; action = 'Allow'; profile = 'Any'
            protocol = $protocol; localPort = $port; icmpType = $icmp
            localAddress = @($local | Sort-Object); remoteAddress = @($remote | Sort-Object) }
    }
    $rules = @(
        & $rule 'ctsRel-ctsTraffic-TCP' 'ctsTraffic TCP' 'TCP' ([string]$Definition.test.ctsTrafficPort) $null $testLocal $testRemote
        & $rule 'ctsRel-ICMPv4-Echo' 'ICMPv4 echo' 'ICMPv4' $null '8' @($testLocal | Where-Object { $_ -notlike '*:*' }) @($testRemote | Where-Object { $_ -notlike '*:*' })
        & $rule 'ctsRel-ICMPv6-Echo' 'ICMPv6 echo' 'ICMPv6' $null '128' @($testLocal | Where-Object { $_ -like '*:*' }) @($testRemote | Where-Object { $_ -like '*:*' })
        & $rule 'ctsRel-WinRM-HTTP' 'WinRM HTTP (management)' 'TCP' '5985' $null $managementLocal @($Definition.management.subnet)
    )

    $memoryMB = [int]$Definition.vm.memoryGB * 1024
    return [pscustomobject][ordered]@{
        schemaVersion  = 1
        vmName         = $vm.Name
        computerName   = $vm.ComputerName
        rootPath       = $root
        directories    = @($root, $tools, $dumps, $runs)
        protectedDirectories = @($root, $tools, $dumps, $runs)
        adapters       = $adapters
        interfaceLearning = $learning
        unattendCleanup = $true
        firewall       = [ordered]@{ group = $group; rules = $rules; disableBuiltinWinRMRules = $true }
        winrm          = [ordered]@{ enable = $true }
        crashControl   = [ordered]@{
            registryPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
            values       = [ordered]@{
                CrashDumpEnabled = 1; DumpFile = 'C:\Windows\MEMORY.DMP'; AutoReboot = 1
                Overwrite = 1; NMICrashDump = 1; AlwaysKeepMemoryDump = 1
            }
        }
        pageFile       = [ordered]@{ path = 'C:\pagefile.sys'; initialMB = $memoryMB + 1024; maximumMB = $memoryMB + 1024 }
        werLocalDumps  = @(
            [ordered]@{
                registryPath = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\ctsTraffic.exe'
                image = 'ctsTraffic.exe'; folder = $dumps; dumpType = 2; dumpCount = 10
            }
            [ordered]@{
                registryPath = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\svchost.exe'
                image = 'svchost.exe'; folder = $dumps; dumpType = 2; dumpCount = 10
            }
            [ordered]@{
                registryPath = 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\ctstraffic_verifier.exe'
                image = 'ctstraffic_verifier.exe'; folder = $dumps; dumpType = 2; dumpCount = 10
            }
        )
        power          = [ordered]@{ schemeGuid = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'; hibernate = $false }
        # Automatic updates off by policy; wuauserv stays at its default Manual start type (the OS resets Disabled).
        windowsUpdate  = [ordered]@{
            policies         = @(
                [ordered]@{ registryPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'; values = [ordered]@{ NoAutoUpdate = 1 } }
                [ordered]@{ registryPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'; values = [ordered]@{ DODownloadMode = 99 } }
            )
            service          = 'wuauserv'
            serviceStartType = 'Manual'
        }
        # Real-time protection stays on; only lab-owned folders and the full ctsTraffic.exe path are excluded.
        defender       = [ordered]@{
            exclusionPaths     = @($tools, $dumps, $runs)
            exclusionProcesses = @(Join-Path $tools 'ctsTraffic.exe')
        }
        # Hyper-V time provider only: NtpClient disabled, VMICTimeProvider enabled, Secure Time Seeding off, W32Time running.
        timeSync       = [ordered]@{
            w32TimeRegistryPath    = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time'
            policyRegistryPath     = 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time'
            activationRegistryPath = $script:CtsTimeSyncActivationRegistryPath
            allowedInputProvider   = 'VMICTimeProvider'
            utilizeSslTimeData     = 0
            windowsTimeStartMode   = 'Automatic'
            windowsTimeState       = 'Running'
        }
    }
}

# Every section is optional: an absent or null section is skipped, so tests can exercise one section at a time.
$script:CtsGuestConfigScript = @'
param([Parameter(Mandatory)]$Config, [bool]$DryRun = $true)
Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$results = [System.Collections.Generic.List[object]]::new()

function Invoke-ConfigItem {
    param([string]$Name, [scriptblock]$Get, [scriptblock]$Test, [scriptblock]$Set, [switch]$NeedsReboot, [string]$BlockedHint, [scriptblock]$Precondition)
    $r = [ordered]@{ item = $Name; status = $null; before = $null; after = $null; error = $null; rebootRequired = $false }
    try {
        $before = & $Get
        $r.before = $before
        if (& $Test $before) { $r.status = 'Compliant' }
        else {
            # A precondition reason blocks the item in dry run and apply alike, before Set can mutate anything.
            $blockedReason = if ($Precondition) { [string](& $Precondition $before) } else { $null }
            if ($blockedReason) { $r.status = 'Blocked'; $r.error = $blockedReason }
            elseif ($DryRun) { $r.status = 'WouldChange' }
            else {
                & $Set $before
                $after = & $Get
                $r.after = $after
                if (& $Test $after) { $r.status = 'Changed'; $r.rebootRequired = [bool]$NeedsReboot }
                elseif ($BlockedHint) { $r.status = 'Blocked'; $r.error = $BlockedHint }
                else { $r.status = 'Failed'; $r.error = 'State still differs after apply.' }
            }
        }
    }
    catch { $r.status = 'Failed'; $r.error = $_.Exception.Message }
    $results.Add([pscustomobject]$r)
}

#CtsTimeSourceReader

function ConvertTo-MaskForm([string]$a) {
    if ($a -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') {
        $p = [int]$Matches[2]
        $m = [uint32]([uint64]4294967296 - [uint64][math]::Pow(2, 32 - $p))
        $b = [BitConverter]::GetBytes($m); [Array]::Reverse($b)
        return "$($Matches[1])/$([System.Net.IPAddress]::new($b))"
    }
    return $a
}

function Get-RegValues([string]$Path, [string[]]$Names) {
    $o = [ordered]@{}
    $item = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
    foreach ($n in $Names) { $o[$n] = if ($item -and $item.PSObject.Properties[$n]) { $item.$n } else { $null } }
    return [pscustomobject]$o
}

function Set-RegValues([string]$Path, $Values) {
    if (-not (Test-Path -LiteralPath $Path)) { $null = New-Item -Path $Path -Force }
    foreach ($p in $Values.GetEnumerator()) {
        $type = if ($p.Value -is [string]) { 'ExpandString' } else { 'DWord' }
        $null = New-ItemProperty -LiteralPath $Path -Name $p.Key -Value $p.Value -PropertyType $type -Force
    }
}

function ConvertTo-Hashtable($o) {
    $h = [ordered]@{}
    if ($o -is [System.Collections.IDictionary]) { foreach ($k in $o.Keys) { $h[$k] = $o[$k] } }
    else { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }
    return $h
}

function Assert-CtsNonReparseDirectoryPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path -notmatch '^[A-Za-z]:\\[^\\]') {
        throw "Invalid protected directory path '$Path'."
    }
    if ($Path.Substring(2) -match '[\x00-\x1f"<>|?*/:]') {
        throw "Invalid characters in protected directory path '$Path'."
    }
    $normalized = $Path.TrimEnd('\')
    if ($normalized.Length -le 3) {
        throw "Protected directory path '$Path' cannot be a drive root."
    }
    $segments = $normalized.Substring(3).Split('\')
    if (@($segments | Where-Object { $_ -eq '' -or $_ -eq '.' -or $_ -eq '..' -or $_ -cne $_.Trim().TrimEnd('.') }).Count -gt 0) {
        throw "Protected directory path '$Path' contains invalid segments."
    }
    $cur = $normalized.Substring(0, 3)
    $rootAttr = [System.IO.File]::GetAttributes($cur)
    if (($rootAttr -band [System.IO.FileAttributes]::Directory) -eq 0 -or
        ($rootAttr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Protected directory drive root '$cur' is not a valid non-reparse directory."
    }
    $existsAll = $true
    foreach ($seg in $segments) {
        $cur = Join-Path $cur $seg
        $attr = $null
        try {
            $attr = [System.IO.File]::GetAttributes($cur)
        }
        catch {
            $inner = $_.Exception.InnerException
            if ($inner -is [System.IO.FileNotFoundException] -or $inner -is [System.IO.DirectoryNotFoundException] -or
                $_.Exception -is [System.IO.FileNotFoundException] -or $_.Exception -is [System.IO.DirectoryNotFoundException]) {
                $existsAll = $false
                break
            }
            throw
        }
        if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Protected directory path '$normalized' contains a reparse point at '$cur'."
        }
        if (($attr -band [System.IO.FileAttributes]::Directory) -eq 0) {
            throw "Protected directory path '$normalized' has a non-directory entry at '$cur'."
        }
    }
    return [pscustomobject]@{ path = $normalized; exists = $existsAll }
}

function Get-CtsDirectoryAcl([string]$Path) {
    $dirInfo = [System.IO.DirectoryInfo]::new($Path)
    $sections = [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access
    if ('System.IO.FileSystemAclExtensions' -as [type]) {
        return [System.IO.FileSystemAclExtensions]::GetAccessControl($dirInfo, $sections)
    }
    return $dirInfo.GetAccessControl($sections)
}

function Set-CtsDirectoryAcl([string]$Path, [System.Security.AccessControl.DirectorySecurity]$Security) {
    $dirInfo = [System.IO.DirectoryInfo]::new($Path)
    if ('System.IO.FileSystemAclExtensions' -as [type]) {
        [System.IO.FileSystemAclExtensions]::SetAccessControl($dirInfo, $Security)
    }
    else {
        $dirInfo.SetAccessControl($Security)
    }
}

function New-CtsProtectedDirectory([string]$Path, [System.Security.AccessControl.DirectorySecurity]$Security) {
    if ('System.IO.FileSystemAclExtensions' -as [type]) {
        $null = [System.IO.FileSystemAclExtensions]::CreateDirectory($Security, $Path)
    }
    else {
        $null = [System.IO.Directory]::CreateDirectory($Path, $Security)
    }
}

function New-CtsProtectedDirectorySecurity([string[]]$AllowedSids, [System.Security.Principal.SecurityIdentifier]$Owner) {
    $sec = [System.Security.AccessControl.DirectorySecurity]::new()
    $sec.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $rights = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in $AllowedSids) {
        $sec.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]::new($sid), $rights, $inherit, $prop, $allow))
    }
    if ($null -ne $Owner) {
        $sec.SetOwner($Owner)
    }
    return $sec
}

if ($Config.protectedDirectories) {
    $currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $allowedDirSids = @('S-1-5-18', 'S-1-5-32-544')
    if ($currentUserSid -and ($allowedDirSids -notcontains $currentUserSid)) {
        $allowedDirSids += $currentUserSid
    }
    $seenDirs = @{}
    $protectedDirTargets = @(
        foreach ($rawDir in @($Config.protectedDirectories | Where-Object { $null -ne $_ })) {
            $dirText = [string]$rawDir
            $key = $dirText.TrimEnd('\').ToLowerInvariant()
            if (-not $seenDirs.ContainsKey($key)) {
                $seenDirs[$key] = $true
                $dirText
            }
        }
    ) | Sort-Object { ($_.TrimEnd('\')).Split('\').Count }, { $_ }

    Invoke-ConfigItem -Name 'ProtectedDirectories' -Get {
        $requiredInherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $requiredProp = [System.Security.AccessControl.PropagationFlags]::None
        $requiredRights = [System.Security.AccessControl.FileSystemRights]::FullControl
        @(foreach ($dirPath in $protectedDirTargets) {
            $checked = Assert-CtsNonReparseDirectoryPath $dirPath
            if (-not $checked.exists) {
                [pscustomobject]@{
                    path                 = $checked.path
                    exists               = $false
                    accessRulesProtected = $false
                    owner                = $null
                    ownerTrusted         = $false
                    allowedSids          = @($allowedDirSids)
                    extraPrincipals      = @()
                    inheritedRuleCount   = 0
                    missingAllowedSids   = @($allowedDirSids)
                    compliant            = $false
                }
                continue
            }
            $acl = Get-CtsDirectoryAcl $checked.path
            $protected = [bool]$acl.AreAccessRulesProtected
            $ownerSidObj = $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
            $ownerSid = if ($ownerSidObj) { $ownerSidObj.Value } else { $null }
            $ownerTrusted = ($null -ne $ownerSid) -and ($ownerSid -in $allowedDirSids)
            $inheritedCount = 0
            $extraPrincipals = [System.Collections.Generic.List[string]]::new()
            $coveredAllowed = @{}
            foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                $sidVal = $rule.IdentityReference.Value
                if ($rule.IsInherited) {
                    $inheritedCount++
                    $extraPrincipals.Add("$sidVal(Inherited)")
                    continue
                }
                if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
                    $extraPrincipals.Add("$sidVal($($rule.AccessControlType))")
                    continue
                }
                if ($sidVal -notin $allowedDirSids) {
                    $extraPrincipals.Add($sidVal)
                    continue
                }
                if (($rule.FileSystemRights -band $requiredRights) -eq $requiredRights -and
                    ($rule.InheritanceFlags -band $requiredInherit) -eq $requiredInherit -and
                    $rule.PropagationFlags -eq $requiredProp) {
                    $coveredAllowed[$sidVal] = $true
                }
                else {
                    $extraPrincipals.Add("$sidVal(ScopeOrRights)")
                }
            }
            $missingAllowed = @($allowedDirSids | Where-Object { -not $coveredAllowed.ContainsKey($_) })
            $compliant = $protected -and $ownerTrusted -and ($inheritedCount -eq 0) -and ($extraPrincipals.Count -eq 0) -and ($missingAllowed.Count -eq 0)
            [pscustomobject]@{
                path                 = $checked.path
                exists               = $true
                accessRulesProtected = $protected
                owner                = $ownerSid
                ownerTrusted         = $ownerTrusted
                allowedSids          = @($allowedDirSids)
                extraPrincipals      = @($extraPrincipals)
                inheritedRuleCount   = $inheritedCount
                missingAllowedSids   = @($missingAllowed)
                compliant            = $compliant
            }
        })
    } -Test { param($s)
        @($s).Count -eq $protectedDirTargets.Count -and (@($s | Where-Object { -not $_.compliant }).Count -eq 0)
    } -Set { param($s)
        foreach ($entry in $s) {
            if ($entry.compliant) { continue }
            $checked = Assert-CtsNonReparseDirectoryPath $entry.path
            $targetOwner = $null
            if ($checked.exists -and -not $entry.ownerTrusted) {
                $principal = [System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()
                $targetOwner = if ($principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
                    [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
                }
                else {
                    [System.Security.Principal.SecurityIdentifier]::new($currentUserSid)
                }
            }
            $sec = New-CtsProtectedDirectorySecurity -AllowedSids $allowedDirSids -Owner $targetOwner
            if (-not $checked.exists) {
                New-CtsProtectedDirectory -Path $checked.path -Security $sec
            }
            else {
                Set-CtsDirectoryAcl -Path $checked.path -Security $sec
            }
        }
    }
}

if ($Config.directories) {
    $convertDirNorm = {
        param([string]$Path)
        if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
        $p = $Path.Trim().Replace('/', '\')
        if ($p -match '^\\\\[?.]\\([A-Za-z]:\\.*)$') { $p = $Matches[1] }
        if ($p -match '^[A-Za-z]:\\') {
            try { $p = [System.IO.Path]::GetFullPath($p) } catch {}
        }
        $p = $p.TrimEnd('\')
        if ($p.Length -eq 2 -and $p[1] -eq ':') { $p = "$p\" }
        return $p
    }
    $protectedBases = @(
        foreach ($p in @($Config.protectedDirectories | Where-Object { $null -ne $_ })) {
            $norm = & $convertDirNorm ([string]$p)
            if ($norm) { $norm }
        }
    )
    $uncoveredDirs = @(
        foreach ($rawDir in @($Config.directories | Where-Object { $null -ne $_ })) {
            $dirText = [string]$rawDir
            $dirNorm = & $convertDirNorm $dirText
            if (-not $dirNorm) { continue }
            $covered = $false
            foreach ($baseNorm in $protectedBases) {
                if ($dirNorm.Equals($baseNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $covered = $true
                    break
                }
            }
            if (-not $covered) { $dirText }
        }
    )
    if ($uncoveredDirs.Count -gt 0) {
        $protectedItem = @($results | Where-Object { $_.item -eq 'ProtectedDirectories' })
        if ($protectedItem.Count -gt 0 -and $protectedItem[0].status -notin @('Compliant', 'Changed', 'WouldChange')) {
            Invoke-ConfigItem -Name 'Directories' -Get {
                throw "Cannot configure directories because ProtectedDirectories did not succeed ($($protectedItem[0].status)): $($protectedItem[0].error)"
            } -Test { param($s) $false } -Set { param($s) }
        }
        else {
            Invoke-ConfigItem -Name 'Directories' -Get { @($uncoveredDirs | Where-Object { -not (Test-Path -LiteralPath $_) }) } `
                -Test { param($s) -not $s } -Set { param($s) foreach ($d in $s) { $null = New-Item -ItemType Directory -Path $d -Force } }
        }
    }
}

if ($Config.unattendCleanup) {
    Invoke-ConfigItem -Name 'UnattendCleanup' -Get {
        @(Get-ChildItem -LiteralPath (Join-Path $env:WINDIR 'Panther') -Filter '*.xml' -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { (Get-Content -LiteralPath $_.FullName -Raw -ErrorAction SilentlyContinue) -match '<(Administrator)?Password>' } | ForEach-Object FullName)
    } -Test { param($s) -not $s } -Set { param($s) foreach ($f in $s) { Remove-Item -LiteralPath $f -Force } }
}

foreach ($adapter in @($Config.adapters | Where-Object { $_ })) {
    Invoke-ConfigItem -Name "Adapter:$($adapter.name)" -Get {
        $na = @(Get-NetAdapter | Where-Object { $_.MacAddress -eq $adapter.mac })
        if ($na.Count -ne 1) { throw "Expected one adapter with MAC $($adapter.mac); found $($na.Count)." }
        $na = $na[0]
        $v4 = @(Get-NetIPAddress -InterfaceIndex $na.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
        $v6 = @(Get-NetIPAddress -InterfaceIndex $na.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -eq 'Manual' } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
        $ipif = Get-NetIPInterface -InterfaceIndex $na.ifIndex -AddressFamily IPv4
        [pscustomobject]@{
            ifIndex     = $na.ifIndex
            name        = $na.Name
            dhcp        = [string]$ipif.Dhcp
            ipv4        = $v4
            ipv6        = $v6
            registerDns = [bool](Get-DnsClient -InterfaceIndex $na.ifIndex).RegisterThisConnectionsAddress
            ipv6Enabled = [bool](Get-NetAdapterBinding -Name $na.Name -ComponentID ms_tcpip6).Enabled
        }
    } -Test { param($s)
        $wantV6 = if ($adapter.ipv6) { @("$($adapter.ipv6)/$($adapter.ipv6Prefix)") } else { @() }
        $s.name -eq $adapter.name -and $s.dhcp -eq 'Disabled' -and -not $s.registerDns -and $s.ipv6Enabled -eq [bool]$adapter.ipv6Enabled -and
        (@($s.ipv4) -join ',') -eq "$($adapter.ipv4)/$($adapter.ipv4Prefix)" -and (@($s.ipv6) -join ',') -eq ($wantV6 -join ',')
    } -Set { param($s)
        if ($s.name -ne $adapter.name) { Rename-NetAdapter -Name $s.name -NewName $adapter.name }
        $i = $s.ifIndex
        Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -Dhcp Disabled
        Set-DnsClient -InterfaceIndex $i -RegisterThisConnectionsAddress $false
        if ([bool]$adapter.ipv6Enabled) { Enable-NetAdapterBinding -Name $adapter.name -ComponentID ms_tcpip6 }
        else { Disable-NetAdapterBinding -Name $adapter.name -ComponentID ms_tcpip6 }
        $want = @("$($adapter.ipv4)/$($adapter.ipv4Prefix)")
        if ($adapter.ipv6) { $want += "$($adapter.ipv6)/$($adapter.ipv6Prefix)" }
        foreach ($have in @($s.ipv4) + @($s.ipv6)) {
            if ($have -notin $want) { Remove-NetIPAddress -InterfaceIndex $i -IPAddress ($have.Split('/')[0]) -Confirm:$false }
        }
        foreach ($w in $want) {
            if ($w -notin (@($s.ipv4) + @($s.ipv6))) {
                $parts = $w.Split('/')
                $null = New-NetIPAddress -InterfaceIndex $i -IPAddress $parts[0] -PrefixLength ([int]$parts[1]) -SkipAsSource $false
            }
        }
    }
}

# Runs after the adapter items so names and the IPv6 binding are already in place.
foreach ($learn in @($Config.interfaceLearning | Where-Object { $_ })) {
    Invoke-ConfigItem -Name "Adapter:$($learn.name):Learning" -Get {
        $na = @(Get-NetAdapter | Where-Object { $_.MacAddress -eq $learn.mac })
        if ($na.Count -ne 1) { throw "Expected one adapter with MAC $($learn.mac); found $($na.Count)." }
        $v4 = Get-NetIPInterface -InterfaceIndex $na[0].ifIndex -AddressFamily IPv4
        $s = [ordered]@{ ifIndex = $na[0].ifIndex; ipv4RouterDiscovery = [string]$v4.RouterDiscovery }
        if ([bool]$learn.ipv6) {
            $v6 = Get-NetIPInterface -InterfaceIndex $na[0].ifIndex -AddressFamily IPv6
            $s.ipv6RouterDiscovery = [string]$v6.RouterDiscovery
            $s.ipv6Dhcp = [string]$v6.Dhcp
            $s.ipv6ManagedAddressConfiguration = [string]$v6.ManagedAddressConfiguration
            $s.ipv6OtherStatefulConfiguration = [string]$v6.OtherStatefulConfiguration
        }
        [pscustomobject]$s
    } -Test { param($s)
        foreach ($p in $s.PSObject.Properties) { if ($p.Name -ne 'ifIndex' -and $p.Value -ne 'Disabled') { return $false } }
        $true
    } -Set { param($s)
        Set-NetIPInterface -InterfaceIndex $s.ifIndex -AddressFamily IPv4 -RouterDiscovery Disabled
        if ([bool]$learn.ipv6) {
            Set-NetIPInterface -InterfaceIndex $s.ifIndex -AddressFamily IPv6 -RouterDiscovery Disabled -Dhcp Disabled `
                -ManagedAddressConfiguration Disabled -OtherStatefulConfiguration Disabled
        }
    }
}

if ($Config.winrm.enable) {
    Invoke-ConfigItem -Name 'WinRM' -Get {
        $svc = Get-Service -Name WinRM
        [pscustomobject]@{
            status = [string]$svc.Status; startType = [string]$svc.StartType
            delayedAutoStart = (Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM' @('DelayedAutoStart')).DelayedAutoStart
            listeners = @(Get-ChildItem -Path WSMan:\localhost\Listener -ErrorAction SilentlyContinue).Count
        }
    } -Test { param($s) $s.status -eq 'Running' -and $s.startType -eq 'Automatic' -and -not $s.delayedAutoStart -and $s.listeners -gt 0 } `
      -Set {
        param($s)
        $null = Enable-PSRemoting -SkipNetworkProfileCheck -Force
        Set-Service -Name WinRM -StartupType Automatic
        Set-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Services\WinRM' ([ordered]@{ DelayedAutoStart = 0 })
        Start-Service -Name WinRM
    }
}

if ($Config.firewall.disableBuiltinWinRMRules) {
    Invoke-ConfigItem -Name 'Firewall:BuiltinWinRMRulesDisabled' -Get {
        @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-30267' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' } | ForEach-Object Name)
    } -Test { param($s) -not $s } -Set { param($s) foreach ($n in $s) { Disable-NetFirewallRule -Name $n } }
}

foreach ($rule in $Config.firewall.rules) {
    Invoke-ConfigItem -Name "Firewall:$($rule.name)" -Get {
        $fw = Get-NetFirewallRule -Name $rule.name -ErrorAction SilentlyContinue
        if (-not $fw) { return [pscustomobject]@{ exists = $false } }
        $port = $fw | Get-NetFirewallPortFilter
        $app = $fw | Get-NetFirewallApplicationFilter
        $service = $fw | Get-NetFirewallServiceFilter
        $interface = $fw | Get-NetFirewallInterfaceFilter
        $address = $fw | Get-NetFirewallAddressFilter
        [pscustomobject]@{
            exists         = $true
            enabled        = [string]$fw.Enabled
            group          = $fw.Group
            direction      = [string]$fw.Direction
            action         = [string]$fw.Action
            profile        = [string]$fw.Profile
            protocol       = [string]$port.Protocol
            localPort      = (@($port.LocalPort) -join ',')
            icmpType       = (@($port.IcmpType) -join ',')
            program        = [string]$app.Program
            package        = [string]$app.Package
            service        = [string]$service.Service
            interfaceAlias = (@($interface.InterfaceAlias | Sort-Object) -join ',')
            localAddress   = (@($address.LocalAddress | ForEach-Object { ConvertTo-MaskForm $_ } | Sort-Object) -join ',')
            remoteAddress  = (@($address.RemoteAddress | ForEach-Object { ConvertTo-MaskForm $_ } | Sort-Object) -join ',')
        }
    } -Test { param($s)
        $s.exists -and $s.enabled -eq 'True' -and $s.group -eq $rule.group -and $s.direction -eq $rule.direction -and $s.action -eq $rule.action -and
        $s.profile -eq $rule.profile -and $s.protocol -eq $rule.protocol -and
        ($null -eq $rule.localPort -or $s.localPort -eq $rule.localPort) -and
        ($null -eq $rule.icmpType -or $s.icmpType -eq $rule.icmpType -or $s.icmpType -like "$($rule.icmpType):*") -and
        ($s.program -eq 'Any' -or [string]::IsNullOrWhiteSpace($s.program)) -and
        [string]::IsNullOrWhiteSpace($s.package) -and
        ($s.service -eq 'Any' -or [string]::IsNullOrWhiteSpace($s.service)) -and
        ($s.interfaceAlias -eq 'Any' -or [string]::IsNullOrWhiteSpace($s.interfaceAlias)) -and
        $s.localAddress -eq ((@($rule.localAddress | ForEach-Object { ConvertTo-MaskForm $_ }) | Sort-Object) -join ',') -and
        $s.remoteAddress -eq ((@($rule.remoteAddress | ForEach-Object { ConvertTo-MaskForm $_ }) | Sort-Object) -join ',')
    } -Set { param($s)
        if ($s.exists) { Remove-NetFirewallRule -Name $rule.name }
        $p = @{ Name = $rule.name; DisplayName = $rule.displayName; Group = $rule.group; Direction = $rule.direction; Action = $rule.action
            Profile = $rule.profile; Protocol = $rule.protocol; LocalAddress = @($rule.localAddress); RemoteAddress = @($rule.remoteAddress); Enabled = 'True' }
        if ($rule.localPort) { $p.LocalPort = $rule.localPort }
        if ($rule.icmpType) { $p.IcmpType = $rule.icmpType }
        $null = New-NetFirewallRule @p
    }
}

if ($Config.crashControl) {
    $crashPath = $Config.crashControl.registryPath
    $crashWant = ConvertTo-Hashtable $Config.crashControl.values
    Invoke-ConfigItem -Name 'CrashControl' -NeedsReboot -Get { Get-RegValues $crashPath @($crashWant.Keys) } `
        -Test { param($s) foreach ($k in $crashWant.Keys) { if ($s.$k -ne $crashWant[$k]) { return $false } }; $true } `
        -Set { param($s) Set-RegValues $crashPath $crashWant }
}

if ($Config.pageFile) {
    Invoke-ConfigItem -Name 'PageFile' -NeedsReboot -Get {
        [pscustomobject]@{
            automatic = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).AutomaticManagedPagefile
            settings  = @(Get-CimInstance -ClassName Win32_PageFileSetting | ForEach-Object { "$($_.Name)|$($_.InitialSize)|$($_.MaximumSize)" })
        }
    } -Test { param($s)
        -not $s.automatic -and (@($s.settings) -join ';') -eq ('{0}|{1}|{2}' -f $Config.pageFile.path, $Config.pageFile.initialMB, $Config.pageFile.maximumMB)
    } -Set { param($s)
        if ($s.automatic) { $null = Get-CimInstance -ClassName Win32_ComputerSystem | Set-CimInstance -Property @{ AutomaticManagedPagefile = $false } -PassThru }
        # The ARM64 PageFileSetting provider can reject valid sizes; persist the boot setting directly.
        $pagingFiles = [string[]]@('{0} {1} {2}' -f $Config.pageFile.path, $Config.pageFile.initialMB, $Config.pageFile.maximumMB)
        $null = New-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management' `
            -Name PagingFiles -Value $pagingFiles -PropertyType MultiString -Force
    }
}

foreach ($wer in @($Config.werLocalDumps | Where-Object { $_ })) {
    $werPath = $wer.registryPath
    $werWant = [ordered]@{ DumpFolder = [string]$wer.folder; DumpType = [int]$wer.dumpType; DumpCount = [int]$wer.dumpCount }
    Invoke-ConfigItem -Name "WerLocalDumps:$($wer.image)" -Get {
        if ($Config.protectedDirectories) {
            $protectedItem = @($results | Where-Object { $_.item -eq 'ProtectedDirectories' })
            if ($protectedItem.Count -eq 0 -or $protectedItem[0].status -notin @('Compliant', 'Changed', 'WouldChange')) {
                $protStatus = if ($protectedItem.Count -gt 0) { $protectedItem[0].status } else { 'Missing' }
                $protErr = if ($protectedItem.Count -gt 0) { $protectedItem[0].error } else { 'ProtectedDirectories item was not recorded.' }
                throw "Cannot configure WER LocalDumps because ProtectedDirectories did not succeed ($protStatus): $protErr"
            }
        }
        $null = Assert-CtsNonReparseDirectoryPath $werWant.DumpFolder
        Get-RegValues $werPath @($werWant.Keys)
    } `
        -Test { param($s) foreach ($k in $werWant.Keys) { if ($s.$k -ne $werWant[$k]) { return $false } }; $true } `
        -Set { param($s) Set-RegValues $werPath $werWant }
}

if ($Config.power) {
    Invoke-ConfigItem -Name 'PowerPlan' -Get {
        $active = (& powercfg.exe /getactivescheme) -join ' '
        $hib = Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' @('HibernateEnabled')
        [pscustomobject]@{ activeScheme = if ($active -match '([0-9a-fA-F-]{36})') { $Matches[1].ToLowerInvariant() } else { $active }; hibernateEnabled = [int]$hib.HibernateEnabled }
    } -Test { param($s) $s.activeScheme -eq $Config.power.schemeGuid -and $s.hibernateEnabled -eq [int][bool]$Config.power.hibernate } -Set { param($s)
        $g = $Config.power.schemeGuid
        & powercfg.exe /setactive $g 2>$null
        if ($LASTEXITCODE -ne 0) { $null = & powercfg.exe /duplicatescheme $g $g; & powercfg.exe /setactive $g }
        & powercfg.exe /hibernate $(if ($Config.power.hibernate) { 'on' } else { 'off' })
        & powercfg.exe /change standby-timeout-ac 0
        & powercfg.exe /change monitor-timeout-ac 0
    }
}

if ($Config.windowsUpdate) {
    if (-not $Config.windowsUpdate.policies -or -not $Config.windowsUpdate.serviceStartType) {
        # Reject, never migrate, the retired disable/policyPath shape: it would have to guess intent.
        Invoke-ConfigItem -Name 'WindowsUpdate' -Get {
            throw 'Unsupported windowsUpdate configuration: the disable/policyPath format is retired; regenerate it with Get-CtsGuestConfiguration.'
        } -Test { param($s) $false } -Set { param($s) }
    }
    else {
        $wuService = [string]$Config.windowsUpdate.service
        $wuStartType = [string]$Config.windowsUpdate.serviceStartType
        $wuPolicies = @(foreach ($p in $Config.windowsUpdate.policies) {
                [pscustomobject]@{ path = [string]$p.registryPath; want = ConvertTo-Hashtable $p.values }
            })
        # Never stops or starts the service; only the start type and policy values are converged.
        Invoke-ConfigItem -Name 'WindowsUpdate' -Get {
            [pscustomobject]@{
                policies  = @(foreach ($p in $wuPolicies) { [pscustomobject]@{ registryPath = $p.path; values = Get-RegValues $p.path @($p.want.Keys) } })
                startType = [string](Get-Service -Name $wuService).StartType
            }
        } -Test { param($s)
            for ($i = 0; $i -lt $wuPolicies.Count; $i++) {
                foreach ($k in $wuPolicies[$i].want.Keys) { if ($s.policies[$i].values.$k -ne $wuPolicies[$i].want[$k]) { return $false } }
            }
            $s.startType -ceq $wuStartType
        } -Set { param($s)
            foreach ($p in $wuPolicies) { Set-RegValues $p.path $p.want }
            if ($s.startType -cne $wuStartType) { Set-Service -Name $wuService -StartupType $wuStartType }
        }
    }
}

if ($Config.defender) {
    $requiredPaths = @($Config.defender.exclusionPaths | Where-Object { $_ })
    $requiredProcesses = @($Config.defender.exclusionProcesses | Where-Object { $_ })
    # Add-only: never Set-MpPreference (replaces lists) or Remove-MpPreference; unrelated exclusions are left alone.
    Invoke-ConfigItem -Name 'DefenderExclusions' -Get {
        if ($Config.protectedDirectories) {
            $protectedItem = @($results | Where-Object { $_.item -eq 'ProtectedDirectories' })
            if ($protectedItem.Count -eq 0 -or $protectedItem[0].status -notin @('Compliant', 'Changed', 'WouldChange')) {
                $protStatus = if ($protectedItem.Count -gt 0) { $protectedItem[0].status } else { 'Missing' }
                $protErr = if ($protectedItem.Count -gt 0) { $protectedItem[0].error } else { 'ProtectedDirectories item was not recorded.' }
                throw "Cannot configure Defender exclusions because ProtectedDirectories did not succeed ($protStatus): $protErr"
            }
        }
        # Defense in depth for the host-side rootPath check: never exclude a drive root or a top-level folder.
        $shallow = @($requiredPaths + $requiredProcesses | Where-Object { [string]$_ -notmatch '^[A-Za-z]:\\[^\\]+\\[^\\]+' })
        if ($shallow.Count -gt 0) { throw "Refusing too-broad Defender exclusion: $($shallow[0])" }
        foreach ($p in $requiredPaths) {
            $null = Assert-CtsNonReparseDirectoryPath ([string]$p)
        }
        foreach ($proc in $requiredProcesses) {
            $null = Assert-CtsNonReparseDirectoryPath (Split-Path -Parent ([string]$proc))
        }
        $mp = Get-MpPreference
        $paths = @($mp.ExclusionPath | Where-Object { $_ })
        $processes = @($mp.ExclusionProcess | Where-Object { $_ })
        $unreadable = @($paths + $processes | Where-Object { [string]$_ -match '^N/A:' })
        if ($unreadable.Count -gt 0) { throw "Cannot read Defender exclusions: $($unreadable[0])" }
        $norm = { param($v) ([string]$v).Trim().TrimEnd('\') }
        $missing = { param($required, $present)
            $have = @($present | ForEach-Object { & $norm $_ })
            @($required | Where-Object { $r = & $norm $_; -not ($have | Where-Object { $_ -ieq $r }) })
        }
        $status = [ordered]@{ realTimeProtection = $null; tamperProtected = $null; antivirusEnabled = $null; statusError = $null }
        try {
            $cs = Get-MpComputerStatus
            $status.realTimeProtection = [bool]$cs.RealTimeProtectionEnabled
            $status.tamperProtected = [bool]$cs.IsTamperProtected
            $status.antivirusEnabled = [bool]$cs.AntivirusEnabled
        }
        catch { $status.statusError = $_.Exception.Message }
        [pscustomobject]@{
            exclusionPaths = $paths; exclusionProcesses = $processes
            missingPaths = @(& $missing $requiredPaths $paths); missingProcesses = @(& $missing $requiredProcesses $processes)
            realTimeProtection = $status.realTimeProtection; tamperProtected = $status.tamperProtected
            antivirusEnabled = $status.antivirusEnabled; statusError = $status.statusError
        }
    } -Test { param($s) @($s.missingPaths).Count -eq 0 -and @($s.missingProcesses).Count -eq 0 } -Set { param($s)
        if (@($s.missingPaths).Count -gt 0) { Add-MpPreference -ExclusionPath @($s.missingPaths) }
        if (@($s.missingProcesses).Count -gt 0) { Add-MpPreference -ExclusionProcess @($s.missingProcesses) }
    } -BlockedHint 'Defender did not record the required exclusions after Add-MpPreference; a Defender policy or Tamper Protection may block local exclusion changes.'
}

if ($Config.timeSync) {
    $timeSync = $Config.timeSync

    # Marker key, then its volatile CurrentBoot subkey, then values. Rewriting refreshes an existing marker.
    function Set-CtsTimeSyncActivationMarker([string]$Path) {
        if ($Path -notmatch '^(HKLM|HKCU):\\(.+)$') { throw "Unsupported time-sync activation marker path '$Path'." }
        $hive = if ($Matches[1] -eq 'HKLM') { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
        $key = $hive.CreateSubKey($Matches[2])
        if ($null -eq $key) { throw "Cannot create the time-sync activation marker '$Path'." }
        try {
            $boot = $key.CreateSubKey('CurrentBoot', [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                [Microsoft.Win32.RegistryOptions]::Volatile)
            if ($null -eq $boot) { throw "Cannot create the volatile CurrentBoot subkey under '$Path'." }
            $boot.Close()
            $lastBoot = try { (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o') } catch { 'unavailable' }
            $key.SetValue('Pending', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
            $key.SetValue('WrittenUtc', [DateTime]::UtcNow.ToString('o'), [Microsoft.Win32.RegistryValueKind]::String)
            $key.SetValue('Reason', 'Windows Time source changed; reboot and verification required.', [Microsoft.Win32.RegistryValueKind]::String)
            $key.SetValue('LastBootUpTime', [string]$lastBoot, [Microsoft.Win32.RegistryValueKind]::String)
        }
        finally { $key.Close() }
    }
    Invoke-ConfigItem -Name 'TimeSync' -NeedsReboot -Get {
        $svc = Get-Service -Name W32Time
        $serviceKey = Read-CtsTimeRegistryKey $timeSync.w32TimeRegistryPath
        if ($serviceKey.error) { throw $serviceKey.error }
        $source = Get-CtsTimeSourceState -W32TimePath $timeSync.w32TimeRegistryPath -PolicyPath $timeSync.policyRegistryPath `
            -ActivationPath $timeSync.activationRegistryPath
        $running = [string]$svc.Status -eq 'Running'
        $registryCompliant = @(Get-CtsTimeSourceProblems -TimeSource $source -IgnoreActivation).Count -eq 0
        # Wait for the first VMIC sample only when the registry is already right (for example just after Set started the service).
        $runtime = if ($running) { Get-CtsTimeSourceRuntime -SourceWaitSeconds $(if ($registryCompliant) { 30 } else { 0 }) `
            -W32TimeRegistryPath $timeSync.w32TimeRegistryPath } else { $null }
        $triggers = & { $ErrorActionPreference = 'Continue'; (@(& sc.exe qtriggerinfo W32Time 2>&1 | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ }) -join ' | ') }
        $vmicService = Get-Service -Name vmictimesync -ErrorAction SilentlyContinue
        [pscustomobject]@{
            status           = [string]$svc.Status
            startMode        = ConvertTo-CtsServiceStartMode (Get-CtsTsProp $serviceKey.values 'Start')
            delayedAutostart = Get-CtsTimeRawValue $serviceKey 'DelayedAutostart'
            triggers         = $triggers
            vmictimesync     = if ($vmicService) { "$($vmicService.Status)/$($vmicService.StartType)" } else { 'NotInstalled' }
            timeSource       = $source
            runtime          = $runtime
        }
    } -Test { param($s)
        # The activation marker is evidence only here; the clock gate and the post-reboot clear step act on it.
        $s.startMode -eq 'Auto' -and $s.status -eq 'Running' -and
            @(Get-CtsTimeSourceProblems -TimeSource $s.timeSource -RequireRuntime -Runtime $s.runtime -IgnoreActivation).Count -eq 0
    } -Precondition { param($s)
        if ($s.timeSource.readError) { return "The Windows Time configuration could not be read: $($s.timeSource.readError)" }
        $remaining = @(Get-CtsTimeSourceProblems -TimeSource $s.timeSource -AssumeLocalRepair -IgnoreActivation)
        if ($remaining.Count -gt 0) {
            return "Provisioning cannot make the guest use only the Hyper-V time provider: $($remaining -join '; '). Remove the conflicting W32Time policy or provider, then rerun."
        }
        $null
    } -Set { param($s)
        # The marker goes first so a guest changed but not yet rebooted and verified always blocks the clock.
        Set-CtsTimeSyncActivationMarker -Path $timeSync.activationRegistryPath
        $w32 = $timeSync.w32TimeRegistryPath
        if (Test-Path -LiteralPath "$w32\TimeProviders\NtpClient") { Set-RegValues "$w32\TimeProviders\NtpClient" ([ordered]@{ Enabled = 0 }) }
        Set-RegValues "$w32\TimeProviders\$($timeSync.allowedInputProvider)" ([ordered]@{ Enabled = 1; InputProvider = 1 })
        Set-RegValues "$w32\Config" ([ordered]@{ UtilizeSslTimeData = [int]$timeSync.utilizeSslTimeData })
        Set-Service -Name W32Time -StartupType Automatic
        # Restart rather than w32tm /config /update so the provider and Secure Time Seeding settings are reloaded.
        if ([string](Get-Service -Name W32Time).Status -eq 'Running') { Restart-Service -Name W32Time -Force }
        else { Start-Service -Name W32Time }
    }
}

$all = @($results)
[pscustomobject]@{
    computerName   = $env:COMPUTERNAME
    capturedUtc    = [DateTime]::UtcNow.ToString('o')
    dryRun         = [bool]$DryRun
    items          = $all
    rebootRequired = [bool](@($all | Where-Object rebootRequired).Count)
    counts         = [pscustomobject]@{
        compliant   = @($all | Where-Object status -eq 'Compliant').Count
        changed     = @($all | Where-Object status -eq 'Changed').Count
        wouldChange = @($all | Where-Object status -eq 'WouldChange').Count
        blocked     = @($all | Where-Object status -eq 'Blocked').Count
        failed      = @($all | Where-Object status -eq 'Failed').Count
    }
}
'@
$script:CtsGuestConfigScript = $script:CtsGuestConfigScript.Replace('#CtsTimeSourceReader', $script:CtsTimeSourceReaderScript)

function Get-CtsGuestConfigScript {
    <#
    .SYNOPSIS
    Returns the guest configuration script text (param: -Config <object> [-DryRun <bool>, default $true]).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return $script:CtsGuestConfigScript
}

function Invoke-CtsGuestConfiguration {
    <#
    .SYNOPSIS
    Runs the guest configuration script in a guest session (or locally when no session is given).
    Without -Apply it is a dry run that only reports Compliant / WouldChange per item.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Configuration,
        [object]$GuestSession,
        [switch]$Apply
    )
    $block = [scriptblock]::Create($script:CtsGuestConfigScript)
    $dry = -not $Apply
    if ($GuestSession) {
        $op = if ($dry) { 'GuestConfigDryRun' } else { 'GuestConfigApply' }
        return Invoke-CtsGuestCommand -GuestSession $GuestSession -ScriptBlock $block -ArgumentList @($Configuration, $dry) -Operation $op
    }
    return & $block -Config $Configuration -DryRun $dry
}

function Clear-CtsGuestTimeSyncActivation {
    <#
    .SYNOPSIS
    Removes the guest's time-sync activation marker after a reboot and a verify in which TimeSync is Compliant.
    Throws if the marker is still from the current boot, cannot be read, or survives removal.
    #>
    [CmdletBinding()]
    param(
        [object]$GuestSession,
        [Parameter(Mandatory)]$VerifyResult,
        [string]$ActivationRegistryPath = $script:CtsTimeSyncActivationRegistryPath
    )
    $timeSyncItems = @($VerifyResult.items | Where-Object { $_.item -eq 'TimeSync' })
    if ($timeSyncItems.Count -ne 1 -or $timeSyncItems[0].status -ne 'Compliant') {
        throw 'TimeSync must be Compliant in the post-reboot verification before its activation marker is cleared.'
    }
    $text = @'
param([string]$Path)
Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
#CtsTimeSourceReader
$before = Get-CtsTimeSyncActivationState $Path
switch ($before.state) {
    'None' { $cleared = $false }
    'PendingRebooted' {
        Remove-Item -LiteralPath $Path -Recurse -Force
        $cleared = $true
    }
    'PendingSameBoot' { throw "The time-sync activation marker '$Path' is from the current boot; reboot the guest and verify again." }
    default { throw "The time-sync activation marker '$Path' cannot be read: $($before.error)" }
}
$after = Get-CtsTimeSyncActivationState $Path
if ($after.state -ne 'None') { throw "The time-sync activation marker '$Path' is still present ($($after.state)) after clearing." }
[pscustomobject]@{
    computerName = $env:COMPUTERNAME
    capturedUtc  = [DateTime]::UtcNow.ToString('o')
    before       = $before
    after        = $after
    cleared      = $cleared
}
'@
    $block = [scriptblock]::Create($text.Replace('#CtsTimeSourceReader', $script:CtsTimeSourceReaderScript))
    if ($GuestSession) {
        return Invoke-CtsGuestCommand -GuestSession $GuestSession -ScriptBlock $block -ArgumentList @($ActivationRegistryPath) -Operation 'ClearTimeSyncActivation'
    }
    return & $block -Path $ActivationRegistryPath
}
