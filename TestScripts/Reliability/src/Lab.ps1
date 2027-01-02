#Requires -Version 7.5
<#
Purpose:
    Dot-sourced helper library for loading and validating the ctsTraffic reliability
    lab definition (lab.v1.json plus optional lab.local.json override), validating
    IPv4 management subnets, normalizing guest.rootPath, validating the optional
    test.addresses member, deriving the authoritative test address plan
    (Get-CtsTestAddressPlan and its addressPlanSha256), and deriving the lab VM,
    switch, NIC, static MAC, and address topology. Also owns the lab root protection
    check (Assert-CtsLabPathTrusted) and protected lab root creation (Initialize-CtsLabRoot).

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows.
    - Compatible with Set-StrictMode -Version Latest.
    - When Get-CtsLabDefinition runs against disk, the definition JSON file (and any
      existing local override JSON file) must be readable UTF-8/ASCII JSON.
    - Loaded as part of CtsReliability.psm1: address validation calls
      ConvertTo-CtsTestAddress and Test-CtsAddressInPrefix from TestNetwork.ps1; the
      address plan hash uses ConvertTo-CtsCanonicalJson from CanonicalJson.ps1.
    - The lab root check uses Get-CtsBugcheckPathAcl and the trusted SIDs and rights
      mask from BugcheckTest.ps1. An existing lab.local.json is refused unless its
      path from the lab root passes that check.

Post-conditions:
    - Dot-sourcing defines functions and the reserved guest-root list without creating
      files, Hyper-V objects, or network state.
    - Get-CtsLabDefinition validates all required fields, integral numeric ranges
      (1..1024 GiB for VM memory settings), dynamic/static memory bounds, and
      guest.rootPath constraints, throwing on any invalid configuration. It also
      validates test.addresses (up to 24 IPv4 and 64 IPv6 addresses per test NIC, with
      explicit overrides): a count above its family limit is LAB-ADDR-COUNT-RANGE, and
      a count above $script:CtsMaxAddrEnabled (64) but within the family limit would be
      LAB-ADDR-NOTENABLED.
    - Get-CtsTestAddressPlan and Get-CtsLabTopology are pure: no side effects; they
      throw (error codes LAB-ADDR-*) on an invalid in-memory definition.
#>

# Address limits per test NIC and family, and the count the reader accepts. The network tool and guest
# configuration now apply N addresses end to end, so the reader cap equals the larger family limit; the
# per-family limits (CtsAddrLimit) still bound each family (24 IPv4, 64 IPv6).
$script:CtsMaxAddrEnabled = 64
$script:CtsAddressPlanSchema = 'ctsReliability.addressPlan/1'
$script:CtsAddrLimit = @{ IPv4 = 24; IPv6 = 64 }
$script:CtsAddrPrefixLength = @{ IPv4 = 24; IPv6 = 64 }
$script:CtsLabLetters = @('A', 'B', 'C', 'D', 'E')
$script:CtsAddressesMembers = @('ipv4Count', 'ipv6Count', 'overrides')
$script:CtsAddressOverrideMembers = @('vm', 'link', 'addresses')


function Test-CtsElevated {
    [CmdletBinding()]
    param()
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# SIDs trusted in addition to SYSTEM, Administrators and TrustedInstaller by the lab root check. Empty in the
# product; only the test fixture sets it, because TestDrive lab roots belong to the test user.
$script:CtsLabExtraTrustedSids = @()

function Assert-CtsLabPathTrusted {
    # Fails closed unless Root and every component from Root down to Path are owned by SYSTEM, Administrators or
    # TrustedInstaller, grant write/delete/ACL rights to nobody else, and are not reparse points. Elevated code calls
    # this before it reads a file from the lab root. A Path outside Root is checked with its parent directory only.
    param([Parameter(Mandatory)][string]$Root, [string]$Path = $Root)
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $full = [IO.Path]::GetFullPath($full).TrimEnd('\')
    $top = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    if (-not (Test-CtsPathUnder -Root $top -Path $full)) { $top = Split-Path -Parent $full }
    $chain = [System.Collections.Generic.List[string]]::new()
    $current = $full
    while ($current) {
        $chain.Insert(0, $current)
        if ($current.TrimEnd('\') -ieq $top.TrimEnd('\')) { break }
        $current = Split-Path -Parent $current
    }
    $trusted = @($script:CtsBugcheckTrustedSids) + @($script:CtsLabExtraTrustedSids)
    foreach ($item in $chain) {
        $findings = [System.Collections.Generic.List[string]]::new()
        $reparse = $false
        try {
            $reparse = ([int][IO.File]::GetAttributes($item) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0
            if ($reparse) { $findings.Add('is a reparse point') }
            else {
                $acl = Get-CtsBugcheckPathAcl -Path $item
                if (-not $acl.OwnerSid -or $acl.OwnerSid -notin $trusted) { $findings.Add("is owned by non-administrator '$($acl.OwnerSid)'") }
                foreach ($rule in @($acl.Rules)) {
                    if ($rule.Allow -and -not $rule.InheritOnly -and ($rule.Rights -band $script:CtsBugcheckWriteRightsMask) -ne 0 -and $rule.Sid -notin $trusted) {
                        $findings.Add("is writable by non-administrator $($rule.Sid)")
                    }
                }
            }
        }
        catch { $findings.Add("cannot be checked: $($_.Exception.Message)") }
        if ($findings.Count -eq 0) { continue }
        $fix = if ($reparse) { "remove the link '$item' and recreate it as a normal directory or file" }
        elseif ($item -ieq $top) { "run: icacls `"$item`" /setowner *S-1-5-32-544; icacls `"$item`" /inheritance:r /grant:r `"*S-1-5-18:(OI)(CI)F`" `"*S-1-5-32-544:(OI)(CI)F`" `"*S-1-5-32-545:(OI)(CI)RX`"" }
        else { "run: icacls `"$item`" /setowner *S-1-5-32-544; icacls `"$item`" /reset" }
        throw "Untrusted lab path '$item' $($findings -join '; '). Check its contents (delete anything you did not create), then from an elevated prompt $fix"
    }
}

function Test-CtsPathUnder {
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Path)
    $top = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    return ($full -ieq $top) -or $full.StartsWith("$top\", [System.StringComparison]::OrdinalIgnoreCase)
}

function Initialize-CtsLabRoot {
    # Creates a missing lab root with a protected DACL (SYSTEM and Administrators full, Users read), then requires
    # the root to pass Assert-CtsLabPathTrusted.
    param([Parameter(Mandatory)][string]$Root)
    if (-not (Test-Path -LiteralPath $Root)) {
        $elevated = Test-CtsElevated
        if (-not $elevated -and @($script:CtsLabExtraTrustedSids).Count -eq 0) {
            throw "The lab root '$Root' does not exist. Create it from an elevated PowerShell session so that only administrators can write to it."
        }
        $security = [System.Security.AccessControl.DirectorySecurity]::new()
        $security.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $grants = @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute')) +
        @($script:CtsLabExtraTrustedSids | ForEach-Object { , @($_, 'FullControl') })
        foreach ($grant in $grants) {
            $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
                    [System.Security.Principal.SecurityIdentifier]::new($grant[0]), [System.Security.AccessControl.FileSystemRights]$grant[1],
                    $inherit, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow))
        }
        if ($elevated) { $security.SetOwner([System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')) }
        if ('System.IO.FileSystemAclExtensions' -as [type]) { $null = [System.IO.FileSystemAclExtensions]::CreateDirectory($security, $Root) }
        else { $null = [System.IO.Directory]::CreateDirectory($Root, $security) }
    }
    Assert-CtsLabPathTrusted -Root $Root
}

function Merge-CtsObject {
    # Copies every property of $Overlay onto $Base, recursing into nested objects.
    param([Parameter(Mandatory)]$Base, [Parameter(Mandatory)]$Overlay)
    foreach ($p in $Overlay.PSObject.Properties) {
        $existing = $Base.PSObject.Properties[$p.Name]
        if ($existing -and $existing.Value -is [System.Management.Automation.PSCustomObject] -and $p.Value -is [System.Management.Automation.PSCustomObject]) {
            Merge-CtsObject -Base $existing.Value -Overlay $p.Value
        } else {
            $Base | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force
        }
    }
}

# Top-level guest folders that guest.rootPath may not be, or be under (compared case-insensitively).
$script:CtsGuestRootPathReserved = @(
    'Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users', 'Documents and Settings',
    'System Volume Information', 'Recovery', 'Boot', 'EFI', 'PerfLogs', 'Config.Msi'
)

$script:CtsEscapedCategories = @([System.Globalization.UnicodeCategory]::Format, [System.Globalization.UnicodeCategory]::LineSeparator, [System.Globalization.UnicodeCategory]::ParagraphSeparator)

$script:CtsPrintableAsciiRegex = [regex]::new('\A[\x20-\x7e]*\z')

function Test-CtsScnInvisibleCodeUnit {
    # Format characters that older .NET Framework category tables report as another category (U+00AD is a dash there),
    # listed by code point so the answer does not depend on the edition. Shared by Format-CtsMessageValue and the
    # scenario free-text check.
    param([int]$Code)
    return ($Code -eq 0xAD) -or ($Code -eq 0x61C) -or ($Code -eq 0x180E) -or ($Code -ge 0x200B -and $Code -le 0x200F) -or
    ($Code -ge 0x202A -and $Code -le 0x202E) -or ($Code -ge 0x2060 -and $Code -le 0x206F) -or ($Code -eq 0xFEFF) -or ($Code -ge 0xFFF9 -and $Code -le 0xFFFB)
}

function Format-CtsMessageValue {
    # Renders an operator-supplied value for an error message: control characters (below 0x20, 0x7F-0x9F) and
    # unpaired surrogates, and Unicode format (Cf, such as bidi and zero-width) and line/paragraph separator (Zl, Zp)
    # characters become \uXXXX escapes, and the text is cut to MaxLength characters plus '...'.
    # A literal backslash is not escaped.
    # Printable text is returned unchanged so messages stay readable and greppable.
    param([AllowNull()]$Value, [int]$MaxLength = 80)
    # Fast path with identical output: printable ASCII needs no escaping, only the cut.
    $text = [string]$Value
    if ($MaxLength -ge 0) {
        $head = if ($text.Length -gt $MaxLength) { $text.Substring(0, $MaxLength) } else { $text }
        if ($script:CtsPrintableAsciiRegex.IsMatch($head)) {
            if ($text.Length -gt $MaxLength) { return $head + '...' }
            return $head
        }
    }
    $chars = $text.ToCharArray()
    $builder = [System.Text.StringBuilder]::new()
    $limit = [Math]::Min($chars.Length, $MaxLength)
    for ($i = 0; $i -lt $limit; $i++) {
        $c = $chars[$i]
        if ([char]::IsHighSurrogate($c) -and $i + 1 -lt $chars.Length -and [char]::IsLowSurrogate($chars[$i + 1])) {
            [void]$builder.Append($c).Append($chars[$i + 1])
            $i++
            if ($i + 1 -ge $limit) { $limit = $i + 1 }
        }
        elseif ([int]$c -lt 0x20 -or ([int]$c -ge 0x7F -and [int]$c -le 0x9F) -or [char]::IsSurrogate($c) -or ($script:CtsEscapedCategories -contains [char]::GetUnicodeCategory($c)) -or ([int]$c -ge 0xAD -and (Test-CtsScnInvisibleCodeUnit ([int]$c)))) {
            [void]$builder.AppendFormat('\u{0:x4}', [int]$c)
        }
        else { [void]$builder.Append($c) }
    }
    if ($chars.Length -gt $limit) { [void]$builder.Append('...') }
    return $builder.ToString()
}

function ConvertTo-CtsGuestRootPath {
    # Returns guest.rootPath in canonical form (no trailing separator) or throws. Its tools, dumps and runs
    # folders become Defender exclusions, so it must be a dedicated folder on a drive letter: not a drive root,
    # UNC, device or relative path, with no '.' or '..' segments, wildcards, variables or 8.3 names, and not a
    # system folder or under one. The guest drive type cannot be read from the host; lab guests have one disk.
    param([AllowNull()][AllowEmptyString()][string]$Path)
    $text = [string]$Path
    $bad = "guest.rootPath '$(Format-CtsMessageValue $text)' must be a dedicated folder below a drive root, such as C:\ctsReliability"
    # '$' also rules out $Recycle.Bin, $WinREAgent and similar; '~' rules out 8.3 aliases such as PROGRA~1.
    if ($text -notmatch '^[A-Za-z]:\\[^\\]' -or $text.Substring(2) -match '[\x00-\x1f"<>|?*%$~/:]') { throw $bad }
    $canonical = $text.Substring(0, 1).ToUpperInvariant() + $text.Substring(1).TrimEnd('\')
    $segments = $canonical.Substring(3).Split('\')
    if (@($segments | Where-Object { $_ -eq '' -or $_ -cne $_.Trim().TrimEnd('.') }).Count -gt 0) { throw $bad }
    if ($segments[0] -in $script:CtsGuestRootPathReserved) { throw "$bad; '$(Format-CtsMessageValue $segments[0])' is a system folder" }
    return $canonical
}

function Get-CtsLabDefinition {
    <#
    .SYNOPSIS
    Loads and validates a lab definition JSON file (default: lab.v1.json next to the module).
    .DESCRIPTION
    Values in the local override file (default: <labRoot>\lab.local.json) replace those in the definition.
    The override holds machine- or organization-specific values, such as internal share paths, that must
    not be committed to the public repository.
    #>
    [CmdletBinding()]
    param(
        [string]$Path = (Join-Path (Split-Path $PSScriptRoot -Parent) 'lab.v1.json'),
        [string]$LocalPath
    )
    $definition = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if (-not $LocalPath -and $definition.PSObject.Properties['labRoot']) { $LocalPath = Join-Path $definition.labRoot 'lab.local.json' }
    if ($LocalPath -and (Test-Path -LiteralPath $LocalPath -PathType Leaf)) {
        # An explicit -LocalPath outside the lab root is the caller's own file and is not checked.
        if ($definition.PSObject.Properties['labRoot'] -and (Test-CtsPathUnder -Root $definition.labRoot -Path $LocalPath)) {
            Assert-CtsLabPathTrusted -Root $definition.labRoot -Path $LocalPath
        }
        $local = Get-Content -LiteralPath $LocalPath -Raw | ConvertFrom-Json
        if ($local.PSObject.Properties['labRoot']) { throw "labRoot cannot be set in the local override file '$(Format-CtsMessageValue $LocalPath)'." }
        Merge-CtsObject -Base $definition -Overlay $local
    }
    $errors = [System.Collections.Generic.List[string]]::new()

    foreach ($name in 'schemaVersion', 'labId', 'labRoot', 'namePrefix', 'goldenImage', 'vm', 'management', 'test', 'guest', 'debugger') {
        if (-not ($definition.PSObject.Properties.Name -contains $name)) { $errors.Add("missing field '$name'") }
    }
    if ($errors.Count -eq 0) {
        if ($definition.schemaVersion -ne 1) { $errors.Add("unsupported schemaVersion '$(Format-CtsMessageValue $definition.schemaVersion)'") }
        if ($definition.vm.count -lt 2 -or $definition.vm.count -gt 5) { $errors.Add('vm.count must be 2 through 5') }
        $procProp = $definition.vm.PSObject.Properties['processorCount']
        if (-not $procProp -or -not ($procProp.Value -is [int] -or $procProp.Value -is [long]) -or [long]$procProp.Value -lt 1) {
            $errors.Add('vm.processorCount must be an integer of at least 1')
        }
        $memProp = $definition.vm.PSObject.Properties['memoryGB']
        $memValid = ($null -ne $memProp -and ($memProp.Value -is [int] -or $memProp.Value -is [long]) -and [long]$memProp.Value -ge 1 -and [long]$memProp.Value -le 1024)
        if (-not $memValid) {
            $errors.Add('vm.memoryGB must be an integer from 1 through 1024')
        }
        $dynProp = $definition.vm.PSObject.Properties['dynamicMemoryEnabled']
        $dynamicEnabled = $false
        if ($null -ne $dynProp) {
            if ($dynProp.Value -isnot [bool]) { $errors.Add('vm.dynamicMemoryEnabled must be a boolean') }
            else { $dynamicEnabled = [bool]$dynProp.Value }
        }
        $minProp = $definition.vm.PSObject.Properties['minimumMemoryGB']
        $minValue = $null
        if ($null -ne $minProp) {
            if (-not ($minProp.Value -is [int] -or $minProp.Value -is [long]) -or [long]$minProp.Value -lt 1 -or [long]$minProp.Value -gt 1024) {
                $errors.Add('vm.minimumMemoryGB must be an integer from 1 through 1024')
            }
            else {
                $minValue = [long]$minProp.Value
                if ($memValid -and $minValue -gt [long]$memProp.Value) {
                    $errors.Add('vm.minimumMemoryGB must not exceed vm.memoryGB')
                }
            }
        }
        $startupProp = $definition.vm.PSObject.Properties['startupMemoryGB']
        if ($null -ne $startupProp) {
            if (-not ($startupProp.Value -is [int] -or $startupProp.Value -is [long]) -or [long]$startupProp.Value -lt 1 -or [long]$startupProp.Value -gt 1024) {
                $errors.Add('vm.startupMemoryGB must be an integer from 1 through 1024')
            }
            else {
                $startupValue = [long]$startupProp.Value
                if ($memValid -and $startupValue -gt [long]$memProp.Value) {
                    $errors.Add('vm.startupMemoryGB must not exceed vm.memoryGB')
                }
                if ($dynamicEnabled -and $null -ne $minValue -and $startupValue -lt $minValue) {
                    $errors.Add('vm.startupMemoryGB must be at least vm.minimumMemoryGB when dynamicMemoryEnabled is true')
                }
            }
        }
        if (-not [string]::Equals([string]$definition.vm.diskMode, 'Differencing', [System.StringComparison]::OrdinalIgnoreCase)) { $errors.Add('vm.diskMode must be Differencing') }
        if ($definition.namePrefix -notmatch '^[A-Za-z][A-Za-z0-9-]{0,9}$') { $errors.Add('namePrefix must be 1-10 letters, digits, or hyphens, starting with a letter') }
        $rootPath = $definition.guest.PSObject.Properties['rootPath']
        try { $definition.guest.rootPath = ConvertTo-CtsGuestRootPath $(if ($rootPath) { $rootPath.Value }) }
        catch { $errors.Add($_.Exception.Message) }
        if ([string]$definition.goldenImage.fileName -notmatch '^(?:[\w.-]|\{arch\})+\.vhdx$') { $errors.Add('goldenImage.fileName must be a plain file name ending in .vhdx; {arch} is replaced by the host architecture') }
        $isoProperty = $definition.goldenImage.PSObject.Properties['iso']
        if ($isoProperty -and $isoProperty.Value) {
            $isoFile = $isoProperty.Value.PSObject.Properties['fileName']
            if ($isoFile -and $isoFile.Value -and ([string]$isoFile.Value -notmatch '^(?:[\w.-]|\{arch\})+\.iso$')) { $errors.Add('goldenImage.iso.fileName must be a plain file name ending in .iso; {arch} is replaced by the host architecture') }
            $isoHash = $isoProperty.Value.PSObject.Properties['sha256']
            if ($isoHash -and $null -ne $isoHash.Value) {
                $hashValid = $isoHash.Value -is [System.Management.Automation.PSCustomObject]
                if ($hashValid) {
                    foreach ($p in $isoHash.Value.PSObject.Properties) {
                        if ($p.Name -notin 'amd64', 'arm64' -or ($p.Value -and ([string]$p.Value -notmatch '^[0-9A-Fa-f]{64}$'))) { $hashValid = $false }
                    }
                }
                if (-not $hashValid) { $errors.Add('goldenImage.iso.sha256 must be null or an object with amd64 and arm64 keys, each null or a 64-character hex SHA-256') }
            }
        }
        $subnetValid = $true
        try {
            # VM addresses are network + VM number (up to 5), so the subnet needs at least a /29.
            if ((ConvertTo-CtsIPv4Network $definition.management.subnet).Prefix -gt 29) { $errors.Add('management.subnet prefix length must be 29 or less') }
        }
        catch { $subnetValid = $false; $errors.Add("management.subnet: $($_.Exception.Message)") }
        try {
            if ($subnetValid -and -not (Test-CtsIPv4InSubnet -Address $definition.management.hostAddress -Cidr $definition.management.subnet)) {
                $errors.Add('management.hostAddress is not inside management.subnet')
            }
        }
        catch { $errors.Add("management.hostAddress: $($_.Exception.Message)") }
        # Test addresses are 192.168.L.V and fd00:L::V; other prefix lengths would change the link prefixes.
        $testIPv4Prefix = $definition.test.PSObject.Properties['ipv4Prefix']
        $testIPv6Prefix = $definition.test.PSObject.Properties['ipv6Prefix']
        if (-not $testIPv4Prefix -or [string]$testIPv4Prefix.Value -cne '24') { $errors.Add('test.ipv4Prefix must be 24') }
        if (-not $testIPv6Prefix -or [string]$testIPv6Prefix.Value -cne '64') { $errors.Add('test.ipv6Prefix must be 64') }
        if ($errors.Count -eq 0) {
            foreach ($addressError in @((Resolve-CtsLabAddressPlan -Definition $definition -VmCount ([int]$definition.vm.count)).Errors) + @(Get-CtsLabAddressCapErrors -Definition $definition)) {
                $errors.Add("$($addressError.Code) $($addressError.Path): $($addressError.Message)")
            }
        }
    }
    if ($errors.Count -gt 0) {
        throw "Invalid lab definition '$Path': $($errors -join '; ')"
    }
    return $definition
}

function ConvertTo-CtsIPv4Network {
    param([Parameter(Mandatory)][string]$Cidr)
    $parts = $Cidr.Split('/')
    if ($parts.Count -ne 2) { throw "'$(Format-CtsMessageValue $Cidr)' is not in address/prefix form" }
    $address = [System.Net.IPAddress]::Parse($parts[0])
    if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { throw "'$(Format-CtsMessageValue $Cidr)' is not IPv4" }
    $prefix = 0
    if (-not [int]::TryParse($parts[1], [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$prefix)) { throw "'$(Format-CtsMessageValue $Cidr)' has an invalid prefix length" }
    if ($prefix -lt 0 -or $prefix -gt 32) { throw "'$(Format-CtsMessageValue $Cidr)' has an invalid prefix length" }
    $bytes = $address.GetAddressBytes(); [Array]::Reverse($bytes)
    $value = [BitConverter]::ToUInt32($bytes, 0)
    $mask = [uint32]([uint64]4294967296 - [uint64][math]::Pow(2, 32 - $prefix))
    return [pscustomobject]@{ Network = ($value -band $mask); Mask = $mask; Prefix = $prefix }
}

function Test-CtsIPv4InSubnet {
    param([string]$Address, [string]$Cidr)
    $net = ConvertTo-CtsIPv4Network $Cidr
    $host_ = ConvertTo-CtsIPv4Network "$Address/32"
    return (($host_.Network -band $net.Mask) -eq $net.Network)
}

function Test-CtsSubnetOverlap {
    <#
    .SYNOPSIS
    Returns the existing IPv4 address entries whose subnet overlaps the given CIDR.
    .PARAMETER Existing
    Objects with IPAddress and PrefixLength (for example, from Get-NetIPAddress -AddressFamily IPv4).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Cidr,
        [AllowEmptyCollection()][object[]]$Existing = @()
    )
    $target = ConvertTo-CtsIPv4Network $Cidr
    foreach ($entry in $Existing) {
        if ([string]$entry.IPAddress -notmatch '^\d+\.\d+\.\d+\.\d+$') { continue }
        $other = ConvertTo-CtsIPv4Network ("{0}/{1}" -f $entry.IPAddress, $entry.PrefixLength)
        $commonMask = if ($target.Prefix -lt $other.Prefix) { $target.Mask } else { $other.Mask }
        if (($target.Network -band $commonMask) -eq ($other.Network -band $commonMask)) { $entry }
    }
}

function New-CtsLabAddressError {
    param([string]$Code, [string]$Path, [string]$Message)
    [pscustomobject]@{ Code = $Code; Path = $Path; Message = $Message }
}

function Get-CtsLabMemberMap {
    # Returns the members of a custom object (ConvertFrom-Json) or dictionary (in-memory fixture) as an
    # ordinal name -> value map, or $null for anything else.
    param([AllowNull()]$Object)
    if ($Object -isnot [System.Management.Automation.PSCustomObject] -and $Object -isnot [System.Collections.IDictionary]) { return $null }
    $map = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    if ($Object -is [System.Collections.IDictionary]) { foreach ($key in $Object.Keys) { $map[[string]$key] = $Object[$key] } }
    else { foreach ($p in $Object.PSObject.Properties) { $map[$p.Name] = $p.Value } }
    return , $map
}

function Get-CtsLabAddressCountValue {
    param($Members, [string]$Name, [int]$Limit, $Errors)
    if (-not $Members.ContainsKey($Name)) { return 1 }
    $value = $Members[$Name]
    if (-not ($value -is [int] -or $value -is [long])) {
        $Errors.Add((New-CtsLabAddressError 'LAB-ADDR-TYPE' "test.addresses.$Name" "$Name must be a JSON integer."))
        return 1
    }
    if ($value -lt 1 -or $value -gt $Limit) {
        $Errors.Add((New-CtsLabAddressError 'LAB-ADDR-COUNT-RANGE' "test.addresses.$Name" "$Name must be from 1 through $Limit."))
        return 1
    }
    return [int]$value
}

function Compare-CtsAddressBytes {
    param([byte[]]$Left, [byte[]]$Right)
    for ($i = 0; $i -lt $Left.Length; $i++) {
        if ($Left[$i] -ne $Right[$i]) { return [int]$Left[$i] - [int]$Right[$i] }
    }
    return 0
}

function Get-CtsDerivedLabAddress {
    # Index 0 is the primary address (192.168.L.V, fd00:L::V); each further index adds 10 to the IPv4 host
    # octet or inserts the index (hex) as an extra IPv6 group. Returns $null when the index leaves the link
    # prefix (IPv4 host octet outside 1..254, IPv6 index above 0xFFFF). The 24/64 count limits never reach that
    # guard, so it is exercised by calling this function directly with an explicit -Index.
    param([ValidateSet('IPv4', 'IPv6')][string]$Family, [int]$LinkNumber, [int]$VmNumber, [int]$Index)
    if ($Index -lt 0) { return $null }
    if ($Family -eq 'IPv4') {
        $host_ = [long]$VmNumber + 10L * $Index
        if ($host_ -lt 1 -or $host_ -gt 254) { return $null }
        return "192.168.$LinkNumber.$host_"
    }
    if ($Index -gt 0xFFFF) { return $null }
    $text = if ($Index -eq 0) { "fd00:${LinkNumber}::$VmNumber" } else { 'fd00:{0}::{1:x}:{2}' -f $LinkNumber, $Index, $VmNumber }
    return [System.Net.IPAddress]::Parse($text).ToString()
}

function Resolve-CtsLabAddressPlan {
    <#
    .SYNOPSIS
    Validates test.addresses of a lab definition and derives the address plan; returns { Errors; Plan }.
    .DESCRIPTION
    Pure and fail closed: every problem is reported as { Code; Path; Message }, and Plan is $null unless Errors
    is empty. This function does not apply the enabled-count cap (see Get-CtsLabAddressCapErrors).
    #>
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)][int]$VmCount)
    $errors = [System.Collections.Generic.List[object]]::new()
    $result = { param($plan) [pscustomobject]@{ Errors = @($errors); Plan = $plan } }
    if ($VmCount -lt 2 -or $VmCount -gt 5) {
        $errors.Add((New-CtsLabAddressError 'LAB-ADDR-VMCOUNT' 'vm.count' 'vm.count must be 2 through 5.'))
        return (& $result $null)
    }
    $definitionMembers = Get-CtsLabMemberMap $Definition
    $test = if ($definitionMembers -and $definitionMembers.ContainsKey('test')) { Get-CtsLabMemberMap $definitionMembers['test'] }
    if ($null -eq $test) {
        $errors.Add((New-CtsLabAddressError 'LAB-ADDR-TYPE' 'test' 'test must be an object.'))
        return (& $result $null)
    }
    foreach ($family in 'IPv4', 'IPv6') {
        $name = "$($family.ToLowerInvariant())Prefix"
        if (-not $test.ContainsKey($name) -or [string]$test[$name] -cne [string]$script:CtsAddrPrefixLength[$family]) {
            $errors.Add((New-CtsLabAddressError 'LAB-ADDR-PREFIX' "test.$name" "test.$name must be $($script:CtsAddrPrefixLength[$family])."))
        }
    }
    $mgmtNet = $null
    try {
        $mgmtNet = ConvertTo-CtsIPv4Network ([string]$Definition.management.subnet)
    }
    catch { $errors.Add((New-CtsLabAddressError 'LAB-ADDR-INVALID' 'management.subnet' "management.subnet is not a valid IPv4 CIDR: $($_.Exception.Message)")) }

    $ipv4Count = 1; $ipv6Count = 1; $overrideItems = @()
    if ($test.ContainsKey('addresses')) {
        $block = Get-CtsLabMemberMap $test['addresses']
        if ($null -eq $block) {
            $errors.Add((New-CtsLabAddressError 'LAB-ADDR-TYPE' 'test.addresses' 'test.addresses must be an object.'))
        }
        else {
            foreach ($member in $block.Keys) {
                if ([Array]::IndexOf($script:CtsAddressesMembers, $member) -lt 0) {
                    $errors.Add((New-CtsLabAddressError 'LAB-ADDR-UNKNOWN-MEMBER' "test.addresses.$(Format-CtsMessageValue $member)" "Unknown member '$(Format-CtsMessageValue $member)'."))
                }
            }
            $ipv4Count = Get-CtsLabAddressCountValue -Members $block -Name 'ipv4Count' -Limit $script:CtsAddrLimit.IPv4 -Errors $errors
            $ipv6Count = Get-CtsLabAddressCountValue -Members $block -Name 'ipv6Count' -Limit $script:CtsAddrLimit.IPv6 -Errors $errors
            if ($block.ContainsKey('overrides')) {
                if ($block['overrides'] -is [array]) { $overrideItems = @($block['overrides']) }
                else { $errors.Add((New-CtsLabAddressError 'LAB-ADDR-TYPE' 'test.addresses.overrides' 'overrides must be an array.')) }
            }
        }
    }
    $counts = @{ IPv4 = $ipv4Count; IPv6 = $ipv6Count }

    $letters = @($script:CtsLabLetters[0..($VmCount - 1)])
    $links = [System.Collections.Generic.List[object]]::new()
    $number = 0
    for ($j = 1; $j -lt $VmCount; $j++) {
        for ($i = 0; $i -lt $j; $i++) {
            $number++
            $links.Add([pscustomobject]@{
                    Number = $number; Pair = "$($letters[$i])$($letters[$j])"; Members = @($letters[$i], $letters[$j])
                    IPv4Prefix = "192.168.$number.0/24"; IPv6Prefix = "fd00:${number}::/64"
                })
        }
    }
    foreach ($link in $links) {
        if ($mgmtNet) {
            $linkNet = ConvertTo-CtsIPv4Network $link.IPv4Prefix
            $commonMask = if ($mgmtNet.Prefix -lt $linkNet.Prefix) { $mgmtNet.Mask } else { $linkNet.Mask }
            if (($mgmtNet.Network -band $commonMask) -eq ($linkNet.Network -band $commonMask)) {
                $errors.Add((New-CtsLabAddressError 'LAB-ADDR-MGMT-OVERLAP' 'management.subnet' "Link $($link.Pair) prefix $($link.IPv4Prefix) overlaps management.subnet $(Format-CtsMessageValue $Definition.management.subnet)."))
            }
        }
    }

    # Explicit lists, keyed "vm|link|family": the complete set for that family on that NIC.
    $explicit = @{}
    $seenOverrides = @{}
    for ($n = 0; $n -lt $overrideItems.Count; $n++) {
        $item = $overrideItems[$n]
        $path = "test.addresses.overrides[$n]"
        $itemMembers = Get-CtsLabMemberMap $item
        if ($null -eq $itemMembers) {
            $errors.Add((New-CtsLabAddressError 'LAB-ADDR-TYPE' $path 'Each override must be an object.'))
            continue
        }
        foreach ($member in $itemMembers.Keys) {
            if ([Array]::IndexOf($script:CtsAddressOverrideMembers, $member) -lt 0) {
                $errors.Add((New-CtsLabAddressError 'LAB-ADDR-UNKNOWN-MEMBER' "$path.$(Format-CtsMessageValue $member)" "Unknown member '$(Format-CtsMessageValue $member)'."))
            }
        }
        $vmValue = $null; $linkValue = $null; $listValue = $null
        foreach ($member in $script:CtsAddressOverrideMembers) {
            if (-not $itemMembers.ContainsKey($member) -or ($member -ne 'addresses' -and $itemMembers[$member] -isnot [string])) {
                $errors.Add((New-CtsLabAddressError 'LAB-ADDR-TYPE' "$path.$member" "$member is required$(if ($member -ne 'addresses') { ' and must be a string' })."))
            }
            elseif ($member -eq 'vm') { $vmValue = $itemMembers[$member] }
            elseif ($member -eq 'link') { $linkValue = $itemMembers[$member] }
            else { $listValue = $itemMembers[$member] }
        }
        if ($null -eq $vmValue -or $null -eq $linkValue) { continue }
        $linkEntry = $links | Where-Object { [string]::Equals($_.Pair, $linkValue, [System.StringComparison]::Ordinal) } | Select-Object -First 1
        $vmKnown = [Array]::IndexOf($letters, $vmValue) -ge 0
        if (-not $vmKnown) { $errors.Add((New-CtsLabAddressError 'LAB-ADDR-OVERRIDE-VM' "$path.vm" "vm '$(Format-CtsMessageValue $vmValue)' is not one of $($letters -join ', ').")) }
        if (-not $linkEntry) { $errors.Add((New-CtsLabAddressError 'LAB-ADDR-OVERRIDE-LINK' "$path.link" "link '$(Format-CtsMessageValue $linkValue)' is not a lab link.")) }
        if (-not $vmKnown -or -not $linkEntry) { continue }
        if ([Array]::IndexOf($linkEntry.Members, $vmValue) -lt 0) {
            $errors.Add((New-CtsLabAddressError 'LAB-ADDR-OVERRIDE-NOT-ATTACHED' $path "vm '$(Format-CtsMessageValue $vmValue)' has no NIC on link $(Format-CtsMessageValue $linkValue)."))
            continue
        }
        $key = "$vmValue|$linkValue"
        if ($seenOverrides.ContainsKey($key)) {
            $errors.Add((New-CtsLabAddressError 'LAB-ADDR-OVERRIDE-DUPLICATE' $path "More than one override for vm '$(Format-CtsMessageValue $vmValue)' on link $(Format-CtsMessageValue $linkValue)."))
            continue
        }
        $seenOverrides[$key] = $true
        # A missing member was already reported as TYPE above; a present non-array is TYPE; only a present empty array is EMPTY.
        if (-not $itemMembers.ContainsKey('addresses')) { continue }
        if ($listValue -isnot [array]) {
            $errors.Add((New-CtsLabAddressError 'LAB-ADDR-TYPE' "$path.addresses" 'addresses must be an array of "address/prefix" strings.'))
            continue
        }
        if (@($listValue).Count -eq 0) {
            $errors.Add((New-CtsLabAddressError 'LAB-ADDR-OVERRIDE-EMPTY' "$path.addresses" 'addresses must be a non-empty array of "address/prefix" strings.'))
            continue
        }
        $parsed = @{ IPv4 = [System.Collections.Generic.List[object]]::new(); IPv6 = [System.Collections.Generic.List[object]]::new() }
        for ($a = 0; $a -lt @($listValue).Count; $a++) {
            $entryPath = "$path.addresses[$a]"
            $text = @($listValue)[$a]
            if ($text -isnot [string]) { $errors.Add((New-CtsLabAddressError 'LAB-ADDR-TYPE' $entryPath 'Each address must be an "address/prefix" string.')); continue }
            $pieces = $text.Split('/')
            if ($pieces.Count -ne 2 -or $pieces[1] -cnotmatch '\A(0|[1-9][0-9]{0,2})\z') {
                $errors.Add((New-CtsLabAddressError 'LAB-ADDR-PREFIX' $entryPath "'$(Format-CtsMessageValue $text)' must be a canonical address followed by /<prefix length>."))
                continue
            }
            $address = $null
            try { $address = ConvertTo-CtsTestAddress -Address $pieces[0] }
            catch { $errors.Add((New-CtsLabAddressError 'LAB-ADDR-INVALID' $entryPath $_.Exception.Message)); continue }
            if ([int]$pieces[1] -ne $script:CtsAddrPrefixLength[$address.AddressFamily]) {
                $errors.Add((New-CtsLabAddressError 'LAB-ADDR-PREFIX' $entryPath "'$(Format-CtsMessageValue $text)' must use prefix length $($script:CtsAddrPrefixLength[$address.AddressFamily])."))
                continue
            }
            $linkPrefix = if ($address.AddressFamily -eq 'IPv4') { $linkEntry.IPv4Prefix } else { $linkEntry.IPv6Prefix }
            if (-not (Test-CtsAddressInPrefix -Address $address.Address -Prefix $linkPrefix)) {
                $errors.Add((New-CtsLabAddressError 'LAB-ADDR-OUTSIDE-LINK' $entryPath "'$(Format-CtsMessageValue $text)' is outside link $(Format-CtsMessageValue $linkValue) prefix $linkPrefix."))
                continue
            }
            $bytes = $address.Bytes
            $reserved = if ($address.AddressFamily -eq 'IPv4') { $bytes[3] -eq 0 -or $bytes[3] -eq 255 } else { @($bytes[8..15] | Where-Object { $_ -ne 0 }).Count -eq 0 }
            if ($reserved) {
                $errors.Add((New-CtsLabAddressError 'LAB-ADDR-RESERVED' $entryPath "'$(Format-CtsMessageValue $text)' is a network, broadcast or subnet-router anycast address."))
                continue
            }
            $parsed[$address.AddressFamily].Add($address)
        }
        foreach ($family in 'IPv4', 'IPv6') {
            if ($parsed[$family].Count -eq 0) { continue }
            if ($parsed[$family].Count -gt $script:CtsAddrLimit[$family]) {
                $errors.Add((New-CtsLabAddressError 'LAB-ADDR-COUNT-RANGE' "$path.addresses" "$family list has $($parsed[$family].Count) entries; the limit is $($script:CtsAddrLimit[$family])."))
                continue
            }
            # Index 0 is the lowest address by unsigned byte order, so the same list in any order gives one plan.
            $sorted = [System.Collections.Generic.List[object]]::new($parsed[$family])
            $sorted.Sort([System.Comparison[object]] { param($x, $y) Compare-CtsAddressBytes $x.Bytes $y.Bytes })
            $explicit["$key|$family"] = $sorted
        }
    }

    $entries = [System.Collections.Generic.List[object]]::new()
    $owners = @{}
    foreach ($link in $links) {
        foreach ($letter in $link.Members) {
            $vmNumber = [array]::IndexOf($script:CtsLabLetters, $letter) + 1
            foreach ($family in 'IPv4', 'IPv6') {
                $addresses = [System.Collections.Generic.List[object]]::new()
                $listKey = "$letter|$($link.Pair)|$family"
                if ($explicit.ContainsKey($listKey)) {
                    foreach ($item in $explicit[$listKey]) { $addresses.Add(@($item.Address, 'Explicit')) }
                }
                else {
                    for ($k = 0; $k -lt $counts[$family]; $k++) {
                        $derived = Get-CtsDerivedLabAddress -Family $family -LinkNumber $link.Number -VmNumber $vmNumber -Index $k
                        if ($null -eq $derived) {
                            $errors.Add((New-CtsLabAddressError 'LAB-ADDR-OVERFLOW' "test.addresses.$($family.ToLowerInvariant())Count" "Derived $family address index $k for vm $letter on link $($link.Pair) overflows the link prefix."))
                            break
                        }
                        $addresses.Add(@($derived, 'Derived'))
                    }
                }
                for ($k = 0; $k -lt $addresses.Count; $k++) {
                    $address = $addresses[$k][0]
                    $where = "vm $letter on link $($link.Pair)"
                    if ($owners.ContainsKey($address)) {
                        $errors.Add((New-CtsLabAddressError 'LAB-ADDR-DUPLICATE' 'test.addresses' "Address $address is planned for both $($owners[$address]) and $where."))
                        continue
                    }
                    $owners[$address] = $where
                    $entries.Add([pscustomobject]@{
                            Vm = $letter; Link = $link.Pair; LinkNumber = $link.Number; Family = $family; Address = $address
                            PrefixLength = [int]$script:CtsAddrPrefixLength[$family]; Index = $k; Source = $addresses[$k][1]
                        })
                }
            }
        }
    }
    if ($errors.Count -gt 0) { return (& $result $null) }

    $entries.Sort([System.Comparison[object]] {
            param($x, $y)
            foreach ($field in 'Vm', 'Link', 'Family') {
                $c = [string]::CompareOrdinal($x.$field, $y.$field)
                if ($c -ne 0) { return $c }
            }
            return $x.Index - $y.Index
        })
    $sortedLinks = [System.Collections.Generic.List[object]]::new($links)
    $sortedLinks.Sort([System.Comparison[object]] { param($x, $y) [string]::CompareOrdinal($x.Pair, $y.Pair) })
    # The schema tag is part of the hashed document so the hash binds to the format it was computed over.
    $document = @{
        schema       = $script:CtsAddressPlanSchema
        addresses    = @($entries | ForEach-Object {
                @{ vm = $_.Vm; link = $_.Link; family = $_.Family; address = $_.Address; prefixLength = $_.PrefixLength; index = $_.Index; source = $_.Source }
            })
        linkPrefixes = @($sortedLinks | ForEach-Object { @{ link = $_.Pair; number = $_.Number; ipv4Prefix = $_.IPv4Prefix; ipv6Prefix = $_.IPv6Prefix } })
    }
    $canonical = ConvertTo-CtsCanonicalJson $document
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.UTF8Encoding]::new($false).GetBytes($canonical)) } finally { $sha.Dispose() }
    return (& $result ([pscustomobject]@{
                Schema            = $script:CtsAddressPlanSchema
                LabId             = [string]$Definition.labId
                VmCount           = $VmCount
                Links             = @($sortedLinks | ForEach-Object { [pscustomobject]@{ Number = $_.Number; Pair = $_.Pair; IPv4Prefix = $_.IPv4Prefix; IPv6Prefix = $_.IPv6Prefix } })
                Entries           = @($entries)
                CanonicalJson     = $canonical
                AddressPlanSha256 = (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
            }))
}

function Get-CtsLabAddressCapErrors {
    # The reader accepts at most CtsMaxAddrEnabled addresses per NIC and family; a count above the family limit is
    # reported once, as LAB-ADDR-COUNT-RANGE, by the count reader. Explicit overrides are accepted
    # (they are validated by Resolve-CtsLabAddressPlan). With CtsMaxAddrEnabled equal to the IPv6 family limit (64) this
    # check can no longer fire; it is still called by the reader and kept so a future cap change has one place to start.
    param([Parameter(Mandatory)]$Definition)
    $property = $Definition.test.PSObject.Properties['addresses']
    if (-not $property -or $property.Value -isnot [System.Management.Automation.PSCustomObject]) { return }
    $block = $property.Value
    foreach ($name in 'ipv4Count', 'ipv6Count') {
        $count = $block.PSObject.Properties[$name]
        if ($count -and ($count.Value -is [int] -or $count.Value -is [long]) -and $count.Value -gt $script:CtsMaxAddrEnabled -and $count.Value -le $script:CtsAddrLimit[$(if ($name -ceq 'ipv4Count') { 'IPv4' } else { 'IPv6' })]) {
            New-CtsLabAddressError 'LAB-ADDR-NOTENABLED' "test.addresses.$name" "$name above $($script:CtsMaxAddrEnabled) is not enabled yet."
        }
    }
}

function Get-CtsTestAddressPlan {
    <#
    .SYNOPSIS
    Returns the authoritative, validated address plan of the lab: every test NIC address and its link prefixes.
    .DESCRIPTION
    Derivation: IPv4 192.168.L.(V+10k), IPv6 fd00:L::V for k=0 and fd00:L::<k hex>:V otherwise, where L is the
    link number, V the VM number and k the address index (0 is the primary address). Explicit test.addresses
    overrides replace the derived set of one family on one NIC; their indexes follow ascending address order.
    The result has Entries (sorted by Vm, Link, Family, Index; each Vm, Link, LinkNumber, Family, Address,
    PrefixLength, Index, Source), Links, CanonicalJson, and AddressPlanSha256 (SHA-256 of CanonicalJson, lower-case
    hex). Pure; throws with LAB-ADDR-* codes (exception Data['Codes']) on any invalid definition. It does not
    apply the reader's enabled-count cap, so an in-memory definition may use any count up to 24 IPv4 / 64 IPv6.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        $Topology,
        [ValidateRange(2, 5)][int]$VmCount
    )
    if (-not $PSBoundParameters.ContainsKey('VmCount')) {
        $VmCount = if ($null -ne $Topology) { [int]$Topology.VmCount } else { [int]$Definition.vm.count }
    }
    $resolved = Resolve-CtsLabAddressPlan -Definition $Definition -VmCount $VmCount
    if ($resolved.Errors.Count -gt 0) {
        $exception = [System.InvalidOperationException]::new('Invalid lab address plan: ' + ((@($resolved.Errors) | ForEach-Object { "$($_.Code) $($_.Path): $($_.Message)" }) -join '; '))
        $exception.Data['Codes'] = [string[]]@($resolved.Errors | ForEach-Object { $_.Code })
        throw $exception
    }
    return $resolved.Plan
}

function Get-CtsLabTopology {
    <#
    .SYNOPSIS
    Derives VM names, links, NICs, static MACs, and addresses from the lab definition.
    .DESCRIPTION
    Link numbers follow topologies.md: AB=1, AC=2, BC=3, AD=4, BD=5, CD=6, AE=7, BE=8, CE=9, DE=10.
    The scalar test NIC addresses (IPv4Address, IPv6Address, PeerIPv4, PeerIPv6) are address index 0 of the
    address plan: 192.168.L.V and fd00:L::V unless test.addresses overrides them. Addresses lists every
    planned address of the NIC; AddressPlanSha256 identifies the whole plan. Management is the management subnet's
    network address + V.
    An invalid in-memory definition throws LAB-ADDR-* errors.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [ValidateRange(2, 5)][int]$VmCount = $Definition.vm.count
    )
    $addressPlan = Get-CtsTestAddressPlan -Definition $Definition -VmCount $VmCount
    $letters = 'A', 'B', 'C', 'D', 'E'
    $prefix = $Definition.namePrefix
    $mgmtNet = ConvertTo-CtsIPv4Network $Definition.management.subnet

    $vms = [ordered]@{}
    for ($v = 1; $v -le $VmCount; $v++) {
        $letter = $letters[$v - 1]
        $mgmtValue = [uint32]($mgmtNet.Network + $v)
        $vms[$letter] = [pscustomobject]@{
            Letter       = $letter
            Number       = $v
            Name         = "$prefix-$letter"
            ComputerName = ("$prefix-$letter").ToUpperInvariant()
            MgmtNic      = [pscustomobject]@{
                Name         = 'NIC-Mgmt'
                SwitchName   = $Definition.management.switchName
                MacAddress   = ('00155DCE{0:X2}FE' -f $v)
                IPv4Address  = ('{0}.{1}.{2}.{3}' -f ($mgmtValue -shr 24), (($mgmtValue -shr 16) -band 255), (($mgmtValue -shr 8) -band 255), ($mgmtValue -band 255))
                IPv4Prefix   = $mgmtNet.Prefix
            }
            TestNics     = [System.Collections.Generic.List[object]]::new()
        }
    }

    $links = [System.Collections.Generic.List[object]]::new()
    $linkNumber = 0
    for ($j = 1; $j -lt $VmCount; $j++) {
        for ($i = 0; $i -lt $j; $i++) {
            $linkNumber++
            $a = $letters[$i]; $b = $letters[$j]
            $pair = "$a$b"
            $switchName = "$prefix-Private-$pair"
            $links.Add([pscustomobject]@{ Number = $linkNumber; Pair = $pair; SwitchName = $switchName; Vms = @($vms[$a].Name, $vms[$b].Name) })
            foreach ($end in @(@{ Self = $a; Peer = $b }, @{ Self = $b; Peer = $a })) {
                $self = $vms[$end.Self]; $peer = $vms[$end.Peer]
                $selfAddresses = @($addressPlan.Entries | Where-Object { $_.Vm -ceq $end.Self -and $_.Link -ceq $pair })
                $peerAddresses = @($addressPlan.Entries | Where-Object { $_.Vm -ceq $end.Peer -and $_.Link -ceq $pair })
                $self.TestNics.Add([pscustomobject]@{
                        Name        = "NIC-$($end.Self)$($end.Peer)"
                        Link        = $pair
                        LinkNumber  = $linkNumber
                        SwitchName  = $switchName
                        PeerVm      = $peer.Name
                        MacAddress  = ('00155DCE{0:X2}{1:X2}' -f $self.Number, $linkNumber)
                        IPv4Address = @($selfAddresses | Where-Object { $_.Family -ceq 'IPv4' -and $_.Index -eq 0 })[0].Address
                        IPv4Prefix  = [int]$Definition.test.ipv4Prefix
                        IPv6Address = @($selfAddresses | Where-Object { $_.Family -ceq 'IPv6' -and $_.Index -eq 0 })[0].Address
                        IPv6Prefix  = [int]$Definition.test.ipv6Prefix
                        PeerIPv4    = @($peerAddresses | Where-Object { $_.Family -ceq 'IPv4' -and $_.Index -eq 0 })[0].Address
                        PeerIPv6    = @($peerAddresses | Where-Object { $_.Family -ceq 'IPv6' -and $_.Index -eq 0 })[0].Address
                        Addresses   = $selfAddresses
                    })
            }
        }
    }

    return [pscustomobject]@{
        LabId      = $Definition.labId
        VmCount    = $VmCount
        AddressPlanSha256 = $addressPlan.AddressPlanSha256
        Vms        = @($vms.Values)
        Links      = @($links)
        Management = [pscustomobject]@{
            SwitchName  = $Definition.management.switchName
            Subnet      = $Definition.management.subnet
            HostAddress = $Definition.management.hostAddress
            HostPrefix  = $mgmtNet.Prefix
        }
    }
}
