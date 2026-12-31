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

# Guest OS configuration: desired state per VM (from the lab definition and topology) and an idempotent
# guest-side script that reports, and unless -DryRun applies, each setting. The script runs unchanged in a
# guest session or locally (tests use it locally with mocks).
#
# Firewall rule names (owned grammar, exact and anchored; Test-CtsOwnedFirewallRuleName). Only these names are ever
# generated or removed; removal is only of an explicit list, never by group, wildcard or prefix:
#   ctsRel-ctsTraffic-<TCP|UDP>-<port>-<link>   per protocol, port and test link (<link> is the pair, e.g. AB)
#   ctsRel-ctsTraffic-<TCP|UDP>-<port>-LL       link-local, local = remote = fe80::/64, one per VM
#   ctsRel-ICMPv4-Echo-<link>, ctsRel-ICMPv6-Echo-<link>, ctsRel-ICMPv6-Echo-LL
#   ctsRel-ctsTraffic-TCP, ctsRel-ICMPv4-Echo, ctsRel-ICMPv6-Echo   legacy single-link names, removal only
# ctsRel-WinRM-HTTP (management) is generated unchanged and is not owned: never removed by stale-rule cleanup.
# <port> is 1..65535 without leading zeros. Get-CtsGuestFirewallRules -Ports: not bound = TCP on
# test.ctsTrafficPort; bound to $null or an empty list = no traffic rules (ICMP and WinRM remain). Validators that
# return a list (Test-CtsGuestFirewallPortSpec) return a plain string[] that unrolls in the pipeline; callers use @(...).
# -Ports holds at most 64 entries (CtsFirewallMaxPortEntries, SEC-S5-06); more is a problem / a throw. S4 mirrors the cap.
# Comparisons of names, protocols, links and families are ordinal (SEC-S5-03): the PowerShell -ceq / -cin operators are
# culture-sensitive and ignore invisible characters (zero-width space, soft hyphen, U+2060).
# Plan inputs (SEC-S5-05): Get-CtsGuestFirewallRules recomputes the address plan's canonical JSON and SHA-256 and refuses a
# plan whose hash, entries or links do not agree; every link prefix must be a canonical, non-/0 CIDR of its family
# and must not overlap management.subnet; every entry's address must lie inside its own link's prefix (SEC-S5-10).
# Port-list validation is bounded (SEC-S5-11): at most 8 members per item (rejected without enumeration) and 16 listed problems.
# Guest safety (SEC-S5-01, 02, 08): an apply is refused on a Hyper-V host (Guard:HyperVHost) unless -AllowHyperVHost; the guard
# fails closed unless the probe returns exactly one [bool] $false. The guest refuses planned names that are not owned-grammar
# names or ctsRel-WinRM-HTTP, and never replaces a same-name rule that lives in another group (Blocked drift item).
# Clear-CtsGuestTimeSyncActivation removes only the fixed marker path and honours the same guard.
# Residual, by design (SEC-S5-07): link-local rules are one per VM with fe80::/64 on both sides and no interface filter, as
# the specification says; they admit any on-link IPv6 peer on the rule's ports. (SEC-S5-09): the Hyper-V guard prevents an
# accidental apply on a host; it is not a security boundary against an elevated caller who passes -AllowHyperVHost or
# runs the guest script by other means.

function ConvertTo-CtsMacDisplay {
    param([Parameter(Mandatory)][string]$Mac)
    return (($Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -split '(..)' | Where-Object { $_ }) -join '-'
}

$script:CtsFirewallGroup = 'ctsTraffic Reliability'
$script:CtsManagementFirewallRuleName = 'ctsRel-WinRM-HTTP'
$script:CtsLinkLocalFirewallPrefix = 'fe80::/64'
# Names used before per-link rules. The configuration owns them for removal only (one-time rename migration).
$script:CtsLegacyFirewallRuleNames = @('ctsRel-ctsTraffic-TCP', 'ctsRel-ICMPv4-Echo', 'ctsRel-ICMPv6-Echo')
$script:CtsFirewallPortMembers = [System.Collections.Generic.HashSet[string]]::new([string[]]@('Protocol', 'Port', 'LinkLocal'), [System.StringComparer]::Ordinal)
$script:CtsFirewallMaxPortEntries = 64
$script:CtsFirewallMaxPortMembers = 8
$script:CtsFirewallMaxPortProblems = 16

function Get-CtsOrdinalSortedStrings {
    # Ordinal order, so a rule's address list is identical on every edition and culture.
    param([AllowNull()][object[]]$Values)
    $list = [string[]]@($Values | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
    [Array]::Sort($list, [System.StringComparer]::Ordinal)
    return $list
}

function Test-CtsGuestFirewallPortSpec {
    <#
    .SYNOPSIS
    Checks the (protocol, port) list that drives firewall generation; never throws.
    .DESCRIPTION
    Each item is an object or dictionary with Protocol ('TCP' or 'UDP', any case), Port (1..65535, an integer or
    canonical digits) and an optional boolean LinkLocal (also generate the -LL rule). Returns the problems as
    strings built with Format-CtsMessageValue; an empty result means the list is valid. An empty list is valid
    (no traffic rules). Anything the generator cannot express is a problem, for the translator to reject. Bounded
    (SEC-S5-11): an item with more than CtsFirewallMaxPortMembers (8) members is rejected without enumerating them, and
    at most CtsFirewallMaxPortProblems (16) problems are listed, then one '+N more problems.' line.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()][AllowEmptyCollection()][object[]]$Ports)
    $problems = [System.Collections.Generic.List[string]]::new()
    $state = @{ Suppressed = 0 }
    $add = {
        param([string]$Text)
        if ($problems.Count -lt $script:CtsFirewallMaxPortProblems) { $problems.Add($Text) } else { $state.Suppressed++ }
    }
    $items = @(if ($null -eq $Ports) { } else { $Ports })
    if ($items.Count -gt $script:CtsFirewallMaxPortEntries) {
        $problems.Add("Ports has $($items.Count) entries; the limit is $($script:CtsFirewallMaxPortEntries).")
        return [string[]]$problems.ToArray()
    }

    for ($i = 0; $i -lt $items.Count; $i++) {
        $item = $items[$i]
        $path = "Ports[$i]"
        $members = @{}
        $memberCount = 0
        # psbase: a key named Count or Keys must not be read in place of the real member (SEC-S5-11).
        if ($item -is [System.Collections.IDictionary]) { $memberCount = $item.psbase.Count }
        elseif ($item -is [System.Management.Automation.PSCustomObject]) { $memberCount = @($item.PSObject.Properties).Count }
        else { & $add "$path must be an object with Protocol and Port."; continue }
        if ($memberCount -gt $script:CtsFirewallMaxPortMembers) {
            & $add "$path has $memberCount members; the limit is $($script:CtsFirewallMaxPortMembers)."
            continue
        }
        if ($item -is [System.Collections.IDictionary]) { foreach ($key in @($item.psbase.Keys)) { $members[[string]$key] = $item[$key] } }
        else { foreach ($p in $item.PSObject.Properties) { $members[$p.Name] = $p.Value } }
        foreach ($name in @($members.psbase.Keys)) {
            if (-not $script:CtsFirewallPortMembers.Contains([string]$name)) { & $add "$path has unknown member '$(Format-CtsMessageValue $name)'." }
        }
        $protocol = if ($members.ContainsKey('Protocol')) { $members['Protocol'] } else { $null }
        if ($protocol -isnot [string] -or $protocol -cnotmatch '\A(?:[Tt][Cc][Pp]|[Uu][Dd][Pp])\z') {
            & $add "$path.Protocol '$(Format-CtsMessageValue $protocol)' must be TCP or UDP."
        }
        $port = if ($members.ContainsKey('Port')) { $members['Port'] } else { $null }
        $portOk = $false
        if ($port -is [int] -or $port -is [long]) { $portOk = $port -ge 1 -and $port -le 65535 }
        elseif ($port -is [string]) { $portOk = $port -cmatch '\A[1-9][0-9]{0,4}\z' -and [int]$port -le 65535 }
        if (-not $portOk) { & $add "$path.Port '$(Format-CtsMessageValue $port)' must be an integer from 1 through 65535." }
        if ($members.ContainsKey('LinkLocal') -and $members['LinkLocal'] -isnot [bool]) { & $add "$path.LinkLocal must be a boolean." }
    }
    if ($state.Suppressed -gt 0) { $problems.Add("+$($state.Suppressed) more problems.") }
    return [string[]]$problems.ToArray()
}

function ConvertTo-CtsGuestFirewallPortSpec {
    # Validates (Test-CtsGuestFirewallPortSpec; throws on any problem) and returns one entry per distinct
    # (Protocol, Port) ordered by protocol then port; LinkLocal is true when any duplicate asked for it.
    param([AllowNull()][AllowEmptyCollection()][object[]]$Ports)
    $problems = @(Test-CtsGuestFirewallPortSpec -Ports $Ports)
    if ($problems.Count -gt 0) { throw "Unsupported firewall port list: $($problems -join ' ')" }
    $merged = @{}
    $items = @(if ($null -eq $Ports) { } else { $Ports })
    foreach ($item in $items) {
        $protocol = [string](Get-CtsProp $item 'Protocol')
        $protocol = $protocol.ToUpperInvariant()
        $port = [int](Get-CtsProp $item 'Port')
        $linkLocal = [bool](Get-CtsProp $item 'LinkLocal')
        $key = "$protocol|$port"
        if ($merged.ContainsKey($key)) { if ($linkLocal) { $merged[$key].LinkLocal = $true } }
        else { $merged[$key] = [pscustomobject]@{ Protocol = $protocol; Port = $port; LinkLocal = $linkLocal } }
    }
    $list = [System.Collections.Generic.List[object]]::new(@($merged.Values))
    $list.Sort([System.Comparison[object]] {
            param($x, $y)
            $c = [string]::CompareOrdinal($x.Protocol, $y.Protocol)
            if ($c -ne 0) { return $c }
            return $x.Port - $y.Port
        })
    return @($list)
}

$script:CtsOwnedRuleNameTemplate = @'
function Test-CtsOwnedFirewallRuleName {
    <#
    .SYNOPSIS
    True when a name is one this tooling may generate or remove; never throws.
    .DESCRIPTION
    An exact, anchored grammar, not a pattern used to discover rules: ctsRel-ctsTraffic-<TCP|UDP>-<port>[-<link>][-LL],
    ctsRel-ICMPv4-Echo[-<link>], ctsRel-ICMPv6-Echo[-<link>|-LL] and the legacy single-link names. The management
    rule ctsRel-WinRM-HTTP is deliberately not owned.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()]$Name)
    if ($Name -isnot [string]) { return $false }
    if ($Name -cmatch '\ActsRel-ctsTraffic-(TCP|UDP)-([1-9][0-9]{0,4})(-[A-E]{2})?(-LL)?\z') { return [int]$Matches[2] -le 65535 }
    if ($Name -cmatch '\ActsRel-ICMPv4-Echo(-[A-E]{2})?\z') { return $true }
    if ($Name -cmatch '\ActsRel-ICMPv6-Echo(-[A-E]{2}|-LL)?\z') { return $true }
    return [Array]::IndexOf([string[]]@(#CtsLegacyNames), $Name) -ge 0
}
'@
# One source for the host and the guest script: the legacy names are substituted from the constant above.
$script:CtsOwnedRuleNameScript = $script:CtsOwnedRuleNameTemplate.Replace('#CtsLegacyNames', (($script:CtsLegacyFirewallRuleNames | ForEach-Object { "'$_'" }) -join ', '))
. ([scriptblock]::Create($script:CtsOwnedRuleNameScript))

function Get-CtsGuestFirewallStaleRuleNames {
    <#
    .SYNOPSIS
    Returns the explicit list of owned rule names the guest may remove: the legacy names plus any caller-supplied
    names, minus every planned rule and the management rule. Throws for a name outside the owned grammar.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowNull()][AllowEmptyCollection()][string[]]$PlannedRuleNames, [AllowNull()][AllowEmptyCollection()][string[]]$ExtraNames)
    $extras = @(if ($null -eq $ExtraNames) { } else { $ExtraNames })
    $planned = @(if ($null -eq $PlannedRuleNames) { } else { $PlannedRuleNames })
    foreach ($name in $extras) {
        if (-not (Test-CtsOwnedFirewallRuleName $name)) { throw "Firewall rule name '$(Format-CtsMessageValue $name)' is not an owned ctsRel rule name." }
    }
    $excluded = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $null = $excluded.Add($script:CtsManagementFirewallRuleName)
    foreach ($name in $planned) { $null = $excluded.Add([string]$name) }
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $stale = [System.Collections.Generic.List[string]]::new()
    foreach ($name in @($script:CtsLegacyFirewallRuleNames) + $extras) {
        if ($excluded.Contains($name) -or -not $seen.Add($name)) { continue }
        $stale.Add($name)
    }
    return (Get-CtsOrdinalSortedStrings $stale)
}

function Test-CtsOrdinalEqual {
    # Ordinal string equality: -ceq / -cne are culture-sensitive and ignore invisible characters.
    param([AllowNull()]$A, [AllowNull()]$B)
    return [string]::Equals([string]$A, [string]$B, [System.StringComparison]::Ordinal)
}

function Test-CtsCanonicalPrefix {
    # Returns $null when Text is a canonical CIDR network of the family ('IPv4' or 'IPv6') that is not /0 (canonical address
    # text, no scope id, no host bits, prefix length without leading zeros); otherwise the reason. Never throws.
    param([AllowNull()]$Text, [Parameter(Mandatory)][string]$Family)
    if ($Text -isnot [string]) { return 'is not text' }
    if ($Text -cnotmatch '\A([0-9A-Fa-f:.]+)/([1-9][0-9]{0,2})\z') { return 'is not an address/prefix-length CIDR' }
    $addressText = $Matches[1]
    $length = [int]$Matches[2]
    $v4 = Test-CtsOrdinalEqual $Family 'IPv4'
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($addressText, [ref]$ip)) { return 'has an invalid address' }
    $wanted = if ($v4) { [System.Net.Sockets.AddressFamily]::InterNetwork } else { [System.Net.Sockets.AddressFamily]::InterNetworkV6 }
    if ($ip.AddressFamily -ne $wanted -or $ip.IsIPv4MappedToIPv6) { return "is not an $Family prefix" }
    if (-not (Test-CtsOrdinalEqual $ip.ToString() $addressText)) { return 'is not in canonical address form' }
    $bytes = $ip.GetAddressBytes()
    if ($length -gt ($bytes.Length * 8)) { return 'has a prefix length out of range' }
    for ($bit = $length; $bit -lt ($bytes.Length * 8); $bit++) {
        if (($bytes[[int][math]::Floor($bit / 8)] -band (0x80 -shr ($bit % 8))) -ne 0) { return 'has host bits set' }
    }
    return $null
}

function Test-CtsFirewallAddressInPrefix {
    # True when Address (text) is an address of the prefix's family inside Prefix (a canonical CIDR already checked with
    # Test-CtsCanonicalPrefix). Bytes only, no culture; never throws.
    param([AllowNull()]$Address, [AllowNull()]$Prefix)
    if ($Address -isnot [string] -or $Prefix -isnot [string]) { return $false }
    if ($Address -cnotmatch '\A[0-9A-Fa-f:.]+\z') { return $false }
    if ($Prefix -cnotmatch '\A([0-9A-Fa-f:.]+)/([1-9][0-9]{0,2})\z') { return $false }
    $length = [int]$Matches[2]
    $network = $null
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Matches[1], [ref]$network)) { return $false }
    if (-not [System.Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $false }
    if ($ip.AddressFamily -ne $network.AddressFamily -or $ip.IsIPv4MappedToIPv6) { return $false }
    if (-not (Test-CtsOrdinalEqual $ip.ToString() $Address)) { return $false }
    $a = $ip.GetAddressBytes()
    $n = $network.GetAddressBytes()
    if ($length -gt ($n.Length * 8)) { return $false }
    for ($bit = 0; $bit -lt $length; $bit++) {
        $mask = 0x80 -shr ($bit % 8)
        $index = [int][math]::Floor($bit / 8)
        if (($a[$index] -band $mask) -ne ($n[$index] -band $mask)) { return $false }
    }
    return $true
}

function Assert-CtsFirewallAddressPlan {
    # Firewall scope is built only from a plan that proves itself: the canonical JSON is rebuilt from the plan's entries
    # and links and must equal CanonicalJson, whose SHA-256 must equal AddressPlanSha256; every link prefix must be a
    # canonical, non-/0 CIDR of its family and must not overlap management.subnet; every entry's address must lie inside
    # the prefix of its own link and family (SEC-S5-10). Throws a clear error otherwise.
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$AddressPlan)
    $entries = @(Get-CtsProp $AddressPlan 'Entries')
    $links = @(Get-CtsProp $AddressPlan 'Links')
    $canonicalJson = Get-CtsProp $AddressPlan 'CanonicalJson'
    $hash = Get-CtsProp $AddressPlan 'AddressPlanSha256'
    if ($canonicalJson -isnot [string] -or $hash -isnot [string] -or $entries.Count -eq 0 -or $links.Count -eq 0) {
        throw 'The address plan is incomplete (Entries, Links, CanonicalJson and AddressPlanSha256 are required); refusing to generate firewall rules.'
    }
    try {
        $document = @{
            schema       = [string](Get-CtsProp $AddressPlan 'Schema')
            addresses    = @($entries | ForEach-Object {
                    @{ vm = $_.Vm; link = $_.Link; family = $_.Family; address = $_.Address; prefixLength = $_.PrefixLength; index = $_.Index; source = $_.Source }
                })
            linkPrefixes = @($links | ForEach-Object { @{ link = $_.Pair; number = $_.Number; ipv4Prefix = $_.IPv4Prefix; ipv6Prefix = $_.IPv6Prefix } })
        }
        $rebuilt = ConvertTo-CtsCanonicalJson $document
        $actual = Get-CtsBytesSha256 -Bytes ([System.Text.UTF8Encoding]::new($false).GetBytes($canonicalJson))
    }
    catch { throw "The address plan cannot be canonicalized: $(Format-CtsMessageValue $_.Exception.Message)" }
    if (-not (Test-CtsOrdinalEqual $rebuilt $canonicalJson)) { throw 'The address plan entries and links do not match its canonical JSON; refusing to generate firewall rules.' }
    if (-not (Test-CtsOrdinalEqual $actual $hash)) { throw 'The address plan hash does not match its canonical JSON; refusing to generate firewall rules.' }
    $management = $null
    try { $management = ConvertTo-CtsIPv4Network ([string]$Definition.management.subnet) }
    catch { throw "management.subnet is not a valid IPv4 CIDR: $(Format-CtsMessageValue $_.Exception.Message)" }
    foreach ($link in $links) {
        $label = Format-CtsMessageValue (Get-CtsProp $link 'Pair')
        foreach ($family in 'IPv4', 'IPv6') {
            $prefix = Get-CtsProp $link "${family}Prefix"
            $reason = Test-CtsCanonicalPrefix $prefix $family
            if ($reason) { throw "Link '$label' $family prefix '$(Format-CtsMessageValue $prefix)' $reason; refusing to generate firewall rules." }
        }
        $network = ConvertTo-CtsIPv4Network ([string]$link.IPv4Prefix)
        $mask = if ($management.Prefix -lt $network.Prefix) { $management.Mask } else { $network.Mask }
        if (($management.Network -band $mask) -eq ($network.Network -band $mask)) {
            throw "Link '$label' IPv4 prefix '$(Format-CtsMessageValue $link.IPv4Prefix)' overlaps management.subnet; refusing to generate firewall rules."
        }
    }
    # SEC-S5-10: every entry must lie inside the prefix of its own link and family (ordinal link and family match).
    foreach ($entry in $entries) {
        $entryLink = Get-CtsProp $entry 'Link'
        $family = Get-CtsProp $entry 'Family'
        $owner = @($links | Where-Object { Test-CtsOrdinalEqual (Get-CtsProp $_ 'Pair') $entryLink })
        $entryLabel = Format-CtsMessageValue $entryLink
        if ($owner.Count -ne 1) { throw "Address plan entry '$(Format-CtsMessageValue (Get-CtsProp $entry 'Address'))' names link '$entryLabel', which is not exactly one plan link; refusing to generate firewall rules." }
        $prefix = if (Test-CtsOrdinalEqual $family 'IPv4') { Get-CtsProp $owner[0] 'IPv4Prefix' }
        elseif (Test-CtsOrdinalEqual $family 'IPv6') { Get-CtsProp $owner[0] 'IPv6Prefix' }
        else { throw "Address plan entry for link '$entryLabel' has family '$(Format-CtsMessageValue $family)'; refusing to generate firewall rules." }
        if (-not (Test-CtsFirewallAddressInPrefix (Get-CtsProp $entry 'Address') $prefix)) {
            throw "Link '$entryLabel' $family address '$(Format-CtsMessageValue (Get-CtsProp $entry 'Address'))' is not inside the link prefix '$(Format-CtsMessageValue $prefix)'; refusing to generate firewall rules."
        }
    }
}

function Get-CtsGuestNicAddresses {
    # The planned addresses of one test NIC (TestNic.Addresses, entries of the address plan), index order per family.
    param([Parameter(Mandatory)]$Nic)
    $property = $Nic.PSObject.Properties['Addresses']
    $values = @(if ($property -and $null -ne $property.Value) { $property.Value | Where-Object { $null -ne $_ } })
    if ($values.Count -eq 0) { throw "Test NIC '$(Format-CtsMessageValue (Get-CtsProp $Nic 'Name'))' has no planned addresses." }
    $entries = [System.Collections.Generic.List[object]]::new($values)
    $entries.Sort([System.Comparison[object]] {
            param($x, $y)
            $c = [string]::CompareOrdinal([string]$x.Family, [string]$y.Family)
            if ($c -ne 0) { return $c }
            return [int]$x.Index - [int]$y.Index
        })
    return @($entries)
}

function Get-CtsGuestFirewallRules {
    <#
    .SYNOPSIS
    Returns the desired inbound firewall rules of one lab VM, scoped per link: each rule pairs the local addresses
    of one test NIC with the remote prefixes of that NIC's own link, never with another link's prefix.
    .DESCRIPTION
    The address plan (Get-CtsTestAddressPlan; pass -AddressPlan to supply it) is the only source of addresses and
    link prefixes; the topology's TestNic.Addresses must equal it, or this throws. For every test NIC (ordered by
    link) and every (protocol, port) of -Ports (default: TCP on test.ctsTrafficPort):
      ctsRel-ctsTraffic-<TCP|UDP>-<port>-<link>   local = the NIC's IPv4+IPv6 addresses, remote = the link's two prefixes
      ctsRel-ICMPv4-Echo-<link>, ctsRel-ICMPv6-Echo-<link>   per family, icmp type 8 / 128
    and, for a port with LinkLocal (and ICMPv6 with -IcmpLinkLocal), one routable-independent rule per VM:
      ctsRel-ctsTraffic-<TCP|UDP>-<port>-LL, ctsRel-ICMPv6-Echo-LL   local = remote = fe80::/64.
    Rules are ordered by name (ordinal); the management rule ctsRel-WinRM-HTTP (TCP 5985, local = the VM's
    management address, remote = management.subnet) is always last and unchanged. No application, service or
    interface filter. Pure; throws on an invalid port list, an unknown VM or a plan mismatch.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)][string]$VmName,
        [AllowNull()][AllowEmptyCollection()][object[]]$Ports,
        $AddressPlan,
        [switch]$IcmpLinkLocal
    )
    $vm = @($Topology.Vms | Where-Object { [string]::Equals([string]$_.Name, $VmName, [System.StringComparison]::OrdinalIgnoreCase) })
    if ($vm.Count -ne 1) { throw "VM '$VmName' is not in the topology." }
    $vm = $vm[0]
    if (-not $PSBoundParameters.ContainsKey('Ports')) {
        $Ports = @([pscustomobject]@{ Protocol = 'TCP'; Port = $Definition.test.ctsTrafficPort; LinkLocal = $false })
    }
    $specs = @(ConvertTo-CtsGuestFirewallPortSpec -Ports $Ports)
    if ($null -eq $AddressPlan) { $AddressPlan = Get-CtsTestAddressPlan -Definition $Definition -Topology $Topology }
    $topologyHash = Get-CtsProp $Topology 'AddressPlanSha256'
    if ($null -ne $topologyHash -and -not [string]::Equals([string]$topologyHash, [string]$AddressPlan.AddressPlanSha256, [System.StringComparison]::Ordinal)) {
        throw 'The topology was derived from a different address plan than the one supplied; refusing to generate firewall rules.'
    }
    $group = $script:CtsFirewallGroup
    Assert-CtsFirewallAddressPlan -Definition $Definition -AddressPlan $AddressPlan
    $rules = [System.Collections.Generic.List[object]]::new()
    $add = { param($name, $display, $protocol, $port, $icmp, $local, $remote)
        $rules.Add([ordered]@{ name = $name; displayName = $display; group = $group; direction = 'Inbound'; action = 'Allow'; profile = 'Any'
                protocol = $protocol; localPort = $port; icmpType = $icmp
                localAddress = @(Get-CtsOrdinalSortedStrings $local); remoteAddress = @(Get-CtsOrdinalSortedStrings $remote) })
    }

    $nics = [System.Collections.Generic.List[object]]::new(@($vm.TestNics))
    $nics.Sort([System.Comparison[object]] { param($x, $y) [string]::CompareOrdinal([string]$x.Link, [string]$y.Link) })
    $letter = [string](Get-CtsProp $vm 'Letter')
    foreach ($nic in $nics) {
        $link = [string]$nic.Link
        $linkInfo = @($AddressPlan.Links | Where-Object { Test-CtsOrdinalEqual $_.Pair $link })
        if ($linkInfo.Count -ne 1) { throw "Test NIC '$(Format-CtsMessageValue $nic.Name)' is on link '$(Format-CtsMessageValue $link)', which is not in the address plan." }
        $addresses = @(Get-CtsGuestNicAddresses -Nic $nic)
        $nicSet = (Get-CtsOrdinalSortedStrings @($addresses | ForEach-Object { $_.Address })) -join ','
        $planSet = (Get-CtsOrdinalSortedStrings @($AddressPlan.Entries | Where-Object { (Test-CtsOrdinalEqual $_.Vm $letter) -and (Test-CtsOrdinalEqual $_.Link $link) } | ForEach-Object { $_.Address })) -join ','
        if (-not (Test-CtsOrdinalEqual $nicSet $planSet)) { throw "Test NIC '$(Format-CtsMessageValue $nic.Name)' addresses differ from the address plan; refusing to generate firewall rules." }
        $v4 = @($addresses | Where-Object { Test-CtsOrdinalEqual $_.Family 'IPv4' } | ForEach-Object { $_.Address })
        $v6 = @($addresses | Where-Object { Test-CtsOrdinalEqual $_.Family 'IPv6' } | ForEach-Object { $_.Address })
        $prefixes = @([string]$linkInfo[0].IPv4Prefix, [string]$linkInfo[0].IPv6Prefix)
        foreach ($spec in $specs) {
            & $add "ctsRel-ctsTraffic-$($spec.Protocol)-$($spec.Port)-$link" "ctsTraffic $($spec.Protocol) $($spec.Port) ($link)" $spec.Protocol ([string]$spec.Port) $null @($v4 + $v6) $prefixes
        }
        if ($v4.Count -gt 0) { & $add "ctsRel-ICMPv4-Echo-$link" "ICMPv4 echo ($link)" 'ICMPv4' $null '8' $v4 @($prefixes[0]) }
        if ($v6.Count -gt 0) { & $add "ctsRel-ICMPv6-Echo-$link" "ICMPv6 echo ($link)" 'ICMPv6' $null '128' $v6 @($prefixes[1]) }
    }
    foreach ($spec in @($specs | Where-Object { $_.LinkLocal })) {
        & $add "ctsRel-ctsTraffic-$($spec.Protocol)-$($spec.Port)-LL" "ctsTraffic $($spec.Protocol) $($spec.Port) (link-local)" $spec.Protocol ([string]$spec.Port) $null @($script:CtsLinkLocalFirewallPrefix) @($script:CtsLinkLocalFirewallPrefix)
    }
    if ($IcmpLinkLocal) {
        & $add 'ctsRel-ICMPv6-Echo-LL' 'ICMPv6 echo (link-local)' 'ICMPv6' $null '128' @($script:CtsLinkLocalFirewallPrefix) @($script:CtsLinkLocalFirewallPrefix)
    }
    $sorted = [System.Collections.Generic.List[object]]::new($rules)
    $sorted.Sort([System.Comparison[object]] { param($x, $y) [string]::CompareOrdinal($x.name, $y.name) })
    # The management rule is unchanged from the single-link configuration and always present.
    $management = [ordered]@{ name = $script:CtsManagementFirewallRuleName; displayName = 'WinRM HTTP (management)'; group = $group; direction = 'Inbound'; action = 'Allow'; profile = 'Any'
        protocol = 'TCP'; localPort = '5985'; icmpType = $null
        localAddress = @([string]$vm.MgmtNic.IPv4Address); remoteAddress = @([string]$Definition.management.subnet) }
    return @(@($sorted) + $management)
}

function Get-CtsGuestConfiguration {
    <#
    .SYNOPSIS
    Returns the desired guest configuration for one lab VM. The object is plain data so it can be passed
    to a remote session and recorded as setup evidence.
    .DESCRIPTION
    Addresses and firewall scope come from the address plan (TestNic.Addresses). -Ports, -IcmpLinkLocal and
    -AddressPlan are passed to Get-CtsGuestFirewallRules; -StaleRuleNames adds explicit owned rule names the
    guest may remove (see Get-CtsGuestFirewallStaleRuleNames).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)][string]$VmName,
        [AllowNull()][AllowEmptyCollection()][object[]]$Ports,
        [switch]$IcmpLinkLocal,
        $AddressPlan,
        [AllowNull()][AllowEmptyCollection()][string[]]$StaleRuleNames
    )
    $vm = @($Topology.Vms | Where-Object { [string]::Equals([string]$_.Name, $VmName, [System.StringComparison]::OrdinalIgnoreCase) })
    if ($vm.Count -ne 1) { throw "VM '$VmName' is not in the topology." }
    $vm = $vm[0]
    $root = ConvertTo-CtsGuestRootPath $Definition.guest.rootPath
    $tools = Join-Path $root 'tools'
    $dumps = Join-Path $root 'dumps'
    $runs = Join-Path $root 'runs'
    $group = $script:CtsFirewallGroup

    $firewallParameters = @{ Definition = $Definition; Topology = $Topology; VmName = $VmName; IcmpLinkLocal = $IcmpLinkLocal }
    foreach ($name in 'Ports', 'AddressPlan') { if ($PSBoundParameters.ContainsKey($name)) { $firewallParameters[$name] = $PSBoundParameters[$name] } }
    $rules = @(Get-CtsGuestFirewallRules @firewallParameters)
    $staleNames = @(Get-CtsGuestFirewallStaleRuleNames -PlannedRuleNames @($rules | ForEach-Object { $_.name }) -ExtraNames $StaleRuleNames)

    $adapters = @([ordered]@{
            name = $vm.MgmtNic.Name; role = 'Management'; mac = ConvertTo-CtsMacDisplay $vm.MgmtNic.MacAddress
            ipv4 = $vm.MgmtNic.IPv4Address; ipv4Prefix = [int]$vm.MgmtNic.IPv4Prefix; ipv6 = $null; ipv6Prefix = $null; ipv6Enabled = $false
            ipv4Addresses = @("$($vm.MgmtNic.IPv4Address)/$([int]$vm.MgmtNic.IPv4Prefix)"); ipv6Addresses = @()
        })
    foreach ($nic in $vm.TestNics) {
        $nicAddresses = @(Get-CtsGuestNicAddresses -Nic $nic)
        $adapters += [ordered]@{
            name = $nic.Name; role = 'Test'; mac = ConvertTo-CtsMacDisplay $nic.MacAddress
            ipv4 = $nic.IPv4Address; ipv4Prefix = [int]$nic.IPv4Prefix; ipv6 = $nic.IPv6Address; ipv6Prefix = [int]$nic.IPv6Prefix; ipv6Enabled = $true
            ipv4Addresses = @($nicAddresses | Where-Object { Test-CtsOrdinalEqual $_.Family 'IPv4' } | ForEach-Object { "$($_.Address)/$($_.PrefixLength)" })
            ipv6Addresses = @($nicAddresses | Where-Object { Test-CtsOrdinalEqual $_.Family 'IPv6' } | ForEach-Object { "$($_.Address)/$($_.PrefixLength)" })
        }
    }

    # Isolation rule G5-Cfg: no interface may learn routes or addresses (router discovery, DHCPv6), whatever the run's family.
    $learning = @($adapters | ForEach-Object { [ordered]@{ name = $_.name; mac = $_.mac; ipv6 = [bool]$_.ipv6Enabled } })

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
        firewall       = [ordered]@{ group = $group; rules = $rules; staleRuleNames = $staleNames; disableBuiltinWinRMRules = $true }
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
# The Hyper-V host probe is a single source: it is defined here for the module (so tests can mock
# Test-CtsGuestIsHyperVHost) and embedded in the guest script, where it is defined only when no such command exists.
$script:CtsHyperVHostProbeScript = @'
function Test-CtsGuestIsHyperVHost {
    # True when this machine is a Hyper-V host (the Virtual Machine Management service, vmms, is installed); $false only
    # when the service manager says there is no such service. Any other failure throws, which the guard treats as a host.
    try { return (@(Get-Service -Name vmms -ErrorAction Stop | Where-Object { $null -ne $_ }).Count -gt 0) }
    catch [Microsoft.PowerShell.Commands.ServiceCommandException] {
        if ($_.FullyQualifiedErrorId.StartsWith('NoServiceFoundForGivenName', [System.StringComparison]::Ordinal)) { return $false }
        throw
    }
}
'@
. ([scriptblock]::Create($script:CtsHyperVHostProbeScript))

# The guard is always embedded in the guest script (the probe above only when no command of that name exists).
$script:CtsHyperVGuardScript = @'
function Test-CtsGuestApplyBlockedByHyperVHost {
    # Fail-closed guard: $false (apply may proceed) only when Test-CtsGuestIsHyperVHost returns exactly one [bool] $false.
    # $null, nothing, 0, a non-boolean, several values, an error record or a throw all mean "treat as a host".
    $ErrorActionPreference = 'Stop'
    try {
        $answer = @(Test-CtsGuestIsHyperVHost 2>&1)
        if ($answer.Count -ne 1 -or $answer[0] -isnot [bool]) { return $true }
        return [bool]$answer[0]
    }
    catch { return $true }
}
'@
. ([scriptblock]::Create($script:CtsHyperVGuardScript))

$script:CtsGuestConfigScript = @'
param([Parameter(Mandatory)]$Config, [bool]$DryRun = $true, [bool]$AllowHyperVHost = $false)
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

#CtsHyperVHostProbe

# Fail closed before any item runs: applying this configuration (power, Defender exclusions, WinRM, time, page file,
# update policy, firewall) to a Hyper-V host is never intended. Dry run is allowed anywhere.
if (-not $DryRun -and -not $AllowHyperVHost) {
    if (Test-CtsGuestApplyBlockedByHyperVHost) {
        $refusal = 'Refusing to apply the guest configuration: this machine is a Hyper-V host (or that could not be ruled out). Nothing was changed. Run a dry run instead, or pass -AllowHyperVHost to override explicitly.'
        [pscustomobject]@{
            computerName   = $env:COMPUTERNAME
            capturedUtc    = [DateTime]::UtcNow.ToString('o')
            dryRun         = $false
            items          = @([pscustomobject][ordered]@{ item = 'Guard:HyperVHost'; status = 'Blocked'; before = $null; after = $null; error = $refusal; rebootRequired = $false })
            rebootRequired = $false
            counts         = [pscustomobject]@{ compliant = 0; changed = 0; wouldChange = 0; blocked = 1; failed = 0 }
        }
        return
    }
}

#CtsTimeSourceReader

#CtsOwnedRuleName

# Ordinal comparisons for values that come from the configuration (SEC-S5-03): -eq / -ne / -in / -like are
# culture-sensitive and ignore invisible characters. Case is ignored as before; only the culture handling changes.
function Test-OrdEq($a, $b) {
    if ($null -eq $a -or $null -eq $b) { return ($null -eq $a -and $null -eq $b) }
    return [string]::Equals([string]$a, [string]$b, [System.StringComparison]::OrdinalIgnoreCase)
}
# Strings compare ordinally; anything else keeps the operator semantics (registry DWORDs and the like).
function Test-ValueEq($a, $b) {
    if ($a -is [string] -and $b -is [string]) { return [string]::Equals($a, $b, [System.StringComparison]::OrdinalIgnoreCase) }
    return [bool]($a -eq $b)
}
function Test-OrdIn($Value, $List) {
    foreach ($item in @($List)) { if (Test-OrdEq $Value $item) { return $true } }
    return $false
}

function ConvertTo-MaskForm([string]$a) {
    if ($a -cmatch '\A([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/([0-9]+)\z') {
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

function Join-SortedOrdinal($values) {
    $list = [string[]]@($values | Where-Object { $null -ne $_ })
    [Array]::Sort($list, [System.StringComparer]::Ordinal)
    return ($list -join ',')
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
    # An elevated caller already reaches these directories through BUILTIN\Administrators; granting its own SID too would make the
    # machine-scope launcher reject the ancestors as having an untrusted writer. A command of this name, when one exists, is the test seam.
    $callerIsAdmin = if (Get-Command -Name Test-CtsGuestCallerIsAdministrator -CommandType Function, Cmdlet -ErrorAction SilentlyContinue) {
        [bool](Test-CtsGuestCallerIsAdministrator)
    }
    else {
        ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    if ($currentUserSid -and -not $callerIsAdmin -and ($allowedDirSids -notcontains $currentUserSid)) {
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
                $targetOwner = if ($callerIsAdmin) {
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
    # Planned addresses as "address/prefix"; a config without the lists (one address per family) keeps working.
    $wantV4 = if ($adapter.ipv4Addresses) { @($adapter.ipv4Addresses) } else { @("$($adapter.ipv4)/$($adapter.ipv4Prefix)") }
    $wantV6 = if ($adapter.ipv6Addresses) { @($adapter.ipv6Addresses) } elseif ($adapter.ipv6) { @("$($adapter.ipv6)/$($adapter.ipv6Prefix)") } else { @() }
    Invoke-ConfigItem -Name "Adapter:$($adapter.name)" -Get {
        $na = @(Get-NetAdapter | Where-Object { Test-OrdEq $_.MacAddress $adapter.mac })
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
        (Test-OrdEq $s.name $adapter.name) -and (Test-OrdEq $s.dhcp 'Disabled') -and -not $s.registerDns -and $s.ipv6Enabled -eq [bool]$adapter.ipv6Enabled -and
        (Test-OrdEq (Join-SortedOrdinal $s.ipv4) (Join-SortedOrdinal $wantV4)) -and (Test-OrdEq (Join-SortedOrdinal $s.ipv6) (Join-SortedOrdinal $wantV6))
    } -Set { param($s)
        if (-not (Test-OrdEq $s.name $adapter.name)) { Rename-NetAdapter -Name $s.name -NewName $adapter.name }
        $i = $s.ifIndex
        Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -Dhcp Disabled
        Set-DnsClient -InterfaceIndex $i -RegisterThisConnectionsAddress $false
        if ([bool]$adapter.ipv6Enabled) { Enable-NetAdapterBinding -Name $adapter.name -ComponentID ms_tcpip6 }
        else { Disable-NetAdapterBinding -Name $adapter.name -ComponentID ms_tcpip6 }
        # Additive for planned addresses (kept, only the missing ones are added, in plan order); only unplanned ones are removed.
        $want = @($wantV4) + @($wantV6)
        foreach ($have in @($s.ipv4) + @($s.ipv6)) {
            if (-not (Test-OrdIn $have $want)) { Remove-NetIPAddress -InterfaceIndex $i -IPAddress ($have.Split('/')[0]) -Confirm:$false }
        }
        foreach ($w in $want) {
            if (-not (Test-OrdIn $w (@($s.ipv4) + @($s.ipv6)))) {
                $parts = $w.Split('/')
                $null = New-NetIPAddress -InterfaceIndex $i -IPAddress $parts[0] -PrefixLength ([int]$parts[1]) -SkipAsSource $false
            }
        }
    }
}

# Runs after the adapter items so names and the IPv6 binding are already in place.
foreach ($learn in @($Config.interfaceLearning | Where-Object { $_ })) {
    Invoke-ConfigItem -Name "Adapter:$($learn.name):Learning" -Get {
        $na = @(Get-NetAdapter | Where-Object { Test-OrdEq $_.MacAddress $learn.mac })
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
    $plannedName = [string]$rule.name
    $plannedShown = $plannedName -replace '[^\x20-\x7E]', '?'
    # Only owned-grammar names and the management rule are ever created or replaced; a wildcard or any other name is refused.
    if ([WildcardPattern]::ContainsWildcardCharacters($plannedName) -or -not ((Test-CtsOwnedFirewallRuleName $plannedName) -or [string]::Equals($plannedName, 'ctsRel-WinRM-HTTP', [System.StringComparison]::Ordinal))) {
        Invoke-ConfigItem -Name "Firewall:$plannedShown" -Get { throw "Refusing a planned firewall rule name that is not an owned ctsRel name: $plannedShown" } -Test { param($s) $false } -Set { param($s) }
        continue
    }
    Invoke-ConfigItem -Name "Firewall:$plannedName" -Get {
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
    } -Precondition { param($s)
        # A same-name rule in another group is not this tooling's: report it, never replace it.
        if ($s.exists -and -not [string]::Equals([string]$s.group, [string]$rule.group, [System.StringComparison]::Ordinal)) {
            "Firewall rule '$($rule.name)' already exists in group '$($s.group -replace '[^\x20-\x7E]', '?')', not '$($rule.group)'; it is not replaced."
        }
    } -Test { param($s)
        $s.exists -and (Test-OrdEq $s.enabled 'True') -and [string]::Equals([string]$s.group, [string]$rule.group, [System.StringComparison]::Ordinal) -and (Test-OrdEq $s.direction $rule.direction) -and (Test-OrdEq $s.action $rule.action) -and
        (Test-OrdEq $s.profile $rule.profile) -and (Test-OrdEq $s.protocol $rule.protocol) -and
        ($null -eq $rule.localPort -or (Test-OrdEq $s.localPort $rule.localPort)) -and
        ($null -eq $rule.icmpType -or (Test-OrdEq $s.icmpType $rule.icmpType) -or ([string]$s.icmpType).StartsWith("$($rule.icmpType):", [System.StringComparison]::OrdinalIgnoreCase)) -and
        ((Test-OrdEq $s.program 'Any') -or [string]::IsNullOrWhiteSpace($s.program)) -and
        [string]::IsNullOrWhiteSpace($s.package) -and
        ((Test-OrdEq $s.service 'Any') -or [string]::IsNullOrWhiteSpace($s.service)) -and
        ((Test-OrdEq $s.interfaceAlias 'Any') -or [string]::IsNullOrWhiteSpace($s.interfaceAlias)) -and
        (Test-OrdEq $s.localAddress ((@($rule.localAddress | ForEach-Object { ConvertTo-MaskForm $_ }) | Sort-Object) -join ',')) -and
        (Test-OrdEq $s.remoteAddress ((@($rule.remoteAddress | ForEach-Object { ConvertTo-MaskForm $_ }) | Sort-Object) -join ','))
    } -Set { param($s)
        if ($s.exists) { Remove-NetFirewallRule -Name $rule.name }
        $p = @{ Name = $rule.name; DisplayName = $rule.displayName; Group = $rule.group; Direction = $rule.direction; Action = $rule.action
            Profile = $rule.profile; Protocol = $rule.protocol; LocalAddress = @($rule.localAddress); RemoteAddress = @($rule.remoteAddress); Enabled = 'True' }
        if ($rule.localPort) { $p.LocalPort = $rule.localPort }
        if ($rule.icmpType) { $p.IcmpType = $rule.icmpType }
        $null = New-NetFirewallRule @p
    }
}

if ($Config.firewall.staleRuleNames) {
    # Removes only the exact names the configuration lists (never by group, wildcard or prefix), only while they
    # are in the lab group, and never a planned rule or the management rule.
    $staleCandidates = @($Config.firewall.staleRuleNames | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $staleProtected = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ruleName in (@($Config.firewall.rules | ForEach-Object { $_.name }) + 'ctsRel-WinRM-HTTP')) { $null = $staleProtected.Add([string]$ruleName) }
    $staleGroup = [string]$Config.firewall.group
    Invoke-ConfigItem -Name 'Firewall:StaleRules' -Get {
        $present = foreach ($n in $staleCandidates) {
            if ([WildcardPattern]::ContainsWildcardCharacters($n)) { throw "Refusing a wildcard firewall rule name: $n" }
            if ($staleProtected.Contains($n)) { continue }
            if (-not (Test-CtsOwnedFirewallRuleName $n)) { throw "Refusing a firewall rule name that is not an owned ctsRel name: $($n -replace '[^\x20-\x7E]', '?')" }
            $fw = Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue
            if ($fw -and [string]::Equals([string]$fw.Group, $staleGroup, [System.StringComparison]::Ordinal)) { $n }
        }
        @($present)
    } -Test { param($s) -not $s } -Set { param($s) foreach ($n in $s) { Remove-NetFirewallRule -Name $n } }
}

if ($Config.firewall.group) {
    # Read-only drift report: a rule in the lab group that is neither planned nor listed as stale is never removed here.
    $plannedNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($ruleName in (@($Config.firewall.rules | ForEach-Object { $_.name }) + @($Config.firewall.staleRuleNames))) { $null = $plannedNames.Add([string]$ruleName) }
    $unplannedGroup = [string]$Config.firewall.group
    Invoke-ConfigItem -Name 'Firewall:UnplannedRules' -Get {
        @(Get-NetFirewallRule -Group $unplannedGroup -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name } | Where-Object { -not $plannedNames.Contains($_) })
    } -Test { param($s) -not $s } -Precondition { param($s)
        $shown = @($s | Select-Object -First 10 | ForEach-Object { $_ -replace '[^\x20-\x7E]', '?' })
        "Firewall rules in group '$unplannedGroup' are not in the plan and are not removed automatically: $($shown -join ', ')$(if (@($s).Count -gt 10) { ' (and more)' })."
    } -Set { param($s) }
}

if ($Config.crashControl) {
    $crashPath = $Config.crashControl.registryPath
    $crashWant = ConvertTo-Hashtable $Config.crashControl.values
    Invoke-ConfigItem -Name 'CrashControl' -NeedsReboot -Get { Get-RegValues $crashPath @($crashWant.Keys) } `
        -Test { param($s) foreach ($k in $crashWant.Keys) { if (-not (Test-ValueEq $s.$k $crashWant[$k])) { return $false } }; $true } `
        -Set { param($s) Set-RegValues $crashPath $crashWant }
}

if ($Config.pageFile) {
    Invoke-ConfigItem -Name 'PageFile' -NeedsReboot -Get {
        [pscustomobject]@{
            automatic = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).AutomaticManagedPagefile
            settings  = @(Get-CimInstance -ClassName Win32_PageFileSetting | ForEach-Object { "$($_.Name)|$($_.InitialSize)|$($_.MaximumSize)" })
        }
    } -Test { param($s)
        -not $s.automatic -and (Test-OrdEq (@($s.settings) -join ';') ('{0}|{1}|{2}' -f $Config.pageFile.path, $Config.pageFile.initialMB, $Config.pageFile.maximumMB))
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
        -Test { param($s) foreach ($k in $werWant.Keys) { if (-not (Test-ValueEq $s.$k $werWant[$k])) { return $false } }; $true } `
        -Set { param($s) Set-RegValues $werPath $werWant }
}

if ($Config.power) {
    Invoke-ConfigItem -Name 'PowerPlan' -Get {
        $active = (& powercfg.exe /getactivescheme) -join ' '
        $hib = Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' @('HibernateEnabled')
        [pscustomobject]@{ activeScheme = if ($active -match '([0-9a-fA-F-]{36})') { $Matches[1].ToLowerInvariant() } else { $active }; hibernateEnabled = [int]$hib.HibernateEnabled }
    } -Test { param($s) (Test-OrdEq $s.activeScheme $Config.power.schemeGuid) -and $s.hibernateEnabled -eq [int][bool]$Config.power.hibernate } -Set { param($s)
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
                foreach ($k in $wuPolicies[$i].want.Keys) { if (-not (Test-ValueEq $s.policies[$i].values.$k $wuPolicies[$i].want[$k])) { return $false } }
            }
            [string]::Equals([string]$s.startType, $wuStartType, [System.StringComparison]::Ordinal)
        } -Set { param($s)
            foreach ($p in $wuPolicies) { Set-RegValues $p.path $p.want }
            if (-not [string]::Equals([string]$s.startType, $wuStartType, [System.StringComparison]::Ordinal)) { Set-Service -Name $wuService -StartupType $wuStartType }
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
            @($required | Where-Object { $r = & $norm $_; -not ($have | Where-Object { Test-OrdEq $_ $r }) })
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
        if ($Path -notmatch '\A(HKLM|HKCU):\\(.+)\z') { throw "Unsupported time-sync activation marker path '$Path'." }
        $hive = if (Test-OrdEq $Matches[1] 'HKLM') { [Microsoft.Win32.Registry]::LocalMachine } else { [Microsoft.Win32.Registry]::CurrentUser }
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
$script:CtsGuestConfigScript = $script:CtsGuestConfigScript.Replace('#CtsHyperVHostProbe',
    "if (-not (Get-Command -Name Test-CtsGuestIsHyperVHost -CommandType Function -ErrorAction SilentlyContinue)) {`r`n$($script:CtsHyperVHostProbeScript)`r`n}`r`n$($script:CtsHyperVGuardScript)")
$script:CtsGuestConfigScript = $script:CtsGuestConfigScript.Replace('#CtsOwnedRuleName', $script:CtsOwnedRuleNameScript)
$script:CtsGuestConfigScript = $script:CtsGuestConfigScript.Replace('#CtsTimeSourceReader', $script:CtsTimeSourceReaderScript)

function Get-CtsGuestConfigScript {
    <#
    .SYNOPSIS
    Returns the guest configuration script text (param: -Config <object> [-DryRun <bool>, default $true]
    [-AllowHyperVHost <bool>, default $false]). An apply (-DryRun $false) on a Hyper-V host is refused with one
    Blocked item 'Guard:HyperVHost' before anything runs, unless -AllowHyperVHost is $true.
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
    .DESCRIPTION
    -Apply on a Hyper-V host (Test-CtsGuestIsHyperVHost) is refused before any change. -AllowHyperVHost is an explicit
    override for a deliberate configuration of a host; it is never defaulted and no provisioning code passes it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Configuration,
        [object]$GuestSession,
        [switch]$Apply,
        [switch]$AllowHyperVHost
    )
    $block = [scriptblock]::Create($script:CtsGuestConfigScript)
    $dry = -not $Apply
    $allow = [bool]$AllowHyperVHost
    if ($GuestSession) {
        $op = if ($dry) { 'GuestConfigDryRun' } else { 'GuestConfigApply' }
        return Invoke-CtsGuestCommand -GuestSession $GuestSession -ScriptBlock $block -ArgumentList @($Configuration, $dry, $allow) -Operation $op
    }
    return & $block -Config $Configuration -DryRun $dry -AllowHyperVHost $allow
}

function Clear-CtsGuestTimeSyncActivation {
    <#
    .SYNOPSIS
    Removes the guest's time-sync activation marker after a reboot and a verify in which TimeSync is Compliant.
    Throws if the marker is still from the current boot, cannot be read, or survives removal.
    .DESCRIPTION
    Only the one owned marker path (the constant of the time-sync configuration) is ever read or removed: the guest script
    embeds it and takes no path, and -ActivationRegistryPath must equal it or this throws before anything runs. On a
    Hyper-V host (see Test-CtsGuestIsHyperVHost) it throws a Blocked error before any removal unless -AllowHyperVHost, the
    same explicit override as the apply path; no provisioning code passes it.
    #>
    [CmdletBinding()]
    param(
        [object]$GuestSession,
        [Parameter(Mandatory)]$VerifyResult,
        [string]$ActivationRegistryPath = $script:CtsTimeSyncActivationRegistryPath,
        [switch]$AllowHyperVHost
    )
    $ownedPath = [string]$script:CtsTimeSyncActivationRegistryPath
    if (-not [string]::Equals($ActivationRegistryPath, $ownedPath, [System.StringComparison]::Ordinal)) {
        throw "Refusing to clear '$(Format-CtsMessageValue $ActivationRegistryPath)': only the owned time-sync activation marker '$ownedPath' is cleared."
    }
    $timeSyncItems = @($VerifyResult.items | Where-Object { [string]::Equals([string]$_.item, 'TimeSync', [System.StringComparison]::Ordinal) })
    if ($timeSyncItems.Count -ne 1 -or -not [string]::Equals([string]$timeSyncItems[0].status, 'Compliant', [System.StringComparison]::Ordinal)) {
        throw 'TimeSync must be Compliant in the post-reboot verification before its activation marker is cleared.'
    }
    $text = @'
param([bool]$AllowHyperVHost = $false)
Set-StrictMode -Off
$ErrorActionPreference = 'Stop'
$Path = '#CtsActivationPath'
#CtsHyperVHostProbe
if (-not $AllowHyperVHost -and (Test-CtsGuestApplyBlockedByHyperVHost)) {
    throw 'Blocked: this machine is a Hyper-V host (or that could not be ruled out); the time-sync activation marker was not cleared. Pass -AllowHyperVHost to override explicitly.'
}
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
    $probe = "if (-not (Get-Command -Name Test-CtsGuestIsHyperVHost -CommandType Function -ErrorAction SilentlyContinue)) {`r`n$($script:CtsHyperVHostProbeScript)`r`n}`r`n$($script:CtsHyperVGuardScript)"
    $text = $text.Replace('#CtsHyperVHostProbe', $probe).Replace('#CtsTimeSourceReader', $script:CtsTimeSourceReaderScript).Replace('#CtsActivationPath', $ownedPath.Replace("'", "''"))
    $block = [scriptblock]::Create($text)
    $allow = [bool]$AllowHyperVHost
    if ($GuestSession) {
        return Invoke-CtsGuestCommand -GuestSession $GuestSession -ScriptBlock $block -ArgumentList @($allow) -Operation 'ClearTimeSyncActivation'
    }
    return & $block -AllowHyperVHost $allow
}
