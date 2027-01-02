<#
Purpose:
    Dot-sourced helper library: test-network addressing for one or more planned addresses per test NIC and
    family (IPv4/IPv6), validation of zoned link-local literals (a link-local endpoint has no address; see
    LinkLocal.ps1), readiness (V1-V6), per-pair reachability (RCH, optional full mesh), and the
    external-connectivity isolation check (G1-G8, host rules H1-H9, cross-link gates I6-Route, I6-Active,
    I6-Mgmt, which includes the guest firewall profile state). I6-Fwd is G4 plus G5 (forwarding, advertising and router discovery disabled) and is reported
    under those rule names. The claim is narrow: no guest-configured route to off-lab destinations.
    Host-mediated network-layer paths (forwarding, proxy ARP, NAT, RRAS) and host application relays are
    accepted host-trust risk and are recorded as information. Plans are schema ctsReliability.testNetworkPlan/2
    (sorted adds, addressPlanSha256, applyPlanSha256); plan/1 is rejected. No verdicts or thresholds.
    The only mutations are guest-side (test NIC addresses and, when planned, disabling and stopping
    RemoteAccess in a guest) and only from Set-CtsTestNetwork -Apply; the host is only read.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows; loaded as part of CtsReliability.psm1 (uses
      Lab.ps1, GuestConfig.ps1, CanonicalJson.ps1 and ScenarioSchema.ps1 helpers at call time).
    - Hyper-V module and PowerShell Direct (VM-ID-bound sessions) for the live functions; every guest step is
      refused on a machine that is, or may be, a Hyper-V host (never overridable here).

Post-conditions:
    - Dot-sourcing defines functions and script constants only; it touches nothing.
    - Get-/Test- functions are read-only (a source-pinned echo and a few expected-fail echoes are the only
      traffic). Set-CtsTestNetwork changes guests only with -Apply after plan, drift and host checks; every step
      is journaled before and after, journals, plans and evidence are created new and never overwritten.
#>

# Exact Find-NetRoute "no match" outcomes captured on the lab (L0). Each entry needs provenance, tests
# and review. A failed route lookup matching no entry exactly is QueryFailed (InsufficientEvidence).
$script:CtsNoRoutePatterns = @(
    # L0/R2 2026-12-06, guests 10.0.26300.9457 (WinPS 5.1), 192.0.2.1 and 2001:db8::1: Win32 1231 (network location
    # cannot be reached). MessageId distinguishes it from other CIM failures with the generic HResult.
    # Captures: timesync-20261206T215736Z\R2-pre-*.json, R2-supplement-*.json.
    [pscustomobject]@{
        Completed = $false; ErrorType = 'Microsoft.Management.Infrastructure.CimException'; HResult = -2146233088
        NativeErrorCode = 'Failed'; CategoryReason = 'CimException'; MessageId = 'Windows System Error 1231'
    }
)

$script:CtsHostRuleSeverity = @{
    H1 = 'Block'; H2 = 'Block'; H3 = 'Info'; H4 = 'Info'; H5 = 'Block'
    H6 = 'Info'; H7 = 'Info'; H8 = 'Info'; H9 = 'Info'
}

$script:CtsIsolationProbes = @('192.0.2.1', '2001:db8::1', 'fd00:ffff::1')
$script:CtsPlanSchema = 'ctsReliability.testNetworkPlan/2'
$script:CtsTestNetworkVerifySchemaBoth = 'ctsReliability.testNetworkVerify/2'
$script:CtsTransitionalServiceStates = @('StartPending', 'StopPending', 'ContinuePending', 'PausePending', 'Paused')
$script:CtsWindowsDefaultIPv6Dns = @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3')
# Infrastructure safety limits for the reachability probes (not scenario thresholds): -Mesh is refused, before any guest call,
# when one family needs more echo pairs than CtsReachMeshMaxPairs, and no pair is started after CtsReachDeadlineSeconds.
$script:CtsReachMeshMaxPairs = 1024
$script:CtsReachDeadlineSeconds = 1800

function ConvertTo-CtsTestAddress {
    <#
    .SYNOPSIS
    Validates a canonical, unicast, non-wildcard IPv4 or IPv6 address (no brackets, scope or prefix).
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Address,
        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily
    )
    $invalid = "'$(Format-CtsMessageValue $Address)' is not a canonical non-wildcard IPv4 or IPv6 address."
    if ([string]::IsNullOrEmpty($Address) -or $Address -match '[\[\]%/\s]') { throw $invalid }
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$parsed) -or $parsed.ToString() -cne $Address) { throw $invalid }
    $bytes = $parsed.GetAddressBytes()
    if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
        $family = 'IPv4'
        if ($Address -notmatch '^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$') { throw $invalid }
        if ($bytes[0] -eq 0 -or $bytes[0] -eq 127 -or $bytes[0] -ge 224 -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254)) { throw $invalid }
    }
    elseif ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) {
        $family = 'IPv6'
        if ($parsed.IsIPv6LinkLocal -or $parsed.IsIPv6Multicast -or $parsed.IsIPv6SiteLocal -or $parsed.IsIPv4MappedToIPv6 -or $parsed.ScopeId -ne 0) { throw $invalid }
        $leadingZero = $true
        for ($i = 0; $i -lt 12; $i++) { if ($bytes[$i] -ne 0) { $leadingZero = $false; break } }
        if ($leadingZero) { throw $invalid }
    }
    else { throw $invalid }
    if ($AddressFamily -and $family -ne $AddressFamily) { throw "'$(Format-CtsMessageValue $Address)' must be an $AddressFamily address." }
    [pscustomobject]@{ AddressFamily = $family; Address = $Address; Bytes = $bytes }
}

function ConvertTo-CtsLinkLocalTarget {
    <#
    .SYNOPSIS
    Validates a canonical fe80::/64 address zoned with exactly the given interface index ("fe80::x%N").
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Address,
        [Parameter(Mandatory)][ValidateRange(1, [int]::MaxValue)][int]$InterfaceIndex
    )
    $invalid = "'$(Format-CtsMessageValue $Address)' is not a canonical link-local address zoned with interface $InterfaceIndex."
    if ($Address -cnotmatch '\Afe80:[0-9a-f:]+%[1-9][0-9]{0,9}\z') { throw $invalid }
    $bare, $zoneText = $Address.Split('%')
    $zone = 0
    if (-not [int]::TryParse($zoneText, [ref]$zone) -or $zone -ne $InterfaceIndex) { throw $invalid }
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($bare, [ref]$parsed) -or $parsed.ToString() -cne $bare) { throw $invalid }
    $bytes = $parsed.GetAddressBytes()
    if (($bytes[0..7] -join ',') -ne '254,128,0,0,0,0,0,0' -or ($bytes[8..15] -join ',') -eq '0,0,0,0,0,0,0,0') { throw $invalid }
    [pscustomobject]@{ AddressFamily = 'IPv6'; Address = $Address; BareAddress = $bare; ZoneId = $zone; Bytes = $bytes }
}

function ConvertTo-CtsIPBytes {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Address)
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$parsed)) { return $null }
    return , $parsed.GetAddressBytes()
}

function ConvertTo-CtsCanonicalFamily {
    # ValidateSet is case-insensitive and keeps the caller's casing; every later comparison is ordinal, so normalize first.
    param([Parameter(Mandatory)][string]$Value)
    foreach ($name in 'IPv4', 'IPv6', 'Both') { if ([string]::Equals($name, $Value, [System.StringComparison]::OrdinalIgnoreCase)) { return $name } }
    throw "'$(Format-CtsMessageValue $Value)' is not IPv4, IPv6 or Both."
}

function Get-CtsNetworkPrefix {
    <#
    .SYNOPSIS
    Returns the canonical network prefix text ("network/length") for an address and prefix length.
    #>
    param([Parameter(Mandatory)][string]$Address, [Parameter(Mandatory)][int]$PrefixLength)
    $bytes = ConvertTo-CtsIPBytes $Address
    if (-not $bytes -or $PrefixLength -lt 0 -or $PrefixLength -gt $bytes.Length * 8) { throw "Invalid prefix '$Address/$PrefixLength'." }
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bits = [Math]::Max(0, [Math]::Min(8, $PrefixLength - $i * 8))
        $bytes[$i] = $bytes[$i] -band [byte]((0xFF -shl (8 - $bits)) -band 0xFF)
    }
    return "$([Net.IPAddress]::new($bytes).ToString())/$PrefixLength"
}

function Test-CtsAddressInPrefix {
    param([Parameter(Mandatory)][string]$Address, [Parameter(Mandatory)][string]$Prefix)
    $parts = $Prefix.Split('/')
    if ($parts.Count -ne 2) { return $false }
    $addressBytes = ConvertTo-CtsIPBytes $Address
    $prefixBytes = ConvertTo-CtsIPBytes $parts[0]
    if (-not $addressBytes -or -not $prefixBytes -or $addressBytes.Length -ne $prefixBytes.Length) { return $false }
    $length = 0
    if (-not [int]::TryParse($parts[1], [ref]$length) -or $length -lt 0 -or $length -gt $addressBytes.Length * 8) { return $false }
    return (Get-CtsNetworkPrefix $Address $length) -eq (Get-CtsNetworkPrefix $parts[0] $length)
}

function Test-CtsSameAddress {
    param([string]$Left, [string]$Right)
    $l = $null; $r = $null
    if (-not [Net.IPAddress]::TryParse([string]$Left, [ref]$l) -or -not [Net.IPAddress]::TryParse([string]$Right, [ref]$r)) { return $false }
    return $l.Equals($r)
}

function ConvertTo-CtsMacKey {
    param([AllowNull()][string]$Mac)
    return ([string]$Mac -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
}

function Get-CtsTestLinkPrefix {
    <#
    .SYNOPSIS
    Returns the planned address, prefix length and link prefix of a topology test NIC for one family.
    #>
    param([Parameter(Mandatory)]$Nic, [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily)
    $address = if ($AddressFamily -eq 'IPv4') { [string]$Nic.IPv4Address } else { [string]$Nic.IPv6Address }
    $length = if ($AddressFamily -eq 'IPv4') { [int]$Nic.IPv4Prefix } else { [int]$Nic.IPv6Prefix }
    $address = (ConvertTo-CtsTestAddress -Address ([Net.IPAddress]::Parse($address).ToString()) -AddressFamily $AddressFamily).Address
    [pscustomobject]@{ Address = $address; PrefixLength = $length; Prefix = (Get-CtsNetworkPrefix $address $length) }
}

function Get-CtsAddressKey {
    # "address/length" with the address in canonical text; unparsable input is returned as given so it can never match.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Address, [Parameter(Mandatory)][int]$PrefixLength)
    $parsed = $null
    $text = if ([Net.IPAddress]::TryParse($Address, [ref]$parsed)) { $parsed.ToString() } else { $Address }
    return "$text/$PrefixLength"
}

function Get-CtsTestNicAddresses {
    <#
    .SYNOPSIS
    Returns the planned addresses of one topology test NIC for one family in index order, validated, as
    { Address; PrefixLength; Index; Key }. Falls back to the scalar address (index 0) for a hand-built NIC.
    #>
    param([Parameter(Mandatory)]$Nic, [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily)
    $entries = @()
    $property = $Nic.PSObject.Properties['Addresses']
    if ($property -and $null -ne $property.Value) {
        $entries = @($property.Value | Where-Object { $null -ne $_ -and (Test-CtsScnOrdinalEq $_.Family $AddressFamily) } | Sort-Object -Property { [int]$_.Index })
    }
    if ($entries.Count -eq 0 -and -not $property) {
        $one = Get-CtsTestLinkPrefix -Nic $Nic -AddressFamily $AddressFamily
        return @([pscustomobject]@{ Address = $one.Address; PrefixLength = $one.PrefixLength; Index = 0; Key = (Get-CtsAddressKey $one.Address $one.PrefixLength) })
    }
    if ($entries.Count -eq 0) { throw "Test NIC '$(Format-CtsMessageValue $Nic.Name)' has no planned $AddressFamily address." }
    $result = foreach ($e in $entries) {
        $address = (ConvertTo-CtsTestAddress -Address ([Net.IPAddress]::Parse([string]$e.Address).ToString()) -AddressFamily $AddressFamily).Address
        [pscustomobject]@{ Address = $address; PrefixLength = [int]$e.PrefixLength; Index = [int]$e.Index; Key = (Get-CtsAddressKey $address ([int]$e.PrefixLength)) }
    }
    return @($result)
}

function Resolve-CtsTestEndpoint {
    <#
    .SYNOPSIS
    Resolves the server and client test NICs and addresses of the direct link between two lab VMs for one family.
    .DESCRIPTION
    Index selects the planned address on both NICs. Scope LinkLocal (IPv6, Index 0) returns the NIC identities with
    no address: link-local literals and zones exist only on the guests and are resolved at launch.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)][string]$ServerVmName,
        [Parameter(Mandatory)][string]$ClientVmName,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
        [ValidateRange(0, 63)][int]$Index = 0,
        [ValidateSet('Routable', 'LinkLocal')][string]$Scope = 'Routable'
    )
    if ($ServerVmName -ieq $ClientVmName) { throw 'Server and client must be different lab VMs.' }
    $server = @($Topology.Vms | Where-Object { $_.Name -ieq $ServerVmName })
    $client = @($Topology.Vms | Where-Object { $_.Name -ieq $ClientVmName })
    if ($server.Count -ne 1 -or $client.Count -ne 1) { throw "Server '$ServerVmName' and client '$ClientVmName' must each be one declared lab VM." }
    $serverNic = @($server[0].TestNics | Where-Object { $_.PeerVm -ieq $client[0].Name })
    $clientNic = @($client[0].TestNics | Where-Object { $_.PeerVm -ieq $server[0].Name })
    if ($serverNic.Count -ne 1 -or $clientNic.Count -ne 1 -or $serverNic[0].Link -cne $clientNic[0].Link) {
        throw "No single direct test link joins '$ServerVmName' and '$ClientVmName'."
    }
    if ($Scope -ieq 'LinkLocal') {
        if ($AddressFamily -ine 'IPv6' -or $Index -ne 0) { throw 'Link-local scope requires IPv6 and Index 0.' }
        $serverKey = ConvertTo-CtsMacKey $serverNic[0].MacAddress
        $clientKey = ConvertTo-CtsMacKey $clientNic[0].MacAddress
        if ($serverKey.Length -ne 12 -or $clientKey.Length -ne 12 -or $serverKey -ceq $clientKey) {
            throw "Test link '$($serverNic[0].Link)' ends need two different MAC addresses."
        }
        $Scope = 'LinkLocal'
        $linkPrefix = 'fe80::/64'
        $prefixLength = 64
        $serverAddress = $null
        $clientAddress = $null
    }
    else {
        $Scope = 'Routable'
        $entries = foreach ($nic in $serverNic[0], $clientNic[0]) {
            $entry = @(Get-CtsTestNicAddresses -Nic $nic -AddressFamily $AddressFamily | Where-Object { $_.Index -eq $Index })
            if ($entry.Count -ne 1) { throw "Test NIC '$(Format-CtsMessageValue $nic.Name)' has no single planned $AddressFamily address at index $Index." }
            $entry[0]
        }
        $linkPrefix = Get-CtsNetworkPrefix $entries[0].Address $entries[0].PrefixLength
        $prefixLength = $entries[0].PrefixLength
        $serverAddress = $entries[0].Address
        $clientAddress = $entries[1].Address
        if ($linkPrefix -cne (Get-CtsNetworkPrefix $entries[1].Address $entries[1].PrefixLength)) {
            throw "Test link '$($serverNic[0].Link)' ends do not share one $AddressFamily prefix."
        }
    }
    [pscustomobject]@{
        AddressFamily = $AddressFamily
        Link          = $serverNic[0].Link
        LinkNumber    = $serverNic[0].LinkNumber
        SwitchName    = $serverNic[0].SwitchName
        LinkPrefix    = $linkPrefix
        PrefixLength  = $prefixLength
        ServerVmName  = $server[0].Name
        ClientVmName  = $client[0].Name
        ServerNic     = $serverNic[0].Name
        ClientNic     = $clientNic[0].Name
        ServerMac     = $serverNic[0].MacAddress
        ClientMac     = $clientNic[0].MacAddress
        ServerAddress = $serverAddress
        ClientAddress = $clientAddress
        Index         = $Index
        Scope         = $Scope
    }
}

function Get-CtsRouteLookupResult {
    <#
    .SYNOPSIS
    Classifies a plain Find-NetRoute record as RouteFound, NoRoute or QueryFailed, with the reason for QueryFailed.
    .DESCRIPTION
    NoRoute requires an exact match with a reviewed L0 pattern; anything unrecognized is QueryFailed.
    #>
    param([AllowNull()]$Result)
    $failed = { param($reason) [pscustomobject]@{ Outcome = 'QueryFailed'; Reason = $reason } }
    if ($null -eq $Result) { return & $failed 'No route lookup result.' }
    $routes = @(Get-CtsProp $Result 'Routes' | Where-Object { $null -ne $_ })
    $errorFields = foreach ($name in 'ErrorType', 'HResult', 'NativeErrorCode', 'CategoryReason', 'MessageId') { Get-CtsProp $Result $name }
    $hasError = @($errorFields | Where-Object { $null -ne $_ -and [string]$_ -ne '' }).Count -gt 0
    if ((Get-CtsProp $Result 'Completed') -eq $true -and -not $hasError -and $routes.Count -gt 0) {
        foreach ($route in $routes) {
            $ifIndex = 0
            if (-not [int]::TryParse([string](Get-CtsProp $route 'InterfaceIndex'), [ref]$ifIndex) -or $ifIndex -le 0) { return & $failed 'Route has no valid interface index.' }
            $source = [string](Get-CtsProp $route 'SourceAddress')
            # The guest leaves SourceAddress empty unless exactly one source address matched the route's interface.
            if ($source -eq '') { return & $failed "No unique source address on interface $ifIndex." }
            if (-not (ConvertTo-CtsIPBytes $source)) { return & $failed "Source address '$(Format-CtsMessageValue $source)' is not an IP address." }
            if (-not (ConvertTo-CtsIPBytes ([string](Get-CtsProp $route 'NextHop')))) { return & $failed "Route on interface $ifIndex has no valid next hop." }
            if ([string](Get-CtsProp $route 'DestinationPrefix') -notmatch '^[0-9A-Fa-f:.]+/\d{1,3}$') { return & $failed "Route on interface $ifIndex has no valid destination prefix." }
        }
        return [pscustomobject]@{ Outcome = 'RouteFound'; Reason = $null }
    }
    if ($routes.Count -ne 0) { return & $failed 'Route lookup returned routes with an error or incomplete result.' }
    foreach ($pattern in $script:CtsNoRoutePatterns) {
        $match = $true
        foreach ($name in 'Completed', 'ErrorType', 'HResult', 'NativeErrorCode', 'CategoryReason', 'MessageId') {
            if ([string](Get-CtsProp $Result $name) -cne [string](Get-CtsProp $pattern $name)) { $match = $false; break }
        }
        if ($match) { return [pscustomobject]@{ Outcome = 'NoRoute'; Reason = $null } }
    }
    return & $failed 'Route lookup did not give a recognized no-route outcome.'
}

function ConvertTo-CtsRouteLookupOutcome {
    <#
    .SYNOPSIS
    Classifies a plain Find-NetRoute record as RouteFound, NoRoute or QueryFailed.
    #>
    param([AllowNull()]$Result)
    return (Get-CtsRouteLookupResult -Result $Result).Outcome
}

# Read-only guest observation. Mode Observe collects the isolation and readiness evidence; mode Reach
# checks one peer from one test NIC. Section errors carry type and codes only, never message text.
$script:CtsTestNetworkGuestScript = {
    param([string]$Mode, [string]$FirewallScript, $FirewallConfig, [string[]]$Probes, [string]$NicMac, [string]$PeerAddress, [int]$TimeoutMs, [string]$SourceAddress = '', [string[]]$PinnedProbes = @(), [string[]]$ActiveProbes = @())
    Set-StrictMode -Off
    $ErrorActionPreference = 'Stop'
    function Read-Section([scriptblock]$Body) {
        try { [pscustomobject]@{ Ok = $true; Data = @(& $Body) } }
        catch {
            $ex = $_.Exception
            $native = $null
            if ($ex.PSObject.Properties['NativeErrorCode']) { $native = [string]$ex.NativeErrorCode }
            [pscustomobject]@{
                Ok = $false; Data = @(); ErrorType = $ex.GetType().FullName; HResult = $ex.HResult
                NativeErrorCode = $native; CategoryReason = [string]$_.CategoryInfo.Reason
            }
        }
    }
    function Get-RouteRecord([string]$Destination, [string]$Source = '') {
        # Locals here and in the nested blocks must not reuse a parameter name: names are case-insensitive, and a
        # [string] parameter would silently turn an assigned array into a string.
        $record = [ordered]@{ Destination = $Destination; Source = $Source; Completed = $false; Routes = @(); ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null; MessageId = $null }
        try {
            $out = if ($Source) { @(Find-NetRoute -LocalIPAddress $Source -RemoteIPAddress $Destination -ErrorAction Stop) } else { @(Find-NetRoute -RemoteIPAddress $Destination -ErrorAction Stop) }
            $sources = @($out | Where-Object { $_.PSObject.Properties['IPAddress'] -and -not $_.PSObject.Properties['DestinationPrefix'] })
            $record.Routes = @($out | Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | ForEach-Object {
                    $index = $_.InterfaceIndex
                    $routeSources = @($sources | Where-Object { $_.InterfaceIndex -eq $index })
                    [pscustomobject]@{
                        InterfaceIndex = [int]$_.InterfaceIndex; InterfaceAlias = [string]$_.InterfaceAlias
                        DestinationPrefix = [string]$_.DestinationPrefix; NextHop = [string]$_.NextHop
                        SourceAddress = if ($routeSources.Count -eq 1) { [string]$routeSources[0].IPAddress } else { $null }
                    }
                })
            $record.Completed = $true
        }
        catch {
            $ex = $_.Exception
            $record.ErrorType = $ex.GetType().FullName; $record.HResult = $ex.HResult
            if ($ex.PSObject.Properties['NativeErrorCode']) { $record.NativeErrorCode = [string]$ex.NativeErrorCode }
            $record.CategoryReason = [string]$_.CategoryInfo.Reason
            if ($ex.PSObject.Properties['MessageId']) { $record.MessageId = [string]$ex.MessageId }
        }
        [pscustomobject]$record
    }
    function Invoke-PingExe([string[]]$Arguments) {
        # The full path, so that nothing earlier on the guest's PATH or command table can stand in for ping.exe.
        $path = Join-Path $env:SystemRoot 'System32\PING.EXE'
        $lines = @(& $path @Arguments 2>&1 | ForEach-Object { [string]$_ })
        [pscustomobject]@{ Lines = $lines; ExitCode = [int]$LASTEXITCODE }
    }
    function Send-ApiEcho([Net.IPAddress]$Peer, [int]$Milliseconds) {
        $ping = [Net.NetworkInformation.Ping]::new()
        try {
            $reply = $ping.Send($Peer, $Milliseconds)
            [pscustomobject]@{ Status = [string]$reply.Status }
        }
        finally { $ping.Dispose() }
    }
    function Invoke-ApiEchoProbe([string]$Peer, [int]$Milliseconds) {
        # Unforced echo through the .NET ping API: the result is an IPStatus value, never localized text. Only a clear
        # outcome counts; any other status (for example a send failure) throws so the caller records no usable result.
        $p = $null
        if (-not [Net.IPAddress]::TryParse($Peer, [ref]$p)) { throw 'The echo peer is not an IP address.' }
        try { $echo = Send-ApiEcho $p ([Math]::Max(1, $Milliseconds)) }
        catch {
            # Win32 1231 (network unreachable) means the guest has no path to the peer, so it is a definite no-reply.
            # Every other failure stays unusable. This never replaces the route evidence, which is judged separately.
            for ($ex = $_.Exception; $ex; $ex = $ex.InnerException) {
                if ($ex -is [ComponentModel.Win32Exception] -and $ex.NativeErrorCode -eq 1231) {
                    return [pscustomobject]@{ Replied = $false; Status = 'NetworkUnreachable'; ExitCode = $null }
                }
            }
            throw
        }
        $status = if ($null -ne $echo) { [string]$echo.Status } else { '' }
        $definiteNoReply = @('TimedOut', 'DestinationNetworkUnreachable', 'DestinationHostUnreachable', 'DestinationUnreachable', 'DestinationProhibited', 'TtlExpired', 'TimeExceeded')
        if ($status -cne 'Success' -and $definiteNoReply -cnotcontains $status) { throw 'The echo API gave no usable status.' }
        [pscustomobject]@{ Replied = ($status -ceq 'Success'); Status = $status; ExitCode = $null }
    }
    function Invoke-EchoProbe([string]$Source, [string]$Peer, [int]$Milliseconds) {
        # Forced-source echo only: ping.exe is the only way to force the source address, and its text is localized. Addresses
        # are parsed before they reach its argv. Unforced echoes use Invoke-ApiEchoProbe. TextParsed says whether the
        # wording of ping.exe is known (English UI culture); with another culture a missing reply is not evidence.
        $s = $null; $p = $null
        if (-not [Net.IPAddress]::TryParse($Peer, [ref]$p)) { throw 'The echo peer is not an IP address.' }
        $arguments = [System.Collections.Generic.List[string]]::new()
        $arguments.Add($(if ($p.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { '-6' } else { '-4' }))
        if (-not $Source -or -not [Net.IPAddress]::TryParse($Source, [ref]$s) -or $s.AddressFamily -ne $p.AddressFamily) { throw 'The echo source is not an address of the peer family.' }
        $arguments.Add('-S'); $arguments.Add($s.ToString())
        $arguments.Add('-n'); $arguments.Add('1'); $arguments.Add('-w'); $arguments.Add([string][Math]::Max(1, $Milliseconds)); $arguments.Add($p.ToString())
        $culture = [string][Globalization.CultureInfo]::CurrentUICulture.Name
        $english = $culture -ceq '' -or $culture -ceq 'en' -or $culture.StartsWith('en-', [StringComparison]::Ordinal)
        $run = Invoke-PingExe $arguments.ToArray()
        $lines = @($run.Lines)
        $exit = [int]$run.ExitCode
        # A reply line names the peer as the replying host ("<peer>: ..."; some locales put a space before the colon); an unreachable report names the local host.
        $replyLine = @($lines | Where-Object {
                $named = $false
                foreach ($m in [regex]::Matches($_, '(?<![0-9A-Fa-f:.])([0-9A-Fa-f:.]{2,})\s*:(?=\s|$)')) {
                    if ([string]::Equals($m.Groups[1].Value, $p.ToString(), [StringComparison]::OrdinalIgnoreCase)) { $named = $true }
                }
                $named
            })
        $reply = $exit -eq 0 -and $replyLine.Count -ge 1
        if ($reply -and $p.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { $reply = @($replyLine | Where-Object { $_ -match '(?i)\bTTL\s*[=:]\s*\d+' }).Count -ge 1 }
        elseif ($reply) {
            # IPv6 replies carry no TTL: refuse any failure report, and require the reply line's time field ("time=3ms", "time<1ms"), which has the same form in every locale.
            if (@($lines | Where-Object { $_ -match '(?i)unreachable|expired|timed out|time out|general failure|transmit failed' }).Count -ge 1) { $reply = $false }
            else { $reply = @($replyLine | Where-Object { $_ -match '[=<]\s*\d+\s*[A-Za-z]' }).Count -ge 1 }
        }
        [pscustomobject]@{ Replied = [bool]$reply; ExitCode = $exit; TextParsed = [bool]$english; Culture = $culture }
    }
    $result = [ordered]@{ ComputerName = $env:COMPUTERNAME; CapturedUtc = [DateTime]::UtcNow.ToString('o'); Mode = $Mode }
    if ($Mode -eq 'Reach') {
        $result.Adapter = Read-Section {
            Get-NetAdapter -IncludeHidden | Where-Object { (([string]$_.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq $NicMac } |
                ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; ifIndex = [int]$_.ifIndex } }
        }
        $result.Route = Get-RouteRecord $PeerAddress $SourceAddress
        $result.Ping = Read-Section {
            $target = $null
            if (-not [Net.IPAddress]::TryParse($PeerAddress, [ref]$target)) { throw 'The reachability peer is not an IP address.' }
            if ($SourceAddress) {
                $echo = Invoke-EchoProbe $SourceAddress $target.ToString() $TimeoutMs
                [pscustomobject]@{ StatusCode = $(if ($echo.Replied) { 0 } else { -1 }); ProtocolAddress = $(if ($echo.Replied) { $target.ToString() } else { '' }); ExitCode = $echo.ExitCode; TextParsed = $echo.TextParsed; Culture = $echo.Culture }
            }
            else {
                $p = @(Get-CimInstance -ClassName Win32_PingStatus -Filter "Address='$($target.ToString())' AND Timeout=$([int]$TimeoutMs)")
                foreach ($item in $p) { [pscustomobject]@{ StatusCode = $item.StatusCode; ProtocolAddress = [string]$item.ProtocolAddress } }
            }
        }
        $result.Neighbor = Read-Section {
            Get-NetNeighbor -IPAddress $PeerAddress | ForEach-Object {
                [pscustomobject]@{ InterfaceIndex = [int]$_.InterfaceIndex; IPAddress = [string]$_.IPAddress; State = [string]$_.State }
            }
        }
        return [pscustomobject]$result
    }
    $result.Adapters = Read-Section {
        Get-NetAdapter -IncludeHidden | ForEach-Object {
            [pscustomobject]@{
                Name = [string]$_.Name; Description = [string]$_.InterfaceDescription; ifIndex = [int]$_.ifIndex
                MacAddress = (([string]$_.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
                Status = [string]$_.Status; InterfaceType = [int]$_.InterfaceType; Hidden = [bool]$_.Hidden
            }
        }
    }
    $result.IpInterfaces = Read-Section {
        Get-NetIPInterface -IncludeAllCompartments | ForEach-Object {
            [pscustomobject]@{
                InterfaceIndex = [int]$_.InterfaceIndex; InterfaceAlias = [string]$_.InterfaceAlias; AddressFamily = [string]$_.AddressFamily
                Forwarding = [string]$_.Forwarding; Advertising = [string]$_.Advertising; RouterDiscovery = [string]$_.RouterDiscovery
                Dhcp = [string]$_.Dhcp; ManagedAddressConfiguration = [string]$_.ManagedAddressConfiguration
                OtherStatefulConfiguration = [string]$_.OtherStatefulConfiguration; ConnectionState = [string]$_.ConnectionState
            }
        }
    }
    $result.Addresses = Read-Section {
        Get-NetIPAddress -IncludeAllCompartments | ForEach-Object {
            [pscustomobject]@{
                InterfaceIndex = [int]$_.InterfaceIndex; InterfaceAlias = [string]$_.InterfaceAlias; AddressFamily = [string]$_.AddressFamily
                IPAddress = [string]$_.IPAddress; PrefixLength = [int]$_.PrefixLength; PrefixOrigin = [string]$_.PrefixOrigin
                SuffixOrigin = [string]$_.SuffixOrigin; AddressState = [string]$_.AddressState
            }
        }
    }
    $result.Routes = Read-Section {
        foreach ($store in 'ActiveStore', 'PersistentStore') {
            Get-NetRoute -PolicyStore $store -IncludeAllCompartments -ErrorAction SilentlyContinue -ErrorVariable routeErrors | ForEach-Object {
                [pscustomobject]@{
                    Store = $store; InterfaceIndex = [int]$_.InterfaceIndex; InterfaceAlias = [string]$_.InterfaceAlias
                    AddressFamily = [string]$_.AddressFamily; DestinationPrefix = [string]$_.DestinationPrefix; NextHop = [string]$_.NextHop
                    Protocol = [string]$_.Protocol; Publish = [string]$_.Publish
                }
            }
            if ($store -eq 'ActiveStore' -and $routeErrors) { throw $routeErrors[0] }
        }
    }
    $result.Dns = Read-Section {
        Get-DnsClientServerAddress | ForEach-Object {
            $entry = $_
            foreach ($server in @($entry.ServerAddresses)) { [pscustomobject]@{ InterfaceIndex = [int]$entry.InterfaceIndex; AddressFamily = [int]$entry.AddressFamily; Server = [string]$server } }
        }
    }
    $result.Ipv6Bindings = Read-Section {
        Get-NetAdapterBinding -ComponentID ms_tcpip6 -IncludeHidden | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = [bool]$_.Enabled } }
    }
    $result.NdRules = Read-Section {
        Get-NetFirewallRule -Name 'CoreNet-ICMP6-NDA-In', 'CoreNet-ICMP6-NDS-In' | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled } }
    }
    $result.Firewall = Read-Section {
        if ($FirewallScript) {
            $report = & ([scriptblock]::Create($FirewallScript)) -Config $FirewallConfig -DryRun $true
            foreach ($item in @($report.items)) { [pscustomobject]@{ Item = [string]$item.item; Status = [string]$item.status } }
        }
    }
    $result.Probes = @(foreach ($probe in $Probes) { Get-RouteRecord $probe })
    # Source-pinned lookups run only for a source that is assigned on this guest: nothing can egress from an address
    # that does not exist, so an unassigned source (before the apply) is recorded as Skipped, not as a failed lookup.
    # Only ObjectNotFound proves that. Any other error is a failed lookup, which the I6-Route gate must see.
    $result.PinnedProbes = @(foreach ($pair in $PinnedProbes) {
            $parts = ([string]$pair).Split('|')
            $assigned = $false
            $failure = $null
            try { $assigned = @(Get-NetIPAddress -IPAddress $parts[0] -ErrorAction Stop).Count -gt 0 }
            catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { $failure = $_ } }
            if ($parts.Count -ne 2) { [pscustomobject]@{ Destination = ''; Source = ''; Skipped = $true; Completed = $false; Routes = @() } }
            elseif ($failure) {
                # No MessageId, so this record can never match a reviewed NoRoute pattern.
                [pscustomobject]@{ Destination = $parts[1]; Source = $parts[0]; Skipped = $false; Completed = $false; Routes = @(); ErrorType = $failure.Exception.GetType().FullName; HResult = $failure.Exception.HResult; CategoryReason = [string]$failure.CategoryInfo.Reason }
            }
            elseif (-not $assigned) { [pscustomobject]@{ Destination = $parts[1]; Source = $parts[0]; Skipped = $true; Completed = $false; Routes = @() } }
            else { $record = Get-RouteRecord $parts[1] $parts[0]; $record | Add-Member -NotePropertyName Skipped -NotePropertyValue $false -PassThru }
        })
    $result.ActiveProbes = @(foreach ($destination in $ActiveProbes) {
            try { $echo = Invoke-ApiEchoProbe $destination 1000; [pscustomobject]@{ Destination = $destination; Ok = $true; Replied = $echo.Replied; ExitCode = $echo.ExitCode } }
            catch { [pscustomobject]@{ Destination = $destination; Ok = $false; Replied = $false; ExitCode = $null } }
        })
    $result.FirewallRules = Read-Section {
        # Every enabled inbound allow rule with its protocol, local ports and remote scope, from ActiveStore so that
        # policy and dynamic rules are included. A rule with no filter row is recorded as admitting everything, which is
        # the conservative reading for the static I6-Mgmt gate.
        $ports = @{}
        foreach ($f in @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore)) { $ports[[string]$f.InstanceID] = $f }
        $addresses = @{}
        foreach ($f in @(Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore)) { $addresses[[string]$f.InstanceID] = $f }
        foreach ($rule in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow)) {
            $id = [string]$rule.InstanceID
            $pf = $ports[$id]; $af = $addresses[$id]
            [pscustomobject]@{
                Name = [string]$rule.Name
                Protocol = $(if ($pf) { [string]$pf.Protocol } else { 'Any' })
                LocalPort = @(if ($pf) { @($pf.LocalPort) | ForEach-Object { [string]$_ } } else { 'Any' })
                RemoteAddress = @(if ($af) { @($af.RemoteAddress) | ForEach-Object { [string]$_ } } else { 'Any' })
            }
        }
    }
    $result.FirewallProfiles = Read-Section {
        foreach ($fwProfile in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
            [pscustomobject]@{
                Name = [string]$fwProfile.Name; Enabled = [string]$fwProfile.Enabled; DefaultInboundAction = [string]$fwProfile.DefaultInboundAction
                DisabledInterfaceAliases = @($fwProfile.DisabledInterfaceAliases | Where-Object { $_ } | ForEach-Object { [string]$_ })
            }
        }
    }
    $result.RemoteAccess = Read-Section {
        if (-not (Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteAccess')) { return [pscustomobject]@{ Present = $false; Services = @() } }
        $depth = @{}
        $services = @{}
        function Visit($service, [int]$level) {
            if (-not $depth.ContainsKey($service.Name) -or $depth[$service.Name] -lt $level) {
                $depth[$service.Name] = $level
                $services[$service.Name] = $service
                foreach ($child in @($service.DependentServices)) { Visit $child ($level + 1) }
            }
        }
        Visit (Get-Service -Name RemoteAccess) 0
        $records = foreach ($name in $depth.Keys) {
            $config = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
            $delayed = if ($config.PSObject.Properties['DelayedAutostart']) { [int]$config.DelayedAutostart } else { 0 }
            [pscustomobject]@{ Name = [string]$name; Status = [string]$services[$name].Status; Start = [int]$config.Start; DelayedAutostart = $delayed; Depth = [int]$depth[$name] }
        }
        [pscustomobject]@{ Present = $true; Services = @($records | Sort-Object -Property @{ Expression = 'Depth'; Descending = $true }, Name) }
    }
    $result.Loopback = Read-Section {
        [pscustomobject]@{
            IPv4 = [int][Net.NetworkInformation.NetworkInterface]::LoopbackInterfaceIndex
            IPv6 = [int][Net.NetworkInformation.NetworkInterface]::IPv6LoopbackInterfaceIndex
        }
    }
    [pscustomobject]$result
}

# Mutating guest step: one GR1 (RemoteAccess) or one address step per invocation, so the host can
# journal an intent before and a result after every step. Refused means nothing was changed.
$script:CtsTestNetworkApplyScript = {
    param($Step, [int]$TimeoutSeconds, [string]$HostProbeScript, [string]$HostGuardScript)
    Set-StrictMode -Off
    $ErrorActionPreference = 'Stop'
    $mutated = $false
    function Get-ServiceState {
        $depth = @{}; $services = @{}
        function Visit($service, [int]$level) {
            if (-not $depth.ContainsKey($service.Name) -or $depth[$service.Name] -lt $level) {
                $depth[$service.Name] = $level; $services[$service.Name] = $service
                foreach ($child in @($service.DependentServices)) { Visit $child ($level + 1) }
            }
        }
        Visit (Get-Service -Name RemoteAccess) 0
        foreach ($name in $depth.Keys) {
            $config = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
            $delayed = if ($config.PSObject.Properties['DelayedAutostart']) { [int]$config.DelayedAutostart } else { 0 }
            [pscustomobject]@{ Name = [string]$name; Status = [string](Get-Service -Name $name).Status; Start = [int]$config.Start; DelayedAutostart = $delayed }
        }
    }
    function Get-FamilyAddresses([int]$Index, [string]$Family) {
        $keys = [System.Collections.Generic.List[string]]::new()
        foreach ($entry in @(Get-NetIPAddress -InterfaceIndex $Index -AddressFamily $Family -ErrorAction SilentlyContinue)) {
            $ip = [Net.IPAddress]::Parse($entry.IPAddress)
            if ($ip.IsIPv6LinkLocal -or ($Family -eq 'IPv4' -and $entry.IPAddress -like '169.254.*')) { continue }
            $keys.Add("$($ip.ToString())/$($entry.PrefixLength)")
        }
        $keys.Sort([System.StringComparer]::Ordinal)
        return $keys.ToArray()
    }
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
        # Fail closed before any change: a Hyper-V host (or a machine that cannot be ruled out) is never reconfigured here.
        if (-not $HostProbeScript -or -not $HostGuardScript) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'The Hyper-V host guard was not supplied.' } }
        if (-not (Get-Command -Name Test-CtsGuestIsHyperVHost -CommandType Function -ErrorAction SilentlyContinue)) { . ([scriptblock]::Create($HostProbeScript)) }
        . ([scriptblock]::Create($HostGuardScript))
        if (Test-CtsGuestApplyBlockedByHyperVHost) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'This machine is a Hyper-V host or that could not be ruled out.' } }
        if ($Step.kind -eq 'GR1') {
            $now = @(Get-ServiceState)
            $planned = @($Step.services)
            $nowKey = ($now | Sort-Object Name | ForEach-Object { "$($_.Name)|$($_.Status)|$($_.Start)|$($_.DelayedAutostart)" }) -join ';'
            $planKey = ($planned | Sort-Object Name | ForEach-Object { "$($_.Name)|$($_.Status)|$($_.Start)|$($_.DelayedAutostart)" }) -join ';'
            if ($nowKey -cne $planKey) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'RemoteAccess or a dependent changed since the plan.'; Before = $now; After = $now } }
            if ($Step.disable) { $mutated = $true; Set-Service -Name RemoteAccess -StartupType Disabled }
            foreach ($name in @($Step.dependentsToStop)) { $mutated = $true; Stop-Service -Name $name }
            if ($Step.stopRemoteAccess) { $mutated = $true; Stop-Service -Name RemoteAccess }
            do {
                $after = @(Get-ServiceState)
                $ra = @($after | Where-Object Name -eq 'RemoteAccess')[0]
                $ok = $ra.Status -eq 'Stopped' -and $ra.Start -eq 4
                foreach ($name in @($Step.dependentsToStop)) { if (@($after | Where-Object { $_.Name -eq $name -and $_.Status -eq 'Stopped' }).Count -ne 1) { $ok = $false } }
                foreach ($prior in $planned) {
                    if ($prior.Name -eq 'RemoteAccess') { continue }
                    $current = @($after | Where-Object Name -eq $prior.Name)
                    if ($current.Count -ne 1 -or $current[0].Start -ne $prior.Start -or $current[0].DelayedAutostart -ne $prior.DelayedAutostart) { $ok = $false }
                }
                if ($ok) { return [pscustomobject]@{ Outcome = 'Completed'; Detail = $null; Before = $now; After = $after } }
                Start-Sleep -Milliseconds 500
            } while ([DateTime]::UtcNow -lt $deadline)
            return [pscustomobject]@{ Outcome = 'Unknown'; Detail = 'RemoteAccess final condition was not reached in time.'; Before = $now; After = $after }
        }
        if ($Step.kind -eq 'Address') {
            $adapter = @(Get-NetAdapter -IncludeHidden | Where-Object { (([string]$_.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq $Step.mac })
            if ($adapter.Count -ne 1 -or $adapter[0].Name -cne $Step.nicName) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'Test NIC by MAC is missing, duplicated or renamed.' } }
            $index = [int]$adapter[0].ifIndex
            $family = [string]$Step.addressFamily
            if ($family -cne 'IPv4' -and $family -cne 'IPv6') { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'Unknown address family.' } }
            $before = @(Get-FamilyAddresses $index $family)
            if (($before -join ';') -cne (@($Step.before) -join ';')) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'Test NIC addresses changed since the plan.'; Before = $before } }
            # The step is validated and its expected set recomputed here, so a tampered or inconsistent step changes nothing.
            if (-not $Step.PSObject.Properties['adds']) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'The step carries no adds list.'; Before = $before } }
            $adds = @($Step.adds)
            $removes = @($Step.remove)
            $limit = if ($family -ceq 'IPv4') { 24 } else { 64 }
            $addKeys = [System.Collections.Generic.List[string]]::new()
            $addAddresses = [System.Collections.Generic.List[string]]::new()
            if ($adds.Count -gt $limit) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'The step adds more addresses than the family allows.'; Before = $before } }
            foreach ($a in $adds) {
                $ip = $null
                $length = 0
                if ($null -eq $a -or -not [Net.IPAddress]::TryParse([string]$a.address, [ref]$ip) -or -not [int]::TryParse([string]$a.prefixLength, [ref]$length)) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'An address in the step is not valid.'; Before = $before } }
                $isV6 = $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6
                $maximum = if ($isV6) { 128 } else { 32 }
                # Same policy as the planner's address validation: canonical, unicast, no scope, no loopback, link-local, site-local, mapped or wildcard address.
                $bytes = $ip.GetAddressBytes()
                $assignable = $isV6 -eq ($family -ceq 'IPv6') -and $length -ge 1 -and $length -le $maximum -and ([string]$a.address) -notmatch '[\[\]%/\s]' -and $ip.ToString() -ceq [string]$a.address
                if ($assignable -and $isV6) {
                    $leadingZero = $true
                    for ($i = 0; $i -lt 12; $i++) { if ($bytes[$i] -ne 0) { $leadingZero = $false; break } }
                    if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6Multicast -or $ip.IsIPv6SiteLocal -or $ip.IsIPv4MappedToIPv6 -or $ip.ScopeId -ne 0 -or $leadingZero) { $assignable = $false }
                }
                elseif ($assignable -and ($bytes[0] -eq 0 -or $bytes[0] -eq 127 -or $bytes[0] -ge 224 -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254))) { $assignable = $false }
                # The address plan only emits 192.168.0.0/16 (IPv4) and fd00::/8 (IPv6) test addresses.
                if ($assignable -and -not ($isV6 -and $bytes[0] -eq 0xfd) -and -not (-not $isV6 -and $bytes[0] -eq 192 -and $bytes[1] -eq 168)) { $assignable = $false }
                if (-not $assignable) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'An address in the step is not an assignable test address.'; Before = $before } }
                if ($addAddresses.Contains($ip.ToString())) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'The step adds the same address more than once.'; Before = $before } }
                $addAddresses.Add($ip.ToString())
                $addKeys.Add("$($ip.ToString())/$length")
            }
            $removeKeys = [System.Collections.Generic.List[string]]::new()
            foreach ($r in $removes) {
                $ip = $null
                if (-not [Net.IPAddress]::TryParse([string]$r, [ref]$ip)) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'A removal in the step is not an IP address.'; Before = $before } }
                $removeKeys.Add($ip.ToString())
            }
            # Every removal must be an observed address of this NIC and family.
            $beforeAddresses = @($before | ForEach-Object { $_.Substring(0, $_.LastIndexOf('/')) })
            foreach ($address in $removeKeys) {
                if ($beforeAddresses -cnotcontains $address) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'A removal in the step is not an address of the test NIC.'; Before = $before } }
            }
            # An add may share an address with the observed set only when that address is removed first.
            foreach ($key in $before) {
                $beforeAddress = $key.Substring(0, $key.LastIndexOf('/'))
                if ($addAddresses.Contains($beforeAddress) -and -not $removeKeys.Contains($beforeAddress)) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'The step adds an address that is already present.'; Before = $before } }
            }
            $expectedKeys = [System.Collections.Generic.List[string]]::new()
            foreach ($key in $before) { if (-not $removeKeys.Contains($key.Substring(0, $key.LastIndexOf('/')))) { $expectedKeys.Add($key) } }
            foreach ($key in $addKeys) { if (-not $expectedKeys.Contains($key)) { $expectedKeys.Add($key) } }
            $expectedKeys.Sort([System.StringComparer]::Ordinal)
            if ($expectedKeys.Count -eq 0) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'The expected address set is empty.'; Before = $before } }
            if ($expectedKeys.Count -gt $limit) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'The expected address set is larger than the family allows.'; Before = $before } }
            if (($expectedKeys.ToArray() -join ';') -cne (@($Step.expected) -join ';')) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'The step expected set does not follow from its before, remove and adds.'; Before = $before } }
            $addKeys.Sort([System.StringComparer]::Ordinal)
            foreach ($address in $removeKeys) { $mutated = $true; Remove-NetIPAddress -InterfaceIndex $index -IPAddress $address -Confirm:$false }
            foreach ($key in $addKeys) {
                $at = $key.LastIndexOf('/')
                $mutated = $true
                $null = New-NetIPAddress -InterfaceIndex $index -IPAddress $key.Substring(0, $at) -PrefixLength ([int]$key.Substring($at + 1))
            }
            do {
                $after = @(Get-FamilyAddresses $index $family)
                $ok = ($after -join ';') -ceq ($expectedKeys.ToArray() -join ';')
                if ($ok) {
                    # Every expected address must be Preferred (duplicate detection finished), not merely present.
                    $states = @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily $family -ErrorAction SilentlyContinue)
                    foreach ($key in $expectedKeys) {
                        $at = $key.LastIndexOf('/')
                        $text = $key.Substring(0, $at)
                        $match = @($states | Where-Object { ([Net.IPAddress]::Parse($_.IPAddress)).ToString() -ceq $text -and [string]$_.AddressState -ceq 'Preferred' })
                        if ($match.Count -lt 1) { $ok = $false; break }
                    }
                }
                if ($ok) { return [pscustomobject]@{ Outcome = 'Completed'; Detail = $null; Before = $before; After = $after } }
                Start-Sleep -Milliseconds 500
            } while ([DateTime]::UtcNow -lt $deadline)
            return [pscustomobject]@{ Outcome = 'Unknown'; Detail = 'Planned addresses were not Preferred in time.'; Before = $before; After = $after }
        }
        return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'Unknown step kind.' }
    }
    catch {
        $outcome = if ($mutated) { 'Unknown' } else { 'Refused' }
        return [pscustomobject]@{ Outcome = $outcome; Detail = $_.Exception.GetType().FullName }
    }
}

function Read-CtsHostSection {
    param([Parameter(Mandatory)][scriptblock]$Body)
    try { [pscustomobject]@{ Ok = $true; Data = @(& $Body) } }
    catch {
        $ex = $_.Exception
        [pscustomobject]@{ Ok = $false; Data = @(); ErrorType = $ex.GetType().FullName; HResult = $ex.HResult; CategoryReason = [string]$_.CategoryInfo.Reason }
    }
}

function Get-CtsTestNetworkHostObservation {
    <#
    .SYNOPSIS
    Reads Hyper-V switch/VM attachment state and host network state relevant to the lab. Read-only.
    #>
    param([Parameter(Mandatory)]$Topology)
    $ErrorActionPreference = 'Stop'
    $alias = "vEthernet ($($Topology.Management.SwitchName))"
    [pscustomobject]@{
        HostName      = $env:COMPUTERNAME
        CapturedUtc   = [DateTime]::UtcNow.ToString('o')
        MgmtAlias     = $alias
        Switches      = Read-CtsHostSection { Get-VMSwitch | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; SwitchType = [string]$_.SwitchType; NetAdapterInterfaceDescription = [string]$_.NetAdapterInterfaceDescription } } }
        VmAdapters    = Read-CtsHostSection {
            Get-VMNetworkAdapter -All | ForEach-Object {
                [pscustomobject]@{ VMName = [string]$_.VMName; VMId = [string]$_.VMId; IsManagementOs = [bool]$_.IsManagementOs; SwitchName = [string]$_.SwitchName; MacAddress = (ConvertTo-CtsMacKey $_.MacAddress); Name = [string]$_.Name }
            }
        }
        Vms           = Read-CtsHostSection { Get-VM | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Id = [string]$_.Id; State = [string]$_.State } } }
        MgmtAddresses = Read-CtsHostSection { Get-NetIPAddress -InterfaceAlias $alias | ForEach-Object { [pscustomobject]@{ AddressFamily = [string]$_.AddressFamily; IPAddress = [string]$_.IPAddress; PrefixLength = [int]$_.PrefixLength } } }
        Forwarding    = Read-CtsHostSection { Get-NetIPInterface -InterfaceAlias $alias | ForEach-Object { [pscustomobject]@{ AddressFamily = [string]$_.AddressFamily; Forwarding = [string]$_.Forwarding } } }
        Bridge        = Read-CtsHostSection {
            $null = Get-NetAdapter -Name $alias -IncludeHidden
            # Only the CIM "no matching binding" result means the bridge is absent; any other error makes H5 unavailable.
            $bindings = @(Get-NetAdapterBinding -Name $alias -ComponentID ms_bridge -IncludeHidden -ErrorAction SilentlyContinue -ErrorVariable bindingErrors)
            foreach ($e in @($bindingErrors)) {
                if ($e.FullyQualifiedErrorId -notlike 'CmdletizationQuery_NotFound,*' -or [string]$e.CategoryInfo.Category -ne 'ObjectNotFound') { throw $e }
            }
            $bindings | ForEach-Object { [pscustomobject]@{ Enabled = [bool]$_.Enabled } }
        }
        Nat           = Read-CtsHostSection { Get-NetNat | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; InternalIPInterfaceAddressPrefix = [string]$_.InternalIPInterfaceAddressPrefix } } }
        Routes        = Read-CtsHostSection {
            Get-NetRoute | Where-Object { [string]$_.Publish -ne 'No' -or $_.InterfaceAlias -eq $alias } | ForEach-Object {
                [pscustomobject]@{ InterfaceAlias = [string]$_.InterfaceAlias; DestinationPrefix = [string]$_.DestinationPrefix; NextHop = [string]$_.NextHop; Publish = [string]$_.Publish }
            }
        }
        PortProxy     = Read-CtsHostSection {
            $root = 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy'
            if (Test-Path -LiteralPath $root) {
                Get-ChildItem -LiteralPath $root -Recurse | ForEach-Object {
                    $key = $_
                    foreach ($name in @($key.GetValueNames())) { [pscustomobject]@{ Key = [string]$key.Name; Name = [string]$name; Value = [string]$key.GetValue($name) } }
                }
            }
        }
        RemoteAccess  = Read-CtsHostSection {
            $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\RemoteAccess'
            if (Test-Path -LiteralPath $path) {
                $config = Get-ItemProperty -LiteralPath $path
                $delayed = if ($config.PSObject.Properties['DelayedAutostart']) { [int]$config.DelayedAutostart } else { 0 }
                [pscustomobject]@{ Status = [string](Get-Service -Name RemoteAccess).Status; Start = [int]$config.Start; DelayedAutostart = $delayed }
            }
        }
    }
}

function Invoke-CtsTestNetworkGuest {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [string]$Operation = 'TestNetworkObserve',
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120
    )
    Invoke-CtsLogged -Operation $Operation -Channel ([string]$GuestSession.Channel) -Target ([string]$GuestSession.Target) -LogPath ([string](Get-CtsProp $GuestSession 'LogPath')) -Action {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -AsJob -ErrorAction Stop
        try {
            $null = Wait-Job -Job $job -Timeout $TimeoutSeconds
            if ($job.State -ne 'Completed') {
                $null = Stop-Job -Job $job -ErrorAction SilentlyContinue
                throw "$Operation did not complete within $TimeoutSeconds seconds."
            }
            $out = @(Receive-Job -Job $job -ErrorAction Stop)
            if ($out.Count -ne 1) { throw "$Operation returned $($out.Count) objects instead of one." }
            $out[0]
        }
        finally { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}

function Get-CtsTestNetworkFirewallConfig {
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Topology, [Parameter(Mandatory)][string]$VmName)
    [pscustomobject]@{ firewall = (Get-CtsGuestConfiguration -Definition $Definition -Topology $Topology -VmName $VmName).firewall }
}

function Get-CtsTestNetworkObservation {
    <#
    .SYNOPSIS
    Observes the host and every declared lab VM. Caller sessions are used only when bound to the VM's ID;
    other Running VMs get owned PowerShell Direct sessions that are removed before returning.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        $Topology,
        [pscredential]$Credential,
        [object[]]$GuestSessions = @(),
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120
    )
    if (-not $Topology) { $Topology = Get-CtsLabTopology -Definition $Definition }
    $hostObservation = Get-CtsTestNetworkHostObservation -Topology $Topology
    $guests = foreach ($vm in $Topology.Vms) {
        $record = [ordered]@{ VmName = $vm.Name; ComputerName = $null; VmId = $null; State = $null; Ok = $false; Error = $null; SessionSource = $null; TestPorts = @(); Data = $null }
        $owned = $null
        try {
            $live = @(Get-VM -Name $vm.Name -ErrorAction Stop)
            if ($live.Count -ne 1) { throw "Expected exactly one Hyper-V VM named '$($vm.Name)'." }
            $record.VmId = [string]$live[0].Id
            $record.State = [string]$live[0].State
            if ($record.State -ne 'Running') { throw "VM '$($vm.Name)' is $($record.State), not Running." }
            $session = @($GuestSessions | Where-Object { $_ -and [string](Get-CtsProp (Get-CtsProp $_ 'Session') 'VMId') -eq $record.VmId }) | Select-Object -First 1
            if ($session) { $record.SessionSource = 'Caller' }
            else {
                if (-not $Credential) { throw "No VM-ID-bound session or credential for '$($vm.Name)'." }
                $owned = New-PSSession -VMId $live[0].Id -Credential $Credential -ErrorAction Stop
                $session = [pscustomobject]@{ Target = $vm.Name; VMName = $vm.Name; Channel = 'Direct'; Session = $owned; LogPath = '' }
                $record.SessionSource = 'Owned'
            }
            $config = Get-CtsTestNetworkFirewallConfig -Definition $Definition -Topology $Topology -VmName $vm.Name
            $probePlan = Get-CtsTestNetworkProbePlan -Topology $Topology -Vm $vm
            $probes = Get-CtsOrdinalSortedStrings -Values (@($script:CtsIsolationProbes) + @($probePlan.Probes))
            $data = Invoke-CtsTestNetworkGuest -GuestSession $session -ScriptBlock $script:CtsTestNetworkGuestScript `
                -ArgumentList @('Observe', $script:CtsGuestConfigScript, $config, $probes, '', '', 0, '', @($probePlan.Pinned), @($probePlan.Active)) -TimeoutSeconds $TimeoutSeconds
            if ([string](Get-CtsProp $data 'ComputerName') -ine $vm.ComputerName) { throw "Guest identity for '$($vm.Name)' does not match '$($vm.ComputerName)'." }
            $record.ComputerName = [string]$data.ComputerName
            $record.TestPorts = @(Get-CtsTestPorts -FirewallConfig $config)
            $record.Data = $data
            $record.Ok = $true
        }
        catch { $record.Error = Format-CtsMessageValue $_.Exception.Message 200 }
        finally { if ($owned) { Remove-PSSession -Session $owned -ErrorAction SilentlyContinue } }
        [pscustomobject]$record
    }
    [pscustomobject]@{ Host = $hostObservation; Guests = @($guests) }
}

function Get-CtsTestPorts {
    # The distinct { Protocol; Port } pairs of the generated test-traffic rules (TCP/UDP, excluding the WinRM management rule).
    param($FirewallConfig)
    $firewall = Get-CtsProp $FirewallConfig 'firewall'
    $seen = [System.Collections.Generic.List[string]]::new()
    $ports = [System.Collections.Generic.List[object]]::new()
    foreach ($rule in @(Get-CtsProp $firewall 'rules')) {
        if ($null -eq $rule) { continue }
        $protocol = [string](Get-CtsProp $rule 'protocol')
        if (-not (Test-CtsScnOrdinalIn $protocol @('TCP', 'UDP')) -or (Test-CtsScnOrdinalEq ([string](Get-CtsProp $rule 'name')) 'ctsRel-WinRM-HTTP')) { continue }
        $port = [string](Get-CtsProp $rule 'localPort')
        $key = "$protocol|$port"
        if (-not $seen.Contains($key)) { $seen.Add($key); $ports.Add([pscustomobject]@{ Protocol = $protocol; Port = $port }) }
    }
    return $ports.ToArray()
}

function Get-CtsTestNetworkProbePlan {
    <#
    .SYNOPSIS
    The cross-link evidence a VM is asked for (I6-Route, I6-Active), derived from the topology only. Entries are
    { Role; Family; Destination; Source; Link; ToMac }: NonAttached (a link this VM is not on: the lookup and the echo
    must find nothing), Attached (the other link's own peer address: the lookup must select only that link's NIC) and
    Pinned (the same destination with the source forced to the first NIC's index-0 address).
    #>
    param([Parameter(Mandatory)]$Topology, [Parameter(Mandatory)]$Vm)
    $entries = [System.Collections.Generic.List[object]]::new()
    $first = {
        param($Nic, [string]$Family)
        $all = @(Get-CtsTestNicAddresses -Nic $Nic -AddressFamily $Family)
        if ($all.Count -gt 0) { $all[0].Address } else { $null }
    }
    foreach ($family in @('IPv4', 'IPv6')) {
        foreach ($link in @($Topology.Links)) {
            if (Test-CtsScnOrdinalIn ([string]$Vm.Name) @($link.Vms | ForEach-Object { [string]$_ })) { continue }
            $target = $null
            foreach ($other in @($Topology.Vms)) {
                foreach ($nic in @($other.TestNics)) {
                    if ($null -eq $target -and (Test-CtsScnOrdinalEq ([string]$nic.Link) ([string]$link.Pair))) { $target = [pscustomobject]@{ Nic = $nic } }
                }
            }
            if ($target) {
                $destination = & $first $target.Nic $family
                if ($destination) { $entries.Add([pscustomobject]@{ Role = 'NonAttached'; Family = $family; Destination = $destination; Source = ''; Link = [string]$link.Pair; ToMac = '' }) }
            }
        }
        foreach ($nic1 in @($Vm.TestNics)) {
            foreach ($nic2 in @($Vm.TestNics)) {
                if (Test-CtsScnOrdinalEq ([string]$nic1.Link) ([string]$nic2.Link)) { continue }
                $peer = @($Topology.Vms | Where-Object { Test-CtsScnOrdinalEq ([string]$_.Name) ([string]$nic2.PeerVm) }) | Select-Object -First 1
                if (-not $peer) { continue }
                $peerNic = @($peer.TestNics | Where-Object { Test-CtsScnOrdinalEq ([string]$_.Link) ([string]$nic2.Link) }) | Select-Object -First 1
                if (-not $peerNic) { continue }
                $destination = & $first $peerNic $family
                $source = & $first $nic1 $family
                if (-not $destination -or -not $source) { continue }
                $toMac = ConvertTo-CtsMacKey $nic2.MacAddress
                $entries.Add([pscustomobject]@{ Role = 'Attached'; Family = $family; Destination = $destination; Source = ''; Link = [string]$nic2.Link; ToMac = $toMac })
                $entries.Add([pscustomobject]@{ Role = 'Pinned'; Family = $family; Destination = $destination; Source = $source; Link = [string]$nic2.Link; ToMac = $toMac; FromMac = (ConvertTo-CtsMacKey $nic1.MacAddress) })
            }
        }
    }
    $probes = Get-CtsOrdinalSortedStrings -Values @($entries | Where-Object { $_.Role -ne 'Pinned' } | ForEach-Object { $_.Destination } | Select-Object -Unique)
    $pinned = Get-CtsOrdinalSortedStrings -Values @($entries | Where-Object { $_.Role -eq 'Pinned' } | ForEach-Object { "$($_.Source)|$($_.Destination)" } | Select-Object -Unique)
    $active = Get-CtsOrdinalSortedStrings -Values @($entries | Where-Object { $_.Role -eq 'NonAttached' } | ForEach-Object { $_.Destination } | Select-Object -Unique)
    [pscustomobject]@{ Entries = $entries.ToArray(); Probes = @($probes); Pinned = @($pinned); Active = @($active) }
}

function Test-CtsLinkLocalAddress {
    param([string]$Address)
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$ip)) { return $false }
    if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { return $ip.IsIPv6LinkLocal }
    $b = $ip.GetAddressBytes()
    return $b[0] -eq 169 -and $b[1] -eq 254
}

function Test-CtsPrefixWithin {
    param([string]$Prefix, [string]$Base)
    $p = $Prefix.Split('/'); $q = $Base.Split('/')
    if ($p.Count -ne 2 -or $q.Count -ne 2) { return $false }
    $pl = 0; $ql = 0
    if (-not [int]::TryParse($p[1], [ref]$pl) -or -not [int]::TryParse($q[1], [ref]$ql) -or $pl -lt $ql) { return $false }
    return Test-CtsAddressInPrefix -Address $p[0] -Prefix $Base
}

function Test-CtsPrefixOverlap {
    param([string]$Left, [string]$Right)
    return (Test-CtsPrefixWithin $Left $Right) -or (Test-CtsPrefixWithin $Right $Left)
}

function Test-CtsUnspecifiedAddress {
    param([string]$Address)
    return $Address -eq '0.0.0.0' -or $Address -eq '::'
}

function Get-CtsDeclaredNics {
    param([Parameter(Mandatory)]$Vm)
    $nics = @([pscustomobject]@{ Kind = 'Mgmt'; Name = $Vm.MgmtNic.Name; Mac = (ConvertTo-CtsMacKey $Vm.MgmtNic.MacAddress); SwitchName = $Vm.MgmtNic.SwitchName; Nic = $Vm.MgmtNic })
    foreach ($nic in $Vm.TestNics) { $nics += [pscustomobject]@{ Kind = 'Test'; Name = $nic.Name; Mac = (ConvertTo-CtsMacKey $nic.MacAddress); SwitchName = $nic.SwitchName; Nic = $nic } }
    return $nics
}

function Get-CtsGuestAllowedRoutes {
    # Every route a declared NIC may carry: the link prefix, a host route (/32, /128) for EACH planned address and, for
    # IPv4, the directed broadcast /32 of each address's prefix. Keys are "ifIndex|prefix".
    param([Parameter(Mandatory)]$Vm, [Parameter(Mandatory)][hashtable]$IndexByMac)
    $allowed = @{}
    foreach ($declared in (Get-CtsDeclaredNics -Vm $Vm)) {
        if (-not $IndexByMac.ContainsKey($declared.Mac)) { continue }
        $index = $IndexByMac[$declared.Mac]
        $pairs = [System.Collections.Generic.List[object]]::new()
        if ($declared.Kind -eq 'Mgmt') { $pairs.Add(@([string]$declared.Nic.IPv4Address, [int]$declared.Nic.IPv4Prefix)) }
        else {
            foreach ($family in 'IPv4', 'IPv6') {
                foreach ($entry in @(Get-CtsTestNicAddresses -Nic $declared.Nic -AddressFamily $family)) { $pairs.Add(@([string]$entry.Address, [int]$entry.PrefixLength)) }
            }
        }
        foreach ($pair in $pairs) {
            $allowed["$index|$(Get-CtsNetworkPrefix $pair[0] $pair[1])"] = $true
            $hostLength = if ($pair[0].Contains(':')) { 128 } else { 32 }
            $allowed["$index|$($pair[0])/$hostLength"] = $true
            if ($hostLength -eq 32) {
                $bytes = ConvertTo-CtsIPBytes $pair[0]
                for ($i = 0; $i -lt 4; $i++) {
                    $bits = [Math]::Max(0, [Math]::Min(8, $pair[1] - $i * 8))
                    $bytes[$i] = $bytes[$i] -bor [byte]((0xFF -shr $bits) -band 0xFF)
                }
                $allowed["$index|$([Net.IPAddress]::new($bytes).ToString())/32"] = $true
            }
        }
    }
    return $allowed
}

function Test-CtsFirewallPortSpecAdmits {
    # True when a firewall LocalPort list (Any, *, a port or a low-high range) includes the port.
    param([string[]]$Spec, [string]$Port)
    $wanted = 0
    if (-not [int]::TryParse($Port, [ref]$wanted)) { return $true }
    $items = @($Spec | Where-Object { $null -ne $_ -and $_ -ne '' })
    if ($items.Count -eq 0) { return $true }
    foreach ($item in $items) {
        if (Test-CtsScnOrdinalIn $item @('Any', '*')) { return $true }
        $parts = $item.Split('-')
        $low = 0; $high = 0
        if ($parts.Count -eq 1 -and -not [int]::TryParse($parts[0], [ref]$low)) { return $true }
        if ($parts.Count -eq 1 -and $low -eq $wanted) { return $true }
        if ($parts.Count -eq 2 -and [int]::TryParse($parts[0], [ref]$low) -and [int]::TryParse($parts[1], [ref]$high) -and $wanted -ge $low -and $wanted -le $high) { return $true }
        if ($parts.Count -ne 1 -and $parts.Count -ne 2) { return $true }
        if ($parts.Count -eq 2 -and -not ([int]::TryParse($parts[0], [ref]$low) -and [int]::TryParse($parts[1], [ref]$high))) { return $true }
    }
    return $false
}

function Test-CtsFirewallRemoteAdmitsRange {
    # True when a firewall RemoteAddress list can match a host in the management subnet. Anything unparsable is
    # treated as admitting (the conservative reading); an explicit list of other prefixes does not.
    param([string[]]$Spec, [Parameter(Mandatory)][string]$ManagementSubnet)
    $items = @($Spec | Where-Object { $null -ne $_ -and $_ -ne '' })
    if ($items.Count -eq 0) { return $true }
    foreach ($item in $items) {
        if (Test-CtsScnOrdinalIn $item @('Any', '*', '0.0.0.0/0', '0.0.0.0/0.0.0.0', '::/0', 'LocalSubnet', 'Intranet', 'DefaultGateway', 'DNS', 'DHCP', 'WINS')) { return $true }
        $range = $item.Split('-')
        if ($range.Count -eq 2) {
            $low = $null; $high = $null
            if (-not [Net.IPAddress]::TryParse($range[0], [ref]$low) -or -not [Net.IPAddress]::TryParse($range[1], [ref]$high)) { return $true }
            $subnetBase = ($ManagementSubnet.Split('/'))[0]
            $base = ConvertTo-CtsIPBytes $subnetBase
            $subnetLength = [int]($ManagementSubnet.Split('/'))[1]
            $lowBytes = $low.GetAddressBytes(); $highBytes = $high.GetAddressBytes()
            if ($lowBytes.Count -ne $base.Count -or $highBytes.Count -ne $base.Count) { continue }
            $first = [byte[]]$base.Clone(); $last = [byte[]]$base.Clone()
            for ($i = 0; $i -lt $base.Count; $i++) {
                $bits = [Math]::Max(0, [Math]::Min(8, $subnetLength - $i * 8))
                $mask = [byte](0xFF -shl (8 - $bits) -band 0xFF)
                $first[$i] = $base[$i] -band $mask
                $last[$i] = $base[$i] -bor ([byte](-bnot $mask -band 0xFF))
            }
            if ((Compare-CtsBytes $lowBytes $last) -le 0 -and (Compare-CtsBytes $highBytes $first) -ge 0) { return $true }
            continue
        }
        $slash = $item.Split('/')
        $ip = $null
        if (-not [Net.IPAddress]::TryParse($slash[0], [ref]$ip)) { return $true }
        if ($slash.Count -eq 1) { if (Test-CtsAddressInPrefix -Address $ip.ToString() -Prefix $ManagementSubnet) { return $true }; continue }
        $length = 0
        if ($slash.Count -ne 2) { return $true }
        if (-not [int]::TryParse($slash[1], [ref]$length)) {
            # A dotted mask (255.255.255.0) is converted to a length; anything else is not understood.
            $mask = $null
            if (-not [Net.IPAddress]::TryParse($slash[1], [ref]$mask)) { return $true }
            $length = 0
            foreach ($b in $mask.GetAddressBytes()) { for ($bit = 7; $bit -ge 0; $bit--) { if (($b -shr $bit) -band 1) { $length++ } } }
        }
        if ((Test-CtsPrefixOverlap "$($ip.ToString())/$length" $ManagementSubnet)) { return $true }
    }
    return $false
}

function Compare-CtsBytes {
    param([byte[]]$Left, [byte[]]$Right)
    for ($i = 0; $i -lt $Left.Count; $i++) {
        if ($Left[$i] -lt $Right[$i]) { return -1 }
        if ($Left[$i] -gt $Right[$i]) { return 1 }
    }
    return 0
}

function Test-CtsFirewallRuleAdmitsFromManagement {
    # Static I6-Mgmt: does an enabled inbound allow rule admit the protocol/port from the management range?
    param([Parameter(Mandatory)]$Rule, [Parameter(Mandatory)]$TestPort, [Parameter(Mandatory)][string]$ManagementSubnet)
    $protocol = ([string](Get-CtsProp $Rule 'Protocol')).ToUpperInvariant()
    $wanted = [string]$TestPort.Protocol
    $protocolMatches = (Test-CtsScnOrdinalIn $protocol @('ANY', '*', '')) -or
    ($wanted -ceq 'TCP' -and (Test-CtsScnOrdinalIn $protocol @('TCP', '6'))) -or
    ($wanted -ceq 'UDP' -and (Test-CtsScnOrdinalIn $protocol @('UDP', '17')))
    if (-not $protocolMatches) { return $false }
    if (-not (Test-CtsFirewallPortSpecAdmits -Spec @(Get-CtsProp $Rule 'LocalPort') -Port ([string]$TestPort.Port))) { return $false }
    return (Test-CtsFirewallRemoteAdmitsRange -Spec @(Get-CtsProp $Rule 'RemoteAddress') -ManagementSubnet $ManagementSubnet)
}

function Test-CtsExternalIsolation {
    <#
    .SYNOPSIS
    Evaluates the guest-side isolation rules (G1-G8) and host rules (H1-H9) from read-only observations.
    .DESCRIPTION
    The claim is "no guest-configured route to off-lab destinations". Host forwarding, proxy ARP, NAT,
    RRAS and PortProxy are accepted host-trust risk and are reported in HostInformation, not as findings.
    Returns Isolated, RemediationPlanned (only a planned GR1 remains), Blocked or InsufficientEvidence.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)]$HostObservation,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$GuestObservations,
        [object[]]$PlannedGuestSteps = @()
    )
    $findings = [System.Collections.Generic.List[object]]::new()
    $insufficient = [System.Collections.Generic.List[object]]::new()
    $remediation = [System.Collections.Generic.List[object]]::new()
    $information = [System.Collections.Generic.List[object]]::new()
    $add = { param($list, $rule, $scope, $detail) $list.Add([pscustomobject]@{ Rule = $rule; Scope = $scope; Detail = $detail }) }
    $tunnelPattern = 'teredo|isatap|6to4|ip-?https|tunnel'
    $transitional = $script:CtsTransitionalServiceStates

    foreach ($vm in $Topology.Vms) {
        $record = @($GuestObservations | Where-Object { $_ -and $_.VmName -ieq $vm.Name })
        if ($record.Count -ne 1 -or -not $record[0].Ok) { & $add $insufficient 'G*' $vm.Name 'Guest observation is missing or failed.'; continue }
        $d = $record[0].Data
        $section = @{}
        foreach ($name in 'Adapters', 'IpInterfaces', 'Addresses', 'Routes', 'Dns', 'Ipv6Bindings', 'Firewall', 'RemoteAccess', 'Loopback') {
            $s = Get-CtsProp $d $name
            if ($s -and $s.Ok) { $section[$name] = @($s.Data) } else { $section[$name] = $null }
        }
        $need = { param($rule, [string[]]$names) foreach ($n in $names) { if ($null -eq $section[$n]) { & $add $insufficient $rule $vm.Name "Section '$n' is unavailable."; return $false } }; $true }
        $declared = @(Get-CtsDeclaredNics -Vm $vm)
        $declaredMacs = @($declared | ForEach-Object Mac)
        $indexByMac = @{}
        $loopback = @()
        if ($section.Loopback) { $loopback = @([int]$section.Loopback[0].IPv4, [int]$section.Loopback[0].IPv6) }
        if ($section.Adapters) { foreach ($a in $section.Adapters) { if ($declaredMacs -contains $a.MacAddress) { $indexByMac[$a.MacAddress] = [int]$a.ifIndex } } }
        $declaredIndexes = @($indexByMac.Values)

        if (& $need 'G1-Adapter' @('Adapters', 'IpInterfaces', 'Addresses', 'Loopback')) {
            $adapterIndexes = @($section.Adapters | ForEach-Object { [int]$_.ifIndex })
            foreach ($a in $section.Adapters) {
                if ($declaredMacs -contains $a.MacAddress) { continue }
                $connected = @($section.IpInterfaces | Where-Object { $_.InterfaceIndex -eq $a.ifIndex -and $_.ConnectionState -eq 'Connected' }).Count -gt 0
                $routable = @($section.Addresses | Where-Object { $_.InterfaceIndex -eq $a.ifIndex -and -not (Test-CtsLinkLocalAddress $_.IPAddress) }).Count -gt 0
                if (($a.Status -eq 'Up' -and $connected) -or $routable) { & $add $findings 'G1-Adapter' $vm.Name "Undeclared adapter '$(Format-CtsMessageValue $a.Name)' is active." }
            }
            foreach ($mac in $declaredMacs) {
                if (@($section.Adapters | Where-Object MacAddress -eq $mac).Count -gt 1) { & $add $findings 'G1-Adapter' $vm.Name "Declared MAC $mac appears on more than one adapter." }
            }
            foreach ($i in $section.IpInterfaces) {
                if ($i.ConnectionState -eq 'Connected' -and $adapterIndexes -notcontains $i.InterfaceIndex -and $loopback -notcontains $i.InterfaceIndex) {
                    & $add $findings 'G1-Adapter' $vm.Name "Connected IP interface '$(Format-CtsMessageValue $i.InterfaceAlias)' has no adapter."
                }
            }
        }
        if (& $need 'G1-Tunnel' @('Adapters', 'IpInterfaces', 'Addresses')) {
            $candidates = @($section.Adapters | ForEach-Object { [pscustomobject]@{ Index = $_.ifIndex; Text = "$($_.Name) $($_.Description)"; Type = $_.InterfaceType; Up = $_.Status -eq 'Up' } }) +
            @($section.IpInterfaces | ForEach-Object { [pscustomobject]@{ Index = $_.InterfaceIndex; Text = $_.InterfaceAlias; Type = 0; Up = $_.ConnectionState -eq 'Connected' } })
            $reported = @{}
            foreach ($c in $candidates) {
                if ($c.Text -notmatch $tunnelPattern -and $c.Type -ne 131) { continue }
                $routable = @($section.Addresses | Where-Object { $_.InterfaceIndex -eq $c.Index -and -not (Test-CtsLinkLocalAddress $_.IPAddress) }).Count -gt 0
                if (($c.Up -or $routable) -and -not $reported.ContainsKey($c.Index)) { $reported[$c.Index] = $true; & $add $findings 'G1-Tunnel' $vm.Name "Tunnel interface '$(Format-CtsMessageValue (([string]$c.Text).Trim()))' is enabled." }
            }
        }
        if (& $need 'G2' @('Routes', 'Adapters', 'Loopback')) {
            $allowed = Get-CtsGuestAllowedRoutes -Vm $vm -IndexByMac $indexByMac
            foreach ($r in $section.Routes) {
                $prefix = [string]$r.DestinationPrefix
                $ok = (Test-CtsUnspecifiedAddress $r.NextHop) -and (
                    $allowed.ContainsKey("$($r.InterfaceIndex)|$prefix") -or
                    (Test-CtsPrefixWithin $prefix '224.0.0.0/4') -or (Test-CtsPrefixWithin $prefix 'ff00::/8') -or $prefix -eq '255.255.255.255/32' -or
                    (Test-CtsPrefixWithin $prefix 'fe80::/10') -or (Test-CtsPrefixWithin $prefix '169.254.0.0/16') -or
                    ($loopback -contains [int]$r.InterfaceIndex -and ((Test-CtsPrefixWithin $prefix '127.0.0.0/8') -or $prefix -eq '::1/128')))
                if (-not $ok) { & $add $findings 'G2' $vm.Name "$(Format-CtsMessageValue $r.Store 20) route $(Format-CtsMessageValue $prefix) via '$(Format-CtsMessageValue $r.NextHop)' on '$(Format-CtsMessageValue $r.InterfaceAlias)' is not allowed." }
            }
            # A link prefix may be on-link once per store; a duplicate on-link route makes the egress NIC ambiguous.
            $linkPrefixes = @($allowed.Keys | ForEach-Object { ([string]$_).Substring(([string]$_).IndexOf('|') + 1) } | Where-Object { -not $_.EndsWith('/32', [System.StringComparison]::Ordinal) -and -not $_.EndsWith('/128', [System.StringComparison]::Ordinal) } | Select-Object -Unique)
            $onLink = @{}
            foreach ($r in $section.Routes) {
                $prefix = [string]$r.DestinationPrefix
                if (-not (Test-CtsUnspecifiedAddress $r.NextHop) -or -not (Test-CtsScnOrdinalIn $prefix $linkPrefixes)) { continue }
                $key = "$([string](Get-CtsProp $r 'Store'))|$prefix"
                $onLink[$key] = 1 + $(if ($onLink.ContainsKey($key)) { [int]$onLink[$key] } else { 0 })
            }
            foreach ($key in @($onLink.Keys | Sort-Object)) {
                if ($onLink[$key] -gt 1) { & $add $findings 'G2' $vm.Name "Duplicate on-link route for link prefix $(Format-CtsMessageValue ($key.Substring($key.IndexOf('|') + 1)))." }
            }
        }
        $probes = @(Get-CtsProp $d 'Probes')
        foreach ($probe in $script:CtsIsolationProbes) {
            $family = if ($probe -match ':') { 'IPv6' } else { 'IPv4' }
            try {
                $p = @($probes | Where-Object { $_ -and $_.Destination -eq $probe })
                $lookup = if ($p.Count -eq 1) { Get-CtsRouteLookupResult -Result $p[0] } else { [pscustomobject]@{ Outcome = 'QueryFailed'; Reason = "$($p.Count) probe results." } }
            }
            catch { $lookup = [pscustomobject]@{ Outcome = 'QueryFailed'; Reason = "Probe evaluation failed ($($_.Exception.GetType().FullName))." } }
            if ($lookup.Outcome -eq 'RouteFound') { & $add $findings 'G3' $vm.Name "$family route lookup to $probe found a route." }
            elseif ($lookup.Outcome -ne 'NoRoute') { & $add $insufficient 'G3' $vm.Name "$family route lookup to $probe was not a recognized no-route outcome: $($lookup.Reason)" }
        }

        # I6-Route and I6-Active: cross-link evidence derived from the topology (I6-Fwd is G4 and G5 below).
        $probePlan = Get-CtsTestNetworkProbePlan -Topology $Topology -Vm $vm
        $pinnedProbes = @(Get-CtsProp $d 'PinnedProbes')
        $activeProbes = @(Get-CtsProp $d 'ActiveProbes')
        $lookupOf = {
            param($Collection, [string]$Destination, [string]$Source)
            $found = @($Collection | Where-Object { $_ -and (Test-CtsScnOrdinalEq ([string](Get-CtsProp $_ 'Destination')) $Destination) -and (Test-CtsScnOrdinalEq ([string](Get-CtsProp $_ 'Source')) $Source) })
            if ($found.Count -ne 1) { return [pscustomobject]@{ Outcome = 'QueryFailed'; Reason = "$($found.Count) results."; Record = $null } }
            try { $outcome = Get-CtsRouteLookupResult -Result $found[0] } catch { $outcome = [pscustomobject]@{ Outcome = 'QueryFailed'; Reason = "Evaluation failed ($($_.Exception.GetType().FullName))." } }
            [pscustomobject]@{ Outcome = $outcome.Outcome; Reason = $outcome.Reason; Record = $found[0] }
        }
        foreach ($entry in $probePlan.Entries) {
            $scope = "$($entry.Family) $($entry.Destination)"
            if ($entry.Role -eq 'NonAttached') {
                $lookup = & $lookupOf $probes $entry.Destination ''
                if ($lookup.Outcome -eq 'RouteFound') { & $add $findings 'I6-Route' $vm.Name "$scope on non-attached link $($entry.Link) has a route." }
                elseif ($lookup.Outcome -ne 'NoRoute') { & $add $insufficient 'I6-Route' $vm.Name "$scope on non-attached link $($entry.Link) was not a recognized no-route outcome: $($lookup.Reason)" }
                $ping = @($activeProbes | Where-Object { $_ -and (Test-CtsScnOrdinalEq ([string](Get-CtsProp $_ 'Destination')) $entry.Destination) })
                if ($ping.Count -ne 1 -or (Get-CtsProp $ping[0] 'Ok') -ne $true) { & $add $insufficient 'I6-Active' $vm.Name "No usable echo result toward $scope on non-attached link $($entry.Link)." }
                elseif ((Get-CtsProp $ping[0] 'Replied') -eq $true) { & $add $findings 'I6-Active' $vm.Name "Echo toward $scope on non-attached link $($entry.Link) was answered." }
                continue
            }
            $lookup = if ($entry.Role -eq 'Pinned') { & $lookupOf $pinnedProbes $entry.Destination $entry.Source } else { & $lookupOf $probes $entry.Destination '' }
            if ($entry.Role -eq 'Pinned' -and $null -ne $lookup.Record -and (Get-CtsProp $lookup.Record 'Skipped') -eq $true) { continue }
            $toIndex = if ($indexByMac.ContainsKey($entry.ToMac)) { [int]$indexByMac[$entry.ToMac] } else { 0 }
            $fromIndex = if ($entry.Role -eq 'Pinned' -and $indexByMac.ContainsKey($entry.FromMac)) { [int]$indexByMac[$entry.FromMac] } else { 0 }
            $label = if ($entry.Role -eq 'Pinned') { "source $($entry.Source) to $scope" } else { $scope }
            if ($lookup.Outcome -eq 'RouteFound') {
                foreach ($route in @($lookup.Record.Routes)) {
                    $routeIndex = [int](Get-CtsProp $route 'InterfaceIndex')
                    $inSet = $routeIndex -eq $toIndex -or ($fromIndex -ne 0 -and $routeIndex -eq $fromIndex)
                    if ($toIndex -eq 0) { & $add $insufficient 'I6-Route' $vm.Name "The NIC on link $($entry.Link) was not observed for $label."; break }
                    if (-not $inSet) { & $add $findings 'I6-Route' $vm.Name "Lookup $label selects interface $routeIndex outside the attached link NICs." }
                    elseif (-not (Test-CtsUnspecifiedAddress ([string](Get-CtsProp $route 'NextHop')))) { & $add $findings 'I6-Route' $vm.Name "Lookup $label has a next hop; it must be on-link." }
                }
            }
            elseif ($lookup.Outcome -ne 'NoRoute') { & $add $insufficient 'I6-Route' $vm.Name "Lookup $label was not a recognized outcome: $($lookup.Reason)" }
        }

        # Static I6-Mgmt: the rule check below only holds if every firewall profile is enabled and blocks inbound by default.
        $profileSection = Get-CtsProp $d 'FirewallProfiles'
        if (-not $profileSection -or -not $profileSection.Ok) { & $add $insufficient 'I6-Mgmt' $vm.Name 'Firewall profiles were not observed.' }
        else {
            $observedProfiles = @($profileSection.Data)
            if ($observedProfiles.Count -ne 3) { & $add $insufficient 'I6-Mgmt' $vm.Name "Expected 3 firewall profiles, observed $($observedProfiles.Count)." }
            foreach ($profileName in 'Domain', 'Private', 'Public') {
                $match = @($observedProfiles | Where-Object { Test-CtsScnOrdinalEq ([string](Get-CtsProp $_ 'Name')) $profileName })
                if ($match.Count -ne 1) { & $add $insufficient 'I6-Mgmt' $vm.Name "Firewall profile $profileName was not observed exactly once."; continue }
                $enabled = [string](Get-CtsProp $match[0] 'Enabled')
                $inbound = [string](Get-CtsProp $match[0] 'DefaultInboundAction')
                $aliasProperty = $match[0].PSObject.Properties['DisabledInterfaceAliases']
                if ($enabled -eq '' -or $inbound -eq '' -or $null -eq $aliasProperty -or $null -eq $aliasProperty.Value) {
                    & $add $insufficient 'I6-Mgmt' $vm.Name "Firewall profile $profileName was only partly observed."
                }
                if ($enabled -ne '' -and $enabled -cne 'True') { & $add $findings 'I6-Mgmt' $vm.Name "Firewall profile $profileName is not enabled." }
                if ($inbound -ne '' -and $inbound -cne 'Block') { & $add $findings 'I6-Mgmt' $vm.Name "Firewall profile $profileName does not block inbound traffic by default." }
                if ($aliasProperty -and @($aliasProperty.Value | Where-Object { $_ }).Count -gt 0) { & $add $findings 'I6-Mgmt' $vm.Name "Firewall profile $profileName is disabled on one or more interfaces." }
            }
        }

        # No enabled inbound allow rule, generated or pre-existing, admits a test port from the management range.
        $testPorts = @(Get-CtsProp $record[0] 'TestPorts' | Where-Object { $null -ne $_ })
        if ($testPorts.Count -gt 0) {
            $rulesSection = Get-CtsProp $d 'FirewallRules'
            if (-not $rulesSection -or -not $rulesSection.Ok) { & $add $insufficient 'I6-Mgmt' $vm.Name 'Inbound firewall rules were not observed.' }
            else {
                foreach ($rule in @($rulesSection.Data)) {
                    foreach ($testPort in $testPorts) {
                        if (Test-CtsFirewallRuleAdmitsFromManagement -Rule $rule -TestPort $testPort -ManagementSubnet ([string]$Topology.Management.Subnet)) {
                            & $add $findings 'I6-Mgmt' $vm.Name "Inbound rule '$(Format-CtsMessageValue (Get-CtsProp $rule 'Name'))' admits $($testPort.Protocol) $($testPort.Port) from the management range."
                        }
                    }
                }
            }
        }
        if (& $need 'G4' @('IpInterfaces')) {
            foreach ($i in $section.IpInterfaces) {
                if ($i.Forwarding -eq 'Enabled' -or $i.Advertising -eq 'Enabled') { & $add $findings 'G4' $vm.Name "$(Format-CtsMessageValue $i.AddressFamily) forwarding or advertising is enabled on '$(Format-CtsMessageValue $i.InterfaceAlias)'." }
            }
        }
        if (& $need 'G5' @('Addresses', 'Routes', 'Dns', 'IpInterfaces')) {
            foreach ($a in $section.Addresses) {
                if ($a.PrefixOrigin -eq 'Dhcp' -or $a.SuffixOrigin -eq 'Dhcp') { & $add $findings 'G5-DHCP' $vm.Name "DHCP address $(Format-CtsMessageValue $a.IPAddress) on '$(Format-CtsMessageValue $a.InterfaceAlias)'." }
                if ($a.PrefixOrigin -eq 'RouterAdvertisement') { & $add $findings 'G5-RA' $vm.Name "Router-advertised address $(Format-CtsMessageValue $a.IPAddress) on '$(Format-CtsMessageValue $a.InterfaceAlias)'." }
                if ($a.SuffixOrigin -eq 'Random' -and -not (Test-CtsLinkLocalAddress $a.IPAddress)) { & $add $findings 'G5-Temp' $vm.Name "Temporary or random address $(Format-CtsMessageValue $a.IPAddress) on '$(Format-CtsMessageValue $a.InterfaceAlias)'." }
            }
            foreach ($r in $section.Routes) {
                if ($r.Protocol -ne 'Local' -and $r.Protocol -ne 'NetMgmt') { & $add $findings 'G5-RA' $vm.Name "Learned ($(Format-CtsMessageValue $r.Protocol)) route $(Format-CtsMessageValue $r.DestinationPrefix) on '$(Format-CtsMessageValue $r.InterfaceAlias)'." }
            }
            foreach ($s in $section.Dns) {
                if ($script:CtsWindowsDefaultIPv6Dns -notcontains $s.Server) { & $add $findings 'G5-DNS' $vm.Name "DNS server $(Format-CtsMessageValue $s.Server) is configured." }
            }
            foreach ($nic in $declared) {
                if (-not $indexByMac.ContainsKey($nic.Mac)) { continue }
                $index = $indexByMac[$nic.Mac]
                $v4 = @($section.IpInterfaces | Where-Object { $_.InterfaceIndex -eq $index -and $_.AddressFamily -eq 'IPv4' })
                if ($v4.Count -ne 1) { & $add $insufficient 'G5-Cfg' $vm.Name "No IPv4 interface for '$($nic.Name)'." }
                elseif ($v4[0].Dhcp -ne 'Disabled' -or $v4[0].RouterDiscovery -ne 'Disabled') { & $add $findings 'G5-Cfg' $vm.Name "IPv4 DHCP or router discovery is not disabled on '$($nic.Name)'." }
                if ($nic.Kind -eq 'Test') {
                    foreach ($v6 in @($section.IpInterfaces | Where-Object { $_.InterfaceIndex -eq $index -and $_.AddressFamily -eq 'IPv6' })) {
                        if ($v6.RouterDiscovery -ne 'Disabled' -or $v6.Dhcp -ne 'Disabled' -or $v6.ManagedAddressConfiguration -ne 'Disabled' -or $v6.OtherStatefulConfiguration -ne 'Disabled') {
                            & $add $findings 'G5-Cfg' $vm.Name "IPv6 learned configuration is not disabled on '$($nic.Name)'."
                        }
                    }
                }
            }
        }
        if (& $need 'G6' @('Adapters', 'Addresses', 'Ipv6Bindings')) {
            $mgmtMac = ConvertTo-CtsMacKey $vm.MgmtNic.MacAddress
            if (-not $indexByMac.ContainsKey($mgmtMac)) { & $add $findings 'G6' $vm.Name 'Management NIC is not present.' }
            else {
                $index = $indexByMac[$mgmtMac]
                $name = @($section.Adapters | Where-Object MacAddress -eq $mgmtMac)[0].Name
                $have = @($section.Addresses | Where-Object { $_.InterfaceIndex -eq $index -and -not (Test-CtsLinkLocalAddress $_.IPAddress) } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
                if ($have.Count -ne 1 -or $have[0] -ne "$($vm.MgmtNic.IPv4Address)/$($vm.MgmtNic.IPv4Prefix)") { & $add $findings 'G6' $vm.Name 'Management NIC addresses differ from the single declared IPv4 address.' }
                if (@($section.Ipv6Bindings | Where-Object { $_.Name -eq $name -and $_.Enabled }).Count -gt 0) { & $add $findings 'G6' $vm.Name 'IPv6 is bound to the management NIC.' }
            }
        }
        if (& $need 'G7' @('RemoteAccess')) {
            $ra = $section.RemoteAccess[0]
            if ($ra.Present) {
                $services = @($ra.Services)
                $main = @($services | Where-Object Name -eq 'RemoteAccess')
                if (@($services | Where-Object { $transitional -contains $_.Status }).Count -gt 0) { & $add $findings 'G7-Transitional' $vm.Name 'RemoteAccess or a dependent is in a transitional state.' }
                elseif ($main.Count -ne 1) { & $add $insufficient 'G7' $vm.Name 'RemoteAccess state is incomplete.' }
                elseif (-not ($main[0].Status -eq 'Stopped' -and $main[0].Start -eq 4)) {
                    if (@($PlannedGuestSteps | Where-Object { $_ -and $_.vmName -ieq $vm.Name -and $_.kind -eq 'GR1' }).Count -gt 0) { & $add $remediation 'G7' $vm.Name 'RemoteAccess is not Stopped and Disabled; GR1 is planned.' }
                    else { & $add $findings 'G7' $vm.Name "RemoteAccess is $(Format-CtsMessageValue $main[0].Status) with Start=$(Format-CtsMessageValue $main[0].Start)." }
                }
            }
        }
        if (& $need 'G8' @('Firewall')) {
            if ($section.Firewall.Count -eq 0 -or @($section.Firewall | Where-Object { $_.Status -ne 'Compliant' }).Count -gt 0) { & $add $findings 'G8' $vm.Name 'Lab firewall configuration is not compliant.' }
        }
    }

    $h = $HostObservation
    $labSwitches = @($Topology.Links | ForEach-Object SwitchName)
    $mgmtSwitch = $Topology.Management.SwitchName
    $hostRule = {
        param($rule, $sectionName, [scriptblock]$Evaluate)
        $s = Get-CtsProp $h $sectionName
        $severity = $script:CtsHostRuleSeverity[$rule]
        if (-not $s -or -not $s.Ok) {
            if ($severity -eq 'Block') { & $add $insufficient $rule 'host' "Host section '$sectionName' is unavailable." }
            else { $information.Add([pscustomobject]@{ Rule = $rule; State = 'Unavailable'; Data = @() }) }
            return
        }
        $result = @(& $Evaluate @($s.Data))
        if ($severity -eq 'Block') { foreach ($item in $result) { & $add $findings $rule 'host' $item } }
        else { $information.Add([pscustomobject]@{ Rule = $rule; State = $(if ($result.Count) { 'Present' } else { 'Absent' }); Data = $result }) }
    }
    & $hostRule 'H1' 'Switches' {
        param($data)
        foreach ($name in @($mgmtSwitch) + $labSwitches) {
            $want = if ($name -eq $mgmtSwitch) { 'Internal' } else { 'Private' }
            $m = @($data | Where-Object Name -eq $name)
            if ($m.Count -ne 1) { "Switch '$name' exists $($m.Count) times." }
            elseif ($m[0].SwitchType -ne $want -or $m[0].NetAdapterInterfaceDescription) { "Switch '$name' is $($m[0].SwitchType), expected $want with no physical adapter." }
        }
    }
    & $hostRule 'H2' 'VmAdapters' {
        param($data)
        $vmNames = @($Topology.Vms | ForEach-Object Name)
        $mgmtOs = @($data | Where-Object { $_.IsManagementOs -and $_.SwitchName -eq $mgmtSwitch })
        if ($mgmtOs.Count -ne 1) { "Management switch has $($mgmtOs.Count) host adapters, expected 1." }
        foreach ($a in $data) {
            if ($a.IsManagementOs) {
                if ($labSwitches -contains $a.SwitchName) { "Host adapter '$($a.Name)' is attached to link switch '$($a.SwitchName)'." }
                continue
            }
            $isLabVm = $vmNames -contains $a.VMName
            $onLab = ($labSwitches -contains $a.SwitchName) -or $a.SwitchName -eq $mgmtSwitch
            if (-not $isLabVm -and -not $onLab) { continue }
            $vm = @($Topology.Vms | Where-Object Name -eq $a.VMName)
            $nic = @(if ($vm.Count -eq 1) { Get-CtsDeclaredNics -Vm $vm[0] | Where-Object Mac -eq $a.MacAddress })
            if ($nic.Count -ne 1 -or $nic[0].SwitchName -ne $a.SwitchName) { "VM adapter '$($a.VMName)/$($a.Name)' ($($a.MacAddress)) on '$($a.SwitchName)' is not declared there." }
        }
    }
    & $hostRule 'H3' 'MgmtAddresses' {
        param($data)
        $prefix = $Topology.Management.HostPrefix
        if (-not @($data | Where-Object { $_.IPAddress -eq $Topology.Management.HostAddress -and $_.PrefixLength -eq $prefix })) { "Host management address $($Topology.Management.HostAddress)/$prefix is missing." }
    }
    & $hostRule 'H4' 'Forwarding' { param($data) $data | Where-Object Forwarding -eq 'Enabled' }
    & $hostRule 'H5' 'Bridge' { param($data) if (@($data | Where-Object Enabled).Count) { 'The network bridge is bound to the management vNIC.' } }
    & $hostRule 'H6' 'Nat' {
        param($data)
        $labPrefixes = @($Topology.Management.Subnet) + @(foreach ($l in $Topology.Links) { $nic = @($Topology.Vms | ForEach-Object { $_.TestNics } | Where-Object Link -eq $l.Pair)[0]; (Get-CtsTestLinkPrefix $nic IPv4).Prefix; (Get-CtsTestLinkPrefix $nic IPv6).Prefix })
        foreach ($n in $data) { foreach ($p in $labPrefixes) { if ($n.InternalIPInterfaceAddressPrefix -and (Test-CtsPrefixOverlap $n.InternalIPInterfaceAddressPrefix $p)) { $n; break } } }
    }
    & $hostRule 'H7' 'PortProxy' { param($data) $data }
    & $hostRule 'H8' 'RemoteAccess' { param($data) $data }
    & $hostRule 'H9' 'Routes' {
        param($data)
        foreach ($r in $data) {
            $length = [int]([string]$r.DestinationPrefix).Split('/')[-1]
            if ($r.Publish -ne 'No' -or ($r.DestinationPrefix -notmatch ':' -and $length -lt [int]$Topology.Management.HostPrefix)) { $r }
        }
    }

    $status = if ($findings.Count) { 'Blocked' } elseif ($insufficient.Count) { 'InsufficientEvidence' } elseif ($remediation.Count) { 'RemediationPlanned' } else { 'Isolated' }
    [pscustomobject]@{
        Status             = $status
        Findings           = @($findings.ToArray())
        Insufficient       = @($insufficient.ToArray())
        RemediationPlanned = @($remediation.ToArray())
        HostInformation    = @($information.ToArray())
    }
}

function Get-CtsGuestSection {
    param($Record, [string]$Name)
    if (-not $Record -or -not $Record.Ok) { return $null }
    $s = Get-CtsProp $Record.Data $Name
    if ($s -and $s.Ok) { return , @($s.Data) }
    return $null
}

function Get-CtsFamilyAddresses {
    param([object[]]$Addresses, [int]$InterfaceIndex, [string]$AddressFamily)
    return @($Addresses | Where-Object { $_.InterfaceIndex -eq $InterfaceIndex -and $_.AddressFamily -eq $AddressFamily -and -not (Test-CtsLinkLocalAddress $_.IPAddress) })
}

function Get-CtsTestNetworkChange {
    <#
    .SYNOPSIS
    Computes the safe-to-apply blockers (P1-P4), the guest test-NIC address steps and GR1 steps from an observation.
    #>
    param(
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)]$Observation,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily
    )
    $blockers = [System.Collections.Generic.List[object]]::new()
    $operations = [System.Collections.Generic.List[object]]::new()
    $guestSteps = [System.Collections.Generic.List[object]]::new()
    $vms = [System.Collections.Generic.List[object]]::new()
    $block = { param($rule, $scope, $detail) $blockers.Add([pscustomobject]@{ Rule = $rule; Scope = $scope; Detail = $detail }) }
    $hostAdapters = Get-CtsProp $Observation.Host 'VmAdapters'
    $allAddresses = @(foreach ($g in $Observation.Guests) { $a = Get-CtsGuestSection $g 'Addresses'; if ($a) { $a | ForEach-Object { [pscustomobject]@{ Vm = $g.VmName; Entry = $_ } } } })
    foreach ($vm in $Topology.Vms) {
        $record = @($Observation.Guests | Where-Object { $_.VmName -ieq $vm.Name })
        $record = if ($record.Count -eq 1) { $record[0] } else { $null }
        $adapters = Get-CtsGuestSection $record 'Adapters'
        $addresses = Get-CtsGuestSection $record 'Addresses'
        $ipInterfaces = Get-CtsGuestSection $record 'IpInterfaces'
        $bindings = Get-CtsGuestSection $record 'Ipv6Bindings'
        if ($null -eq $adapters -or $null -eq $addresses -or $null -eq $ipInterfaces -or $null -eq $bindings) {
            & $block 'P0' $vm.Name 'Guest observation is missing or incomplete.'
            continue
        }
        $planVm = [ordered]@{ vmName = $vm.Name; vmId = $record.VmId; computerName = $record.ComputerName; testNics = @() }
        foreach ($nic in $vm.TestNics) {
            $mac = ConvertTo-CtsMacKey $nic.MacAddress
            $plannedEntries = @(Get-CtsTestNicAddresses -Nic $nic -AddressFamily $AddressFamily)
            $want = @(Get-CtsOrdinalSortedStrings -Values @($plannedEntries | ForEach-Object Key))
            $match = @($adapters | Where-Object MacAddress -eq $mac)
            if ($match.Count -ne 1 -or $match[0].Name -cne $nic.Name) { & $block 'P1' $vm.Name "Test NIC '$($nic.Name)' ($mac) is missing, duplicated or renamed in the guest."; continue }
            if (-not $hostAdapters -or -not $hostAdapters.Ok) { & $block 'P1' 'host' 'Host VM adapter observation is unavailable.' }
            elseif (@($hostAdapters.Data | Where-Object { $_.VMName -eq $vm.Name -and $_.MacAddress -eq $mac -and $_.SwitchName -eq $nic.SwitchName }).Count -ne 1) {
                & $block 'P1' $vm.Name "Host adapter for '$($nic.Name)' is not attached once to '$($nic.SwitchName)'."
            }
            $index = [int]$match[0].ifIndex
            $current = @(Get-CtsFamilyAddresses -Addresses $addresses -InterfaceIndex $index -AddressFamily $AddressFamily)
            $currentKeys = @($current | ForEach-Object { Get-CtsAddressKey ([string]$_.IPAddress) ([int]$_.PrefixLength) })
            $before = @(Get-CtsOrdinalSortedStrings -Values $currentKeys)
            foreach ($entry in $plannedEntries) {
                $elsewhere = @($allAddresses | Where-Object { (Test-CtsSameAddress $_.Entry.IPAddress $entry.Address) -and -not ($_.Vm -ieq $vm.Name -and $_.Entry.InterfaceIndex -eq $index) })
                if ($elsewhere.Count) { & $block 'P2' $vm.Name "Planned address $($entry.Address) is also on '$($elsewhere[0].Vm)/$($elsewhere[0].Entry.InterfaceAlias)'." }
            }
            if (@($current | Where-Object AddressState -eq 'Duplicate').Count) { & $block 'P2' $vm.Name "A duplicate address is reported on '$($nic.Name)'." }
            $ipIf = @($ipInterfaces | Where-Object { $_.InterfaceIndex -eq $index -and $_.AddressFamily -eq $AddressFamily })
            if ($AddressFamily -eq 'IPv4' -and ($ipIf.Count -ne 1 -or $ipIf[0].Dhcp -ne 'Disabled')) { & $block 'P3' $vm.Name "IPv4 DHCP is not disabled on '$($nic.Name)'." }
            if ($AddressFamily -eq 'IPv6' -and ($ipIf.Count -ne 1 -or @($bindings | Where-Object { $_.Name -eq $nic.Name -and $_.Enabled }).Count -ne 1)) { & $block 'P3' $vm.Name "IPv6 is not bound to '$($nic.Name)'." }
            if (@($current | Where-Object { $_.PrefixOrigin -eq 'Dhcp' -or $_.PrefixOrigin -eq 'RouterAdvertisement' -or $_.SuffixOrigin -eq 'Dhcp' }).Count) { & $block 'P4' $vm.Name "Learned $AddressFamily address on '$($nic.Name)'." }
            $planVm.testNics += [pscustomobject]@{ name = $nic.Name; mac = $mac; switchName = $nic.SwitchName; link = $nic.Link; planned = @($want); before = @($before) }
            # NoChange at any N: the observed set already equals the planned set.
            if (($before -join ';') -ceq ($want -join ';')) { continue }
            # Keep what is already planned (same address AND length), remove every other address of the family, add the
            # rest in ordinal key order, so the steps do not depend on the order of the planned or observed entries.
            $removeAddresses = @(Get-CtsOrdinalSortedStrings -Values @($current | Where-Object { $want -cnotcontains (Get-CtsAddressKey ([string]$_.IPAddress) ([int]$_.PrefixLength)) } | ForEach-Object { ([Net.IPAddress]::Parse([string]$_.IPAddress)).ToString() } | Select-Object -Unique))
            # Removal is by address, so a wanted key that shares an address with a removed key is re-added.
            $kept = @($before | Where-Object { $want -ccontains $_ -and $removeAddresses -cnotcontains $_.Substring(0, $_.LastIndexOf('/')) })
            $addObjects = @(foreach ($k in $want) { if ($kept -cnotcontains $k) { $e = @($plannedEntries | Where-Object { $_.Key -ceq $k })[0]; [pscustomobject]@{ address = $e.Address; prefixLength = $e.PrefixLength } } })
            $operations.Add([pscustomobject]@{ kind = 'Address'; vmName = $vm.Name; nicName = $nic.Name; mac = $mac; addressFamily = $AddressFamily; before = @($before); remove = @($removeAddresses); adds = $addObjects; expected = @($want) })
        }
        $remote = Get-CtsGuestSection $record 'RemoteAccess'
        if ($remote -and $remote[0].Present) {
            $services = @($remote[0].Services)
            $main = @($services | Where-Object Name -eq 'RemoteAccess')
            $transitional = @($services | Where-Object { $script:CtsTransitionalServiceStates -contains $_.Status }).Count -gt 0
            if ($main.Count -eq 1 -and -not $transitional -and -not ($main[0].Status -eq 'Stopped' -and $main[0].Start -eq 4)) {
                $guestSteps.Add([pscustomobject]@{
                        kind             = 'GR1'
                        vmName           = $vm.Name
                        services         = @($services | Sort-Object Name | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Status = $_.Status; Start = [int]$_.Start; DelayedAutostart = [int]$_.DelayedAutostart; Depth = [int]$_.Depth } })
                        disable          = [int]$main[0].Start -ne 4
                        dependentsToStop = @($services | Where-Object { $_.Name -ne 'RemoteAccess' -and $_.Status -ne 'Stopped' } | Sort-Object -Property @{ Expression = 'Depth'; Descending = $true }, Name | ForEach-Object Name)
                        stopRemoteAccess = $main[0].Status -ne 'Stopped'
                    })
            }
        }
        $vms.Add([pscustomobject]$planVm)
    }
    [pscustomobject]@{ Blockers = @($blockers.ToArray()); Operations = @($operations.ToArray()); GuestSteps = @($guestSteps.ToArray()); Vms = @($vms.ToArray()) }
}

function Test-CtsTestNetworkReadiness {
    <#
    .SYNOPSIS
    Post-apply workload readiness (V1-V6): every planned address Preferred exactly once, no extra addresses, the
    on-link route, firewall compliance, (IPv6) Neighbor Discovery rules and (IPv6) a Preferred link-local address
    with its on-link fe80::/64 route and no link-local route through a next hop.
    V1-V6 are per NIC and family and N-aware. (The management TCP 5985 reachability in Test-CtsTestNetwork is
    management evidence, not a readiness rule.)
    #>
    param(
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)]$Observation,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily
    )
    $findings = [System.Collections.Generic.List[object]]::new()
    $insufficient = [System.Collections.Generic.List[object]]::new()
    $add = { param($list, $rule, $scope, $detail) $list.Add([pscustomobject]@{ Rule = $rule; Scope = $scope; Detail = $detail }) }
    $all = @(foreach ($g in $Observation.Guests) { $a = Get-CtsGuestSection $g 'Addresses'; if ($a) { $a | ForEach-Object { [pscustomobject]@{ Vm = $g.VmName; Entry = $_ } } } })
    foreach ($vm in $Topology.Vms) {
        $record = @($Observation.Guests | Where-Object { $_.VmName -ieq $vm.Name })
        $record = if ($record.Count -eq 1) { $record[0] } else { $null }
        $adapters = Get-CtsGuestSection $record 'Adapters'
        $addresses = Get-CtsGuestSection $record 'Addresses'
        $routes = Get-CtsGuestSection $record 'Routes'
        $firewall = Get-CtsGuestSection $record 'Firewall'
        $ndRules = Get-CtsGuestSection $record 'NdRules'
        if ($null -eq $adapters -or $null -eq $addresses -or $null -eq $routes -or $null -eq $firewall -or ($AddressFamily -eq 'IPv6' -and $null -eq $ndRules)) {
            & $add $insufficient 'V*' $vm.Name 'Guest observation is missing or incomplete.'
            continue
        }
        foreach ($nic in $vm.TestNics) {
            $plannedEntries = @(Get-CtsTestNicAddresses -Nic $nic -AddressFamily $AddressFamily)
            $match = @($adapters | Where-Object MacAddress -eq (ConvertTo-CtsMacKey $nic.MacAddress))
            if ($match.Count -ne 1) { & $add $findings 'V1' $vm.Name "Test NIC '$($nic.Name)' is not present exactly once."; continue }
            $index = [int]$match[0].ifIndex
            # V1: every planned address is Preferred exactly once in the whole lab, on this NIC, with the planned length.
            foreach ($planned in $plannedEntries) {
                $hits = @($all | Where-Object { Test-CtsSameAddress $_.Entry.IPAddress $planned.Address })
                if ($hits.Count -ne 1 -or $hits[0].Vm -ine $vm.Name -or $hits[0].Entry.InterfaceIndex -ne $index -or $hits[0].Entry.AddressState -ne 'Preferred' -or $hits[0].Entry.PrefixLength -ne $planned.PrefixLength) {
                    & $add $findings 'V1' $vm.Name "$($planned.Address)/$($planned.PrefixLength) is not Preferred exactly once on '$($nic.Name)'."
                }
            }
            # V2: nothing of this family beyond the plan (link-local excluded).
            $wanted = @($plannedEntries | ForEach-Object Key)
            $extra = @(Get-CtsFamilyAddresses -Addresses $addresses -InterfaceIndex $index -AddressFamily $AddressFamily | Where-Object { $wanted -cnotcontains (Get-CtsAddressKey ([string]$_.IPAddress) ([int]$_.PrefixLength)) })
            if ($extra.Count) { & $add $findings 'V2' $vm.Name "Unplanned $AddressFamily address on '$($nic.Name)'." }
            # V3: the on-link route of every distinct planned prefix.
            foreach ($prefix in @($plannedEntries | ForEach-Object { Get-CtsNetworkPrefix $_.Address $_.PrefixLength } | Select-Object -Unique)) {
                if (@($routes | Where-Object { $_.Store -eq 'ActiveStore' -and $_.InterfaceIndex -eq $index -and $_.DestinationPrefix -eq $prefix -and (Test-CtsUnspecifiedAddress $_.NextHop) }).Count -lt 1) {
                    & $add $findings 'V3' $vm.Name "No on-link route $prefix on '$($nic.Name)'."
                }
            }
            if ($AddressFamily -eq 'IPv6') {
                # V6: a Preferred link-local address, its on-link fe80::/64 route and no link-local route through a next hop.
                $linkLocal = @($addresses | Where-Object { $_.InterfaceIndex -eq $index -and (Test-CtsLinkLocalAddress $_.IPAddress) -and ([string]$_.IPAddress).Contains(':') -and $_.AddressState -eq 'Preferred' })
                if ($linkLocal.Count -lt 1) { & $add $findings 'V6' $vm.Name "No Preferred link-local IPv6 address on '$($nic.Name)'." }
                if (@($routes | Where-Object { $_.Store -eq 'ActiveStore' -and $_.InterfaceIndex -eq $index -and $_.DestinationPrefix -eq 'fe80::/64' -and (Test-CtsUnspecifiedAddress $_.NextHop) }).Count -lt 1) {
                    & $add $findings 'V6' $vm.Name "No on-link fe80::/64 route on '$($nic.Name)'."
                }
                if (@($routes | Where-Object { $_.InterfaceIndex -eq $index -and (Test-CtsPrefixWithin ([string]$_.DestinationPrefix) 'fe80::/10') -and -not (Test-CtsUnspecifiedAddress $_.NextHop) }).Count -gt 0) {
                    & $add $findings 'V6' $vm.Name "A link-local route with a next hop exists on '$($nic.Name)'."
                }
            }
        }
        if ($firewall.Count -eq 0 -or @($firewall | Where-Object { $_.Status -ne 'Compliant' }).Count) { & $add $findings 'V4' $vm.Name 'Lab firewall configuration is not compliant.' }
        if ($AddressFamily -eq 'IPv6') {
            foreach ($rule in 'CoreNet-ICMP6-NDA-In', 'CoreNet-ICMP6-NDS-In') {
                if (@($ndRules | Where-Object { $_.Name -eq $rule -and $_.Enabled -eq 'True' }).Count -ne 1) { & $add $findings 'V5' $vm.Name "Neighbor Discovery rule '$rule' is not enabled." }
            }
        }
    }
    $status = if ($findings.Count) { 'Blocked' } elseif ($insufficient.Count) { 'InsufficientEvidence' } else { 'Ready' }
    [pscustomobject]@{ Status = $status; Findings = @($findings.ToArray()); Insufficient = @($insufficient.ToArray()) }
}

function Test-CtsReachResult {
    param([Parameter(Mandatory)]$Data, [Parameter(Mandatory)][string]$SourceAddress, [Parameter(Mandatory)][string]$PeerAddress)
    $adapter = Get-CtsProp $Data 'Adapter'
    if (-not $adapter -or -not $adapter.Ok -or @($adapter.Data).Count -ne 1) { return [pscustomobject]@{ Outcome = 'Insufficient'; Detail = 'Test NIC not found by MAC.' } }
    $index = [int]@($adapter.Data)[0].ifIndex
    $route = Get-CtsProp $Data 'Route'
    $lookup = Get-CtsRouteLookupResult -Result $route
    if ($lookup.Outcome -eq 'QueryFailed') { return [pscustomobject]@{ Outcome = 'Insufficient'; Detail = "Route lookup failed: $($lookup.Reason)" } }
    if ($lookup.Outcome -eq 'NoRoute') { return [pscustomobject]@{ Outcome = 'Failed'; Detail = 'No route to the peer.' } }
    $routes = @($route.Routes)
    if ($routes.Count -ne 1 -or [int]$routes[0].InterfaceIndex -ne $index -or -not (Test-CtsSameAddress $routes[0].SourceAddress $SourceAddress)) {
        return [pscustomobject]@{ Outcome = 'Failed'; Detail = 'The selected route or source is not the planned test NIC and address.' }
    }
    # The peer is on the link of the test NIC: a next hop would mean the path leaves the direct link.
    if (-not (Test-CtsUnspecifiedAddress ([string](Get-CtsProp $routes[0] 'NextHop')))) {
        return [pscustomobject]@{ Outcome = 'Failed'; Detail = 'The selected route to the peer has a next hop; it must be on-link.' }
    }
    $ping = Get-CtsProp $Data 'Ping'
    if (-not $ping -or -not $ping.Ok) { return [pscustomobject]@{ Outcome = 'Insufficient'; Detail = 'Echo query failed.' } }
    $reply = @($ping.Data)
    if ($reply.Count -eq 1 -and [string]$reply[0].StatusCode -ne '0') {
        # A missing reply is only evidence when the wording of ping.exe was understood (English UI culture).
        $parsedFlag = Get-CtsProp $reply[0] 'TextParsed'
        if ($null -ne $parsedFlag -and $parsedFlag -eq $false) {
            return [pscustomobject]@{ Outcome = 'Insufficient'; Detail = "The guest UI culture '$(Format-CtsMessageValue ([string](Get-CtsProp $reply[0] 'Culture')) 40)' is not English, so a missing echo reply is not evidence." }
        }
    }
    if ($reply.Count -ne 1 -or [string]$reply[0].StatusCode -ne '0' -or -not (Test-CtsSameAddress $reply[0].ProtocolAddress $PeerAddress)) { return [pscustomobject]@{ Outcome = 'Failed'; Detail = 'No echo reply from the peer.' } }
    $neighbor = Get-CtsProp $Data 'Neighbor'
    if (-not $neighbor -or -not $neighbor.Ok -or @($neighbor.Data | Where-Object { $_.InterfaceIndex -eq $index -and $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' }).Count -lt 1) {
        return [pscustomobject]@{ Outcome = 'Failed'; Detail = 'No usable neighbor entry for the peer on the test NIC.' }
    }
    [pscustomobject]@{ Outcome = 'Reachable'; Detail = $null }
}

function Get-CtsTestNetworkReachPairs {
    # The ordered (source, peer) pairs of every direction of every link. Default is diagonal (address k to address k);
    # -Mesh is every source with every peer address. Extra addresses on the longer side of a diagonal are Unpaired.
    param([Parameter(Mandatory)]$Topology, [Parameter(Mandatory)][string]$AddressFamily, [switch]$Mesh)
    foreach ($link in $Topology.Links) {
        $sides = foreach ($name in @($link.Vms)) {
            $vm = @($Topology.Vms | Where-Object { Test-CtsScnOrdinalEq ([string]$_.Name) ([string]$name) })[0]
            $nic = @($vm.TestNics | Where-Object { Test-CtsScnOrdinalEq ([string]$_.Link) ([string]$link.Pair) })[0]
            [pscustomobject]@{ Vm = [string]$vm.Name; Mac = $nic.MacAddress; Entries = @(Get-CtsTestNicAddresses -Nic $nic -AddressFamily $AddressFamily) }
        }
        $sides = @($sides)
        foreach ($direction in @(@(1, 0), @(0, 1))) {
            $from = $sides[$direction[0]]; $to = $sides[$direction[1]]
            if ($Mesh) {
                foreach ($s in $from.Entries) { foreach ($p in $to.Entries) { [pscustomobject]@{ Link = [string]$link.Pair; From = $from.Vm; Mac = $from.Mac; Source = $s.Address; Peer = $p.Address; Index = $s.Index; PeerIndex = $p.Index; Unpaired = $false } } }
            }
            else {
                foreach ($s in $from.Entries) {
                    $p = @($to.Entries | Where-Object { $_.Index -eq $s.Index })
                    if ($p.Count -eq 1) { [pscustomobject]@{ Link = [string]$link.Pair; From = $from.Vm; Mac = $from.Mac; Source = $s.Address; Peer = $p[0].Address; Index = $s.Index; PeerIndex = $p[0].Index; Unpaired = $false } }
                    else { [pscustomobject]@{ Link = [string]$link.Pair; From = $from.Vm; Mac = $from.Mac; Source = $s.Address; Peer = ''; Index = $s.Index; PeerIndex = -1; Unpaired = $true } }
                }
            }
        }
    }
}

function Assert-CtsReachMeshWithinLimit {
    # Refuses -Mesh before any guest call or file is created when a family would need more echo pairs than the safety limit.
    param([Parameter(Mandatory)]$Topology, [Parameter(Mandatory)][string[]]$AddressFamilies)
    foreach ($family in $AddressFamilies) {
        $count = @(Get-CtsTestNetworkReachPairs -Topology $Topology -AddressFamily $family -Mesh).Count
        if ($count -gt $script:CtsReachMeshMaxPairs) {
            throw "-Mesh would check $count $family address pairs; the safety limit is $($script:CtsReachMeshMaxPairs). Use the default diagonal pairing or fewer addresses."
        }
    }
}

function Test-CtsTestNetworkReachability {
    <#
    .SYNOPSIS
    Checks both directions of each requested test link from the guests (RCH): route selection and source, an echo with
    the source address forced, and the neighbor entry. Sessions is a hashtable of VM name to guest session.
    .DESCRIPTION
    Default pairing is diagonal (address k to address k). -Mesh checks every source address against every peer address
    (N x N per direction). An address with no counterpart is reported Unpaired (evidence, not a failure). With
    -Endpoints (the pilot path) one pair per endpoint is checked, using the endpoint's addresses.
    #>
    param(
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
        [Parameter(Mandatory)][hashtable]$Sessions,
        [object[]]$Endpoints,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [switch]$Mesh
    )
    if ($Mesh -and -not $Endpoints) { Assert-CtsReachMeshWithinLimit -Topology $Topology -AddressFamilies @($AddressFamily) }
    $pairs = if ($Endpoints) {
        foreach ($e in $Endpoints) {
            foreach ($dir in @(@($e.ClientVmName, $e.ClientMac, $e.ClientAddress, $e.ServerAddress), @($e.ServerVmName, $e.ServerMac, $e.ServerAddress, $e.ClientAddress))) {
                [pscustomobject]@{ Link = $e.Link; From = $dir[0]; Mac = $dir[1]; Source = $dir[2]; Peer = $dir[3]; Index = 0; PeerIndex = 0; Unpaired = $false }
            }
        }
    }
    else { Get-CtsTestNetworkReachPairs -Topology $Topology -AddressFamily $AddressFamily -Mesh:$Mesh }
    $deadline = [DateTime]::UtcNow.AddSeconds($script:CtsReachDeadlineSeconds)
    $results = foreach ($pair in $pairs) {
        $r = [ordered]@{ Link = $pair.Link; From = $pair.From; Source = $pair.Source; Peer = $pair.Peer; Outcome = $null; Detail = $null; Index = $pair.Index; PeerIndex = $pair.PeerIndex }
        $session = $Sessions[$pair.From]
        if ($pair.Unpaired) { $r.Outcome = 'Unpaired'; $r.Detail = 'The peer NIC has no address with this index.' }
        elseif (-not $session) { $r.Outcome = 'Insufficient'; $r.Detail = 'No guest session.' }
        elseif ([DateTime]::UtcNow -ge $deadline) { $r.Outcome = 'Insufficient'; $r.Detail = "The overall reachability deadline of $($script:CtsReachDeadlineSeconds) seconds was reached before this pair was checked." }
        else {
            try {
                $data = Invoke-CtsTestNetworkGuest -GuestSession $session -ScriptBlock $script:CtsTestNetworkGuestScript -Operation 'TestNetworkReach' -TimeoutSeconds $TimeoutSeconds `
                    -ArgumentList @('Reach', '', $null, @(), (ConvertTo-CtsMacKey $pair.Mac), $pair.Peer, 2000, $pair.Source)
                $check = Test-CtsReachResult -Data $data -SourceAddress $pair.Source -PeerAddress $pair.Peer
                $r.Outcome = $check.Outcome; $r.Detail = $check.Detail
            }
            catch { $r.Outcome = 'Insufficient'; $r.Detail = Format-CtsMessageValue $_.Exception.Message 200 }
        }
        [pscustomobject]$r
    }
    $results = @($results)
    # Every direction of every link needs at least one Reachable pair: an empty result, or one that is only Unpaired, proves nothing.
    $uncovered = @($results | Group-Object -Property { "$($_.Link)|$($_.From)" } | Where-Object { @($_.Group | Where-Object { $_.Outcome -ceq 'Reachable' }).Count -eq 0 })
    $status = if (@($results | Where-Object Outcome -eq 'Failed').Count) { 'Blocked' } elseif ($results.Count -eq 0 -or $uncovered.Count -gt 0 -or @($results | Where-Object { $_.Outcome -ne 'Reachable' -and $_.Outcome -ne 'Unpaired' }).Count) { 'InsufficientEvidence' } else { 'Reachable' }
    [pscustomobject]@{ Status = $status; Results = $results }
}

function Open-CtsTestNetworkSessions {
    <#
    .SYNOPSIS
    Opens VM-ID-bound PowerShell Direct sessions to the declared lab VMs. Strict mode throws on any VM that
    is missing, not Running, or (with -Plan) has a different VM ID; tolerant mode skips such VMs.
    #>
    param([Parameter(Mandatory)]$Topology, [Parameter(Mandatory)][pscredential]$Credential, $Plan, [switch]$Tolerant)
    $sessions = @{}
    try {
        foreach ($vm in $Topology.Vms) {
            try {
                $live = @(Get-VM -Name $vm.Name -ErrorAction Stop)
                if ($live.Count -ne 1 -or [string]$live[0].State -ne 'Running') { throw "VM '$($vm.Name)' is not exactly one Running VM." }
                if ($Plan) {
                    $planned = @($Plan.vms | Where-Object vmName -eq $vm.Name)
                    if ($planned.Count -ne 1 -or [string]$planned[0].vmId -ne [string]$live[0].Id) { throw "VM identity for '$($vm.Name)' differs from the plan." }
                }
                $session = New-PSSession -VMId $live[0].Id -Credential $Credential -ErrorAction Stop
                $sessions[$vm.Name] = [pscustomobject]@{ Target = $vm.Name; VMName = $vm.Name; Channel = 'Direct'; Session = $session; LogPath = '' }
            }
            catch { if (-not $Tolerant) { throw } }
        }
    }
    catch { Close-CtsTestNetworkSessions -Sessions $sessions; throw }
    return $sessions
}

function Close-CtsTestNetworkSessions {
    param([hashtable]$Sessions)
    if (-not $Sessions) { return }
    foreach ($s in @($Sessions.Values)) { if ($s -and $s.Session) { Remove-PSSession -Session $s.Session -ErrorAction SilentlyContinue } }
}

function Get-CtsTestNetworkSha256 {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '') }
    finally { $sha.Dispose() }
}

function New-CtsTestNetworkFile {
    # Creates a new file (never overwrites) and returns the open stream; the caller disposes it.
    param([Parameter(Mandatory)][string]$Path, [switch]$AllowRead)
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (Test-Path -LiteralPath $fullPath) { throw "File '$fullPath' already exists; plans, journals and evidence are never overwritten." }
    $directory = Split-Path -Parent $fullPath
    if ($directory -and -not (Test-Path -LiteralPath $directory)) { $null = New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop }
    $share = if ($AllowRead) { [IO.FileShare]::Read } else { [IO.FileShare]::None }
    [pscustomobject]@{ Path = $fullPath; Stream = [IO.File]::Open($fullPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, $share) }
}

function Write-CtsTestNetworkBytes {
    param([Parameter(Mandatory)][IO.FileStream]$Stream, [Parameter(Mandatory)][byte[]]$Bytes)
    $Stream.Write($Bytes, 0, $Bytes.Length)
    $Stream.Flush($true)
}

function Get-CtsTestNetworkPlan {
    <#
    .SYNOPSIS
    Plans test-NIC addressing for one family and evaluates external isolation. Read-only.
    .DESCRIPTION
    Status is Blocked (P blockers or isolation findings), NoChange (use Test-CtsTestNetwork) or ApplyRequired.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
        [pscredential]$Credential,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120
    )
    $AddressFamily = ConvertTo-CtsCanonicalFamily $AddressFamily
    $topology = Get-CtsLabTopology -Definition $Definition
    if (-not $Credential) { $Credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget }
    $observation = Get-CtsTestNetworkObservation -Definition $Definition -Topology $topology -Credential $Credential -TimeoutSeconds $TimeoutSeconds
    New-CtsTestNetworkPlanObject -Definition $Definition -Topology $topology -Observation $observation -AddressFamily $AddressFamily
}

function Get-CtsApplyPlanSha256 {
    # Digest of the apply-relevant plan content: host, vms, operations, guestSteps and the address plan hash.
    # The parts are normalized through one JSON round trip so a plan file and a fresh plan hash identically.
    param([Parameter(Mandatory)][string]$HostName, [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()]$Vms, [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()]$Operations, [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()]$GuestSteps, [Parameter(Mandatory)][string]$AddressPlanSha256)
    $document = [ordered]@{ host = $HostName; vms = @($Vms); operations = @($Operations); guestSteps = @($GuestSteps); addressPlanSha256 = $AddressPlanSha256 }
    $normalized = ConvertFrom-Json (ConvertTo-Json -InputObject $document -Depth 12)
    return (Get-CtsCanonicalJsonSha256 -Value $normalized)
}

function New-CtsTestNetworkPlanObject {
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Topology, [Parameter(Mandatory)]$Observation, [Parameter(Mandatory)][string]$AddressFamily)
    $addressPlanSha256 = [string](Get-CtsProp $Topology 'AddressPlanSha256')
    if ($addressPlanSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'The lab topology has no valid address plan hash; the plan cannot be bound to the address plan.' }
    $change = Get-CtsTestNetworkChange -Topology $Topology -Observation $Observation -AddressFamily $AddressFamily
    $isolation = Test-CtsExternalIsolation -Topology $Topology -HostObservation $Observation.Host -GuestObservations $Observation.Guests -PlannedGuestSteps $change.GuestSteps
    $blockers = @($change.Blockers) + @($isolation.Findings) + @($isolation.Insufficient)
    $status = if ($blockers.Count) { 'Blocked' } elseif (@($change.Operations).Count + @($change.GuestSteps).Count -eq 0) { 'NoChange' } else { 'ApplyRequired' }
    [pscustomobject][ordered]@{
        schema            = $script:CtsPlanSchema
        createdUtc        = [DateTime]::UtcNow.ToString('o')
        labId             = $Definition.labId
        host              = $Observation.Host.HostName
        addressFamily     = $AddressFamily
        addressPlanSha256 = $addressPlanSha256
        applyPlanSha256   = (Get-CtsApplyPlanSha256 -HostName ([string]$Observation.Host.HostName) -Vms $change.Vms -Operations $change.Operations -GuestSteps $change.GuestSteps -AddressPlanSha256 $addressPlanSha256)
        vms               = @($change.Vms)
        operations        = @($change.Operations)
        guestSteps        = @($change.GuestSteps)
        blockers          = $blockers
        isolation         = $isolation
        status            = $status
    }
}

function Save-CtsTestNetworkPlan {
    <#
    .SYNOPSIS
    Writes a test-network plan to a new file and returns its SHA-256 approval hash.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan, [string]$Path)
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $Plan -Depth 12))
    $fullPath = $null
    if ($Path) {
        $file = New-CtsTestNetworkFile -Path $Path
        try { Write-CtsTestNetworkBytes -Stream $file.Stream -Bytes $bytes } finally { $file.Stream.Dispose() }
        $fullPath = $file.Path
    }
    [pscustomobject]@{ Plan = $Plan; ApprovalSha256 = (Get-CtsTestNetworkSha256 -Bytes $bytes); Path = $fullPath }
}

function Read-CtsApprovedTestNetworkPlan {
    param(
        [Parameter(Mandatory)][string]$PlanPath,
        [Parameter(Mandatory)][string]$ApprovedPlanSha256,
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][string]$AddressFamily
    )
    if ($ApprovedPlanSha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'ApprovedPlanSha256 must be a 64-character SHA-256.' }
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PlanPath)
    $bytes = [IO.File]::ReadAllBytes($fullPath)
    if ((Get-CtsTestNetworkSha256 -Bytes $bytes) -ine $ApprovedPlanSha256) { throw 'Approved plan hash does not match the plan file.' }
    $plan = [Text.UTF8Encoding]::new($false, $true).GetString($bytes) | ConvertFrom-Json
    # plan/1 (and anything else) is rejected: only plan/2, which binds the address plan, can be applied.
    if (-not (Test-CtsScnOrdinalEq ([string](Get-CtsProp $plan 'schema')) $script:CtsPlanSchema)) { throw "Approved plan schema is not $($script:CtsPlanSchema); re-plan." }
    if ($plan.labId -cne $Definition.labId) { throw 'Approved plan schema or lab identity does not match this lab.' }
    if ($plan.addressFamily -cne $AddressFamily) { throw "Approved plan is for $($plan.addressFamily), not $AddressFamily." }
    if ($plan.status -eq 'NoChange') { throw 'The approved plan has no changes; use -Verify.' }
    if ($plan.status -ne 'ApplyRequired') { throw "The approved plan status is $($plan.status); only ApplyRequired plans can be applied." }
    # The plan must carry the digests it claims, and the address plan must still be this lab's.
    $planned = [string](Get-CtsProp $plan 'addressPlanSha256')
    if ($planned -cnotmatch '^[0-9a-f]{64}$') { throw 'Approved plan has no valid addressPlanSha256.' }
    $currentAddressPlan = [string](Get-CtsProp (Get-CtsLabTopology -Definition $Definition) 'AddressPlanSha256')
    if (-not (Test-CtsScnOrdinalEq $currentAddressPlan $planned)) { throw 'The address plan changed since the plan was made; re-plan.' }
    $recomputed = Get-CtsApplyPlanSha256 -HostName ([string]$plan.host) -Vms $plan.vms -Operations $plan.operations -GuestSteps $plan.guestSteps -AddressPlanSha256 $planned
    if (-not (Test-CtsScnOrdinalEq ([string](Get-CtsProp $plan 'applyPlanSha256')) $recomputed)) { throw 'Approved plan applyPlanSha256 does not match its content.' }
    [pscustomobject]@{ Plan = $plan; Path = $fullPath; Hash = $ApprovedPlanSha256.ToUpperInvariant() }
}

function ConvertTo-CtsComparableJson {
    param($Value)
    return (ConvertTo-Json -InputObject (ConvertFrom-Json (ConvertTo-Json -InputObject $Value -Depth 12)) -Depth 12 -Compress)
}

function Add-CtsTestNetworkJournalRecord {
    param([Parameter(Mandatory)][IO.FileStream]$Stream, [Parameter(Mandatory)]$Record)
    $Record['utc'] = [DateTime]::UtcNow.ToString('o')
    $line = (ConvertTo-Json -InputObject $Record -Depth 12 -Compress) + "`n"
    Write-CtsTestNetworkBytes -Stream $Stream -Bytes ([Text.UTF8Encoding]::new($false).GetBytes($line))
}

function Get-CtsTestNetworkJournalState {
    <#
    .SYNOPSIS
    Returns the final status recorded in an apply journal. Without a final record it returns AppliedUnverified when
    an applied record exists (interrupted after the apply, before verification finished) and Unknown otherwise; neither
    is Ready, and a consumer must treat both as Unknown.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $final = $null
    $applied = $false
    foreach ($line in [IO.File]::ReadAllLines($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))) {
        if (-not $line.Trim()) { continue }
        try { $record = $line | ConvertFrom-Json } catch { continue }
        if ((Get-CtsProp $record 'type') -eq 'final') { $final = [string](Get-CtsProp $record 'status') }
        elseif ((Get-CtsProp $record 'type') -eq 'applied') { $applied = $true }
    }
    if ($final) { return $final }
    if ($applied) { return 'AppliedUnverified' }
    return 'Unknown'
}

function Set-CtsTestNetwork {
    <#
    .SYNOPSIS
    Applies an approved, hash-pinned test-network plan to the guests (test NIC addresses and planned GR1)
    and verifies readiness, isolation and reachability. Every step is journaled before and after.
    .DESCRIPTION
    The journal (EvidencePath) is created before any change; a collision or initial write failure stops
    with no change. Final status is Ready, Blocked (no change made, or verification failed) or Unknown.
    Recovery from Unknown is a re-plan or a guest checkpoint restore. The host is never changed.
    Optional approval gate (S14): with -ApprovalEnvelope and -ApprovalContext (ScenarioPlan, EnrolledAuthorities,
    ExpectedEndpoint, HostLabRoot, ConsumerId, optional MachineId; there is no clock key) the networkApply envelope is verified
    and consumed (single use) after the drift checks and immediately before the first change. HostLabRoot and EnrolledAuthorities
    must come from fixed host configuration and the ACL-verified key store, never from operator or scenario input. The envelope
    must name exactly one machine, the plan's host, which must also be this machine and the expected endpoint's hostMachineId.
    Any refusal is Blocked
    with nothing consumed or changed, and a consumed approval followed by a failure or crash is Unknown and needs a new
    approval. Without them nothing changes from the behaviour above.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
        [Parameter(Mandatory)][string]$PlanPath,
        [Parameter(Mandatory)][string]$ApprovedPlanSha256,
        [Parameter(Mandatory)][string]$EvidencePath,
        [switch]$Apply,
        [switch]$Mesh,
        [pscredential]$Credential,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120,
        $ApprovalEnvelope,
        [System.Collections.IDictionary]$ApprovalContext
    )
    $ErrorActionPreference = 'Stop'
    $AddressFamily = ConvertTo-CtsCanonicalFamily $AddressFamily
    if (-not $Apply) { throw 'Set-CtsTestNetwork changes guests only with -Apply.' }
    # Optional S14 gate: both or neither; omitted, the behaviour is exactly as before.
    $approvalGate = $null
    if ($PSBoundParameters.ContainsKey('ApprovalEnvelope') -or $PSBoundParameters.ContainsKey('ApprovalContext')) {
        if (-not $PSBoundParameters.ContainsKey('ApprovalEnvelope') -or -not $PSBoundParameters.ContainsKey('ApprovalContext')) { throw 'ApprovalEnvelope and ApprovalContext must be given together.' }
        $approvalGate = Get-CtsNetworkApplyApprovalContext -Context $ApprovalContext
    }
    $approved = Read-CtsApprovedTestNetworkPlan -PlanPath $PlanPath -ApprovedPlanSha256 $ApprovedPlanSha256 -Definition $Definition -AddressFamily $AddressFamily
    $plan = $approved.Plan
    $topology = Get-CtsLabTopology -Definition $Definition
    if ($Mesh) { Assert-CtsReachMeshWithinLimit -Topology $topology -AddressFamilies @($AddressFamily) }
    if (-not $Credential) { $Credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget }
    $journal = New-CtsTestNetworkFile -Path $EvidencePath -AllowRead
    $sessions = $null
    $mutated = $false
    $steps = [System.Collections.Generic.List[object]]::new()
    try {
        Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{
                type = 'start'; schema = 'ctsReliability.testNetworkJournal/1'; planPath = $approved.Path; planSha256 = $approved.Hash
                addressPlanSha256 = [string]$plan.addressPlanSha256; applyPlanSha256 = [string]$plan.applyPlanSha256
                host = $env:COMPUTERNAME; addressFamily = $AddressFamily
                prior = [ordered]@{ vms = $plan.vms; guestSteps = $plan.guestSteps }
            })
    }
    catch { $journal.Stream.Dispose(); throw }
    $final = { param($status, $detail) Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'final'; status = $status; detail = $detail }) }
    try {
        $refusal = @()
        if ($env:COMPUTERNAME -ne $plan.host) { $refusal += "Host '$env:COMPUTERNAME' is not the planned host '$($plan.host)'." }
        if (-not $refusal) {
            $sessions = Open-CtsTestNetworkSessions -Topology $topology -Credential $Credential -Plan $plan
            $observation = Get-CtsTestNetworkObservation -Definition $Definition -Topology $topology -GuestSessions @($sessions.Values) -TimeoutSeconds $TimeoutSeconds
            $current = New-CtsTestNetworkPlanObject -Definition $Definition -Topology $topology -Observation $observation -AddressFamily $AddressFamily
            if (@($current.blockers).Count) { $refusal += @($current.blockers | ForEach-Object { "$($_.Rule) $($_.Scope): $($_.Detail)" }) }
            foreach ($name in 'vms', 'operations', 'guestSteps') {
                if ((ConvertTo-CtsComparableJson $current.$name) -cne (ConvertTo-CtsComparableJson $plan.$name)) { $refusal += "Observed $name differ from the approved plan; re-plan." }
            }
            # The address plan and the apply plan must still be the approved ones, or nothing is changed.
            if (-not (Test-CtsScnOrdinalEq ([string]$current.addressPlanSha256) ([string]$plan.addressPlanSha256))) { $refusal += 'The address plan differs from the approved plan; re-plan.' }
            if (-not (Test-CtsScnOrdinalEq ([string]$current.applyPlanSha256) ([string]$plan.applyPlanSha256))) { $refusal += 'The apply plan differs from the approved plan; re-plan.' }
        }
        if ($refusal) {
            Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'refused'; reasons = $refusal })
            & $final 'Blocked' 'Refused before any change.'
            return [pscustomobject]@{ Status = 'Blocked'; JournalPath = $journal.Path; Refusal = $refusal; Steps = @(); Readiness = $null; Isolation = $null; Reachability = $null }
        }
        # Optional S14 gate: drift is re-checked and the envelope verified and consumed only after every read-only check
        # above passed and immediately before the first change. A consumed approval is never reused: a failure or crash
        # after this point reads as Unknown and needs a new approval.
        if ($approvalGate) {
            try {
                $consumption = Use-CtsNetworkApplyApproval -Envelope $ApprovalEnvelope -ApprovedPlan $approved -CurrentPlan $current -ScenarioPlan $approvalGate['ScenarioPlan'] `
                    -EnrolledAuthorities $approvalGate['EnrolledAuthorities'] -ExpectedEndpoint $approvalGate['ExpectedEndpoint'] -MachineId $approvalGate['MachineId'] `
                    -HostLabRoot $approvalGate['HostLabRoot'] -ConsumerId $approvalGate['ConsumerId']
            }
            catch {
                if ($_.Exception.Data.Contains('Code') -and [string]$_.Exception.Data['Code'] -ceq 'LedgerWriteFailed') {
                    # The ledger file exists: the approval is burnt and nothing says whether it was recorded completely. Outcome Unknown,
                    # a new approval is required, nothing retries. No guest was touched.
                    $mutated = $true
                    $unknownDetail = Format-CtsMessageValue $_.Exception.Message 300
                    Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'approvalConsumed'; outcome = 'Unknown'; approvalSha256 = [string]$_.Exception.Data['ApprovalSha256']; attemptId = [string]$_.Exception.Data['AttemptId']; detail = $unknownDetail })
                    & $final 'Unknown' 'The approval was consumed but the ledger entry is not trustworthy; no guest was changed; a new approval is required.'
                    return [pscustomobject]@{ Status = 'Unknown'; JournalPath = $journal.Path; Refusal = @(); Detail = $unknownDetail; Steps = @(); Readiness = $null; Isolation = $null; Reachability = $null }
                }
                $approvalRefusal = @("$(Format-CtsMessageValue $_.Exception.Message 300)")
                Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'refused'; reasons = $approvalRefusal })
                & $final 'Blocked' 'Refused before any change (approval).'
                return [pscustomobject]@{ Status = 'Blocked'; JournalPath = $journal.Path; Refusal = $approvalRefusal; Steps = @(); Readiness = $null; Isolation = $null; Reachability = $null }
            }
            $mutated = $true
            Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'approvalConsumed'; approvalSha256 = $consumption.ApprovalSha256; attemptId = $consumption.AttemptId; epoch = $consumption.Epoch })
        }
        # Apply stops at the first step that does not complete, on any guest. A refusal before any step
        # completed leaves the guests unchanged (Blocked); any other failure is Unknown.
        $stepFailure = $null
        $completedAny = $false
        :applyLoop foreach ($vm in @($plan.vms)) {
            $vmSteps = @(@($plan.guestSteps) | Where-Object { $_.vmName -eq $vm.vmName }) + @(@($plan.operations) | Where-Object { $_.vmName -eq $vm.vmName })
            foreach ($step in $vmSteps) {
                Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'intent'; vmName = $vm.vmName; step = $step })
                $mutated = $true
                $localFailure = $false
                try {
                    $result = Invoke-CtsTestNetworkGuest -GuestSession $sessions[$vm.vmName] -ScriptBlock $script:CtsTestNetworkApplyScript -Operation "TestNetwork$($step.kind)" `
                        -ArgumentList @($step, $TimeoutSeconds, $script:CtsHyperVHostProbeScript, $script:CtsHyperVGuardScript) -TimeoutSeconds ([Math]::Min(600, $TimeoutSeconds + 60))
                }
                catch { $localFailure = $true; $result = [pscustomobject]@{ Outcome = 'Unknown'; Detail = (Format-CtsMessageValue $_.Exception.Message 200) } }
                Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'result'; vmName = $vm.vmName; kind = $step.kind; result = $result })
                # The guest is untrusted: only the closed outcome set is believed (ordinal), and its detail is escaped and bounded.
                $reported = [string](Get-CtsProp $result 'Outcome')
                $outcome = if (Test-CtsScnOrdinalIn $reported @('Completed', 'Refused', 'Unknown')) { $reported } else { 'Unknown' }
                $detail = if (-not (Test-CtsScnOrdinalEq $outcome $reported)) { 'The guest returned an unrecognized outcome.' } elseif ($null -eq (Get-CtsProp $result 'Detail')) { $null } elseif ($localFailure) { [string]$result.Detail } else { Format-CtsMessageValue (Get-CtsProp $result 'Detail') 200 }
                $steps.Add([pscustomobject]@{ VmName = $vm.vmName; Kind = $step.kind; Outcome = $outcome; Detail = $detail })
                if (Test-CtsScnOrdinalEq $outcome 'Completed') { $completedAny = $true; continue }
                if (-not (Test-CtsScnOrdinalEq $outcome 'Refused') -or $completedAny) { $stepFailure = 'Unknown' }
                else { $stepFailure = 'Blocked' }
                break applyLoop
            }
        }
        Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'applied'; status = $(if ($stepFailure) { $stepFailure } else { 'Completed' }); steps = $steps.Count })
        $after = Get-CtsTestNetworkObservation -Definition $Definition -Topology $topology -GuestSessions @($sessions.Values) -TimeoutSeconds $TimeoutSeconds
        $readiness = Test-CtsTestNetworkReadiness -Topology $topology -Observation $after -AddressFamily $AddressFamily
        $isolation = Test-CtsExternalIsolation -Topology $topology -HostObservation $after.Host -GuestObservations $after.Guests
        $reach = Test-CtsTestNetworkReachability -Topology $topology -AddressFamily $AddressFamily -Sessions $sessions -TimeoutSeconds $TimeoutSeconds -Mesh:$Mesh
        $status = if ($stepFailure) { $stepFailure } elseif ($readiness.Status -eq 'Ready' -and $isolation.Status -eq 'Isolated' -and $reach.Status -eq 'Reachable') { 'Ready' } else { 'Blocked' }
        Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'verify'; readiness = $readiness; isolation = $isolation; reachability = $reach })
        & $final $status $null
        [pscustomobject]@{ Status = $status; JournalPath = $journal.Path; Refusal = @(); Steps = @($steps.ToArray()); Readiness = $readiness; Isolation = $isolation; Reachability = $reach }
    }
    catch {
        $failure = $_
        try { & $final $(if ($mutated) { 'Unknown' } else { 'Blocked' }) $failure.Exception.GetType().FullName } catch { Write-Verbose 'Final journal record could not be written; the journal reads as Unknown.' }
        throw $failure
    }
    finally {
        Close-CtsTestNetworkSessions -Sessions $sessions
        $journal.Stream.Dispose()
    }
}

function Test-CtsTestNetwork {
    <#
    .SYNOPSIS
    Read-only verification: isolation, readiness (V1-V6), management reachability (TCP 5985, management evidence)
    and test-link reachability in both directions. Writes a new evidence file and returns the status.
    .DESCRIPTION
    A single family keeps the testNetworkVerify/1 evidence shape. -AddressFamily Both evaluates readiness and
    reachability for IPv4 and IPv6 and writes testNetworkVerify/2 with a families section; the isolation,
    management and observation sections are shared. -Mesh checks every source against every peer address.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6', 'Both')][string]$AddressFamily,
        [Parameter(Mandatory)][string]$EvidencePath,
        [pscredential]$Credential,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120,
        [switch]$Mesh
    )
    $ErrorActionPreference = 'Stop'
    $AddressFamily = ConvertTo-CtsCanonicalFamily $AddressFamily
    $familyList = if ($AddressFamily -ceq 'Both') { @('IPv4', 'IPv6') } else { @($AddressFamily) }
    $schema = if ($AddressFamily -ceq 'Both') { $script:CtsTestNetworkVerifySchemaBoth } else { 'ctsReliability.testNetworkVerify/1' }
    $topology = Get-CtsLabTopology -Definition $Definition
    if ($Mesh) { Assert-CtsReachMeshWithinLimit -Topology $topology -AddressFamilies @(if ($AddressFamily -ceq 'Both') { 'IPv4'; 'IPv6' } else { $AddressFamily }) }
    if (-not $Credential) { $Credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget }
    $evidence = New-CtsTestNetworkFile -Path $EvidencePath
    $sessions = $null
    try {
        $sessions = Open-CtsTestNetworkSessions -Topology $topology -Credential $Credential -Tolerant
        $observation = Get-CtsTestNetworkObservation -Definition $Definition -Topology $topology -Credential $Credential -GuestSessions @($sessions.Values) -TimeoutSeconds $TimeoutSeconds
        $isolation = Test-CtsExternalIsolation -Topology $topology -HostObservation $observation.Host -GuestObservations $observation.Guests
        $families = [ordered]@{}
        foreach ($family in $familyList) {
            $families[$family] = [pscustomobject][ordered]@{
                readiness    = Test-CtsTestNetworkReadiness -Topology $topology -Observation $observation -AddressFamily $family
                reachability = Test-CtsTestNetworkReachability -Topology $topology -AddressFamily $family -Sessions $sessions -TimeoutSeconds $TimeoutSeconds -Mesh:$Mesh
            }
        }
        $management = @(foreach ($vm in $topology.Vms) {
                $client = [Net.Sockets.TcpClient]::new()
                try {
                    $connected = $false
                    try { $connected = $client.ConnectAsync($vm.MgmtNic.IPv4Address, 5985).Wait(5000) -and $client.Connected } catch { $connected = $false }
                    [pscustomobject]@{ VmName = $vm.Name; Address = $vm.MgmtNic.IPv4Address; Port = 5985; Connected = [bool]$connected }
                }
                finally { $client.Dispose() }
            })
        $statuses = @($isolation.Status) + @($familyList | ForEach-Object { $families[$_].readiness.Status; $families[$_].reachability.Status })
        $allGood = $isolation.Status -eq 'Isolated' -and @($familyList | Where-Object { $families[$_].readiness.Status -ne 'Ready' -or $families[$_].reachability.Status -ne 'Reachable' }).Count -eq 0
        $status = if ($statuses -contains 'Blocked' -or @($management | Where-Object { -not $_.Connected }).Count) { 'Blocked' }
        elseif ($allGood) { 'Ready' }
        else { 'InsufficientEvidence' }
        $result = if ($AddressFamily -ceq 'Both') {
            [pscustomobject][ordered]@{
                schema        = $schema
                capturedUtc   = [DateTime]::UtcNow.ToString('o')
                labId         = $Definition.labId
                host          = $observation.Host.HostName
                addressFamily = 'Both'
                status        = $status
                isolation     = $isolation
                families      = [pscustomobject]$families
                management    = $management
                observation   = $observation
            }
        }
        else {
            [pscustomobject][ordered]@{
                schema        = $schema
                capturedUtc   = [DateTime]::UtcNow.ToString('o')
                labId         = $Definition.labId
                host          = $observation.Host.HostName
                addressFamily = $AddressFamily
                status        = $status
                isolation     = $isolation
                readiness     = $families[$AddressFamily].readiness
                reachability  = $families[$AddressFamily].reachability
                management    = $management
                observation   = $observation
            }
        }
        Write-CtsTestNetworkBytes -Stream $evidence.Stream -Bytes ([Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $result -Depth 14)))
        $result | Add-Member -NotePropertyName EvidencePath -NotePropertyValue $evidence.Path
        $result
    }
    catch {
        $failure = $_
        $record = [ordered]@{ schema = $schema; capturedUtc = [DateTime]::UtcNow.ToString('o'); labId = $Definition.labId; addressFamily = $AddressFamily; status = 'InsufficientEvidence'; error = $failure.Exception.GetType().FullName }
        try { Write-CtsTestNetworkBytes -Stream $evidence.Stream -Bytes ([Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $record))) } catch { Write-Verbose 'Verify failure evidence could not be written.' }
        throw $failure
    }
    finally {
        Close-CtsTestNetworkSessions -Sessions $sessions
        $evidence.Stream.Dispose()
    }
}
