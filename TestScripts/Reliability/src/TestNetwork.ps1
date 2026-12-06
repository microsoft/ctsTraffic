# Test-network addressing (IPv4/IPv6) and the external-connectivity isolation check.
# The claim is narrow: no guest-configured route to off-lab destinations. Host-mediated network-layer
# paths (forwarding, proxy ARP, NAT, RRAS) and host application relays are accepted host-trust risk and
# are recorded as information. The only mutations are guest-side (test NIC addresses and, when planned,
# disabling and stopping RemoteAccess in a guest); the host is only read.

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

$script:CtsIsolationProbes = @('192.0.2.1', '2001:db8::1')
$script:CtsTransitionalServiceStates = @('StartPending', 'StopPending', 'ContinuePending', 'PausePending', 'Paused')
$script:CtsWindowsDefaultIPv6Dns = @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3')

function ConvertTo-CtsTestAddress {
    <#
    .SYNOPSIS
    Validates a canonical, unicast, non-wildcard IPv4 or IPv6 address (no brackets, scope or prefix).
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Address,
        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily
    )
    $invalid = "'$Address' is not a canonical non-wildcard IPv4 or IPv6 address."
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
    if ($AddressFamily -and $family -ne $AddressFamily) { throw "'$Address' must be an $AddressFamily address." }
    [pscustomobject]@{ AddressFamily = $family; Address = $Address; Bytes = $bytes }
}

function ConvertTo-CtsIPBytes {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Address)
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$parsed)) { return $null }
    return , $parsed.GetAddressBytes()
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

function Resolve-CtsTestEndpoint {
    <#
    .SYNOPSIS
    Resolves the server and client test NICs and addresses of the direct link between two lab VMs for one family.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)][string]$ServerVmName,
        [Parameter(Mandatory)][string]$ClientVmName,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily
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
    $serverPrefix = Get-CtsTestLinkPrefix -Nic $serverNic[0] -AddressFamily $AddressFamily
    $clientPrefix = Get-CtsTestLinkPrefix -Nic $clientNic[0] -AddressFamily $AddressFamily
    if ($serverPrefix.Prefix -cne $clientPrefix.Prefix) { throw "Test link '$($serverNic[0].Link)' ends do not share one $AddressFamily prefix." }
    [pscustomobject]@{
        AddressFamily = $AddressFamily
        Link          = $serverNic[0].Link
        LinkNumber    = $serverNic[0].LinkNumber
        SwitchName    = $serverNic[0].SwitchName
        LinkPrefix    = $serverPrefix.Prefix
        PrefixLength  = $serverPrefix.PrefixLength
        ServerVmName  = $server[0].Name
        ClientVmName  = $client[0].Name
        ServerNic     = $serverNic[0].Name
        ClientNic     = $clientNic[0].Name
        ServerMac     = $serverNic[0].MacAddress
        ClientMac     = $clientNic[0].MacAddress
        ServerAddress = $serverPrefix.Address
        ClientAddress = $clientPrefix.Address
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
            if (-not (ConvertTo-CtsIPBytes $source)) { return & $failed "Source address '$source' is not an IP address." }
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
    param([string]$Mode, [string]$FirewallScript, $FirewallConfig, [string[]]$Probes, [string]$NicMac, [string]$PeerAddress, [int]$TimeoutMs)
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
    function Get-RouteRecord([string]$Destination) {
        $record = [ordered]@{ Destination = $Destination; Completed = $false; Routes = @(); ErrorType = $null; HResult = $null; NativeErrorCode = $null; CategoryReason = $null; MessageId = $null }
        try {
            $out = @(Find-NetRoute -RemoteIPAddress $Destination -ErrorAction Stop)
            $sources = @($out | Where-Object { $_.PSObject.Properties['IPAddress'] -and -not $_.PSObject.Properties['DestinationPrefix'] })
            $record.Routes = @($out | Where-Object { $_.PSObject.Properties['DestinationPrefix'] } | ForEach-Object {
                    $index = $_.InterfaceIndex
                    $source = @($sources | Where-Object { $_.InterfaceIndex -eq $index })
                    [pscustomobject]@{
                        InterfaceIndex = [int]$_.InterfaceIndex; InterfaceAlias = [string]$_.InterfaceAlias
                        DestinationPrefix = [string]$_.DestinationPrefix; NextHop = [string]$_.NextHop
                        SourceAddress = if ($source.Count -eq 1) { [string]$source[0].IPAddress } else { $null }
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
    $result = [ordered]@{ ComputerName = $env:COMPUTERNAME; CapturedUtc = [DateTime]::UtcNow.ToString('o'); Mode = $Mode }
    if ($Mode -eq 'Reach') {
        $result.Adapter = Read-Section {
            Get-NetAdapter -IncludeHidden | Where-Object { (([string]$_.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq $NicMac } |
                ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; ifIndex = [int]$_.ifIndex } }
        }
        $result.Route = Get-RouteRecord $PeerAddress
        $result.Ping = Read-Section {
            $p = @(Get-CimInstance -ClassName Win32_PingStatus -Filter "Address='$PeerAddress' AND Timeout=$TimeoutMs")
            foreach ($item in $p) { [pscustomobject]@{ StatusCode = $item.StatusCode; ProtocolAddress = [string]$item.ProtocolAddress } }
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
    param($Step, [int]$TimeoutSeconds)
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
        @(Get-NetIPAddress -InterfaceIndex $Index -AddressFamily $Family -ErrorAction SilentlyContinue | Where-Object {
                $ip = [Net.IPAddress]::Parse($_.IPAddress)
                -not ($ip.IsIPv6LinkLocal -or ($Family -eq 'IPv4' -and $_.IPAddress -like '169.254.*'))
            } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" } | Sort-Object)
    }
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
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
            $before = Get-FamilyAddresses $index $Step.addressFamily
            if (($before -join ';') -cne (@($Step.before) -join ';')) { return [pscustomobject]@{ Outcome = 'Refused'; Detail = 'Test NIC addresses changed since the plan.'; Before = $before } }
            foreach ($address in @($Step.remove)) { $mutated = $true; Remove-NetIPAddress -InterfaceIndex $index -IPAddress $address -Confirm:$false }
            if ($Step.add) { $mutated = $true; $null = New-NetIPAddress -InterfaceIndex $index -IPAddress $Step.add.address -PrefixLength $Step.add.prefixLength }
            do {
                $after = Get-FamilyAddresses $index $Step.addressFamily
                $ok = ($after -join ';') -ceq (@($Step.expected) -join ';')
                if ($ok -and $Step.add) {
                    $state = @(Get-NetIPAddress -InterfaceIndex $index -IPAddress $Step.add.address -ErrorAction SilentlyContinue | Where-Object AddressState -eq 'Preferred')
                    $ok = $state.Count -ge 1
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
        $record = [ordered]@{ VmName = $vm.Name; ComputerName = $null; VmId = $null; State = $null; Ok = $false; Error = $null; SessionSource = $null; Data = $null }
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
            $data = Invoke-CtsTestNetworkGuest -GuestSession $session -ScriptBlock $script:CtsTestNetworkGuestScript `
                -ArgumentList @('Observe', $script:CtsGuestConfigScript, $config, $script:CtsIsolationProbes, '', '', 0) -TimeoutSeconds $TimeoutSeconds
            if ([string](Get-CtsProp $data 'ComputerName') -ine $vm.ComputerName) { throw "Guest identity for '$($vm.Name)' does not match '$($vm.ComputerName)'." }
            $record.ComputerName = [string]$data.ComputerName
            $record.Data = $data
            $record.Ok = $true
        }
        catch { $record.Error = $_.Exception.Message }
        finally { if ($owned) { Remove-PSSession -Session $owned -ErrorAction SilentlyContinue } }
        [pscustomobject]$record
    }
    [pscustomobject]@{ Host = $hostObservation; Guests = @($guests) }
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
    param([Parameter(Mandatory)]$Vm, [Parameter(Mandatory)][hashtable]$IndexByMac)
    $allowed = @{}
    foreach ($declared in (Get-CtsDeclaredNics -Vm $Vm)) {
        if (-not $IndexByMac.ContainsKey($declared.Mac)) { continue }
        $index = $IndexByMac[$declared.Mac]
        $pairs = [System.Collections.Generic.List[object]]::new()
        $pairs.Add(@([string]$declared.Nic.IPv4Address, [int]$declared.Nic.IPv4Prefix))
        if ($declared.Kind -ne 'Mgmt') { $pairs.Add(@(([Net.IPAddress]::Parse([string]$declared.Nic.IPv6Address).ToString()), [int]$declared.Nic.IPv6Prefix)) }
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
                if (($a.Status -eq 'Up' -and $connected) -or $routable) { & $add $findings 'G1-Adapter' $vm.Name "Undeclared adapter '$($a.Name)' is active." }
            }
            foreach ($mac in $declaredMacs) {
                if (@($section.Adapters | Where-Object MacAddress -eq $mac).Count -gt 1) { & $add $findings 'G1-Adapter' $vm.Name "Declared MAC $mac appears on more than one adapter." }
            }
            foreach ($i in $section.IpInterfaces) {
                if ($i.ConnectionState -eq 'Connected' -and $adapterIndexes -notcontains $i.InterfaceIndex -and $loopback -notcontains $i.InterfaceIndex) {
                    & $add $findings 'G1-Adapter' $vm.Name "Connected IP interface '$($i.InterfaceAlias)' has no adapter."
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
                if (($c.Up -or $routable) -and -not $reported.ContainsKey($c.Index)) { $reported[$c.Index] = $true; & $add $findings 'G1-Tunnel' $vm.Name "Tunnel interface '$($c.Text.Trim())' is enabled." }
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
                if (-not $ok) { & $add $findings 'G2' $vm.Name "$($r.Store) route $prefix via '$($r.NextHop)' on '$($r.InterfaceAlias)' is not allowed." }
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
        if (& $need 'G4' @('IpInterfaces')) {
            foreach ($i in $section.IpInterfaces) {
                if ($i.Forwarding -eq 'Enabled' -or $i.Advertising -eq 'Enabled') { & $add $findings 'G4' $vm.Name "$($i.AddressFamily) forwarding or advertising is enabled on '$($i.InterfaceAlias)'." }
            }
        }
        if (& $need 'G5' @('Addresses', 'Routes', 'Dns', 'IpInterfaces')) {
            foreach ($a in $section.Addresses) {
                if ($a.PrefixOrigin -eq 'Dhcp' -or $a.SuffixOrigin -eq 'Dhcp') { & $add $findings 'G5-DHCP' $vm.Name "DHCP address $($a.IPAddress) on '$($a.InterfaceAlias)'." }
                if ($a.PrefixOrigin -eq 'RouterAdvertisement') { & $add $findings 'G5-RA' $vm.Name "Router-advertised address $($a.IPAddress) on '$($a.InterfaceAlias)'." }
                if ($a.SuffixOrigin -eq 'Random' -and -not (Test-CtsLinkLocalAddress $a.IPAddress)) { & $add $findings 'G5-Temp' $vm.Name "Temporary or random address $($a.IPAddress) on '$($a.InterfaceAlias)'." }
            }
            foreach ($r in $section.Routes) {
                if ($r.Protocol -ne 'Local' -and $r.Protocol -ne 'NetMgmt') { & $add $findings 'G5-RA' $vm.Name "Learned ($($r.Protocol)) route $($r.DestinationPrefix) on '$($r.InterfaceAlias)'." }
            }
            foreach ($s in $section.Dns) {
                if ($script:CtsWindowsDefaultIPv6Dns -notcontains $s.Server) { & $add $findings 'G5-DNS' $vm.Name "DNS server $($s.Server) is configured." }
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
                    else { & $add $findings 'G7' $vm.Name "RemoteAccess is $($main[0].Status) with Start=$($main[0].Start)." }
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
            $planned = Get-CtsTestLinkPrefix -Nic $nic -AddressFamily $AddressFamily
            $match = @($adapters | Where-Object MacAddress -eq $mac)
            if ($match.Count -ne 1 -or $match[0].Name -cne $nic.Name) { & $block 'P1' $vm.Name "Test NIC '$($nic.Name)' ($mac) is missing, duplicated or renamed in the guest."; continue }
            if (-not $hostAdapters -or -not $hostAdapters.Ok) { & $block 'P1' 'host' 'Host VM adapter observation is unavailable.' }
            elseif (@($hostAdapters.Data | Where-Object { $_.VMName -eq $vm.Name -and $_.MacAddress -eq $mac -and $_.SwitchName -eq $nic.SwitchName }).Count -ne 1) {
                & $block 'P1' $vm.Name "Host adapter for '$($nic.Name)' is not attached once to '$($nic.SwitchName)'."
            }
            $index = [int]$match[0].ifIndex
            $current = Get-CtsFamilyAddresses -Addresses $addresses -InterfaceIndex $index -AddressFamily $AddressFamily
            $before = @($current | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" } | Sort-Object)
            $want = "$($planned.Address)/$($planned.PrefixLength)"
            $elsewhere = @($allAddresses | Where-Object { (Test-CtsSameAddress $_.Entry.IPAddress $planned.Address) -and -not ($_.Vm -ieq $vm.Name -and $_.Entry.InterfaceIndex -eq $index) })
            if ($elsewhere.Count) { & $block 'P2' $vm.Name "Planned address $($planned.Address) is also on '$($elsewhere[0].Vm)/$($elsewhere[0].Entry.InterfaceAlias)'." }
            if (@($current | Where-Object AddressState -eq 'Duplicate').Count) { & $block 'P2' $vm.Name "A duplicate address is reported on '$($nic.Name)'." }
            $ipIf = @($ipInterfaces | Where-Object { $_.InterfaceIndex -eq $index -and $_.AddressFamily -eq $AddressFamily })
            if ($AddressFamily -eq 'IPv4' -and ($ipIf.Count -ne 1 -or $ipIf[0].Dhcp -ne 'Disabled')) { & $block 'P3' $vm.Name "IPv4 DHCP is not disabled on '$($nic.Name)'." }
            if ($AddressFamily -eq 'IPv6' -and ($ipIf.Count -ne 1 -or @($bindings | Where-Object { $_.Name -eq $nic.Name -and $_.Enabled }).Count -ne 1)) { & $block 'P3' $vm.Name "IPv6 is not bound to '$($nic.Name)'." }
            if (@($current | Where-Object { $_.PrefixOrigin -eq 'Dhcp' -or $_.PrefixOrigin -eq 'RouterAdvertisement' -or $_.SuffixOrigin -eq 'Dhcp' }).Count) { & $block 'P4' $vm.Name "Learned $AddressFamily address on '$($nic.Name)'." }
            $planVm.testNics += [pscustomobject]@{ name = $nic.Name; mac = $mac; switchName = $nic.SwitchName; link = $nic.Link; address = $planned.Address; prefixLength = $planned.PrefixLength; before = $before }
            if (($before -join ';') -ceq $want) { continue }
            $remove = @($current | Where-Object { "$($_.IPAddress)/$($_.PrefixLength)" -cne $want } | ForEach-Object { [string]$_.IPAddress } | Sort-Object -Unique)
            $present = @($before | Where-Object { $_ -ceq $want }).Count -eq 1
            $add = if ($present) { $null } else { [pscustomobject]@{ address = $planned.Address; prefixLength = $planned.PrefixLength } }
            $operations.Add([pscustomobject]@{ kind = 'Address'; vmName = $vm.Name; nicName = $nic.Name; mac = $mac; addressFamily = $AddressFamily; before = $before; remove = $remove; add = $add; expected = @($want) })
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
    Post-apply workload readiness (V1-V5): exact planned address presence, no extra addresses, the
    on-link route, firewall compliance and (IPv6) Neighbor Discovery rules.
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
            $planned = Get-CtsTestLinkPrefix -Nic $nic -AddressFamily $AddressFamily
            $match = @($adapters | Where-Object MacAddress -eq (ConvertTo-CtsMacKey $nic.MacAddress))
            if ($match.Count -ne 1) { & $add $findings 'V1' $vm.Name "Test NIC '$($nic.Name)' is not present exactly once."; continue }
            $index = [int]$match[0].ifIndex
            $hits = @($all | Where-Object { Test-CtsSameAddress $_.Entry.IPAddress $planned.Address })
            if ($hits.Count -ne 1 -or $hits[0].Vm -ine $vm.Name -or $hits[0].Entry.InterfaceIndex -ne $index -or $hits[0].Entry.AddressState -ne 'Preferred' -or $hits[0].Entry.PrefixLength -ne $planned.PrefixLength) {
                & $add $findings 'V1' $vm.Name "$($planned.Address)/$($planned.PrefixLength) is not Preferred exactly once on '$($nic.Name)'."
            }
            $extra = @(Get-CtsFamilyAddresses -Addresses $addresses -InterfaceIndex $index -AddressFamily $AddressFamily | Where-Object { -not (Test-CtsSameAddress $_.IPAddress $planned.Address) })
            if ($extra.Count) { & $add $findings 'V2' $vm.Name "Unplanned $AddressFamily address on '$($nic.Name)'." }
            if (@($routes | Where-Object { $_.Store -eq 'ActiveStore' -and $_.InterfaceIndex -eq $index -and $_.DestinationPrefix -eq $planned.Prefix -and (Test-CtsUnspecifiedAddress $_.NextHop) }).Count -lt 1) {
                & $add $findings 'V3' $vm.Name "No on-link route $($planned.Prefix) on '$($nic.Name)'."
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
    $ping = Get-CtsProp $Data 'Ping'
    if (-not $ping -or -not $ping.Ok) { return [pscustomobject]@{ Outcome = 'Insufficient'; Detail = 'Echo query failed.' } }
    $reply = @($ping.Data)
    if ($reply.Count -ne 1 -or [string]$reply[0].StatusCode -ne '0' -or -not (Test-CtsSameAddress $reply[0].ProtocolAddress $PeerAddress)) { return [pscustomobject]@{ Outcome = 'Failed'; Detail = 'No echo reply from the peer.' } }
    $neighbor = Get-CtsProp $Data 'Neighbor'
    if (-not $neighbor -or -not $neighbor.Ok -or @($neighbor.Data | Where-Object { $_.InterfaceIndex -eq $index -and $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' }).Count -lt 1) {
        return [pscustomobject]@{ Outcome = 'Failed'; Detail = 'No usable neighbor entry for the peer on the test NIC.' }
    }
    [pscustomobject]@{ Outcome = 'Reachable'; Detail = $null }
}

function Test-CtsTestNetworkReachability {
    <#
    .SYNOPSIS
    Checks both directions of each requested test link from the guests (RCH): route selection and
    source, an unbound echo, and the neighbor entry. Sessions is a hashtable of VM name to guest session.
    #>
    param(
        [Parameter(Mandatory)]$Topology,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
        [Parameter(Mandatory)][hashtable]$Sessions,
        [object[]]$Endpoints,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60
    )
    if (-not $Endpoints) { $Endpoints = @(foreach ($link in $Topology.Links) { Resolve-CtsTestEndpoint -Topology $Topology -ServerVmName $link.Vms[0] -ClientVmName $link.Vms[1] -AddressFamily $AddressFamily }) }
    $results = foreach ($e in $Endpoints) {
        foreach ($dir in @(@($e.ClientVmName, $e.ClientMac, $e.ClientAddress, $e.ServerAddress), @($e.ServerVmName, $e.ServerMac, $e.ServerAddress, $e.ClientAddress))) {
            $r = [ordered]@{ Link = $e.Link; From = $dir[0]; Source = $dir[2]; Peer = $dir[3]; Outcome = $null; Detail = $null }
            $session = $Sessions[$dir[0]]
            if (-not $session) { $r.Outcome = 'Insufficient'; $r.Detail = 'No guest session.' }
            else {
                try {
                    $data = Invoke-CtsTestNetworkGuest -GuestSession $session -ScriptBlock $script:CtsTestNetworkGuestScript -Operation 'TestNetworkReach' -TimeoutSeconds $TimeoutSeconds `
                        -ArgumentList @('Reach', '', $null, @(), (ConvertTo-CtsMacKey $dir[1]), $dir[3], 2000)
                    $check = Test-CtsReachResult -Data $data -SourceAddress $dir[2] -PeerAddress $dir[3]
                    $r.Outcome = $check.Outcome; $r.Detail = $check.Detail
                }
                catch { $r.Outcome = 'Insufficient'; $r.Detail = $_.Exception.Message }
            }
            [pscustomobject]$r
        }
    }
    $results = @($results)
    $status = if (@($results | Where-Object Outcome -eq 'Failed').Count) { 'Blocked' } elseif (@($results | Where-Object Outcome -ne 'Reachable').Count) { 'InsufficientEvidence' } else { 'Reachable' }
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
    $topology = Get-CtsLabTopology -Definition $Definition
    if (-not $Credential) { $Credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget }
    $observation = Get-CtsTestNetworkObservation -Definition $Definition -Topology $topology -Credential $Credential -TimeoutSeconds $TimeoutSeconds
    New-CtsTestNetworkPlanObject -Definition $Definition -Topology $topology -Observation $observation -AddressFamily $AddressFamily
}

function New-CtsTestNetworkPlanObject {
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Topology, [Parameter(Mandatory)]$Observation, [Parameter(Mandatory)][string]$AddressFamily)
    $change = Get-CtsTestNetworkChange -Topology $Topology -Observation $Observation -AddressFamily $AddressFamily
    $isolation = Test-CtsExternalIsolation -Topology $Topology -HostObservation $Observation.Host -GuestObservations $Observation.Guests -PlannedGuestSteps $change.GuestSteps
    $blockers = @($change.Blockers) + @($isolation.Findings) + @($isolation.Insufficient)
    $status = if ($blockers.Count) { 'Blocked' } elseif (@($change.Operations).Count + @($change.GuestSteps).Count -eq 0) { 'NoChange' } else { 'ApplyRequired' }
    [pscustomobject][ordered]@{
        schema        = 'ctsReliability.testNetworkPlan/1'
        createdUtc    = [DateTime]::UtcNow.ToString('o')
        labId         = $Definition.labId
        host          = $Observation.Host.HostName
        addressFamily = $AddressFamily
        vms           = @($change.Vms)
        operations    = @($change.Operations)
        guestSteps    = @($change.GuestSteps)
        blockers      = $blockers
        isolation     = $isolation
        status        = $status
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
    if ($plan.schema -cne 'ctsReliability.testNetworkPlan/1' -or $plan.labId -cne $Definition.labId) { throw 'Approved plan schema or lab identity does not match this lab.' }
    if ($plan.addressFamily -cne $AddressFamily) { throw "Approved plan is for $($plan.addressFamily), not $AddressFamily." }
    if ($plan.status -eq 'NoChange') { throw 'The approved plan has no changes; use -Verify.' }
    if ($plan.status -ne 'ApplyRequired') { throw "The approved plan status is $($plan.status); only ApplyRequired plans can be applied." }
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
    Returns the final status recorded in an apply journal, or Unknown when no final record exists.
    #>
    param([Parameter(Mandatory)][string]$Path)
    $final = $null
    foreach ($line in [IO.File]::ReadAllLines($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path))) {
        if (-not $line.Trim()) { continue }
        try { $record = $line | ConvertFrom-Json } catch { continue }
        if ((Get-CtsProp $record 'type') -eq 'final') { $final = [string](Get-CtsProp $record 'status') }
    }
    if ($final) { return $final }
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
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
        [Parameter(Mandatory)][string]$PlanPath,
        [Parameter(Mandatory)][string]$ApprovedPlanSha256,
        [Parameter(Mandatory)][string]$EvidencePath,
        [switch]$Apply,
        [pscredential]$Credential,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120
    )
    $ErrorActionPreference = 'Stop'
    if (-not $Apply) { throw 'Set-CtsTestNetwork changes guests only with -Apply.' }
    $approved = Read-CtsApprovedTestNetworkPlan -PlanPath $PlanPath -ApprovedPlanSha256 $ApprovedPlanSha256 -Definition $Definition -AddressFamily $AddressFamily
    $plan = $approved.Plan
    $topology = Get-CtsLabTopology -Definition $Definition
    if (-not $Credential) { $Credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget }
    $journal = New-CtsTestNetworkFile -Path $EvidencePath -AllowRead
    $sessions = $null
    $mutated = $false
    $steps = [System.Collections.Generic.List[object]]::new()
    try {
        Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{
                type = 'start'; schema = 'ctsReliability.testNetworkJournal/1'; planPath = $approved.Path; planSha256 = $approved.Hash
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
        }
        if ($refusal) {
            Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'refused'; reasons = $refusal })
            & $final 'Blocked' 'Refused before any change.'
            return [pscustomobject]@{ Status = 'Blocked'; JournalPath = $journal.Path; Refusal = $refusal; Steps = @(); Readiness = $null; Isolation = $null; Reachability = $null }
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
                try {
                    $result = Invoke-CtsTestNetworkGuest -GuestSession $sessions[$vm.vmName] -ScriptBlock $script:CtsTestNetworkApplyScript -Operation "TestNetwork$($step.kind)" `
                        -ArgumentList @($step, $TimeoutSeconds) -TimeoutSeconds ([Math]::Min(600, $TimeoutSeconds + 60))
                }
                catch { $result = [pscustomobject]@{ Outcome = 'Unknown'; Detail = $_.Exception.Message } }
                Add-CtsTestNetworkJournalRecord -Stream $journal.Stream -Record ([ordered]@{ type = 'result'; vmName = $vm.vmName; kind = $step.kind; result = $result })
                $steps.Add([pscustomobject]@{ VmName = $vm.vmName; Kind = $step.kind; Outcome = [string]$result.Outcome; Detail = $result.Detail })
                if ($result.Outcome -eq 'Completed') { $completedAny = $true; continue }
                if ($result.Outcome -ne 'Refused' -or $completedAny) { $stepFailure = 'Unknown' }
                else { $stepFailure = 'Blocked' }
                break applyLoop
            }
        }
        $after = Get-CtsTestNetworkObservation -Definition $Definition -Topology $topology -GuestSessions @($sessions.Values) -TimeoutSeconds $TimeoutSeconds
        $readiness = Test-CtsTestNetworkReadiness -Topology $topology -Observation $after -AddressFamily $AddressFamily
        $isolation = Test-CtsExternalIsolation -Topology $topology -HostObservation $after.Host -GuestObservations $after.Guests
        $reach = Test-CtsTestNetworkReachability -Topology $topology -AddressFamily $AddressFamily -Sessions $sessions -TimeoutSeconds $TimeoutSeconds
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
    Read-only verification for one family: isolation, readiness (V1-V5), management reachability (V6) and
    test-link reachability in both directions. Writes a new evidence file and returns the status.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][ValidateSet('IPv4', 'IPv6')][string]$AddressFamily,
        [Parameter(Mandatory)][string]$EvidencePath,
        [pscredential]$Credential,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120
    )
    $ErrorActionPreference = 'Stop'
    $topology = Get-CtsLabTopology -Definition $Definition
    if (-not $Credential) { $Credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget }
    $evidence = New-CtsTestNetworkFile -Path $EvidencePath
    $sessions = $null
    try {
        $sessions = Open-CtsTestNetworkSessions -Topology $topology -Credential $Credential -Tolerant
        $observation = Get-CtsTestNetworkObservation -Definition $Definition -Topology $topology -Credential $Credential -GuestSessions @($sessions.Values) -TimeoutSeconds $TimeoutSeconds
        $isolation = Test-CtsExternalIsolation -Topology $topology -HostObservation $observation.Host -GuestObservations $observation.Guests
        $readiness = Test-CtsTestNetworkReadiness -Topology $topology -Observation $observation -AddressFamily $AddressFamily
        $reach = Test-CtsTestNetworkReachability -Topology $topology -AddressFamily $AddressFamily -Sessions $sessions -TimeoutSeconds $TimeoutSeconds
        $management = @(foreach ($vm in $topology.Vms) {
                $client = [Net.Sockets.TcpClient]::new()
                try {
                    $connected = $false
                    try { $connected = $client.ConnectAsync($vm.MgmtNic.IPv4Address, 5985).Wait(5000) -and $client.Connected } catch { $connected = $false }
                    [pscustomobject]@{ VmName = $vm.Name; Address = $vm.MgmtNic.IPv4Address; Port = 5985; Connected = [bool]$connected }
                }
                finally { $client.Dispose() }
            })
        $statuses = @($isolation.Status, $readiness.Status, $reach.Status)
        $status = if ($statuses -contains 'Blocked' -or @($management | Where-Object { -not $_.Connected }).Count) { 'Blocked' }
        elseif ($isolation.Status -eq 'Isolated' -and $readiness.Status -eq 'Ready' -and $reach.Status -eq 'Reachable') { 'Ready' }
        else { 'InsufficientEvidence' }
        $result = [pscustomobject][ordered]@{
            schema        = 'ctsReliability.testNetworkVerify/1'
            capturedUtc   = [DateTime]::UtcNow.ToString('o')
            labId         = $Definition.labId
            host          = $observation.Host.HostName
            addressFamily = $AddressFamily
            status        = $status
            isolation     = $isolation
            readiness     = $readiness
            reachability  = $reach
            management    = $management
            observation   = $observation
        }
        Write-CtsTestNetworkBytes -Stream $evidence.Stream -Bytes ([Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $result -Depth 14)))
        $result | Add-Member -NotePropertyName EvidencePath -NotePropertyValue $evidence.Path
        $result
    }
    catch {
        $failure = $_
        $record = [ordered]@{ schema = 'ctsReliability.testNetworkVerify/1'; capturedUtc = [DateTime]::UtcNow.ToString('o'); labId = $Definition.labId; addressFamily = $AddressFamily; status = 'InsufficientEvidence'; error = $failure.Exception.GetType().FullName }
        try { Write-CtsTestNetworkBytes -Stream $evidence.Stream -Bytes ([Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $record))) } catch { Write-Verbose 'Verify failure evidence could not be written.' }
        throw $failure
    }
    finally {
        Close-CtsTestNetworkSessions -Sessions $sessions
        $evidence.Stream.Dispose()
    }
}
