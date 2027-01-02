<#
Purpose:
    Dot-sourced helper library: resolves the IPv6 link-local literals of the direct test link between two lab
    guests at launch time (-Listen, -Bind, -Target), and compares them after a run. Adapter and peer identity
    come only from the lab-definition MACs. The neighbor cache entry is identity evidence (which MAC this NIC
    associates with the peer address); it is not proof that the peer is reachable now. Nothing is exported.

Preconditions:
    - PowerShell 7.5+ host loaded through CtsReliability.psm1 (uses TestNetwork.ps1, Transport.ps1 and
      Snapshot.ps1 helpers at call time); the guest script block runs on Windows PowerShell 5.1.
    - Live use needs one open guest session per VM of a LinkLocal endpoint from Resolve-CtsTestEndpoint.

Post-conditions:
    - Dot-sourcing defines functions and a script block only.
    - Resolution changes no guest configuration; the only traffic is at most three bounded link-local echoes per
      guest. Any missing, ambiguous or failed observation throws (blocked); there is no routable fallback.
#>

# Read-only guest observation, one object per call. Section errors carry type and codes only.
$script:CtsLinkLocalGuestScript = {
    param([string]$Mode, [string]$OwnMac, [int]$InterfaceIndex, [string]$OwnAddress, [string]$PeerAddress, [int]$TimeoutMs)
    Set-StrictMode -Off
    $ErrorActionPreference = 'Stop'
    function Read-Section([scriptblock]$Body) {
        try { [pscustomobject]@{ Ok = $true; Data = @(& $Body) } }
        catch { [pscustomobject]@{ Ok = $false; Data = @(); ErrorType = $_.Exception.GetType().FullName; HResult = $_.Exception.HResult } }
    }
    function Get-Zoned([string]$Address) {
        $parsed = $null
        if ($Address -match '[%\s]' -or -not [Net.IPAddress]::TryParse($Address, [ref]$parsed) -or -not $parsed.IsIPv6LinkLocal) {
            throw 'Not a bare IPv6 link-local address.'
        }
        if ($InterfaceIndex -le 0) { throw 'Invalid interface index.' }
        "$($parsed.ToString())%$InterfaceIndex"
    }
    $result = [ordered]@{ Mode = $Mode; ComputerName = $env:COMPUTERNAME }
    if ($Mode -eq 'Local') {
        $result.Adapter = Read-Section {
            Get-NetAdapter -IncludeHidden | Where-Object { (([string]$_.MacAddress) -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq $OwnMac } |
                ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; ifIndex = [int]$_.ifIndex; Status = [string]$_.Status } }
        }
        $found = @($result.Adapter.Data)
        $index = if ($result.Adapter.Ok -and $found.Count -eq 1) { [int]$found[0].ifIndex } else { 0 }
        $result.Addresses = Read-Section {
            if ($index -gt 0) {
                Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv6 | ForEach-Object {
                    [pscustomobject]@{ InterfaceIndex = [int]$_.InterfaceIndex; IPAddress = [string]$_.IPAddress; AddressState = [string]$_.AddressState }
                }
            }
        }
        $result.Routes = Read-Section {
            if ($index -gt 0) {
                Get-NetRoute -PolicyStore ActiveStore -InterfaceIndex $index -AddressFamily IPv6 | ForEach-Object {
                    [pscustomobject]@{ InterfaceIndex = [int]$_.InterfaceIndex; DestinationPrefix = [string]$_.DestinationPrefix; NextHop = [string]$_.NextHop }
                }
            }
        }
    }
    elseif ($Mode -eq 'Route') {
        # Scoped by source, interface and zone: every NIC has fe80::/64, so an unscoped lookup proves nothing.
        $result.Route = Read-Section {
            Find-NetRoute -InterfaceIndex $InterfaceIndex -LocalIPAddress (Get-Zoned $OwnAddress) -RemoteIPAddress (Get-Zoned $PeerAddress) |
                ForEach-Object {
                    if ($_.PSObject.Properties['DestinationPrefix']) {
                        [pscustomobject]@{ Kind = 'Route'; InterfaceIndex = [int]$_.InterfaceIndex; DestinationPrefix = [string]$_.DestinationPrefix; NextHop = [string]$_.NextHop }
                    }
                    else { [pscustomobject]@{ Kind = 'Source'; InterfaceIndex = [int]$_.InterfaceIndex; IPAddress = [string]$_.IPAddress } }
                }
        }
    }
    elseif ($Mode -eq 'Neighbor') {
        $result.Neighbor = Read-Section {
            $expected = [Net.IPAddress]::Parse($PeerAddress).GetAddressBytes() -join ','
            $entries = @(Get-NetNeighbor -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue -ErrorVariable neighborErrors)
            foreach ($e in @($neighborErrors)) { if ([string]$e.CategoryInfo.Category -ne 'ObjectNotFound') { throw $e } }
            foreach ($entry in $entries) {
                $parsed = $null
                if ([Net.IPAddress]::TryParse([string]$entry.IPAddress, [ref]$parsed) -and ($parsed.GetAddressBytes() -join ',') -eq $expected) {
                    [pscustomobject]@{
                        InterfaceIndex = [int]$entry.InterfaceIndex; IPAddress = [string]$entry.IPAddress
                        LinkLayerAddress = [string]$entry.LinkLayerAddress; State = [string]$entry.State
                    }
                }
            }
        }
    }
    elseif ($Mode -eq 'Probe') {
        # Only solicits neighbor discovery. Output and exit code are ignored (localized); the neighbor re-read is the evidence.
        $source = Get-Zoned $OwnAddress
        $target = Get-Zoned $PeerAddress
        $ErrorActionPreference = 'Continue'
        $path = Join-Path $env:SystemRoot 'System32\PING.EXE'
        $null = & $path -6 -n 1 -w ([Math]::Max(1, $TimeoutMs)) -S $source $target 2>&1
        $result.Sent = $true
    }
    else { throw 'Invalid link-local observation mode.' }
    [pscustomobject]$result
}

function Get-CtsLinkLocalElapsedSeconds {
    # Seam over the one monotonic clock of a resolution.
    param([Parameter(Mandatory)]$Clock)
    return $Clock.Elapsed.TotalSeconds
}

function ConvertFrom-CtsLinkLocalObserved {
    # Splits an observed address into canonical bare text, zone text and bytes. Returns $null unless it is in fe80::/64.
    param([AllowNull()][string]$Address)
    $parts = ([string]$Address).Split('%')
    $parsed = $null
    if ($parts.Count -gt 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$parsed) -or
        $parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6) { return $null }
    $bytes = $parsed.GetAddressBytes()
    if (($bytes[0..7] -join ',') -ne '254,128,0,0,0,0,0,0') { return $null }
    [pscustomobject]@{ Bare = $parsed.ToString(); Zone = $(if ($parts.Count -eq 2) { $parts[1] } else { '' }) }
}

function Test-CtsLinkLocalSameObserved {
    # True when the observed address is $Bare, unzoned or zoned with exactly $InterfaceIndex.
    param([AllowNull()][string]$Address, [Parameter(Mandatory)][string]$Bare, [Parameter(Mandatory)][int]$InterfaceIndex)
    $observed = ConvertFrom-CtsLinkLocalObserved $Address
    return $null -ne $observed -and $observed.Bare -ceq $Bare -and ($observed.Zone -ceq '' -or $observed.Zone -ceq [string]$InterfaceIndex)
}

function Get-CtsLinkLocalSectionData {
    param($Observation, [Parameter(Mandatory)][string]$Name, [switch]$AllowEmpty)
    $section = Get-CtsProp $Observation $Name
    if ($null -eq $section -or (Get-CtsProp $section 'Ok') -ne $true) { throw "The $Name observation failed or is missing." }
    $data = @(Get-CtsProp $section 'Data' | Where-Object { $null -ne $_ })
    if (-not $AllowEmpty -and $data.Count -eq 0) { throw "The $Name observation is empty." }
    return $data
}

function Resolve-CtsLinkLocalInterface {
    <#
    .SYNOPSIS
    Validates one guest's Local observation for the lab MAC and returns { InterfaceIndex; Address (bare) }.
    #>
    param([Parameter(Mandatory)][AllowNull()]$Observation, [Parameter(Mandatory)][string]$Mac)
    $adapters = @(Get-CtsLinkLocalSectionData $Observation 'Adapter' -AllowEmpty)
    if ($adapters.Count -ne 1) { throw "Expected exactly one adapter with MAC $(ConvertTo-CtsMacKey $Mac), found $($adapters.Count)." }
    $index = 0
    if (-not [int]::TryParse([string](Get-CtsProp $adapters[0] 'ifIndex'), [ref]$index) -or $index -le 0) { throw 'The test adapter has no valid interface index.' }
    if ([string](Get-CtsProp $adapters[0] 'Status') -ine 'Up') { throw "The test adapter on interface $index is not Up." }

    $own = @(foreach ($entry in Get-CtsLinkLocalSectionData $Observation 'Addresses') {
            $observed = ConvertFrom-CtsLinkLocalObserved ([string](Get-CtsProp $entry 'IPAddress'))
            if ($observed) { [pscustomobject]@{ Entry = $entry; Observed = $observed } }
        })
    if ($own.Count -ne 1) { throw "Expected exactly one fe80::/64 address on interface $index, found $($own.Count)." }
    if ([string](Get-CtsProp $own[0].Entry 'AddressState') -ine 'Preferred') { throw "The link-local address on interface $index is not Preferred." }
    if ([string](Get-CtsProp $own[0].Entry 'InterfaceIndex') -cne [string]$index -or
        ($own[0].Observed.Zone -cne '' -and $own[0].Observed.Zone -cne [string]$index)) {
        throw "The link-local address zone disagrees with interface $index."
    }

    $onLink = $false
    foreach ($route in Get-CtsLinkLocalSectionData $Observation 'Routes') {
        $prefix = ([string](Get-CtsProp $route 'DestinationPrefix')).Split('/')
        $parsed = $null
        $length = 0
        if ($prefix.Count -ne 2 -or -not [Net.IPAddress]::TryParse($prefix[0], [ref]$parsed) -or -not [int]::TryParse($prefix[1], [ref]$length)) {
            throw "A route on interface $index has no valid destination prefix."
        }
        if (-not $parsed.IsIPv6LinkLocal -or $length -lt 10) { continue }
        if ([string](Get-CtsProp $route 'InterfaceIndex') -cne [string]$index) { throw 'A link-local route names another interface.' }
        if ([string](Get-CtsProp $route 'NextHop') -cne '::') { throw "A link-local route on interface $index has a next hop." }
        if ([string](Get-CtsProp $route 'DestinationPrefix') -ieq 'fe80::/64') { $onLink = $true }
    }
    if (-not $onLink) { throw "No on-link fe80::/64 route on interface $index." }
    [pscustomobject]@{ InterfaceIndex = $index; Address = $own[0].Observed.Bare }
}

function Get-CtsLinkLocalNeighborStatus {
    <#
    .SYNOPSIS
    Returns 'Usable' or 'Miss' (a probe may help) for the peer's neighbor entry; throws when no probe can make it valid.
    #>
    param(
        [Parameter(Mandatory)][AllowNull()]$Neighbor,
        [Parameter(Mandatory)][int]$InterfaceIndex,
        [Parameter(Mandatory)][string]$PeerAddress,
        [Parameter(Mandatory)][string]$PeerMac
    )
    $entries = @(Get-CtsLinkLocalSectionData $Neighbor 'Neighbor' -AllowEmpty)
    if ($entries.Count -eq 0) { return 'Miss' }
    if ($entries.Count -ne 1) { throw "More than one neighbor entry for the peer on interface $InterfaceIndex." }
    if ([string](Get-CtsProp $entries[0] 'InterfaceIndex') -cne [string]$InterfaceIndex -or
        -not (Test-CtsLinkLocalSameObserved ([string](Get-CtsProp $entries[0] 'IPAddress')) $PeerAddress $InterfaceIndex)) {
        throw "The neighbor entry is not for the peer on interface $InterfaceIndex."
    }
    $state = [string](Get-CtsProp $entries[0] 'State')
    if ($state -in 'Incomplete', 'Unreachable', 'Probe') { return 'Miss' }
    if ($state -notin 'Reachable', 'Stale', 'Delay') { throw "The peer neighbor entry state '$(Format-CtsMessageValue $state)' is not accepted." }
    if ((ConvertTo-CtsMacKey ([string](Get-CtsProp $entries[0] 'LinkLayerAddress'))) -cne (ConvertTo-CtsMacKey $PeerMac)) {
        throw 'The peer neighbor entry does not have the lab-definition MAC of the peer.'
    }
    return 'Usable'
}

function Assert-CtsLinkLocalRoute {
    <#
    .SYNOPSIS
    Requires the source- and interface-scoped route lookup to select an on-link route from the own address on that interface.
    #>
    param(
        [Parameter(Mandatory)][AllowNull()]$Route,
        [Parameter(Mandatory)][int]$InterfaceIndex,
        [Parameter(Mandatory)][string]$OwnAddress
    )
    $data = @(Get-CtsLinkLocalSectionData $Route 'Route')
    $routes = @($data | Where-Object { [string](Get-CtsProp $_ 'Kind') -ceq 'Route' })
    $sources = @($data | Where-Object { [string](Get-CtsProp $_ 'Kind') -ceq 'Source' })
    if ($routes.Count -ne 1 -or $sources.Count -ne 1) { throw "The route lookup on interface $InterfaceIndex did not return one route and one source." }
    if ([string](Get-CtsProp $routes[0] 'InterfaceIndex') -cne [string]$InterfaceIndex -or
        [string](Get-CtsProp $routes[0] 'NextHop') -cne '::' -or
        [string](Get-CtsProp $routes[0] 'DestinationPrefix') -ine 'fe80::/64') {
        throw "The selected route is not the on-link fe80::/64 route of interface $InterfaceIndex."
    }
    if ([string](Get-CtsProp $sources[0] 'InterfaceIndex') -cne [string]$InterfaceIndex -or
        -not (Test-CtsLinkLocalSameObserved ([string](Get-CtsProp $sources[0] 'IPAddress')) $OwnAddress $InterfaceIndex)) {
        throw "The selected source is not the link-local address of interface $InterfaceIndex."
    }
}

function Resolve-CtsLinkLocalBinding {
    <#
    .SYNOPSIS
    Applies every fail-closed rule to one guest's observations and returns its zoned own and peer addresses.
    .DESCRIPTION
    MACs are the lab-definition values. The peer observation contributes only the peer's address and is validated
    against PeerMac; the peer address is zoned with this guest's interface index.
    #>
    param(
        [Parameter(Mandatory)][AllowNull()]$Local,
        [Parameter(Mandatory)][AllowNull()]$Peer,
        [Parameter(Mandatory)][string]$OwnMac,
        [Parameter(Mandatory)][string]$PeerMac,
        [Parameter(Mandatory)][AllowNull()]$Neighbor,
        [Parameter(Mandatory)][AllowNull()]$Route
    )
    if ((ConvertTo-CtsMacKey $OwnMac) -ceq (ConvertTo-CtsMacKey $PeerMac)) { throw 'Own and peer MAC are the same.' }
    $own = Resolve-CtsLinkLocalInterface -Observation $Local -Mac $OwnMac
    $other = Resolve-CtsLinkLocalInterface -Observation $Peer -Mac $PeerMac
    if ($own.Address -ceq $other.Address) { throw 'Own and peer link-local addresses are the same.' }
    $index = $own.InterfaceIndex
    if ((Get-CtsLinkLocalNeighborStatus -Neighbor $Neighbor -InterfaceIndex $index -PeerAddress $other.Address -PeerMac $PeerMac) -cne 'Usable') {
        throw "No usable neighbor entry for the peer on interface $index."
    }
    Assert-CtsLinkLocalRoute -Route $Route -InterfaceIndex $index -OwnAddress $own.Address
    [pscustomobject]@{
        InterfaceIndex = $index
        OwnAddress     = (ConvertTo-CtsLinkLocalTarget -Address "$($own.Address)%$index" -InterfaceIndex $index).Address
        PeerAddress    = (ConvertTo-CtsLinkLocalTarget -Address "$($other.Address)%$index" -InterfaceIndex $index).Address
        PeerMac        = $PeerMac
    }
}

function Invoke-CtsLinkLocalGuest {
    # One guest call that can never outlive the deadline: the timeout is the whole seconds left, and under 1 s blocks.
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][ValidateSet('Local', 'Route', 'Neighbor', 'Probe')][string]$Mode,
        [Parameter(Mandatory)]$Clock,
        [Parameter(Mandatory)][double]$DeadlineSeconds,
        [string]$OwnMac = '',
        [int]$InterfaceIndex = 0,
        [string]$OwnAddress = '',
        [string]$PeerAddress = '',
        [int]$PingTimeoutMs = 0
    )
    $remaining = [int][Math]::Floor($DeadlineSeconds - (Get-CtsLinkLocalElapsedSeconds $Clock))
    if ($remaining -lt 1) { throw "The deadline expired before the $Mode observation." }
    Invoke-CtsTestNetworkGuest -GuestSession $GuestSession -ScriptBlock $script:CtsLinkLocalGuestScript -Operation "LinkLocal$Mode" `
        -ArgumentList @($Mode, $OwnMac, $InterfaceIndex, $OwnAddress, $PeerAddress, $PingTimeoutMs) -TimeoutSeconds ([Math]::Min(600, $remaining))
}

function Resolve-CtsLinkLocalEndpoint {
    <#
    .SYNOPSIS
    Resolves the zoned link-local listen, bind and target literals of a LinkLocal endpoint on both guests, or throws.
    .DESCRIPTION
    Sessions is keyed by VM name. TimeoutSeconds bounds the whole resolution; ProbeBudgetSeconds bounds each guest's
    neighbor solicitation (at most three probes) inside it.
    #>
    param(
        [Parameter(Mandatory)]$Endpoint,
        [Parameter(Mandatory)][Collections.IDictionary]$Sessions,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [ValidateRange(1, 60)][int]$ProbeBudgetSeconds = 5
    )
    try {
        if ([string](Get-CtsProp $Endpoint 'Scope') -cne 'LinkLocal') { throw 'The endpoint scope is not LinkLocal.' }
        $sides = @(foreach ($role in 'Server', 'Client') {
                $name = [string](Get-CtsProp $Endpoint "${role}VmName")
                $mac = ConvertTo-CtsMacKey ([string](Get-CtsProp $Endpoint "${role}Mac"))
                if ($name -eq '' -or $mac.Length -ne 12) { throw "The endpoint has no $role VM name or MAC." }
                if (-not $Sessions.Contains($name) -or $null -eq $Sessions[$name]) { throw "No guest session for '$(Format-CtsMessageValue $name)'." }
                @{ Role = $role; Mac = $mac; Session = $Sessions[$name]; Probes = 0 }
            })
        $server, $client = $sides
        if ($server.Mac -ceq $client.Mac) { throw 'Server and client MAC are the same.' }
        $server.PeerMac = $client.Mac
        $client.PeerMac = $server.Mac

        $clock = [Diagnostics.Stopwatch]::StartNew()
        $deadline = [double]$TimeoutSeconds
        foreach ($side in $sides) {
            $side.Local = Invoke-CtsLinkLocalGuest -GuestSession $side.Session -Mode Local -Clock $clock -DeadlineSeconds $deadline -OwnMac $side.Mac
            $side.Interface = Resolve-CtsLinkLocalInterface -Observation $side.Local -Mac $side.Mac
        }
        if ($server.Interface.Address -ceq $client.Interface.Address) { throw 'Server and client link-local addresses are the same.' }
        $server.Other = $client
        $client.Other = $server

        foreach ($side in $sides) {
            $call = @{
                GuestSession = $side.Session; Clock = $clock; DeadlineSeconds = $deadline; InterfaceIndex = $side.Interface.InterfaceIndex
                OwnAddress = $side.Interface.Address; PeerAddress = $side.Other.Interface.Address
            }
            $check = @{ InterfaceIndex = $side.Interface.InterfaceIndex; PeerAddress = $side.Other.Interface.Address; PeerMac = $side.PeerMac }
            $side.Neighbor = Invoke-CtsLinkLocalGuest @call -Mode Neighbor
            $status = Get-CtsLinkLocalNeighborStatus -Neighbor $side.Neighbor @check
            if ($status -ceq 'Miss') {
                $window = [Math]::Min((Get-CtsLinkLocalElapsedSeconds $clock) + $ProbeBudgetSeconds, $deadline)
                $call.DeadlineSeconds = $window
                while ($status -ceq 'Miss' -and $side.Probes -lt 3) {
                    # Keep at least one second of the window for the re-read that follows the probe.
                    $probeSeconds = [int][Math]::Floor($window - 1 - (Get-CtsLinkLocalElapsedSeconds $clock))
                    if ($probeSeconds -lt 1) { break }
                    $side.Probes++
                    $null = Invoke-CtsLinkLocalGuest @call -Mode Probe -DeadlineSeconds ($window - 1) `
                        -PingTimeoutMs ([Math]::Min(2000, $probeSeconds * 1000 - 500))
                    $side.Neighbor = Invoke-CtsLinkLocalGuest @call -Mode Neighbor
                    $status = Get-CtsLinkLocalNeighborStatus -Neighbor $side.Neighbor @check
                }
                $call.DeadlineSeconds = $deadline
            }
            if ($status -cne 'Usable') { throw "The $($side.Role) guest has no usable neighbor entry for the peer after $($side.Probes) probes." }
            $side.Route = Invoke-CtsLinkLocalGuest @call -Mode Route
        }

        foreach ($side in $sides) {
            $side.Binding = Resolve-CtsLinkLocalBinding -Local $side.Local -Peer $side.Other.Local -OwnMac $side.Mac -PeerMac $side.PeerMac `
                -Neighbor $side.Neighbor -Route $side.Route
        }
        $evidence = [ordered]@{}
        foreach ($side in $sides) {
            $evidence[$side.Role] = [pscustomobject]@{ Local = $side.Local; Neighbor = $side.Neighbor; Route = $side.Route; Probes = $side.Probes }
        }
        [pscustomobject]@{
            ServerListen         = $server.Binding.OwnAddress
            ClientBind           = $client.Binding.OwnAddress
            ClientTarget         = $client.Binding.PeerAddress
            ServerInterfaceIndex = $server.Binding.InterfaceIndex
            ClientInterfaceIndex = $client.Binding.InterfaceIndex
            ServerMac            = $server.Mac
            ClientMac            = $client.Mac
            Evidence             = [pscustomobject]$evidence
        }
    }
    catch { throw "Link-local resolution blocked: $($_.Exception.Message)" }
}

function Test-CtsLinkLocalUnchanged {
    <#
    .SYNOPSIS
    True only when the resolution made after a run matches the one made before it; any missing value is a difference.
    #>
    param([AllowNull()]$Before, [AllowNull()]$After)
    foreach ($name in 'ServerListen', 'ClientBind', 'ClientTarget', 'ServerInterfaceIndex', 'ClientInterfaceIndex', 'ServerMac', 'ClientMac') {
        $old = [string](Get-CtsProp $Before $name)
        if ($old -eq '' -or $old -cne [string](Get-CtsProp $After $name)) { return $false }
    }
    return $true
}
