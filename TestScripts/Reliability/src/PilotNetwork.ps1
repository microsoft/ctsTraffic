<#
Purpose:
    Dot-sourced helper library: read-only network evidence for a pilot endpoint (address or selected route) and its
    evaluation; it does not authorize or send traffic. -AddressScope LinkLocal takes zoned link-local literals,
    looked up only on their own interface; the default is routable.

Preconditions:
    - Loaded as part of CtsReliability.psm1 on PowerShell 7.5+; the guest script block runs on Windows PowerShell 5.1.
    - Live sampling needs an open guest session.

Post-conditions:
    - Dot-sourcing defines functions and a script block only.
    - Nothing is changed on a guest; an unreadable sample throws and evaluation returns findings as strings.
#>

$script:CtsPilotNetworkScript = {
    param($Role, $ServerAddress)
    $ErrorActionPreference = 'Stop'
    $route = $null
    # A zoned link-local literal (validated by the host) is looked up only on its own interface.
    $parsed = [Net.IPAddress]::Parse($ServerAddress)
    $scope = @{}
    $remote = $ServerAddress
    if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6 -and $parsed.IsIPv6LinkLocal -and $parsed.ScopeId -gt 0) {
        $scope['InterfaceIndex'] = [int]$parsed.ScopeId
        $remote = $ServerAddress.Split('%')[0]
    }
    if ($Role -eq 'Server') {
        $family = if ($parsed.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { 'IPv6' } else { 'IPv4' }
        $addresses = @(Get-NetIPAddress -AddressFamily $family -IPAddress $ServerAddress @scope -ErrorAction Stop)
        if ($addresses.Count -ne 1) { throw 'Server address did not resolve to exactly one interface.' }
        $address = $addresses[0]
    }
    elseif ($Role -eq 'Client') {
        $results = @(Find-NetRoute -RemoteIPAddress $remote @scope -ErrorAction Stop)
        $addresses = @($results | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetIPAddress' })
        $routes = @($results | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' })
        if ($results.Count -ne 2 -or $addresses.Count -ne 1 -or $routes.Count -ne 1) {
            throw 'Client route selection did not return one address and one route.'
        }
        $address = $addresses[0]
        $route = $routes[0]
        if ($address.InterfaceIndex -ne $route.InterfaceIndex) { throw 'Selected source and route interfaces do not match.' }
    }
    else { throw 'Invalid pilot network role.' }

    $adapter = Get-NetAdapter -InterfaceIndex $address.InterfaceIndex -ErrorAction Stop
    if (@($adapter).Count -ne 1 -or $adapter.ifIndex -ne $address.InterfaceIndex) {
        throw 'Selected interface did not resolve to exactly one adapter.'
    }
    [pscustomobject]@{
        Role = $Role
        Guest = $env:COMPUTERNAME
        ObservedUtc = [DateTime]::UtcNow.ToString('o')
        ServerAddress = $ServerAddress
        SelectedAddress = [string]$address.IPAddress
        AddressState = [string]$address.AddressState
        InterfaceIndex = [int]$address.InterfaceIndex
        InterfaceAlias = [string]$address.InterfaceAlias
        AdapterStatus = [string]$adapter.Status
        RoutePrefix = if ($null -ne $route) { [string]$route.DestinationPrefix } else { $null }
        NextHop = if ($null -ne $route) { [string]$route.NextHop } else { $null }
        RouteMetric = if ($null -ne $route) { [int]$route.RouteMetric } else { $null }
    }
}

function Get-CtsPilotNetworkSample {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Role,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds,
        [ValidateSet('Routable', 'LinkLocal')][string]$AddressScope = 'Routable',
        [int]$InterfaceIndex = 0
    )
    Assert-CtsPilotListenerAddress -Address $ServerAddress -AddressScope $AddressScope -InterfaceIndex $InterfaceIndex
    try {
        $samples = @(Invoke-CtsLogged -Operation 'PilotNetwork:Sample' -Channel $GuestSession.Channel -Target $GuestSession.Target -LogPath $GuestSession.LogPath -Action {
            $job = $null
            try {
                $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotNetworkScript `
                    -ArgumentList @($Role, $ServerAddress) -AsJob -ErrorAction Stop
                if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'Network sample wait timed out.' }
                if ($job.State -ne 'Completed') { throw "Network sample job ended in state '$($job.State)'." }
                Receive-Job -Job $job -ErrorAction Stop
            }
            finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
        })
        if ($samples.Count -ne 1 -or (Get-CtsProp $samples[0] 'Role') -ine $Role -or
            (Get-CtsProp $samples[0] 'ServerAddress') -cne $ServerAddress) {
            throw 'Network sample did not return the expected endpoint.'
        }
        return $samples[0]
    }
    catch { throw "Pilot network sample is unknown: $($_.Exception.Message)" }
}

function Test-CtsPilotNetworkSample {
    param(
        [Parameter(Mandatory)]$Sample,
        [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Role,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][string]$ExpectedAddress,
        [string]$ExpectedPrefix,
        [string]$ExpectedInterfaceAlias,
        [ValidateSet('Routable', 'LinkLocal')][string]$AddressScope = 'Routable',
        [int]$InterfaceIndex = 0
    )
    Assert-CtsPilotListenerAddress -Address $ServerAddress -AddressScope $AddressScope -InterfaceIndex $InterfaceIndex
    Assert-CtsPilotListenerAddress -Address $ExpectedAddress -AddressScope $AddressScope -InterfaceIndex $InterfaceIndex
    $linkLocal = $AddressScope -ieq 'LinkLocal'
    if ($Role -eq 'Server' -and $ExpectedAddress -cne $ServerAddress) {
        throw 'The expected server address must match the server destination.'
    }
    $time = Get-CtsProp $Sample 'ObservedUtc'
    $parsedTime = [DateTimeOffset]::MinValue
    if ($time -isnot [string] -or $time -notmatch 'Z$' -or -not [DateTimeOffset]::TryParse($time, [ref]$parsedTime)) {
        'Network sample time is missing or invalid'
    }
    if ((Get-CtsProp $Sample 'Role') -ine $Role -or (Get-CtsProp $Sample 'ServerAddress') -cne $ServerAddress) {
        'Network sample endpoint does not match'
    }
    if ([string]::IsNullOrWhiteSpace((Get-CtsProp $Sample 'Guest'))) { 'Guest identity is missing' }
    $selected = Get-CtsProp $Sample 'SelectedAddress'
    if ($linkLocal) {
        # Windows may report the address with or without its zone; a zone that is present must be this interface.
        $observed = ConvertFrom-CtsLinkLocalObserved ([string]$selected)
        if ($null -eq $observed -or $observed.Bare -cne $ExpectedAddress.Split('%')[0]) { 'Selected network address does not match' }
        elseif ($observed.Zone -cne '' -and $observed.Zone -cne [string]$InterfaceIndex) { 'Selected network address zone does not match' }
        if ((Get-CtsProp $Sample 'InterfaceIndex') -ne $InterfaceIndex) { 'Network interface does not match the address zone' }
    }
    elseif ($selected -isnot [string] -or -not (Test-CtsSameAddress $selected $ExpectedAddress)) { 'Selected network address does not match' }
    if ((Get-CtsProp $Sample 'AddressState') -ine 'Preferred') { 'Selected network address is not preferred' }
    $index = Get-CtsProp $Sample 'InterfaceIndex'
    if ($index -isnot [int] -or $index -le 0 -or [string]::IsNullOrWhiteSpace((Get-CtsProp $Sample 'InterfaceAlias'))) {
        'Network interface is missing or invalid'
    }
    if ((Get-CtsProp $Sample 'AdapterStatus') -ine 'Up') { 'Network adapter is not up' }
    if ($ExpectedInterfaceAlias -and (Get-CtsProp $Sample 'InterfaceAlias') -cne $ExpectedInterfaceAlias) { 'Network interface is not the expected test NIC' }
    if ($Role -eq 'Client') {
        $route = Get-CtsProp $Sample 'RoutePrefix'
        $hop = Get-CtsProp $Sample 'NextHop'
        $metric = Get-CtsProp $Sample 'RouteMetric'
        $validRoute = $false
        $parts = @(if ($route -is [string]) { $route.Split('/') })
        $length = -1
        if ($parts.Count -eq 2 -and $parts[1] -match '^\d{1,3}$' -and [int]::TryParse($parts[1], [ref]$length) -and
            $hop -is [string] -and ($hop -ceq '0.0.0.0' -or $hop -ceq '::') -and $metric -is [int] -and $metric -ge 0) {
            try {
                $canonical = Get-CtsNetworkPrefix -Address $parts[0] -PrefixLength $length
                $target = [Net.IPAddress]::Parse($ServerAddress)
                $validRoute = $canonical -ceq $route -and [Net.IPAddress]::Parse($parts[0]).AddressFamily -eq $target.AddressFamily -and
                    (Test-CtsAddressInPrefix -Address $ServerAddress -Prefix $route) -and
                    (-not $ExpectedPrefix -or $route -ceq $ExpectedPrefix)
            }
            catch { $validRoute = $false }
        }
        if ($linkLocal -and ($route -cne 'fe80::/64' -or $hop -cne '::')) { $validRoute = $false }
        if (-not $validRoute) {
            'Client route is missing or invalid'
        }
    }
}
