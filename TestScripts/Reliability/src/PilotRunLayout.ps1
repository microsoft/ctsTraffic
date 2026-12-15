# Reserves corresponding empty directories; this does not authorize or start a workload.

function New-CtsPilotHostRunDirectory {
    param([Parameter(Mandatory)][string]$RootPath, [Parameter(Mandatory)][string]$Token)
    Assert-CtsPilotHostDirectory -Directory $RootPath
    $path = & $script:CtsPilotDirectoryScript $RootPath $Token
    Assert-CtsPilotHostDirectory -Directory $path
    return $path
}

function New-CtsPilotRunLayout {
    param(
        [Parameter(Mandatory)]$Server,
        [Parameter(Mandatory)]$Client,
        [Parameter(Mandatory)][string]$RootPath,
        [Parameter(Mandatory)][string]$Token,
        [string]$GuestRootPath
    )
    if (-not $PSBoundParameters.ContainsKey('GuestRootPath')) { $GuestRootPath = $RootPath }
    Assert-CtsPilotHostDirectorySyntax -Directory $RootPath
    Assert-CtsPilotGuardianDirectory -Directory $GuestRootPath
    if ($Token -cnotmatch '^[0-9a-f]{32}$') { throw 'Invalid pilot run token.' }
    foreach ($guest in @($Server, $Client)) {
        $target = Get-CtsProp $guest 'Target'
        $vmName = Get-CtsProp $guest 'VMName'
        if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
            $vmName -isnot [string] -or $vmName -ine $target -or
            (Get-CtsProp $guest 'Channel') -cne 'Direct' -or
            $null -eq (Get-CtsProp $guest 'Session')) {
            throw 'Pilot layout requires named PowerShell Direct guest sessions with matching targets.'
        }
    }
    $serverId = Get-CtsProp $Server.Session 'InstanceId'
    $clientId = Get-CtsProp $Client.Session 'InstanceId'
    if ($Server.Target -ieq $Client.Target -or [object]::ReferenceEquals($Server.Session, $Client.Session) -or
        ($serverId -is [guid] -and $serverId -ne [guid]::Empty -and $serverId -eq $clientId)) {
        throw 'Pilot layout guests must be distinct.'
    }

    $hostPath = [IO.Path]::Combine($RootPath, "pilot-$Token")
    $guestPath = [IO.Path]::Combine($GuestRootPath, "pilot-$Token")
    $reservations = @(
        [pscustomobject]@{ Endpoint = 'Host'; Target = $env:COMPUTERNAME; Path = $hostPath; Outcome = 'NotAttempted'; Error = $null }
        [pscustomobject]@{ Endpoint = 'Server'; Target = $Server.Target; Path = $guestPath; Outcome = 'NotAttempted'; Error = $null }
        [pscustomobject]@{ Endpoint = 'Client'; Target = $Client.Target; Path = $guestPath; Outcome = 'NotAttempted'; Error = $null }
    )
    foreach ($reservation in $reservations) {
        try {
            $actual = @(
                if ($reservation.Endpoint -eq 'Host') {
                    New-CtsPilotHostRunDirectory -RootPath $RootPath -Token $Token
                }
                else {
                    $guest = if ($reservation.Endpoint -eq 'Server') { $Server } else { $Client }
                    New-CtsPilotRunDirectory -GuestSession $guest -RootPath $GuestRootPath -Token $Token
                }
            )
            if ($actual.Count -ne 1 -or $actual[0] -isnot [string] -or $actual[0] -ine $reservation.Path) {
                throw 'Reservation did not return the expected directory.'
            }
            $reservation.Outcome = 'Reserved'
        }
        catch {
            $reservation.Outcome = 'Unknown'
            $reservation.Error = $_.Exception.Message
            break
        }
    }
    [pscustomobject]@{
        Outcome = if (@($reservations | Where-Object Outcome -ne 'Reserved').Count -eq 0) { 'Reserved' } else { 'Incomplete' }
        Token = $Token; RootPath = $RootPath; GuestRootPath = $GuestRootPath; Reservations = $reservations
    }
}
