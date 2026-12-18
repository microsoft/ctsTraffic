# One worker owns one session and guardian; this is not a pilot controller.

function Wait-CtsPilotEndpointCrashObservation {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)]$Evidence,
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][ValidateRange(1, 60)][int]$PollSeconds,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        do {
            $observation = Get-CtsPilotCrashObservation -GuestSession $GuestSession `
                -ExpectedGuest $Context.ExpectedGuest -ExpectedBootUtc $Context.ExpectedBootUtc `
                -Executable $Context.Executable -Evidence $Evidence -TimeoutSeconds $TimeoutSeconds
            if ($observation.Outcome -ne 'NotObserved' -or $clock.Elapsed.TotalSeconds -ge $Context.ObservationSeconds) {
                return $observation
            }
            $remaining = $Context.ObservationSeconds - $clock.Elapsed.TotalSeconds
            Start-Sleep -Seconds ([Math]::Min($PollSeconds, [Math]::Max(1, [Math]::Ceiling($remaining))))
        } while ($true)
    }
    catch { [pscustomobject]@{ Outcome = 'Unknown'; Error = $_.Exception.Message } }
}

function Invoke-CtsPilotEndpointMonitor {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Role,
        [Parameter(Mandatory)]$Launch,
        [Parameter(Mandatory)][ValidateRange(1, 60)][int]$PollSeconds,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds,
        $CrashContext = $null,
        $PeerStopControl = $null
    )
    $peerStop = $null
    try {
        while ($true) {
            $status = Invoke-CtsPilotProcessAction -GuestSession $GuestSession -Action Status -Token $Launch.Token `
                -ExpectedProcessId $Launch.ProcessId -TimeoutSeconds $TimeoutSeconds
            if ($status.Exited) {
                $completion = Invoke-CtsPilotProcessAction -GuestSession $GuestSession -Action Complete -Token $Launch.Token `
                    -ExpectedProcessId $Launch.ProcessId -TimeoutSeconds $TimeoutSeconds
                $evidence = Get-CtsPilotGuardianResult -GuestSession $GuestSession -Directory $Directory -Role $Role `
                    -Launch $Launch -Completion $completion -TimeoutSeconds $TimeoutSeconds
                $crashObservation = $null
                if ($null -ne $CrashContext -and $evidence.Reason -ceq 'Exited' -and $evidence.ChildExitCode -ne 0) {
                    $crashObservation = Wait-CtsPilotEndpointCrashObservation -GuestSession $GuestSession -Evidence $evidence `
                        -Context $CrashContext -PollSeconds $PollSeconds -TimeoutSeconds $TimeoutSeconds
                }
                return [pscustomobject]@{
                    Outcome = if ($null -eq $peerStop -and $evidence.Reason -ceq 'Exited' -and
                        ($null -eq $crashObservation -or $crashObservation.Outcome -ceq 'NotObserved')) { 'Completed' } else { 'Incomplete' }
                    Completion = $completion; Evidence = $evidence; CrashObservation = $crashObservation
                    PeerStop = $peerStop; Error = $null
                }
            }
            if ($null -ne $PeerStopControl -and $null -eq $peerStop) {
                try {
                    $signal = [Threading.EventWaitHandle]::OpenExisting($PeerStopControl.SignalName)
                    try { $requested = $signal.WaitOne(0) } finally { $signal.Dispose() }
                    if ($requested) {
                        $peerStop = [pscustomobject]@{ Outcome = 'Unknown'; Receipt = $null; Error = $null }
                        $peerStop.Receipt = Write-CtsPilotGuardianStopRequest -GuestSession $GuestSession -Directory $Directory `
                            -Role $Role -Launch $Launch -StopToken $PeerStopControl.StopToken -TimeoutSeconds $TimeoutSeconds
                        $peerStop.Outcome = 'Requested'
                    }
                }
                catch {
                    if ($null -eq $peerStop) { $peerStop = [pscustomobject]@{ Outcome = 'Unknown'; Receipt = $null; Error = $null } }
                    $peerStop.Error = $_.Exception.Message
                }
            }
            $null = Write-CtsPilotHeartbeat -GuestSession $GuestSession -Directory $Directory -Action Pulse -TimeoutSeconds $TimeoutSeconds
            Start-Sleep -Seconds $PollSeconds
        }
    }
    catch { [pscustomobject]@{ Outcome = 'Unknown'; Completion = $null; Evidence = $null; PeerStop = $peerStop; Error = $_.Exception.Message } }
}

function Start-CtsPilotEndpointWorker {
    param(
        [Parameter(Mandatory)][string]$VMName,
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Role,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$PowerShellPath,
        [Parameter(Mandatory)][ValidateRange(1, [long]::MaxValue)][long]$MinimumFreeMemoryBytes,
        [Parameter(Mandatory)][ValidateRange(1, [long]::MaxValue)][long]$MinimumFreeDiskBytes,
        [Parameter(Mandatory)][ValidateRange(2, 600)][int]$HeartbeatTimeoutSeconds,
        [Parameter(Mandatory)][ValidateRange(100, 5000)][int]$GuardianPollMilliseconds,
        [Parameter(Mandatory)][ValidateRange(1, 60)][int]$PollSeconds,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$StartupTimeoutSeconds,
        [string]$ServerAddress = '',
        [ValidateRange(0, 65535)][int]$ServerPort = 0,
        [string]$LogPath = '',
        $CrashContext = $null,
        $PeerStopControl = $null,
        $RebootBaseline = $null,
        [string]$ExpectedSha256 = ''
    )
    Assert-CtsPilotGuardianDirectory -Directory $Directory
    if ([string]::IsNullOrWhiteSpace($VMName) -or $Token -cnotmatch '^[0-9a-f]{32}$') { throw 'Invalid worker VM or token.' }
    if ($Role -eq 'Server') {
        Assert-CtsPilotListenerAddress -Address $ServerAddress
        if ($ServerPort -eq 0) { throw 'Server port is required.' }
    }
    if ($GuardianPollMilliseconds -ge ($HeartbeatTimeoutSeconds * 1000) -or
        (5 * $TimeoutSeconds + $PollSeconds) -ge $HeartbeatTimeoutSeconds) {
        throw 'Heartbeat timeout is too short for the configured polling and waits.'
    }
    if ($null -ne $CrashContext) { Assert-CtsPilotCrashContext -Context $CrashContext -Executable $Executable }
    if ($null -ne $RebootBaseline -and
        ((Get-CtsProp $RebootBaseline 'Target') -ine $VMName -or $null -eq $CrashContext -or
            (Get-CtsProp $RebootBaseline 'Guest') -ine $CrashContext.ExpectedGuest)) {
        throw 'Worker reboot baseline does not match the endpoint and crash context.'
    }
    if ($ExpectedSha256 -cne '') {
        Assert-CtsPilotBinaryIdentity -Path $Executable -ExpectedSha256 $ExpectedSha256
        if ($null -eq $RebootBaseline) { throw 'Binary pinning requires a VM-bound reboot baseline.' }
    }
    if ($null -ne $PeerStopControl) {
        $sourceRole = if ($Role -eq 'Server') { 'Client' } else { 'Server' }
        if ($null -eq $CrashContext -or
            (Get-CtsProp $PeerStopControl 'SourceRole') -cne $sourceRole -or
            (Get-CtsProp $PeerStopControl 'SignalToken') -cnotmatch '^[0-9a-f]{32}$' -or
            (Get-CtsProp $PeerStopControl 'StopToken') -cnotmatch '^[0-9a-f]{32}$' -or
            $PeerStopControl.StopToken -ceq $Token -or
            (Get-CtsProp $PeerStopControl 'SignalName') -cne "Local\cts-pilot-$($PeerStopControl.SignalToken)") {
            throw 'Invalid peer stop control.'
        }
    }
    Request-CtsPilotFiniteHostOperation -Operation CreateWorker
    $modulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'CtsReliability.psm1'
    $options = @{
        VMName = $VMName; Role = $Role; Directory = $Directory; Token = $Token
        Executable = $Executable; Arguments = $Arguments; PowerShellPath = $PowerShellPath
        MinimumFreeMemoryBytes = $MinimumFreeMemoryBytes; MinimumFreeDiskBytes = $MinimumFreeDiskBytes
        HeartbeatTimeoutSeconds = $HeartbeatTimeoutSeconds; GuardianPollMilliseconds = $GuardianPollMilliseconds
        PollSeconds = $PollSeconds; TimeoutSeconds = $TimeoutSeconds; StartupTimeoutSeconds = $StartupTimeoutSeconds
        ServerAddress = $ServerAddress; ServerPort = $ServerPort; LogPath = $LogPath; CrashContext = $CrashContext
        PeerStopControl = $PeerStopControl; RebootBaseline = $RebootBaseline; ExpectedSha256 = $ExpectedSha256
    }
    Start-Job -ScriptBlock {
        param($modulePath, $credential, $options)
        $ErrorActionPreference = 'Stop'
        try {
            Import-Module $modulePath -Force -ErrorAction Stop
            $guest = if ($null -ne $options.RebootBaseline) {
                & (Get-Module CtsReliability) {
                    param($baseline, $credential)
                    New-CtsPilotRebootSession -Baseline $baseline -Credential $credential
                } $options.RebootBaseline $credential
            }
            else {
                New-CtsGuestSession -VMName $options.VMName -Channel Direct -Credential $credential -LogPath $options.LogPath
            }
            $credential = $null
            try {
                & (Get-Module CtsReliability) {
                    param($guest, $options)
                    $ErrorActionPreference = 'Stop'
                    $pinHeld = $false
                    try {
                        if ($null -ne $options.RebootBaseline) {
                            $sample = Get-CtsPilotRebootSample -GuestSession $guest `
                                -AnchorRecordId $options.RebootBaseline.RecordId -TimeoutSeconds $options.TimeoutSeconds
                            $reboot = Test-CtsPilotRebootSample -Baseline $options.RebootBaseline -Target $options.VMName -Sample $sample
                            if ($reboot.Outcome -cne 'NotObserved') { throw 'Worker reboot baseline is stale or unavailable before launch.' }
                        }
                        $binaryPin = $null
                        if ($options.ExpectedSha256 -cne '') {
                            $binaryPin = Invoke-CtsPilotBinaryPin -GuestSession $guest -Action Pin -Token $options.Token `
                                -Path $options.Executable -ExpectedSha256 $options.ExpectedSha256 `
                                -ExpectedGuest $options.CrashContext.ExpectedGuest -TimeoutSeconds $options.TimeoutSeconds
                            $pinHeld = $true
                        }
                        $null = New-CtsPilotGuardianStage -GuestSession $guest -Directory $options.Directory -Role $options.Role `
                            -Executable $options.Executable -Arguments $options.Arguments `
                            -MinimumFreeMemoryBytes $options.MinimumFreeMemoryBytes -MinimumFreeDiskBytes $options.MinimumFreeDiskBytes `
                            -HeartbeatTimeoutSeconds $options.HeartbeatTimeoutSeconds -PollMilliseconds $options.GuardianPollMilliseconds `
                            -StopToken $(if ($null -ne $options.PeerStopControl) { $options.PeerStopControl.StopToken } else { '' })
                        $launch = Start-CtsPilotGuardian -GuestSession $guest -Directory $options.Directory -Role $options.Role `
                            -Token $options.Token -PowerShellPath $options.PowerShellPath -TimeoutSeconds $options.TimeoutSeconds
                        $launch | Add-Member -NotePropertyName BinaryPin -NotePropertyValue $binaryPin
                        [pscustomobject]@{
                            Event = 'Launched'; Role = $options.Role
                            ObservedUtc = [DateTime]::UtcNow.ToString('o'); Launch = $launch
                        }
                        if ($options.Role -eq 'Server') {
                            $startup = Wait-CtsPilotServerReadiness -GuestSession $guest -Directory $options.Directory -Launch $launch `
                                -Address $options.ServerAddress -Port $options.ServerPort -StartupTimeoutSeconds $options.StartupTimeoutSeconds `
                                -ListenerTimeoutSeconds $options.StartupTimeoutSeconds -PollSeconds $options.PollSeconds -TimeoutSeconds $options.TimeoutSeconds
                        }
                        else {
                            $startup = Wait-CtsPilotGuardianStartup -GuestSession $guest -Directory $options.Directory -Role Client -Launch $launch `
                                -StartupTimeoutSeconds $options.StartupTimeoutSeconds -PollSeconds $options.PollSeconds -TimeoutSeconds $options.TimeoutSeconds
                        }
                        [pscustomobject]@{
                            Event = 'Startup'; Role = $options.Role
                            ObservedUtc = [DateTime]::UtcNow.ToString('o'); Result = $startup
                        }
                        if ($startup.Outcome -eq 'Unknown') { throw "Startup monitoring is unknown: $($startup.Error)" }
                        $result = Invoke-CtsPilotEndpointMonitor -GuestSession $guest -Directory $options.Directory -Role $options.Role `
                            -Launch $launch -PollSeconds $options.PollSeconds -TimeoutSeconds $options.TimeoutSeconds `
                            -CrashContext $options.CrashContext -PeerStopControl $options.PeerStopControl
                        if ($pinHeld) {
                            $pinHeld = $false
                            Invoke-CtsPilotBinaryPin -GuestSession $guest -Action Release -Token $options.Token `
                                -Path $options.Executable -ExpectedSha256 $options.ExpectedSha256 `
                                -ExpectedGuest $options.CrashContext.ExpectedGuest -TimeoutSeconds $options.TimeoutSeconds
                        }
                        [pscustomobject]@{
                            Event = 'Finished'; Role = $options.Role
                            ObservedUtc = [DateTime]::UtcNow.ToString('o'); Result = $result
                        }
                    }
                    catch {
                        [pscustomobject]@{
                            Event = 'Unknown'; Role = $options.Role
                            ObservedUtc = [DateTime]::UtcNow.ToString('o'); Error = $_.Exception.Message
                        }
                    }
                    finally {
                        if ($pinHeld) {
                            try {
                                Invoke-CtsPilotBinaryPin -GuestSession $guest -Action Release -Token $options.Token `
                                    -Path $options.Executable -ExpectedSha256 $options.ExpectedSha256 `
                                    -ExpectedGuest $options.CrashContext.ExpectedGuest -TimeoutSeconds $options.TimeoutSeconds
                            }
                            catch {
                                [pscustomobject]@{
                                    Event = 'Unknown'; Role = $options.Role
                                    ObservedUtc = [DateTime]::UtcNow.ToString('o')
                                    Error = "Binary pin release is unknown: $($_.Exception.Message)"
                                }
                            }
                        }
                    }
                } $guest $options
            }
            finally { Remove-PSSession -Session $guest.Session -ErrorAction SilentlyContinue }
        }
        catch {
            [pscustomobject]@{
                Event = 'Unknown'; Role = $options.Role
                ObservedUtc = [DateTime]::UtcNow.ToString('o'); Error = $_.Exception.Message
            }
        }
    } -ArgumentList @($modulePath, $Credential, $options)
}
