# Coordinates endpoint workers; this does not validate or authorize a workload.

function Get-CtsPilotTimeLimitMilliseconds {
    param([Parameter(Mandatory)][string[]]$Arguments)

    $values = @(
        foreach ($argument in $Arguments) {
            if ($argument -match '^-TimeLimit:(\d+)$') { $Matches[1] }
        }
    )
    $milliseconds = [long]0
    if ($values.Count -ne 1 -or
        -not [long]::TryParse($values[0], [ref]$milliseconds) -or $milliseconds -le 0) {
        throw 'Each pilot endpoint must have exactly one positive -TimeLimit value in milliseconds.'
    }
    return $milliseconds
}

function Write-CtsPilotCoordinatorEvent {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$RunToken,
        [Parameter(Mandatory)][string]$Role,
        [Parameter(Mandatory)]$Event
    )

    $name = Get-CtsProp $Event 'Event'
    $record = [ordered]@{
        runToken = $RunToken
        role = $Role
        observedUtc = [DateTime]::UtcNow.ToString('o')
        event = $name
    }
    $workerUtc = Get-CtsProp $Event 'ObservedUtc'
    if ($workerUtc -is [string]) { $record.workerObservedUtc = $workerUtc }
    switch -CaseSensitive ($name) {
        'Launched' { $record.launch = Get-CtsProp $Event 'Launch' }
        'Startup' { $record.result = Get-CtsProp $Event 'Result' }
        'Finished' { $record.result = Get-CtsProp $Event 'Result' }
        'Unknown' { $record.error = Get-CtsProp $Event 'Error' }
        'ClientNotLaunched' { $record.error = Get-CtsProp $Event 'Error' }
        'ClientStartUnknown' { $record.error = Get-CtsProp $Event 'Error' }
        'PeerStopSignal' { $record.result = Get-CtsProp $Event 'Result' }
        'RebootObservation' { $record.result = Get-CtsProp $Event 'Result' }
        default { throw 'Cannot persist an unrecognized pilot worker event.' }
    }
    $line = ConvertTo-Json -InputObject ([pscustomobject]$record) -Compress -Depth 12
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($line + [Environment]::NewLine)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
}

function Test-CtsPilotConfirmedWorkerCrash {
    param([Parameter(Mandatory)]$Observation, [Parameter(Mandatory)]$Worker)
    try {
        $result = Get-CtsProp $Observation 'Result'
        $evidence = Get-CtsProp $result 'Evidence'
        $crash = Get-CtsProp $result 'CrashObservation'
        $context = Get-CtsProp $Worker 'CrashContext'
        $childId = Get-CtsProp $evidence 'ChildProcessId'
        $exitCode = Get-CtsProp $evidence 'ChildExitCode'
        $startHex = Get-CtsProp $evidence 'ChildStartFileTime'
        $observedText = Get-CtsProp $crash 'ObservedUtc'
        if ((Get-CtsProp $Observation 'State') -cne 'Finished' -or
            (Get-CtsProp $result 'Outcome') -cne 'Incomplete' -or
            (Get-CtsProp $evidence 'Reason') -cne 'Exited' -or
            ($childId -isnot [int] -and $childId -isnot [long]) -or $childId -le 0 -or
            ($exitCode -isnot [int] -and $exitCode -isnot [long]) -or $exitCode -eq 0 -or
            $startHex -isnot [string] -or $startHex -cnotmatch '^0x[0-9a-f]{16}$' -or
            $null -ne (Get-CtsProp $evidence 'ChildStartTimeError') -or
            $observedText -isnot [string] -or $observedText -notmatch 'Z$' -or
            (Get-CtsProp $crash 'Outcome') -cne 'CrashObserved' -or
            (Get-CtsProp $crash 'Target') -ine $Worker.VMName -or
            (Get-CtsProp $crash 'Guest') -ine $context.ExpectedGuest -or
            (Get-CtsProp $crash 'Executable') -ine $Worker.Executable -or
            (Get-CtsProp $crash 'ChildProcessId') -ne (Get-CtsProp $evidence 'ChildProcessId') -or
            (Get-CtsProp $crash 'ChildExitCode') -ne (Get-CtsProp $evidence 'ChildExitCode') -or
            (Get-CtsProp $crash 'ChildStartFileTime') -cne (Get-CtsProp $evidence 'ChildStartFileTime') -or
            (Get-CtsProp $crash 'BootUtc') -cne $context.ExpectedBootUtc) { return $false }
        $fileTime = ConvertFrom-CtsPilotCrashHex -Text $crash.ChildStartFileTime
        $start = [DateTimeOffset]([DateTime]::FromFileTimeUtc($fileTime))
        $boot = [DateTimeOffset]::Parse($context.ExpectedBootUtc)
        $observed = [DateTimeOffset]::Parse($crash.ObservedUtc)
        if ($start -lt $boot -or $observed -lt $start) { return $false }
        foreach ($candidate in @(Get-CtsProp $crash 'Events')) {
            $event = ConvertFrom-CtsPilotCrashEvent -Xml (Get-CtsProp $candidate 'Xml')
            $time = [DateTimeOffset]::Parse($event.EventUtc)
            if ($event.ProcessId -eq $evidence.ChildProcessId -and $event.CreationFileTime -eq $fileTime -and
                $event.AppPath -ieq $Worker.Executable -and ($event.Computer -split '\.')[0] -ieq $context.ExpectedGuest -and
                $time -ge $start -and $time -le $observed) { return $true }
        }
    }
    catch { }
    return $false
}

function New-CtsPilotPeerSignal {
    param([Parameter(Mandatory)][string]$Name)
    $security = [Security.AccessControl.EventWaitHandleSecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = [Security.AccessControl.EventWaitHandleAccessRule]::new(
        $sid, [Security.AccessControl.EventWaitHandleRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)
    $security.AddAccessRule($rule)
    $created = $false
    $handle = if ($PSVersionTable.PSEdition -eq 'Core') {
        [Threading.EventWaitHandleAcl]::Create($false, [Threading.EventResetMode]::ManualReset, $Name, [ref]$created, $security)
    }
    else {
        [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, $Name, [ref]$created, $security)
    }
    if (-not $created) {
        $handle.Dispose()
        throw 'Peer signal already exists.'
    }
    return $handle
}

function Set-CtsPilotPeerSignal {
    param([Parameter(Mandatory)]$Handle)
    if (-not $Handle.Set()) { throw 'Peer signal was not set.' }
}

function Invoke-CtsPilotCoordinatedWorkers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ServerWorker,
        [Parameter(Mandatory)][System.Collections.IDictionary]$ClientWorker,
        [Parameter(Mandatory)][string]$EventLogPath,
        [Parameter(Mandatory)][ValidateRange(1, 60)][int]$PollSeconds,
        [switch]$EnableCrashPeerStop,
        [switch]$EnableRebootPeerStop,
        [System.Collections.IDictionary]$RebootBaselines,
        [string]$RunToken = '',
        [scriptblock]$BeforeServerDispatch,
        [System.Collections.IDictionary]$ServerDispatchContext
    )

    if (($null -eq $BeforeServerDispatch) -ne ($null -eq $ServerDispatchContext)) {
        throw 'A server dispatch gate and its context must be supplied together.'
    }
    if ($null -ne $BeforeServerDispatch) { $ServerDispatchContext.DispatchState = 'KnownNotDispatched' }

    foreach ($worker in @($ServerWorker, $ClientWorker)) {
        foreach ($name in 'VMName', 'Credential', 'Directory', 'Token', 'Executable', 'Arguments',
            'PowerShellPath', 'MinimumFreeMemoryBytes', 'MinimumFreeDiskBytes', 'HeartbeatTimeoutSeconds',
            'GuardianPollMilliseconds', 'TimeoutSeconds', 'StartupTimeoutSeconds') {
            if (-not $worker.Contains($name)) { throw "Pilot worker is missing '$name'." }
        }
    }
    foreach ($worker in @($ServerWorker, $ClientWorker)) {
        Assert-CtsPilotGuardianDirectory -Directory $worker.Directory
        if ($worker.VMName -isnot [string] -or [string]::IsNullOrWhiteSpace($worker.VMName)) {
            throw 'Pilot workers require nonempty VM names.'
        }
        if ($worker.Contains('PeerStopControl')) { throw 'Peer stop control is reserved for the coordinator.' }
    }
    if ($ServerWorker.Token -cnotmatch '^[0-9a-f]{32}$' -or
        $ClientWorker.Token -cnotmatch '^[0-9a-f]{32}$' -or
        $ServerWorker.Token -ceq $ClientWorker.Token -or
        $ServerWorker.VMName -ieq $ClientWorker.VMName) {
        throw 'Pilot workers must have distinct tokens and VMs.'
    }
    if ($ServerWorker.StartupTimeoutSeconds -isnot [int] -or $ServerWorker.StartupTimeoutSeconds -lt 1) {
        throw 'Server startup timeout must be a positive number of seconds.'
    }
    $serverLimit = Get-CtsPilotTimeLimitMilliseconds -Arguments $ServerWorker.Arguments
    $clientLimit = Get-CtsPilotTimeLimitMilliseconds -Arguments $ClientWorker.Arguments
    $minimumServerLimit = [long]$clientLimit + ([long]$ServerWorker.StartupTimeoutSeconds * 1000) + 30000
    if ($serverLimit -le $minimumServerLimit) {
        throw 'Server time limit must exceed the client time limit, server startup allowance, and 30-second margin.'
    }
    if ($EnableRebootPeerStop -and (-not $EnableCrashPeerStop -or $null -eq $RebootBaselines)) {
        throw 'Reboot peer stopping requires crash peer control and both reboot baselines.'
    }
    if ($RunToken -cne '' -and $RunToken -cnotmatch '^[0-9a-f]{32}$') {
        throw 'Invalid coordinator run token.'
    }
    if ($EnableCrashPeerStop) {
        foreach ($worker in @($ServerWorker, $ClientWorker)) {
            if (-not $worker.Contains('CrashContext')) { throw 'Crash peer stopping requires both crash contexts.' }
            Assert-CtsPilotCrashContext -Context $worker.CrashContext -Executable $worker.Executable
        }
        if ($EnableRebootPeerStop) {
            foreach ($entry in @(
                @{ Role = 'Server'; Worker = $ServerWorker },
                @{ Role = 'Client'; Worker = $ClientWorker }
            )) {
                if (-not $RebootBaselines.Contains($entry.Role)) { throw 'Both reboot baselines are required.' }
                Assert-CtsPilotRebootBeforeStart -Baseline $RebootBaselines[$entry.Role] `
                    -Worker $entry.Worker -TimeoutSeconds $entry.Worker.TimeoutSeconds
            }
        }
    }

    $eventDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($EventLogPath))
    if ([string]::IsNullOrWhiteSpace($eventDirectory) -or -not [IO.Directory]::Exists($eventDirectory) -or
        [IO.Path]::GetExtension($EventLogPath) -ine '.jsonl') {
        throw 'Pilot event log must be a new .jsonl file in an existing directory.'
    }
    $eventFile = [IO.File]::Open($EventLogPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $eventFile.Dispose()

    if ($RunToken -ceq '') { $RunToken = [guid]::NewGuid().ToString('N') }
    $serverJob = $null
    $clientJob = $null
    $serverObservation = $null
    $clientObservation = $null
    $clientStartAttempted = $false
    $clientWorkerStartInvoked = $false
    $clientStartError = $null
    $persistenceError = $null
    $nextServerEvent = 0
    $nextClientEvent = 0
    $controls = @{}
    $signalHandles = @{}
    $stopSignals = [Collections.Generic.List[object]]::new()
    $rebootJobs = @{}
    $rebootObservations = [Collections.Generic.List[object]]::new()
    $rebootHealth = @{ Server = 'NotStarted'; Client = 'NotStarted' }
    $rebootMonitoringIncomplete = $false

    try {
        if ($EnableCrashPeerStop) {
            foreach ($role in 'Server', 'Client') {
                $signalToken = [guid]::NewGuid().ToString('N')
                $controls[$role] = @{
                    SourceRole = if ($role -eq 'Server') { 'Client' } else { 'Server' }
                    SignalToken = $signalToken; StopToken = [guid]::NewGuid().ToString('N')
                    SignalName = "Local\cts-pilot-$signalToken"
                }
                $signalHandles[$role] = New-CtsPilotPeerSignal -Name $controls[$role].SignalName
            }
        }
        $serverParameters = @{}
        foreach ($key in $ServerWorker.Keys) { $serverParameters[$key] = $ServerWorker[$key] }
        $serverParameters.Role = 'Server'
        if ($EnableCrashPeerStop) { $serverParameters.PeerStopControl = $controls.Server }
        if ($EnableRebootPeerStop) { $serverParameters.RebootBaseline = $RebootBaselines.Server }
        if ($null -ne $BeforeServerDispatch) {
            $null = & $BeforeServerDispatch $ServerDispatchContext
            $ServerDispatchContext.DispatchState = 'DispatchAttempted'
        }
        $serverJob = Start-CtsPilotEndpointWorker @serverParameters
        if ($null -eq $serverJob) { throw 'Server worker did not return a job.' }
        $serverObservation = New-CtsPilotWorkerObservation -Job $serverJob -Role Server `
            -Directory $ServerWorker.Directory -Token $ServerWorker.Token

        while ($true) {
            $progress = $false
            foreach ($observation in @($serverObservation, $clientObservation)) {
                if ($null -eq $observation) { continue }
                $oldCount = $observation.Events.Count
                Update-CtsPilotWorkerObservation -Observation $observation
                if ($observation.Events.Count -ne $oldCount) { $progress = $true }
            }

            foreach ($entry in @(
                [pscustomobject]@{ Observation = $serverObservation; Next = 'Server' },
                [pscustomobject]@{ Observation = $clientObservation; Next = 'Client' }
            )) {
                if ($null -eq $entry.Observation -or $null -ne $persistenceError) { continue }
                $index = if ($entry.Next -eq 'Server') { $nextServerEvent } else { $nextClientEvent }
                while ($index -lt $entry.Observation.Events.Count) {
                    try {
                        Write-CtsPilotCoordinatorEvent -Path $EventLogPath -RunToken $runToken `
                            -Role $entry.Next -Event $entry.Observation.Events[$index]
                        $index++
                    }
                    catch {
                        if ($null -eq $persistenceError) { $persistenceError = $_.Exception.Message }
                        break
                    }
                }
                if ($entry.Next -eq 'Server') { $nextServerEvent = $index } else { $nextClientEvent = $index }
            }

            if (-not $clientStartAttempted -and
                $serverObservation.State -eq 'Monitoring' -and
                $serverObservation.Startup.Outcome -eq 'Listening' -and
                $null -eq $persistenceError) {
                $clientStartAttempted = $true
                $startupUtc = [DateTimeOffset]::MinValue
                $startupText = $serverObservation.StartupObservedUtc
                $ageSeconds = [double]::PositiveInfinity
                if ($startupText -is [string] -and $startupText -match 'Z$' -and
                    [DateTimeOffset]::TryParse($startupText, [ref]$startupUtc)) {
                    $ageSeconds = ([DateTimeOffset]::UtcNow - $startupUtc).TotalSeconds
                }
                if ($ageSeconds -lt -2 -or $ageSeconds -gt 5) {
                    $clientStartError = 'Client was not launched because server listener evidence is stale or invalid.'
                }
                else {
                    try {
                        $clientParameters = @{}
                        foreach ($key in $ClientWorker.Keys) { $clientParameters[$key] = $ClientWorker[$key] }
                        $clientParameters.Role = 'Client'
                        if ($EnableCrashPeerStop) { $clientParameters.PeerStopControl = $controls.Client }
                        if ($EnableRebootPeerStop) { $clientParameters.RebootBaseline = $RebootBaselines.Client }
                        $clientWorkerStartInvoked = $true
                        $clientJob = Start-CtsPilotEndpointWorker @clientParameters
                        if ($null -eq $clientJob) { throw 'Client worker did not return a job.' }
                        $clientObservation = New-CtsPilotWorkerObservation -Job $clientJob -Role Client `
                            -Directory $ClientWorker.Directory -Token $ClientWorker.Token
                        $progress = $true
                    }
                    catch { $clientStartError = $_.Exception.Message }
                }
            }
            elseif (-not $clientStartAttempted -and
                $null -ne $persistenceError) {
                $clientStartAttempted = $true
                $clientStartError = 'Client was not launched because worker events could not be persisted.'
            }
            elseif (-not $clientStartAttempted -and $serverObservation.State -eq 'Unknown') {
                $clientStartAttempted = $true
                $clientStartError = 'Client was not launched because server readiness is unknown.'
            }

            if ($EnableRebootPeerStop -and $null -eq $persistenceError) {
                foreach ($entry in @(
                    @{ Source = $serverObservation; SourceRole = 'Server'; Worker = $ServerWorker; Target = $clientObservation; TargetRole = 'Client' },
                    @{ Source = $clientObservation; SourceRole = 'Client'; Worker = $ClientWorker; Target = $serverObservation; TargetRole = 'Server' }
                )) {
                    if ($null -eq $entry.Source -or $rebootHealth[$entry.SourceRole] -ceq 'RebootConfirmed') { continue }
                    $targetActive = $null -ne $entry.Target -and $entry.Target.State -ceq 'Monitoring' -and
                        $entry.Target.Job.State -ceq 'Running' -and
                        @($stopSignals | Where-Object TargetRole -eq $entry.TargetRole).Count -eq 0
                    if (-not $rebootJobs.ContainsKey($entry.SourceRole)) {
                        if (-not $targetActive) { continue }
                        try {
                            $rebootJobs[$entry.SourceRole] = Start-CtsPilotRebootWatch `
                                -Baseline $RebootBaselines[$entry.SourceRole] -Credential $entry.Worker.Credential `
                                -TimeoutSeconds $entry.Worker.TimeoutSeconds -PollSeconds $PollSeconds
                        }
                        catch {
                            $rebootJobs[$entry.SourceRole] = $null
                            $rebootHealth[$entry.SourceRole] = 'Unknown'
                            $rebootMonitoringIncomplete = $true
                            $rebootObservations.Add([pscustomobject]@{ Role = $entry.SourceRole; Outcome = 'Unknown'; Error = $_.Exception.Message })
                        }
                    }
                    $watch = $rebootJobs[$entry.SourceRole]
                    if ($null -eq $watch) { continue }
                    try {
                        $reports = @(Receive-Job -Job $watch -ErrorAction Stop)
                        foreach ($report in $reports) {
                            $watchOutcome = Get-CtsProp $report 'Outcome'
                            if ($watchOutcome -ceq 'Unknown') {
                                $rebootHealth[$entry.SourceRole] = 'Unknown'
                                $rebootMonitoringIncomplete = $true
                                $rebootObservations.Add([pscustomobject]@{
                                    Role = $entry.SourceRole; Outcome = 'Unknown'; Error = Get-CtsProp $report 'Error'
                                })
                                continue
                            }
                            if ($watchOutcome -cnotin @('NotObserved', 'RebootConfirmed')) { throw 'Invalid reboot monitor report.' }
                            $confirmation = Test-CtsPilotRebootSample -Baseline $RebootBaselines[$entry.SourceRole] `
                                -Target $entry.Worker.VMName -Sample (Get-CtsProp $report 'Sample')
                            if ($confirmation.Outcome -cne $watchOutcome) { throw 'Reboot watcher evidence is invalid.' }
                            $rebootHealth[$entry.SourceRole] = $watchOutcome
                            if ($watchOutcome -ceq 'NotObserved') { continue }
                            $rebootObservations.Add([pscustomobject]@{ Role = $entry.SourceRole; Outcome = 'RebootConfirmed'; Evidence = $confirmation })
                            try {
                                Write-CtsPilotCoordinatorEvent -Path $EventLogPath -RunToken $runToken -Role $entry.SourceRole `
                                    -Event ([pscustomobject]@{ Event = 'RebootObservation'; Result = $confirmation })
                            }
                            catch { $persistenceError = $_.Exception.Message; throw }
                            if (-not $targetActive) { break }
                            $control = $controls[$entry.TargetRole]
                            $signal = [pscustomobject]@{
                                SourceRole = $control.SourceRole; TargetRole = $entry.TargetRole
                                SignalName = $control.SignalName; Outcome = 'Unknown'; Error = $null
                            }
                            $stopSignals.Add($signal)
                            try {
                                try {
                                    Write-CtsPilotCoordinatorEvent -Path $EventLogPath -RunToken $runToken -Role $entry.TargetRole `
                                        -Event ([pscustomobject]@{ Event = 'PeerStopSignal'; Result = $signal })
                                }
                                catch { $persistenceError = $_.Exception.Message; throw }
                                Set-CtsPilotPeerSignal -Handle $signalHandles[$entry.TargetRole]
                                $signal.Outcome = 'Signaled'
                            }
                            catch { $signal.Error = $_.Exception.Message }
                            try {
                                Write-CtsPilotCoordinatorEvent -Path $EventLogPath -RunToken $runToken -Role $entry.TargetRole `
                                    -Event ([pscustomobject]@{ Event = 'PeerStopSignal'; Result = $signal })
                            }
                            catch { $persistenceError = $_.Exception.Message }
                            break
                        }
                        if ($watch.State -notin @('Running', 'NotStarted') -and $rebootHealth[$entry.SourceRole] -cne 'RebootConfirmed') {
                            throw 'Reboot watcher ended without confirmation.'
                        }
                    }
                    catch {
                        $rebootHealth[$entry.SourceRole] = 'Unknown'
                        $rebootMonitoringIncomplete = $true
                        $rebootObservations.Add([pscustomobject]@{ Role = $entry.SourceRole; Outcome = 'Unknown'; Error = $_.Exception.Message })
                    }
                    finally {
                        if ($watch.State -notin @('Running', 'NotStarted')) {
                            $rebootJobs[$entry.SourceRole] = $null
                            if ($watch -is [Management.Automation.Job]) { Remove-Job -Job $watch -Force -ErrorAction SilentlyContinue }
                        }
                    }
                }
            }

            if ($EnableCrashPeerStop -and $null -eq $persistenceError) {
                foreach ($entry in @(
                    @{ Source = $serverObservation; Worker = $ServerWorker; Target = $clientObservation; TargetRole = 'Client' },
                    @{ Source = $clientObservation; Worker = $ClientWorker; Target = $serverObservation; TargetRole = 'Server' }
                )) {
                    if ($null -eq $entry.Source -or $null -eq $entry.Target -or
                        $entry.Target.State -cne 'Monitoring' -or $entry.Target.Job.State -cne 'Running' -or
                        @($stopSignals | Where-Object TargetRole -eq $entry.TargetRole).Count -gt 0 -or
                        -not (Test-CtsPilotConfirmedWorkerCrash -Observation $entry.Source -Worker $entry.Worker)) { continue }
                    $control = $controls[$entry.TargetRole]
                    $signal = [pscustomobject]@{
                        SourceRole = $control.SourceRole; TargetRole = $entry.TargetRole
                        SignalName = $control.SignalName; Outcome = 'Unknown'; Error = $null
                    }
                    $stopSignals.Add($signal)
                    try {
                        Write-CtsPilotCoordinatorEvent -Path $EventLogPath -RunToken $runToken -Role $entry.TargetRole `
                            -Event ([pscustomobject]@{ Event = 'PeerStopSignal'; Result = $signal })
                        Set-CtsPilotPeerSignal -Handle $signalHandles[$entry.TargetRole]
                        $signal.Outcome = 'Signaled'
                    }
                    catch { $signal.Error = $_.Exception.Message }
                    try {
                        Write-CtsPilotCoordinatorEvent -Path $EventLogPath -RunToken $runToken -Role $entry.TargetRole `
                            -Event ([pscustomobject]@{ Event = 'PeerStopSignal'; Result = $signal })
                    }
                    catch { $persistenceError = $_.Exception.Message }
                }
            }

            $serverDone = $serverJob.State -notin @('Running', 'NotStarted')
            $clientDone = $null -eq $clientJob -or $clientJob.State -notin @('Running', 'NotStarted')
            if ($serverDone -and $clientDone) { break }
            if (-not $progress) { Start-Sleep -Seconds $PollSeconds }
        }
    }
    catch {
        foreach ($job in @($serverJob, $clientJob)) {
            if ($null -ne $job -and $job.State -in @('Running', 'NotStarted')) {
                try { Stop-Job -Job $job -ErrorAction Stop }
                catch { }
            }
        }
        throw
    }
    finally {
        foreach ($handle in $signalHandles.Values) { $handle.Dispose() }
        foreach ($watch in $rebootJobs.Values) {
            if ($watch -is [Management.Automation.Job]) { Remove-Job -Job $watch -Force -ErrorAction SilentlyContinue }
        }
        foreach ($job in @($serverJob, $clientJob)) {
            if ($job -is [Management.Automation.Job] -and $job.State -notin @('Running', 'NotStarted')) {
                Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
            }
        }
    }

    if (-not $clientStartAttempted) {
        $clientStartError = 'Client was not launched because server listener readiness was not established.'
    }
    if ($null -ne $clientStartError -and $null -eq $persistenceError) {
        try {
            Write-CtsPilotCoordinatorEvent -Path $EventLogPath -RunToken $runToken -Role Client `
                -Event ([pscustomobject]@{
                    Event = if ($clientWorkerStartInvoked) { 'ClientStartUnknown' } else { 'ClientNotLaunched' }
                    Error = $clientStartError
                })
        }
        catch { $persistenceError = $_.Exception.Message }
    }

    $clientCompleted = $null -ne $clientObservation -and $clientObservation.State -eq 'Finished'
    $completed = $serverObservation.State -eq 'Finished' -and $clientCompleted -and
        $serverObservation.Result.Outcome -ceq 'Completed' -and $clientObservation.Result.Outcome -ceq 'Completed' -and
        $serverObservation.Startup.Outcome -eq 'Listening' -and
        $null -eq $clientStartError -and $null -eq $persistenceError -and $stopSignals.Count -eq 0 -and
        (-not $EnableRebootPeerStop -or
            (-not $rebootMonitoringIncomplete -and $rebootHealth.Server -ceq 'NotObserved' -and
                $rebootHealth.Client -ceq 'NotObserved'))
    [pscustomobject]@{
        Outcome = if ($completed) { 'Completed' } else { 'Incomplete' }
        RunToken = $runToken
        EventLogPath = $EventLogPath
        ServerVMName = $ServerWorker.VMName
        ServerDirectory = $ServerWorker.Directory
        ClientVMName = $ClientWorker.VMName
        ClientDirectory = $ClientWorker.Directory
        Server = $serverObservation
        Client = $clientObservation
        ClientStartAttempted = $clientStartAttempted
        ClientWorkerStartInvoked = $clientWorkerStartInvoked
        ClientStartError = $clientStartError
        PersistenceError = $persistenceError
        PeerStopSignals = @($stopSignals)
        RebootObservations = @($rebootObservations)
        RebootMonitorHealth = $rebootHealth
        RebootMonitoringIncomplete = $rebootMonitoringIncomplete
    }
}
