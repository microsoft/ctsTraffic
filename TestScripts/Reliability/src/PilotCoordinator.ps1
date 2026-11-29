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
        default { throw 'Cannot persist an unrecognized pilot worker event.' }
    }
    $line = ConvertTo-Json -InputObject ([pscustomobject]$record) -Compress -Depth 12
    [IO.File]::AppendAllText($Path, $line + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
}

function Invoke-CtsPilotCoordinatedWorkers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$ServerWorker,
        [Parameter(Mandatory)][System.Collections.IDictionary]$ClientWorker,
        [Parameter(Mandatory)][string]$EventLogPath,
        [Parameter(Mandatory)][ValidateRange(1, 60)][int]$PollSeconds
    )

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

    $eventDirectory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($EventLogPath))
    if ([string]::IsNullOrWhiteSpace($eventDirectory) -or -not [IO.Directory]::Exists($eventDirectory) -or
        [IO.Path]::GetExtension($EventLogPath) -ine '.jsonl') {
        throw 'Pilot event log must be a new .jsonl file in an existing directory.'
    }
    $eventFile = [IO.File]::Open($EventLogPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $eventFile.Dispose()

    $runToken = [guid]::NewGuid().ToString('N')
    $serverJob = $null
    $clientJob = $null
    $serverObservation = $null
    $clientObservation = $null
    $clientStartAttempted = $false
    $clientStartError = $null
    $persistenceError = $null
    $nextServerEvent = 0
    $nextClientEvent = 0

    try {
        $serverParameters = @{}
        foreach ($key in $ServerWorker.Keys) { $serverParameters[$key] = $ServerWorker[$key] }
        $serverParameters.Role = 'Server'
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

            $serverDone = $serverJob.State -notin @('Running', 'NotStarted')
            $clientDone = $null -eq $clientJob -or $clientJob.State -notin @('Running', 'NotStarted')
            if ($serverDone -and $clientDone) { break }
            if (-not $progress) { Start-Sleep -Seconds $PollSeconds }
        }
    }
    finally {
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
                -Event ([pscustomobject]@{ Event = 'ClientNotLaunched'; Error = $clientStartError })
        }
        catch { $persistenceError = $_.Exception.Message }
    }

    $clientCompleted = $null -ne $clientObservation -and $clientObservation.State -eq 'Finished'
    $completed = $serverObservation.State -eq 'Finished' -and $clientCompleted -and
        $serverObservation.Result.Outcome -ceq 'Completed' -and $clientObservation.Result.Outcome -ceq 'Completed' -and
        $serverObservation.Startup.Outcome -eq 'Listening' -and
        $null -eq $clientStartError -and $null -eq $persistenceError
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
        ClientStartError = $clientStartError
        PersistenceError = $persistenceError
    }
}
