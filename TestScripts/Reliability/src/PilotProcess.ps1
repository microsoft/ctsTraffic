# Observation and cleanup of already tracked session-local processes.
# These helpers do not implement preflight, monitoring, or a run workflow.

$script:CtsPilotProcessScript = {
    # Keep positional compatibility for existing observation and cleanup callers.
    param($Action, $Token, $FilePath, $Arguments, $StdoutPath, $StderrPath, $WaitMilliseconds, $ExpectedProcessId)

    $ErrorActionPreference = 'Stop'
    if ($Action -notin 'Status', 'Stop', 'Complete') { throw "Unsupported process action '$Action'." }
    if ($Token -notmatch '^[0-9a-f]{32}$') { throw 'Invalid process token.' }
    $registry = Get-Variable -Name CtsReliabilityPilotProcesses -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $registry) { throw 'Unknown process token in this session.' }
    if ($registry -isnot [hashtable]) { throw 'Invalid pilot process registry.' }

    if (-not $registry.ContainsKey($Token)) { throw 'Unknown process token in this session.' }
    $record = $registry[$Token]
    $process = $record.Process
    if ($ExpectedProcessId -gt 0 -and $process.Id -ne $ExpectedProcessId) {
        throw 'Tracked process ID does not match the expected process.'
    }
    switch ($Action) {
        'Status' {
            $process.Refresh()
            return [pscustomobject]@{
                Token = $Token
                ProcessId = $process.Id
                Exited = $process.HasExited
                ExitCode = if ($process.HasExited) { $process.ExitCode } else { $null }
            }
        }
        'Stop' {
            if (-not $record.HandlePinned) { throw 'Process handle is not pinned; refusing to stop it.' }
            $process.Refresh()
            if (-not $process.HasExited) {
                try {
                    Stop-Process -Id $process.Id -ErrorAction Stop
                }
                catch {
                    $process.Refresh()
                    if (-not $process.HasExited) { throw }
                }
            }
            if (-not $process.WaitForExit($WaitMilliseconds)) { throw 'Tracked process did not exit within the timeout.' }
            return [pscustomobject]@{ Token = $Token; ProcessId = $process.Id; Exited = $true; ExitCode = $process.ExitCode }
        }
        'Complete' {
            if (-not $process.WaitForExit($WaitMilliseconds)) { throw 'Tracked process has not exited.' }
            $tasks = [System.Threading.Tasks.Task[]]@(@($record.StdoutTask, $record.StderrTask) | Where-Object { $null -ne $_ })
            $drained = $false
            try {
                $drained = [System.Threading.Tasks.Task]::WaitAll($tasks, $WaitMilliseconds)
                if (-not $drained) { throw 'Output capture did not finish within the timeout.' }
                if ($tasks.Count -ne 2) { throw 'Output capture did not start.' }
                return [pscustomobject]@{ Token = $Token; ProcessId = $process.Id; ExitCode = $process.ExitCode }
            }
            finally {
                if ($drained -or @($tasks | Where-Object { -not $_.IsCompleted }).Count -eq 0) {
                    $record.Stdout.Dispose()
                    $record.Stderr.Dispose()
                    if ($record.HandlePinned) {
                        $record.PinnedHandle.DangerousRelease()
                        $record.HandlePinned = $false
                    }
                    $process.Dispose()
                    $registry.Remove($Token)
                }
            }
        }
        default { throw "Unsupported process action '$Action'." }
    }
}

function Invoke-CtsPilotProcessAction {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][ValidateSet('Status', 'Stop', 'Complete')][string]$Action,
        [Parameter(Mandatory)][string]$Token,
        [ValidateRange(1, 60000)][int]$WaitMilliseconds = 5000,
        [ValidateRange(0, 600)][int]$TimeoutSeconds = 0,
        [ValidateRange(0, 2147483647)][int]$ExpectedProcessId = 0
    )
    $remoteArguments = @($Action, $Token, '', @(), '', '', $WaitMilliseconds, $ExpectedProcessId)
    $processAction = $Action
    if ($TimeoutSeconds -eq 0) {
        Invoke-CtsGuestCommand -GuestSession $GuestSession -ScriptBlock $script:CtsPilotProcessScript `
            -ArgumentList $remoteArguments -Operation "PilotProcess:$Action"
        return
    }

    try {
        Invoke-CtsLogged -Operation "PilotProcess:$Action" -Channel $GuestSession.Channel -Target $GuestSession.Target -LogPath $GuestSession.LogPath -Action {
            $job = $null
            try {
                $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotProcessScript -ArgumentList $remoteArguments -AsJob -ErrorAction Stop
                if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) {
                    throw "Timed out after $TimeoutSeconds seconds."
                }
                if ($job.State -ne 'Completed') {
                    throw "Job ended in state '$($job.State)'."
                }
                $results = @(Receive-Job -Job $job -ErrorAction Stop)
                if ($results.Count -ne 1) { throw 'Did not return exactly one result.' }
                $result = $results[0]
                $pidValue = Get-CtsProp $result 'ProcessId'
                if ((Get-CtsProp $result 'Token') -cne $Token -or
                    ($pidValue -isnot [int] -and $pidValue -isnot [long]) -or $pidValue -le 0) {
                    throw 'Process result has an invalid token or process ID.'
                }
                if ($processAction -in 'Status', 'Stop') {
                    $exited = Get-CtsProp $result 'Exited'
                    if ($exited -isnot [bool] -or ($processAction -eq 'Stop' -and -not $exited)) {
                        throw 'Process result has an invalid exit state.'
                    }
                }
                if ($processAction -in 'Status', 'Stop', 'Complete') {
                    $exitCode = Get-CtsProp $result 'ExitCode'
                    if (-not (Test-CtsHasProp $result 'ExitCode') -or
                        (($processAction -ne 'Status' -or $exited) -and $exitCode -isnot [int]) -or
                        ($processAction -eq 'Status' -and -not $exited -and $null -ne $exitCode)) {
                        throw 'Process result has an invalid exit code.'
                    }
                }
                return $result
            }
            finally {
                if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
            }
        }
    }
    catch {
        throw "Pilot process $Action did not complete reliably; its outcome is unknown: $($_.Exception.Message)"
    }
}
