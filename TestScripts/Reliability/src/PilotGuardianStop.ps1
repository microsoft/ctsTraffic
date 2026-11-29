# One-shot signal delivery to a guardian owned by the current guest session.
# This primitive does not establish a crash or authorize stopping a workload.

$script:CtsPilotGuardianStopScript = {
    param($Directory, $Role, $GuardianToken, $GuardianProcessId, $StopToken)

    $ErrorActionPreference = 'Stop'
    if ($Directory -notmatch '^[Cc]:\\[^\\]' -or $Directory -match '[\s"<>|?*\x00-\x1f]' -or
        $Directory.Substring(2) -match ':' -or
        @($Directory.Substring(3).Split('\') | Where-Object { $_ -eq '.' -or $_ -eq '..' }).Count -gt 0 -or
        $Role -notin @('Server', 'Client') -or
        $GuardianToken -cnotmatch '^[0-9a-f]{32}$' -or
        $StopToken -cnotmatch '^[0-9a-f]{32}$' -or $StopToken -ceq $GuardianToken -or
        $GuardianProcessId -isnot [int] -or $GuardianProcessId -le 0) {
        throw 'Invalid guardian stop request.'
    }

    $registry = Get-Variable -Name CtsReliabilityPilotProcesses -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    if ($registry -isnot [hashtable] -or -not $registry.ContainsKey($GuardianToken)) {
        throw 'Guardian is not tracked by this session.'
    }
    $record = $registry[$GuardianToken]
    $process = $record.Process
    if ($process -isnot [Diagnostics.Process] -or $process.Id -ne $GuardianProcessId -or
        $record.HandlePinned -ne $true -or $null -eq $record.PinnedHandle -or
        $record.PinnedHandle.IsClosed -or $record.PinnedHandle.IsInvalid) {
        throw 'Guardian process identity or pinned handle is invalid.'
    }

    $scriptPath = [IO.Path]::Combine($Directory, 'PilotGuardian.ps1')
    $specPath = [IO.Path]::Combine($Directory, 'spec.json')
    $expectedArguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $scriptPath -SpecPath $specPath"
    if ([IO.Path]::GetFileName($process.StartInfo.FileName) -ine 'powershell.exe' -or
        $process.StartInfo.Arguments -cne $expectedArguments) {
        throw 'Tracked process is not the expected guardian.'
    }
    $specFile = Get-Item -LiteralPath $specPath -Force -ErrorAction Stop
    if ($specFile.PSIsContainer -or ($specFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        $specFile.Length -le 0 -or $specFile.Length -gt 65536) {
        throw 'Guardian specification is invalid.'
    }
    $json = Get-Content -LiteralPath $specPath -Raw -ErrorAction Stop
    if ($json -isnot [string] -or -not $json.TrimStart().StartsWith('{')) {
        throw 'Guardian specification is invalid.'
    }
    $spec = ConvertFrom-Json -InputObject $json -ErrorAction Stop
    $roleProperty = $spec.PSObject.Properties['role']
    $stopProperty = $spec.PSObject.Properties['stopToken']
    if ($null -eq $roleProperty -or $roleProperty.Value -isnot [string] -or
        $roleProperty.Value -cne $Role.ToLowerInvariant() -or
        $null -eq $stopProperty -or $stopProperty.Value -isnot [string] -or
        $stopProperty.Value -cne $StopToken) {
        throw 'Guardian stop request does not match the staged specification.'
    }
    $path = [IO.Path]::Combine($Directory, "stop-$StopToken.request")
    if ([IO.File]::Exists($path)) { throw 'Guardian stop request already exists; do not retry.' }
    $process.Refresh()
    if ($process.HasExited) { throw 'Tracked guardian has already exited.' }

    $file = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try { $file.Flush($true) }
    finally { $file.Dispose() }
    [pscustomobject]@{
        Path = $path; GuardianToken = $GuardianToken; GuardianProcessId = $GuardianProcessId
        StopToken = $StopToken; RequestedUtc = [DateTime]::UtcNow.ToString('o')
    }
}

function Write-CtsPilotGuardianStopRequest {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Role,
        [Parameter(Mandatory)]$Launch,
        [Parameter(Mandatory)][string]$StopToken,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    Assert-CtsPilotGuardianDirectory -Directory $Directory
    $target = Get-CtsProp $GuestSession 'Target'
    $vm = Get-CtsProp $GuestSession 'VMName'
    $token = Get-CtsProp $Launch 'Token'
    $processId = Get-CtsProp $Launch 'ProcessId'
    $prefix = 'g1b-pilot-' + $Role.ToLowerInvariant() + '-guardian-process'
    if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
        $vm -isnot [string] -or $vm -ine $target -or (Get-CtsProp $GuestSession 'Channel') -cne 'Direct' -or
        $null -eq (Get-CtsProp $GuestSession 'Session') -or
        $token -isnot [string] -or $token -cnotmatch '^[0-9a-f]{32}$' -or
        $StopToken -cnotmatch '^[0-9a-f]{32}$' -or $StopToken -ceq $token -or
        $processId -isnot [int] -or $processId -le 0 -or
        (Get-CtsProp $Launch 'HeartbeatPath') -ine [IO.Path]::Combine($Directory, 'heartbeat.txt') -or
        (Get-CtsProp $Launch 'StdoutPath') -ine [IO.Path]::Combine($Directory, "$prefix-stdout.txt") -or
        (Get-CtsProp $Launch 'StderrPath') -ine [IO.Path]::Combine($Directory, "$prefix-stderr.txt")) {
        throw 'Invalid session or guardian launch receipt for stop request.'
    }

    try {
        Invoke-CtsLogged -Operation 'PilotGuardian:StopRequest' -Channel $GuestSession.Channel -Target $target -LogPath $GuestSession.LogPath -Action {
            $job = $null
            try {
                $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotGuardianStopScript `
                    -ArgumentList @($Directory, $Role, $token, $processId, $StopToken) -AsJob -ErrorAction Stop
                if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'Stop request wait timed out.' }
                if ($job.State -ne 'Completed') { throw "Stop request job ended in state '$($job.State)'." }
                $values = @(Receive-Job -Job $job -ErrorAction Stop)
                $expectedPath = [IO.Path]::Combine($Directory, "stop-$StopToken.request")
                if ($values.Count -ne 1 -or (Get-CtsProp $values[0] 'Path') -ine $expectedPath -or
                    (Get-CtsProp $values[0] 'GuardianToken') -cne $token -or
                    (Get-CtsProp $values[0] 'GuardianProcessId') -isnot [int] -or
                    (Get-CtsProp $values[0] 'GuardianProcessId') -ne $processId -or
                    (Get-CtsProp $values[0] 'StopToken') -cne $StopToken) {
                    throw 'Stop request did not return the expected receipt.'
                }
                $timestamp = Get-CtsProp $values[0] 'RequestedUtc'
                $parsed = [DateTimeOffset]::MinValue
                if ($timestamp -isnot [string] -or $timestamp -notmatch 'Z$' -or
                    -not [DateTimeOffset]::TryParse($timestamp, [ref]$parsed)) {
                    throw 'Stop request receipt has an invalid timestamp.'
                }
                return $values[0]
            }
            finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
        }
    }
    catch {
        throw "Guardian stop request outcome is unknown; preserve the run and do not retry: $($_.Exception.Message)"
    }
}
