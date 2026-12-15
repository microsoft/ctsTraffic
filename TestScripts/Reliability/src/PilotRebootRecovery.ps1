# Preserves system-crash evidence separately from normal worker closeout.

$script:CtsPilotRebootEventsScript = {
    $ErrorActionPreference = 'Stop'
    try {
        $rawEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 12, 41, 1001, 6008 } `
            -MaxEvents 256 -ErrorAction Stop)
        $events = @($rawEvents | Where-Object {
                ($_.Id -eq 12 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-General') -or
                ($_.Id -eq 41 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power') -or
                ($_.Id -eq 1001 -and $_.ProviderName -eq 'Microsoft-Windows-WER-SystemErrorReporting') -or
                ($_.Id -eq 6008 -and $_.ProviderName -eq 'EventLog')
            })
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
        $rawEvents = @(); $events = @()
    }
    [pscustomobject]@{
        Guest = $env:COMPUTERNAME; ObservedUtc = [DateTime]::UtcNow.ToString('o')
        LimitReached = ($rawEvents.Count -ge 256); Events = @($events | ForEach-Object { $_.ToXml() })
    }
}

function Wait-CtsPilotRebootRecoverySession {
    param(
        [Parameter(Mandatory)]$Baseline, [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$WaitSeconds,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$ProbeTimeoutSeconds
    )
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $lastError = 'A reboot was not confirmed.'
    do {
        $guest = $null
        $keepSession = $false
        try {
            $guest = New-CtsPilotRebootSession -Baseline $Baseline -Credential $Credential
            $sample = Get-CtsPilotRebootSample -GuestSession $guest -AnchorRecordId $Baseline.RecordId -TimeoutSeconds $ProbeTimeoutSeconds
            $observation = Test-CtsPilotRebootSample -Baseline $Baseline -Target $Baseline.Target -Sample $sample
            if ($observation.Outcome -ceq 'RebootConfirmed') {
                $keepSession = $true
                return [pscustomobject]@{ Outcome = 'RebootConfirmed'; GuestSession = $guest; Observation = $observation; Error = $null }
            }
            if ($observation.Outcome -ceq 'Unknown') { $lastError = $observation.Error }
        }
        catch { $lastError = $_.Exception.Message }
        finally {
            if ($null -ne $guest -and -not $keepSession) { Remove-PSSession -Session $guest.Session -ErrorAction SilentlyContinue }
        }
        if ($clock.Elapsed.TotalSeconds -lt $WaitSeconds) { Start-Sleep -Seconds 1 }
    } while ($clock.Elapsed.TotalSeconds -lt $WaitSeconds)
    [pscustomobject]@{ Outcome = 'Unknown'; GuestSession = $null; Observation = $null; Error = $lastError }
}

function Invoke-CtsPilotRebootRecovery {
    param(
        [Parameter(Mandatory)]$Coordinator,
        [Parameter(Mandatory)][ValidateSet('Server', 'Client')][string]$Role,
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)]$RebootBaseline,
        [Parameter(Mandatory)][string]$HostRunDirectory,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
    $target = Get-CtsProp $GuestSession 'Target'
    $runToken = Get-CtsProp $Coordinator 'RunToken'
    $guestRunDirectory = Get-CtsProp $Coordinator "${Role}Directory"
    if ($runToken -isnot [string] -or $runToken -cnotmatch '^[0-9a-f]{32}$' -or
        $target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
        (Get-CtsProp $Coordinator "${Role}VMName") -ine $target -or
        (Get-CtsProp $GuestSession 'VMName') -ine $target -or
        (Get-CtsProp $GuestSession 'Channel') -cne 'Direct' -or
        $null -eq (Get-CtsProp $GuestSession 'Session') -or
        (Get-CtsProp $RebootBaseline 'Target') -ine $target -or
        $guestRunDirectory -isnot [string]) {
        throw 'Reboot recovery requires the coordinator-bound guest and a fresh Direct session.'
    }
    Assert-CtsPilotGuardianDirectory -Directory $guestRunDirectory
    $marker = [IO.Path]::Combine($HostRunDirectory, "reboot-recovery-$Role.started")
    $manifestPath = [IO.Path]::Combine($HostRunDirectory, "reboot-recovery-$Role.json")
    $markerFile = [IO.File]::Open($marker, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes("$runToken $([DateTime]::UtcNow.ToString('o'))")
        $markerFile.Write($bytes, 0, $bytes.Length)
        $markerFile.Flush($true)
    }
    finally { $markerFile.Dispose() }

    $result = [pscustomobject]@{
        Outcome = 'Incomplete'; RunToken = $runToken; Role = $Role; Target = $target
        Reboot = $null; Events = $null; DumpInventory = $null; GuestDirectory = $null
        EventPath = $null; EventError = $null; GuestCopy = $null; HostCopy = $null; DumpVerified = $false
        Error = $null; ManifestPath = $manifestPath
    }
    try {
        $sample = Get-CtsPilotRebootSample -GuestSession $GuestSession `
            -AnchorRecordId (Get-CtsProp $RebootBaseline 'RecordId') -TimeoutSeconds $TimeoutSeconds
        $result.Reboot = Test-CtsPilotRebootSample -Baseline $RebootBaseline -Target $target -Sample $sample
        if ($result.Reboot.Outcome -cne 'RebootConfirmed') { throw 'Reboot is not confirmed; recovery was withheld.' }

        try {
            $eventJob = $null
            try {
                $eventJob = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotRebootEventsScript `
                    -AsJob -ErrorAction Stop
                if ($null -eq (Wait-Job -Job $eventJob -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'System event collection timed out.' }
                if ($eventJob.State -ne 'Completed') { throw "System event collection ended in state '$($eventJob.State)'." }
                $events = @(Receive-Job -Job $eventJob -ErrorAction Stop)
                if ($events.Count -ne 1 -or (Get-CtsProp $events[0] 'Guest') -ine $RebootBaseline.Guest -or
                    (Get-CtsProp $events[0] 'LimitReached') -isnot [bool] -or
                    -not (Test-CtsHasProp $events[0] 'Events')) { throw 'System event collection returned invalid guest evidence.' }
                $result.Events = $events[0]
            }
            finally { if ($null -ne $eventJob) { Remove-Job -Job $eventJob -Force -ErrorAction SilentlyContinue } }
            Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
            $eventPath = [IO.Path]::Combine($HostRunDirectory, "reboot-events-$Role.json")
            $eventFile = [IO.File]::Open($eventPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
            try {
                $json = ConvertTo-Json -InputObject $result.Events -Depth 10
                $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
                $eventFile.Write($bytes, 0, $bytes.Length)
                $eventFile.Flush($true)
            }
            finally { $eventFile.Dispose() }
            $result.EventPath = $eventPath
            if ($result.Events.LimitReached) { throw 'System event collection reached its limit.' }
        }
        catch { $result.EventError = $_.Exception.Message }

        $result.DumpInventory = Get-CtsPilotSystemDumpInventory -GuestSession $GuestSession `
            -Paths @('C:\Windows\MEMORY.DMP') -TimeoutSeconds $TimeoutSeconds
        if ($result.DumpInventory.Guest -ine $RebootBaseline.Guest) { throw 'System-dump inventory guest identity changed.' }
        $file = $result.DumpInventory.Files[0]
        if (-not $file.Exists) { throw 'C:\Windows\MEMORY.DMP is missing.' }
        $token = [guid]::NewGuid().ToString('N')
        $result.GuestDirectory = [IO.Path]::Combine($guestRunDirectory, "pilot-$token")
        $actualDirectory = @(New-CtsPilotRunDirectory -GuestSession $GuestSession -RootPath $guestRunDirectory -Token $token)
        if ($actualDirectory.Count -ne 1 -or $actualDirectory[0] -ine $result.GuestDirectory) {
            throw 'Recovery directory reservation is unknown; do not retry into the same path.'
        }
        $destination = [IO.Path]::Combine($result.GuestDirectory, 'MEMORY.DMP')
        $copyJob = $null
        try {
            $copyJob = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotSystemDumpCopyScript `
                -ArgumentList @($file.Path, $destination, $file) -AsJob -ErrorAction Stop
            if ($null -eq (Wait-Job -Job $copyJob -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'Recovery dump copy timed out.' }
            if ($copyJob.State -ne 'Completed') { throw "Recovery dump copy ended in state '$($copyJob.State)'." }
            $copies = @(Receive-Job -Job $copyJob -ErrorAction Stop)
            if ($copies.Count -ne 1 -or (Get-CtsProp $copies[0] 'SourcePath') -ine $file.Path -or
                (Get-CtsProp $copies[0] 'DestinationPath') -ine $destination -or
                (Get-CtsProp $copies[0] 'Bytes') -ne $file.Bytes -or
                (Get-CtsProp $copies[0] 'Sha256') -cnotmatch '^[0-9A-F]{64}$') {
                throw 'Recovery dump copy returned an invalid receipt.'
            }
            $result.GuestCopy = $copies[0]
        }
        finally { if ($null -ne $copyJob) { Remove-Job -Job $copyJob -Force -ErrorAction SilentlyContinue } }
        $result.HostCopy = Copy-CtsPilotGuestArtifactToHost -GuestSession $GuestSession `
            -GuestRunDirectory $result.GuestDirectory -HostRunDirectory $HostRunDirectory `
            -Path $destination -TimeoutSeconds $TimeoutSeconds
        if ($result.HostCopy.Outcome -cne 'Transferred' -or $result.HostCopy.Bytes -ne $result.GuestCopy.Bytes -or
            $result.HostCopy.Sha256 -cne $result.GuestCopy.Sha256) {
            throw 'Recovery dump host copy is missing or does not match the preserved guest copy.'
        }
        $result.DumpVerified = $true
        if ($null -eq $result.EventError) { $result.Outcome = 'EvidencePreserved' }
    }
    catch { $result.Error = $_.Exception.Message }

    try {
        Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
        $json = ConvertTo-Json -InputObject $result -Depth 20
        $manifest = [IO.File]::Open($manifestPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        try {
            $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
            $manifest.Write($bytes, 0, $bytes.Length)
            $manifest.Flush($true)
        }
        finally { $manifest.Dispose() }
    }
    catch { throw "Recovery manifest outcome is unknown; preserve '$marker' and do not retry: $($_.Exception.Message)" }
    return $result
}
