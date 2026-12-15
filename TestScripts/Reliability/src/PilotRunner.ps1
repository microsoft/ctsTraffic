# Internal finite-pilot orchestration; caller-supplied approval is not authentication.

function Write-CtsPilotRunnerEvidence {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Value)
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $Value -Depth 30))
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
}

function Assert-CtsPilotFreshSnapshot {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][DateTimeOffset]$Now)
    $snapshot = Get-Content -LiteralPath (Join-Path $Path 'snapshot.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $started = [DateTimeOffset]::MinValue
    $ended = [DateTimeOffset]::MinValue
    $startValue = Get-CtsProp $snapshot 'captureStartUtc'
    $endValue = Get-CtsProp $snapshot 'captureEndUtc'
    if ($startValue -is [DateTime] -and $startValue.Kind -eq [DateTimeKind]::Utc) { $started = [DateTimeOffset]$startValue }
    elseif ($startValue -is [string] -and $startValue -match 'Z$') {
        $null = [DateTimeOffset]::TryParse($startValue, [ref]$started)
    }
    if ($endValue -is [DateTime] -and $endValue.Kind -eq [DateTimeKind]::Utc) { $ended = [DateTimeOffset]$endValue }
    elseif ($endValue -is [string] -and $endValue -match 'Z$') {
        $null = [DateTimeOffset]::TryParse($endValue, [ref]$ended)
    }
    if ($started -eq [DateTimeOffset]::MinValue -or $ended -eq [DateTimeOffset]::MinValue -or
        $ended -lt $started -or $ended -gt $Now.AddSeconds(2) -or
        ($Now - $started).TotalSeconds -gt 600) {
        throw 'Current snapshot is stale or has invalid capture times.'
    }
}

function Assert-CtsPilotServerPortFree {
    param(
        [Parameter(Mandatory)]$GuestSession, [Parameter(Mandatory)][string]$ExpectedGuest,
        [Parameter(Mandatory)][ValidateRange(1, 65535)][int]$Port,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    $job = $null
    try {
        $job = Invoke-Command -Session $GuestSession.Session -AsJob -ErrorAction Stop -ArgumentList $Port -ScriptBlock {
            param($Port)
            $listeners = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
                Where-Object { $_.Port -eq $Port })
            [pscustomobject]@{ Guest = $env:COMPUTERNAME; Port = $Port; Count = $listeners.Count }
        }
        if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'Server port observation timed out.' }
        if ($job.State -ne 'Completed') { throw 'Server port observation did not complete.' }
        $samples = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($samples.Count -ne 1 -or (Get-CtsProp $samples[0] 'Guest') -ine $ExpectedGuest -or
            (Get-CtsProp $samples[0] 'Port') -ne $Port -or
            (Get-CtsProp $samples[0] 'Count') -isnot [int] -or $samples[0].Count -ne 0) {
            throw 'Server port is occupied or its observation is invalid.'
        }
    }
    finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
}

function Invoke-CtsFinitePilotRun {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Approval,
        [Parameter(Mandatory)][string]$ReferenceSnapshotPath,
        [Parameter(Mandatory)][string]$ReferenceSnapshotId,
        [Parameter(Mandatory)][string]$CurrentSnapshotPath,
        [Parameter(Mandatory)][pscredential]$Credential,
        [string]$Executable = 'C:\ctsReliability\tools\ctsTraffic.exe',
        $Definition,
        [switch]$Apply
    )

    $directory = [string](Get-CtsProp $Approval 'RunDirectory')
    $serverName = [string](Get-CtsProp $Approval 'ServerVMName')
    $clientName = [string](Get-CtsProp $Approval 'ClientVMName')
    $serverAddress = [string](Get-CtsProp $Approval 'ServerAddress')
    $clientAddress = [string](Get-CtsProp $Approval 'ClientAddress')
    $hash = [string](Get-CtsProp $Approval 'Sha256')
    $exe = $Executable
    $root = 'C:\ctsReliability\runs'
    if ($null -eq $Definition) { $Definition = Get-CtsLabDefinition }
    $topology = Get-CtsLabTopology -Definition $Definition
    $endpoint = Resolve-CtsTestEndpoint -Topology $topology -ServerVmName $serverName `
        -ClientVmName $clientName -AddressFamily (ConvertTo-CtsTestAddress -Address $serverAddress).AddressFamily
    $serverSpec = New-CtsPilotProcessSpec -Role Server -Executable $exe -RunDirectory $directory -ServerAddress $serverAddress
    $clientSpec = New-CtsPilotProcessSpec -Role Client -Executable $exe -RunDirectory $directory -ServerAddress $serverAddress `
        -ClientAddress $clientAddress
    $findings = @(Test-CtsPilotApprovedPlan -Approval $Approval -Server $serverSpec -Client $clientSpec `
        -Executable $exe -ExpectedSha256 $hash -ServerVMName $serverName -ClientVMName $clientName `
        -ServerAddress $serverAddress -ClientAddress $clientAddress -RunDirectory $directory -Endpoint $endpoint)
    if ($findings.Count -gt 0) { throw "Pilot approval mismatch: $($findings -join '; ')" }
    if (-not $Apply) {
        return [pscustomobject]@{ Outcome = 'Planned'; WorkloadStarted = $false; ServerSpec = $serverSpec; ClientSpec = $clientSpec }
    }

    $sessions = [Collections.Generic.List[object]]::new()
    $layout = $null
    $review = $null
    $coordinator = $null
    $closeout = $null
    $errors = [Collections.Generic.List[string]]::new()
    $coordinatorInvoked = $false
    $dispatch = @{ DispatchState = 'Unknown'; ClockEvidencePath = $null; ClockStatus = $null }
    $runToken = [guid]::NewGuid().ToString('N')
    $eventPath = [IO.Path]::Combine($directory, 'worker-events.jsonl')
    $endpoints = @()
    try {
        Assert-CtsPilotFreshSnapshot -Path $CurrentSnapshotPath -Now ([DateTimeOffset]::UtcNow)
        $ids = @{}
        foreach ($name in @($serverName, $clientName)) {
            $vm = Get-VM -Name $name -ErrorAction Stop
            if ($vm.Id -isnot [guid] -or $vm.Id -eq [guid]::Empty -or $vm.Name -ine $name) {
                throw "Cannot bind VM identity for '$name'."
            }
            $ids[$name] = $vm.Id
            $sessions.Add((New-CtsPilotRebootSession -Baseline @{ Target = $name; VMId = $vm.Id } -Credential $Credential))
        }
        if ($ids[$serverName] -eq $ids[$clientName]) { throw 'Pilot VM identities must be distinct.' }
        $review = Test-CtsPilotRunReview -FinitePilot -ReferenceSnapshotPath $ReferenceSnapshotPath `
            -CurrentSnapshotPath $CurrentSnapshotPath -SnapshotId $ReferenceSnapshotId -SystemClass desktop `
            -OutputDirectory $root -ServerSession $sessions[0] -ClientSession $sessions[1] `
            -ServerSpec $serverSpec -ClientSpec $clientSpec -Executable $exe -ExpectedSha256 $hash `
            -ServerAddress $serverAddress -ClientAddress $clientAddress -ServerRunDirectory $directory `
            -ClientRunDirectory $directory -WerDirectory 'C:\ctsReliability\dumps' `
            -SystemDumpPaths @('C:\Windows\MEMORY.DMP') -Definition $Definition -Credential $Credential -ProbeTimeoutSeconds 10
        if ($review.Outcome -cne 'ReviewInputsValid' -or $review.WorkloadAuthorized -ne $false -or
            $review.CaptureBaselines.Outcome -cne 'Ready') { throw 'Finite-pilot input review did not pass.' }
        $baselineMap = @{}
        foreach ($record in $review.CaptureBaselines.Endpoints) {
            if ($record.Role -cnotin @('Server', 'Client') -or $baselineMap.ContainsKey($record.Role) -or
                $record.Outcome -cne 'Ready' -or [guid]$record.RebootBaseline.VMId -ne $ids[$record.Target]) {
                throw 'Capture baseline does not match the VM-bound session.'
            }
            $baselineMap[$record.Role] = $record
        }
        if ($baselineMap.Count -ne 2 -or $baselineMap.Server.Target -ine $serverName -or
            $baselineMap.Client.Target -ine $clientName) { throw 'Both endpoint baselines are required.' }
        Assert-CtsPilotServerPortFree -GuestSession $sessions[0] -ExpectedGuest $baselineMap.Server.CrashContext.ExpectedGuest `
            -Port 4444 -TimeoutSeconds 10
        Assert-CtsPilotFreshSnapshot -Path $CurrentSnapshotPath -Now ([DateTimeOffset]::UtcNow)
        $token = $directory.Substring($directory.Length - 32)
        $layout = New-CtsPilotRunLayout -Server $sessions[0] -Client $sessions[1] -RootPath $root -Token $token
        if ($layout.Reservations[0].Outcome -ceq 'Reserved') {
            Write-CtsPilotRunnerEvidence -Path ([IO.Path]::Combine($directory, 'layout.json')) -Value $layout
        }
        if ($layout.Outcome -cne 'Reserved') { throw 'Run directory reservation is incomplete or unknown; do not retry.' }
        Write-CtsPilotRunnerEvidence -Path ([IO.Path]::Combine($directory, 'approval.json')) -Value $Approval
        Write-CtsPilotRunnerEvidence -Path ([IO.Path]::Combine($directory, 'review.json')) -Value $review
        $null = Get-CtsPoolTagSnapshot -Path ([IO.Path]::Combine($directory, 'pool-host-before.csv'))
        $null = Get-CtsPoolTagSnapshot -Path ([IO.Path]::Combine($directory, 'pool-server-before.csv')) -GuestSession $sessions[0]
        $null = Get-CtsPoolTagSnapshot -Path ([IO.Path]::Combine($directory, 'pool-client-before.csv')) -GuestSession $sessions[1]
        Assert-CtsPilotServerPortFree -GuestSession $sessions[0] -ExpectedGuest $baselineMap.Server.CrashContext.ExpectedGuest `
            -Port 4444 -TimeoutSeconds 10
        Assert-CtsPilotFreshSnapshot -Path $CurrentSnapshotPath -Now ([DateTimeOffset]::UtcNow)
        $reviewAge = ([DateTimeOffset]::UtcNow - [DateTimeOffset]::Parse($review.StartUtc)).TotalSeconds
        if ($reviewAge -lt -2 -or $reviewAge -gt 600) {
            throw 'Pilot review is stale.'
        }
        $findings = @(Test-CtsPilotApprovedPlan -Approval $Approval -Server $serverSpec -Client $clientSpec `
            -Executable $exe -ExpectedSha256 $hash -ServerVMName $serverName -ClientVMName $clientName `
            -ServerAddress $serverAddress -ClientAddress $clientAddress -RunDirectory $directory -Endpoint $endpoint)
        if ($findings.Count -gt 0) { throw "Pilot approval changed before launch: $($findings -join '; ')" }
        # Live update recheck immediately before launch; a probe failure propagates and fails closed.
        $launchUpdateChecks = [ordered]@{}
        foreach ($check in @(@{ Role = 'Server'; Session = $sessions[0] }, @{ Role = 'Client'; Session = $sessions[1] })) {
            $updateSample = Get-CtsPilotLiveUpdate -GuestSession $check.Session -TimeoutSeconds 10
            $updateFindings = @(Test-CtsPilotLiveUpdate -Sample $updateSample `
                -SnapshotDevice @{ deviceId = $baselineMap[$check.Role].CrashContext.ExpectedGuest })
            if ($updateFindings.Count -gt 0) { throw "Update state changed before launch: $($updateFindings -join '; ')" }
            $launchUpdateChecks[$check.Role] = $updateSample
        }
        $workers = @()
        foreach ($entry in @(
            @{ Role = 'Server'; Name = $serverName; Spec = $serverSpec },
            @{ Role = 'Client'; Name = $clientName; Spec = $clientSpec }
        )) {
            $baseline = $baselineMap[$entry.Role]
            $workers += @{
                VMName = $entry.Name; Credential = $Credential; Directory = $directory
                Token = [guid]::NewGuid().ToString('N'); Executable = $exe; Arguments = @($entry.Spec.Arguments)
                ExpectedSha256 = $hash; PowerShellPath = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                MinimumFreeMemoryBytes = 104857600L; MinimumFreeDiskBytes = 10737418240L
                HeartbeatTimeoutSeconds = 120; GuardianPollMilliseconds = 200
                PollSeconds = 1; TimeoutSeconds = 10; StartupTimeoutSeconds = 30
                CrashContext = $baseline.CrashContext
            }
            $endpoints += @{
                Role = $entry.Role; GuestSession = $sessions[$endpoints.Count]; GuestRunDirectory = $directory
                ProcessSpec = $entry.Spec; WerBefore = $baseline.WerBefore; SystemDumpBefore = $baseline.SystemDumpBefore
                RebootBaseline = $baseline.RebootBaseline; RecoveryCredential = $Credential
            }
        }
        $workers[0].ServerAddress = $serverAddress
        $workers[0].ServerPort = 4444
        $reboots = @{ Server = $baselineMap.Server.RebootBaseline; Client = $baselineMap.Client.RebootBaseline }
        Write-CtsPilotRunnerEvidence -Path ([IO.Path]::Combine($directory, 'launch-plan.json')) -Value ([pscustomobject]@{
            RunToken = $runToken; EventLogPath = $eventPath
            ServerWorkerToken = $workers[0].Token; ClientWorkerToken = $workers[1].Token
            ServerCommand = $Approval.ServerCommand; ClientCommand = $Approval.ClientCommand
            Sha256 = $hash; RebootBaselines = $reboots; LaunchUpdateChecks = $launchUpdateChecks
        })
        $dispatch.Definition = $Definition
        $dispatch.DeclaredVmNames = $topology.Vms.Name
        $dispatch.ExpectedVmIds = $ids
        $dispatch.Credential = $Credential
        $dispatch.ClockEvidencePath = [IO.Path]::Combine($directory, "clock-validation-$runToken.json")
        $beforeServerDispatch = {
            param($Context)

            $clockResults = @(Test-CtsGuestClock -Definition $Context.Definition -ToleranceMilliseconds 1000 -Policy Baseline `
                -EvidencePath $Context.ClockEvidencePath -Credential $Context.Credential -ErrorAction Stop)
            if ($clockResults.Count -ne 1 -or $null -eq $clockResults[0]) {
                throw 'Pre-dispatch clock validation returned no unique current result.'
            }
            $clock = $clockResults[0]
            $status = Get-CtsPropValue $clock 'status'
            if ($status -is [string]) { $Context.ClockStatus = $status }
            if ($status -isnot [string] -or $status -cnotin @('Ready', 'ReadyWithWarnings')) {
                $reason = Get-CtsPropValue $clock 'failure'
                throw "Pre-dispatch clock validation did not return Ready or ReadyWithWarnings. $reason"
            }
            $targets = Get-CtsPropValue $clock 'targets'
            $declared = $Context.DeclaredVmNames
            $expected = $Context.ExpectedVmIds
            if ($targets -isnot [array] -or $targets.Count -ne $declared.Count) {
                throw 'Clock validation did not sample exactly the declared lab VMs.'
            }
            $seen = @{}
            foreach ($target in $targets) {
                $name = Get-CtsPropValue $target 'vmName'
                if ($name -isnot [string] -or $declared -notcontains $name -or $seen.ContainsKey($name)) {
                    throw 'Clock validation returned an invalid, undeclared, or duplicate lab VM name.'
                }
                $seen[$name] = $true
                $identity = Get-CtsPropValue $target 'identity'
                if ((Get-CtsPropValue $identity 'verified') -ne $true -or
                    (Get-CtsPropValue $identity 'vmName') -cne $name -or
                    -not (Get-CtsPropValue $identity 'guestComputerName') -or
                    -not (Get-CtsPropValue $identity 'guestMachineGuid') -or
                    (Get-CtsPropValue $identity 'vmId') -ne (Get-CtsPropValue $target 'vmId')) {
                    throw 'Clock validation has no independent verified guest identity for a declared VM.'
                }
                if (-not $expected.ContainsKey($name)) { continue }
                $id = Get-CtsPropValue $target 'vmId'
                $vmId = [guid]::Empty
                if ($id -is [guid]) { $vmId = $id }
                elseif ($id -is [string]) { $null = [guid]::TryParseExact($id, 'D', [ref]$vmId) }
                if ($vmId -eq [guid]::Empty -or $vmId -ne $expected[$name]) {
                    throw 'Clock validation VM identity does not match the pinned pilot endpoints.'
                }
            }
            foreach ($name in $expected.Keys) {
                if (-not $seen.ContainsKey($name)) {
                    throw 'Clock validation did not sample both pinned pilot endpoints.'
                }
            }
        }
        $coordinatorInvoked = $true
        $coordinator = Invoke-CtsPilotCoordinatedWorkers -ServerWorker $workers[0] -ClientWorker $workers[1] `
            -EventLogPath $eventPath -PollSeconds 1 -EnableCrashPeerStop -EnableRebootPeerStop `
            -RebootBaselines $reboots -RunToken $runToken -BeforeServerDispatch $beforeServerDispatch -ServerDispatchContext $dispatch
    }
    catch { $errors.Add($_.Exception.Message) }
    finally {
        $workloadMayHaveStarted = $coordinatorInvoked -and $dispatch.DispatchState -cne 'KnownNotDispatched'
        if ($workloadMayHaveStarted) {
            if ($null -eq $coordinator) {
                $coordinator = [pscustomobject]@{
                    Outcome = 'Unknown'; RunToken = $runToken; EventLogPath = $eventPath
                    ServerVMName = $serverName; ClientVMName = $clientName
                    ServerDirectory = $directory; ClientDirectory = $directory
                    Server = [pscustomobject]@{ State = 'Unknown' }; Client = [pscustomobject]@{ State = 'Unknown' }
                    ClientStartAttempted = $true; ClientWorkerStartInvoked = $true; ClientStartError = 'Coordinator outcome unknown'
                }
            }
            try {
                $closeout = Invoke-CtsPilotRunCloseout -Coordinator $coordinator -HostRunDirectory $directory `
                    -Endpoints $endpoints -TimeoutSeconds 10 -EnableRebootRecovery -RecoveryWaitSeconds 60
            }
            catch { $errors.Add("Closeout outcome unknown; do not retry: $($_.Exception.Message)") }
            if ($null -ne $closeout -and $closeout.Outcome -ceq 'Completed') {
                try {
                    $null = Get-CtsPoolTagSnapshot -Path ([IO.Path]::Combine($directory, 'pool-host-after.csv'))
                    $null = Get-CtsPoolTagSnapshot -Path ([IO.Path]::Combine($directory, 'pool-server-after.csv')) -GuestSession $sessions[0]
                    $null = Get-CtsPoolTagSnapshot -Path ([IO.Path]::Combine($directory, 'pool-client-after.csv')) -GuestSession $sessions[1]
                }
                catch { $errors.Add("Post-run pool capture is incomplete: $($_.Exception.Message)") }
            }
        }
        foreach ($session in $sessions) { Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue }
    }
    $result = [pscustomobject]@{
        Outcome = if ($null -ne $closeout -and $closeout.Outcome -ceq 'Completed' -and $errors.Count -eq 0) { 'EvidenceCollected' } else { 'Incomplete' }
        WorkloadStarted = if ($workloadMayHaveStarted) { 'UnknownOrStarted' } else { 'No' }
        Directory = $directory; Layout = $layout; Review = $review
        ClockEvidencePath = $dispatch.ClockEvidencePath; ClockStatus = $dispatch.ClockStatus
        CoordinatorOutcome = Get-CtsProp $coordinator 'Outcome'; Closeout = $closeout; Errors = @($errors)
    }
    if ($null -ne $layout -and $layout.Reservations[0].Outcome -ceq 'Reserved') {
        try { Write-CtsPilotRunnerEvidence -Path ([IO.Path]::Combine($directory, 'runner-result.json')) -Value $result }
        catch { $result.Outcome = 'Incomplete'; $result.Errors += "Runner result persistence unknown: $($_.Exception.Message)" }
    }
    return $result
}
