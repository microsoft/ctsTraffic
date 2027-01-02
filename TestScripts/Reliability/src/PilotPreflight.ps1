<#
Purpose:
    Dot-sourced library (loaded by CtsReliability.psm1) for read-only input,
    snapshot, live update-service, binary, and guest-continuity checks.

Preconditions:
    - PowerShell 7.5 or later (Core) on the Windows host; CtsReliability.psm1
      enforces this.
    - Sibling module functions loaded (Scenario.ps1, Snapshot.ps1 and the
      Pilot libraries).
    - Live checks need the caller's PowerShell Direct guest sessions.

Post-conditions:
    - Dot-sourcing defines functions only.
    - The checks report blockers; they change no guest or input file and never
      authorize or start a workload.
#>


function Get-CtsPilotCaptureBaselines {
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary[]]$Endpoints,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )

    if ($Endpoints.Count -ne 2) { throw 'Capture baselines require exactly two endpoints.' }
    $roles = @($Endpoints | ForEach-Object { Get-CtsProp $_ 'Role' })
    if (@($roles | Where-Object { $_ -cnotin @('Server', 'Client') }).Count -gt 0 -or
        @($roles | Select-Object -Unique).Count -ne 2) {
        throw 'Capture baselines require one server and one client.'
    }
    foreach ($endpoint in $Endpoints) {
        $guest = Get-CtsProp $endpoint 'GuestSession'
        $context = Get-CtsProp $endpoint 'CrashContext'
        $target = Get-CtsProp $guest 'Target'
        if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
            (Get-CtsProp $guest 'VMName') -ine $target -or (Get-CtsProp $guest 'Channel') -cne 'Direct' -or
            $null -eq (Get-CtsProp $guest 'Session')) {
            throw 'Capture baselines require named PowerShell Direct guest sessions.'
        }
        Assert-CtsPilotCrashContext -Context $context -Executable (Get-CtsProp $endpoint 'Executable')
        Assert-CtsPilotGuardianDirectory -Directory (Get-CtsProp $endpoint 'WerDirectory')
        $paths = Get-CtsProp $endpoint 'SystemDumpPaths'
        if ($null -eq $paths -or @($paths).Count -eq 0 -or
            @($paths | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
            throw 'System-dump paths are required.'
        }
    }
    $first = $Endpoints[0].GuestSession
    $second = $Endpoints[1].GuestSession
    $firstId = Get-CtsProp $first.Session 'InstanceId'
    $secondId = Get-CtsProp $second.Session 'InstanceId'
    if ($first.Target -ieq $second.Target -or [object]::ReferenceEquals($first.Session, $second.Session) -or
        ($firstId -is [guid] -and $firstId -ne [guid]::Empty -and $firstId -eq $secondId)) {
        throw 'Capture baselines require distinct targets and sessions.'
    }

    $records = [Collections.Generic.List[object]]::new()
    foreach ($endpoint in $Endpoints) {
        $guest = $endpoint.GuestSession
        $context = $endpoint.CrashContext
        $record = [pscustomobject]@{
            Role = $endpoint.Role; Target = $guest.Target; Outcome = 'Unknown'
            CrashContext = $context; WerBefore = $null; SystemDumpBefore = $null; RebootBaseline = $null; Error = $null
        }
        $records.Add($record)
        try {
            $record.WerBefore = Get-CtsPilotWerInventory -GuestSession $guest -Directory $endpoint.WerDirectory `
                -TimeoutSeconds $TimeoutSeconds
            $record.SystemDumpBefore = Get-CtsPilotSystemDumpInventory -GuestSession $guest `
                -Paths @($endpoint.SystemDumpPaths) -TimeoutSeconds $TimeoutSeconds
            $expectedBoot = [DateTimeOffset]::Parse($context.ExpectedBootUtc)
            foreach ($inventory in @($record.WerBefore, $record.SystemDumpBefore)) {
                $boot = [DateTimeOffset]::MinValue
                $bootText = Get-CtsProp $inventory 'BootUtc'
                if ((Get-CtsProp $inventory 'Target') -ine $guest.Target -or
                    (Get-CtsProp $inventory 'Guest') -ine $context.ExpectedGuest -or
                    $bootText -isnot [string] -or $bootText -notmatch 'Z$' -or
                    -not [DateTimeOffset]::TryParse($bootText, [ref]$boot) -or $boot -ne $expectedBoot) {
                    throw 'Capture inventory does not match the expected guest and boot.'
                }
            }
            $vm = Get-VM -Name $guest.Target -ErrorAction Stop
            $vmId = Get-CtsProp $vm 'Id'
            if ($vmId -isnot [guid] -or $vmId -eq [guid]::Empty -or (Get-CtsProp $vm 'Name') -ine $guest.Target) {
                throw 'Capture baseline cannot establish the Hyper-V VM identity.'
            }
            $rebootSample = Get-CtsPilotRebootSample -GuestSession $guest -TimeoutSeconds $TimeoutSeconds
            $record.RebootBaseline = New-CtsPilotRebootBaseline -Target $guest.Target `
                -ExpectedGuest $context.ExpectedGuest -Sample $rebootSample -VMId $vmId
            $record.Outcome = 'Ready'
        }
        catch { $record.Error = $_.Exception.Message }
    }
    [pscustomobject]@{
        Outcome = if (@($records | Where-Object Outcome -ne 'Ready').Count -eq 0) { 'Ready' } else { 'Incomplete' }
        Endpoints = @($records); NoMutation = $true; WorkloadAuthorized = $false
    }
}

function Test-CtsPilotPreflight {
    <#
    .SYNOPSIS
    Checks scenario inputs, snapshots, live executables, boot continuity and crash-capture readiness.
    .DESCRIPTION
    Reads existing files and uses caller-supplied PowerShell Direct sessions. A successful result clears this input stage, not the
    remaining environment checks or approval; it does not authorize setup or start ctsTraffic.
    Guest update settings are checked in the current snapshot and in a point-in-time live probe.
    ExecutablePath and ExpectedSha256 identify the approved guest executable.
    ProbeTimeoutSeconds bounds the job wait, not remote submission or cleanup.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ScenarioPath,
        [Parameter(Mandatory)][string]$ReferenceSnapshotPath,
        [Parameter(Mandatory)][string]$CurrentSnapshotPath,
        [Parameter(Mandatory)][string]$SnapshotId,
        [Parameter(Mandatory)][string]$SystemClass,
        [Parameter(Mandatory)][string[]]$TargetAllowlist,
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)][ValidateSet('characterization', 'acceptance')][string]$Mode,
        [string]$ExecutablePath,
        [string]$ExpectedSha256,
        [object[]]$GuestSessions = @(),
        [ValidateRange(1, 2147483647)][int]$ProbeTimeoutSeconds = 30
    )

    Test-CtsPilotPreflightCore @PSBoundParameters
}

function Test-CtsFinitePilotPreflight {
    param(
        [Parameter(Mandatory)][string]$ReferenceSnapshotPath,
        [Parameter(Mandatory)][string]$CurrentSnapshotPath,
        [Parameter(Mandatory)][string]$SnapshotId,
        [Parameter(Mandatory)][string]$SystemClass,
        [Parameter(Mandatory)][string[]]$TargetAllowlist,
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)][string]$ExecutablePath,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [object[]]$GuestSessions = @(),
        [ValidateRange(1, 2147483647)][int]$ProbeTimeoutSeconds = 30
    )

    Test-CtsPilotPreflightCore @PSBoundParameters -Mode characterization -FinitePilot
}

function Test-CtsPilotPreflightCore {
    [CmdletBinding()]
    param(
        [string]$ScenarioPath,
        [Parameter(Mandatory)][string]$ReferenceSnapshotPath,
        [Parameter(Mandatory)][string]$CurrentSnapshotPath,
        [Parameter(Mandatory)][string]$SnapshotId,
        [Parameter(Mandatory)][string]$SystemClass,
        [Parameter(Mandatory)][string[]]$TargetAllowlist,
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)][ValidateSet('characterization', 'acceptance')][string]$Mode,
        [string]$ExecutablePath,
        [string]$ExpectedSha256,
        [object[]]$GuestSessions = @(),
        [ValidateRange(1, 2147483647)][int]$ProbeTimeoutSeconds = 30,
        [switch]$FinitePilot
    )

    $blockers = [System.Collections.Generic.List[string]]::new()
    $scenario = $null
    $reference = $null
    $current = $null
    $referenceIsValid = $false
    $currentIsValid = $false
    $liveBinaries = [System.Collections.Generic.List[object]]::new()
    $liveGuests = [System.Collections.Generic.List[object]]::new()
    $liveUpdates = [System.Collections.Generic.List[object]]::new()
    $liveCrashCaptures = [System.Collections.Generic.List[object]]::new()
    $nonBlockingDrift = [System.Collections.Generic.List[object]]::new()
    $hostCrashCapacity = $null

    if ($FinitePilot) {
        if ($Mode -cne 'characterization' -or $SystemClass -cne 'desktop' -or $TargetAllowlist.Count -ne 2) {
            $blockers.Add('Finite pilot requires characterization mode, desktop system class, and exactly two targets')
        }
    }
    else {
        if (-not (Test-Path -LiteralPath $ScenarioPath -PathType Leaf)) {
            $blockers.Add("Scenario file does not exist: $ScenarioPath")
        }
        else {
            foreach ($errorMessage in @(Test-CtsScenario -Path $ScenarioPath)) {
                $blockers.Add("Scenario: $errorMessage")
            }
            # Same bounded local-file read as Test-CtsScenario, which already reported any schema fault.
            $scenarioBytes = Read-CtsScenarioFileBytes -Cmdlet $PSCmdlet -Path $ScenarioPath
            if ($scenarioBytes.Length -le $script:CtsScnMaxBytes) {
                try {
                    $scenario = [Text.Encoding]::UTF8.GetString($scenarioBytes).TrimStart([char]0xFEFF) |
                        ConvertFrom-Json -ErrorAction Stop
                }
                catch { $scenario = $null }
            }
        }
    }

    foreach ($check in @(
            @{ name = 'Reference'; path = $ReferenceSnapshotPath }
            @{ name = 'Current'; path = $CurrentSnapshotPath }
        )) {
        if (-not (Test-Path -LiteralPath $check.path -PathType Container)) {
            $blockers.Add("$($check.name) snapshot directory does not exist: $($check.path)")
            continue
        }
        $snapshotFile = Join-Path $check.path 'snapshot.json'
        $manifestFile = Join-Path $check.path 'manifest.json'
        if (-not (Test-Path -LiteralPath $snapshotFile -PathType Leaf) -or
            -not (Test-Path -LiteralPath $manifestFile -PathType Leaf)) {
            $blockers.Add("$($check.name) snapshot directory must contain snapshot.json and manifest.json")
            continue
        }
        $snapshotErrors = @(Test-CtsSnapshot -Path $check.path)
        foreach ($errorMessage in $snapshotErrors) {
            $blockers.Add("$($check.name) snapshot: $errorMessage")
        }
        $loaded = Get-Content -LiteralPath $snapshotFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($check.name -eq 'Reference') {
            $reference = $loaded
            $referenceIsValid = $snapshotErrors.Count -eq 0
        }
        else {
            $current = $loaded
            $currentIsValid = $snapshotErrors.Count -eq 0
        }
    }

    if ($null -ne $reference) {
        if ((Get-CtsProp $reference 'snapshotId') -cne $SnapshotId) {
            $blockers.Add('Requested snapshot ID does not match the reference snapshot')
        }
        if ((Get-CtsProp $reference 'complete') -isnot [bool] -or
            -not (Get-CtsProp $reference 'complete') -or
            (Get-CtsProp $reference 'hostOnly') -isnot [bool] -or
            (Get-CtsProp $reference 'hostOnly')) {
            $blockers.Add('Reference snapshot must be complete and include guests')
        }
    }
    if ($null -ne $current) {
        if ((Get-CtsProp $current 'complete') -isnot [bool] -or
            -not (Get-CtsProp $current 'complete') -or
            (Get-CtsProp $current 'hostOnly') -isnot [bool] -or
            (Get-CtsProp $current 'hostOnly')) {
            $blockers.Add('Current snapshot must be complete and include guests')
        }
    }
    if ($currentIsValid) {
        $hostDevice = @((Get-CtsProp $current 'devices') | Where-Object { (Get-CtsProp $_ 'role') -eq 'host' })
        $hyperV = if ($hostDevice.Count -eq 1) {
            Get-CtsProp (Get-CtsProp (Get-CtsProp $hostDevice[0] 'inventory') 'sections') 'hyperV'
        }
        else { $null }
        if ((Get-CtsProp $hyperV 'status') -ne 'ok') {
            $blockers.Add('Current snapshot does not contain usable Hyper-V VM state')
        }
        else {
            $vmRecords = @(Get-CtsProp (Get-CtsProp $hyperV 'data') 'vms')
            foreach ($target in $TargetAllowlist) {
                $matchingVms = @($vmRecords | Where-Object { (Get-CtsProp $_ 'name') -ieq $target })
                if ($matchingVms.Count -ne 1) {
                    $blockers.Add("Current Hyper-V inventory must contain exactly one VM record for '$target'")
                }
                elseif ((Get-CtsProp $matchingVms[0] 'state') -cne 'Running') {
                    $blockers.Add("Target VM '$target' must be running")
                }
            }
        }
        $hasBinaryInputs = -not [string]::IsNullOrWhiteSpace($ExecutablePath) -and
            -not [string]::IsNullOrWhiteSpace($ExpectedSha256)
        if (-not $hasBinaryInputs) {
            $blockers.Add('Approved executable path and SHA-256 are required')
        }
        foreach ($target in $TargetAllowlist) {
            $guestDevices = @((Get-CtsProp $current 'devices') | Where-Object {
                    (Get-CtsProp $_ 'role') -eq 'guest' -and (Get-CtsProp $_ 'vmName') -ieq $target
                })
            if ($guestDevices.Count -ne 1) {
                $blockers.Add("Current snapshot must contain exactly one guest device for '$target'")
                continue
            }
            $sections = Get-CtsProp (Get-CtsProp $guestDevices[0] 'inventory') 'sections'
            $update = Get-CtsProp $sections 'windowsUpdate'
            $updateData = Get-CtsProp $update 'data'
            $policy = Get-CtsProp (Get-CtsProp $updateData 'policy') 'NoAutoUpdate'
            $doMode = Get-CtsProp (Get-CtsProp $updateData 'deliveryOptimizationPolicy') 'DODownloadMode'
            # updatePolicy (deadline, pause, deferral) is recorded only and not checked here.
            if ((Get-CtsProp $update 'status') -cne 'ok' -or
                (Get-CtsProp $updateData 'wuauservStartMode') -cne 'Manual' -or
                (($policy -isnot [int] -and $policy -isnot [long]) -or $policy -ne 1) -or
                (($doMode -isnot [int] -and $doMode -isnot [long]) -or $doMode -ne 99)) {
                $blockers.Add("Target '$target' snapshot must show automatic updates off by policy (NoAutoUpdate=1, DODownloadMode=99) and Windows Update Manual")
            }
            if ($hasBinaryInputs) {
                try {
                    foreach ($errorMessage in @(Test-CtsPilotBinarySnapshot -Device $guestDevices[0] -Path $ExecutablePath -ExpectedSha256 $ExpectedSha256)) {
                        $blockers.Add("Target '$target' executable: $errorMessage")
                    }
                }
                catch {
                    $blockers.Add("Target '$target' executable: $($_.Exception.Message)")
                }
            }
        }
    }
    if ($null -ne $reference -and $null -ne $current) {
        if ([IO.Path]::GetFullPath($ReferenceSnapshotPath) -ieq [IO.Path]::GetFullPath($CurrentSnapshotPath)) {
            $blockers.Add('Reference and current snapshots must be separate captures')
        }
        if ((Get-CtsProp $reference 'snapshotId') -ceq (Get-CtsProp $current 'snapshotId')) {
            $blockers.Add('Reference and current snapshots must have distinct snapshot IDs')
        }
        $referenceEnd = [DateTimeOffset]::MinValue
        $currentEnd = [DateTimeOffset]::MinValue
        if ([DateTimeOffset]::TryParse([string](Get-CtsProp $reference 'captureEndUtc'), [ref]$referenceEnd) -and
            [DateTimeOffset]::TryParse([string](Get-CtsProp $current 'captureEndUtc'), [ref]$currentEnd) -and
            $currentEnd -le $referenceEnd) {
            $blockers.Add('Current snapshot must be captured after the reference snapshot')
        }
        if ((Get-CtsProp $reference 'labId') -cne (Get-CtsProp $current 'labId')) {
            $blockers.Add('Reference and current snapshots belong to different labs')
        }
    }

    if ([string]::IsNullOrWhiteSpace($SystemClass)) {
        $blockers.Add('System class must not be empty')
    }
    # The schemaVersion 2 schema has no scope member, so the G1B scenario's desktop requirement is pinned here.
    $scope = Get-CtsProp $scenario 'scope'
    $isG1b = (Get-CtsProp $scenario 'scenarioId') -ceq 'G1B-CLEAN-BASELINE'
    if (($null -ne $scope -and (Get-CtsProp $scope 'systemClass') -cne $SystemClass) -or
        ($isG1b -and $SystemClass -cne 'desktop')) {
        $blockers.Add('Requested system class does not match the scenario')
    }

    if ($null -ne $reference -and $null -ne $current) {
        $referenceTargets = @((Get-CtsProp (Get-CtsProp $reference 'topology') 'Vms') | ForEach-Object { Get-CtsProp $_ 'Name' })
        $currentTargets = @((Get-CtsProp (Get-CtsProp $current 'topology') 'Vms') | ForEach-Object { Get-CtsProp $_ 'Name' })
        $distinctAllowlist = @($TargetAllowlist | Sort-Object -Unique)
        if ($TargetAllowlist.Count -eq 0 -or $distinctAllowlist.Count -ne $TargetAllowlist.Count -or
            @($referenceTargets | Where-Object { $_ -notin $TargetAllowlist }).Count -gt 0 -or
            @($TargetAllowlist | Where-Object { $_ -notin $referenceTargets }).Count -gt 0) {
            $blockers.Add('Target allowlist must exactly match the reference snapshot VM set')
        }
        if (@($currentTargets | Where-Object { $_ -notin $referenceTargets }).Count -gt 0 -or
            @($referenceTargets | Where-Object { $_ -notin $currentTargets }).Count -gt 0) {
            $blockers.Add('Reference and current snapshot VM sets differ')
        }
        if ($referenceIsValid -and $currentIsValid) {
            $referenceHosts = @((Get-CtsProp $reference 'devices') | Where-Object { (Get-CtsProp $_ 'role') -eq 'host' })
            $currentHosts = @((Get-CtsProp $current 'devices') | Where-Object { (Get-CtsProp $_ 'role') -eq 'host' })
            $hostId = if ($referenceHosts.Count -eq 1 -and $currentHosts.Count -eq 1 -and
                -not [string]::IsNullOrWhiteSpace([string](Get-CtsProp $referenceHosts[0] 'deviceId')) -and
                (Get-CtsProp $referenceHosts[0] 'deviceId') -ieq (Get-CtsProp $currentHosts[0] 'deviceId')) {
                [string](Get-CtsProp $referenceHosts[0] 'deviceId')
            } else { $null }
            $vpnAddressPath = if ($hostId) {
                '^{0}\.sections\.ipAddresses\.data\[MSFT-AzVPN-Auto\|[^\]]+\]\.(addressFamily|addressState|interfaceAlias|interfaceIndex|ipAddress|prefixLength|prefixOrigin|suffixOrigin)$' -f [regex]::Escape($hostId)
            } else { $null }
            foreach ($drift in @(Compare-CtsSnapshot -Reference $reference -Difference $current)) {
                if ($vpnAddressPath -and $drift.Path -match $vpnAddressPath) {
                    $nonBlockingDrift.Add($drift)
                }
                else {
                    $blockers.Add("Unexplained snapshot drift: $($drift.DeviceId) $($drift.Path) ($($drift.Change))")
                }
            }
        }
    }
    elseif ($TargetAllowlist.Count -eq 0) {
        $blockers.Add('Target allowlist must not be empty')
    }

    if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
        $blockers.Add('Output directory must already exist; preflight does not create it')
    }

    $inputBlockers = @($blockers | Where-Object { $_ -notlike 'Scenario: *' })
    if ($GuestSessions.Count -eq 0) {
        $blockers.Add('Live executable checks require a PowerShell Direct session for each target')
    }
    elseif ($inputBlockers.Count -gt 0 -or -not $referenceIsValid -or -not $currentIsValid) {
        $blockers.Add('Live executable checks were not attempted because input validation failed')
    }
    else {
        $sessionsValid = $true
        if ($GuestSessions.Count -ne $TargetAllowlist.Count) {
            $blockers.Add('Guest sessions must exactly match the target allowlist')
            $sessionsValid = $false
        }
        foreach ($target in $TargetAllowlist) {
            $matches = @($GuestSessions | Where-Object { (Get-CtsProp $_ 'VMName') -ieq $target })
            if ($matches.Count -ne 1 -or (Get-CtsProp $matches[0] 'Channel') -cne 'Direct' -or
                (Get-CtsProp $matches[0] 'Target') -ine $target -or $null -eq (Get-CtsProp $matches[0] 'Session')) {
                $blockers.Add("Target '$target' requires exactly one matching PowerShell Direct session")
                $sessionsValid = $false
            }
        }
        for ($i = 0; $i -lt $GuestSessions.Count; $i++) {
            for ($j = $i + 1; $j -lt $GuestSessions.Count; $j++) {
                $first = Get-CtsProp $GuestSessions[$i] 'Session'
                $second = Get-CtsProp $GuestSessions[$j] 'Session'
                $firstId = Get-CtsProp $first 'InstanceId'
                $secondId = Get-CtsProp $second 'InstanceId'
                if ($null -ne $first -and
                    ([object]::ReferenceEquals($first, $second) -or
                        ($firstId -is [guid] -and $firstId -ne [guid]::Empty -and $firstId -eq $secondId))) {
                    $blockers.Add('Guest sessions must not share a remote session')
                    $sessionsValid = $false
                }
            }
        }
        if ($sessionsValid) {
            foreach ($target in $TargetAllowlist) {
                $guest = @($GuestSessions | Where-Object { (Get-CtsProp $_ 'VMName') -ieq $target })[0]
                $device = @((Get-CtsProp $current 'devices') | Where-Object {
                        (Get-CtsProp $_ 'role') -eq 'guest' -and (Get-CtsProp $_ 'vmName') -ieq $target
                    })[0]
                try {
                    $observation = Get-CtsPilotLiveBinary -GuestSession $guest -ExpectedComputerName (Get-CtsProp $device 'deviceId') `
                        -Path $ExecutablePath -ExpectedSha256 $ExpectedSha256 -TimeoutSeconds $ProbeTimeoutSeconds
                    $liveBinaries.Add($observation)
                }
                catch {
                    $blockers.Add("Target '$target' live executable: $($_.Exception.Message)")
                }
                $probeSession = [pscustomobject]@{
                    Channel = 'Direct'; Target = $target; Session = (Get-CtsProp $guest 'Session'); LogPath = $null
                }
                $guestSample = $null
                $guestValid = $false
                $started = [DateTime]::UtcNow
                try {
                    $sample = Get-CtsPilotGuestSample -GuestSession $probeSession -TimeoutSeconds $ProbeTimeoutSeconds
                    $findings = @(Test-CtsPilotGuestContinuity -Sample $sample -SnapshotDevice $device)
                    $guestSample = $sample
                    $guestValid = $findings.Count -eq 0
                    foreach ($finding in $findings) {
                        $blockers.Add("Target '$target' live health: $finding")
                    }
                    $liveGuests.Add([pscustomobject]@{
                            VMName = $target; Sample = $sample
                            StartUtc = $started.ToString('o'); EndUtc = [DateTime]::UtcNow.ToString('o')
                            Valid = ($findings.Count -eq 0)
                        })
                }
                catch {
                    $blockers.Add("Target '$target' live health: $($_.Exception.Message)")
                }
                $started = [DateTime]::UtcNow
                try {
                    $sample = Get-CtsPilotLiveUpdate -GuestSession $probeSession -TimeoutSeconds $ProbeTimeoutSeconds
                    $findings = @(Test-CtsPilotLiveUpdate -Sample $sample -SnapshotDevice $device)
                    foreach ($finding in $findings) {
                        $blockers.Add("Target '$target' live update: $finding")
                    }
                    $liveUpdates.Add([pscustomobject]@{
                            VMName = $target; Sample = $sample
                            StartUtc = $started.ToString('o'); EndUtc = [DateTime]::UtcNow.ToString('o')
                            Valid = ($findings.Count -eq 0)
                        })
                }
                catch {
                    $blockers.Add("Target '$target' live update: $($_.Exception.Message)")
                }
                if (-not $guestValid) {
                    $blockers.Add("Target '$target' crash capture: valid guest and boot evidence is required")
                }
                else {
                    $started = [DateTime]::UtcNow
                    try {
                        $sample = Get-CtsPilotCrashCaptureSample -GuestSession $probeSession -TimeoutSeconds $ProbeTimeoutSeconds
                        $findings = @(Test-CtsPilotCrashCaptureSample -Sample $sample -GuestSample $guestSample)
                        foreach ($finding in $findings) { $blockers.Add("Target '$target' crash capture: $finding") }
                        $liveCrashCaptures.Add([pscustomobject]@{
                            VMName = $target; Sample = $sample; Findings = $findings
                            StartUtc = $started.ToString('o'); EndUtc = [DateTime]::UtcNow.ToString('o')
                            Valid = ($findings.Count -eq 0)
                        })
                    }
                    catch { $blockers.Add("Target '$target' crash capture: $($_.Exception.Message)") }
                }
            }
            if ($liveCrashCaptures.Count -eq $TargetAllowlist.Count -and
                @($liveCrashCaptures | Where-Object { -not $_.Valid }).Count -eq 0) {
                try {
                    $required = [long]1GB
                    foreach ($capture in $liveCrashCaptures) {
                        $memory = [long]$capture.Sample.TotalMemoryBytes
                        if ($memory -gt ([long]::MaxValue - $required)) { throw 'Required host capacity is too large.' }
                        $required += $memory
                    }
                    $free = Get-CtsPilotCrashCaptureHostFreeBytes -OutputDirectory $OutputDirectory
                    $hostCrashCapacity = [pscustomobject]@{
                        Directory = [IO.Path]::GetFullPath($OutputDirectory); FreeBytes = $free; RequiredBytes = $required
                    }
                    if ($free -lt $required) { $blockers.Add('Host evidence drive lacks space for guest dump copies and a 1 GiB margin') }
                }
                catch { $blockers.Add("Host crash-capture capacity: $($_.Exception.Message)") }
            }
            else { $blockers.Add('Host crash-capture capacity was not checked without valid guest crash-capture samples') }
        }
    }

    [pscustomobject]@{
        Outcome                = if ($blockers.Count -eq 0) { 'InputsValid' } else { 'Blocked' }
        Stage                  = 'InputAndSnapshotGate'
        Mode                   = $Mode
        ScenarioId             = if ($scenario) { Get-CtsProp $scenario 'scenarioId' } else { $null }
        ReferenceSnapshotId    = if ($reference) { Get-CtsProp $reference 'snapshotId' } else { $null }
        CurrentSnapshotId      = if ($current) { Get-CtsProp $current 'snapshotId' } else { $null }
        TargetAllowlist        = @($TargetAllowlist)
        OutputDirectory        = $OutputDirectory
        NoMutation             = $true
        ApprovalRequired       = $true
        WorkloadAuthorized     = $false
        Blockers               = @($blockers)
        NonBlockingDrift       = @($nonBlockingDrift)
        LiveBinaryObservations = @($liveBinaries)
        LiveGuestObservations  = @($liveGuests)
        LiveUpdateObservations = @($liveUpdates)
        LiveCrashCaptures      = @($liveCrashCaptures)
        HostCrashCapacity      = $hostCrashCapacity
    }
}

function Test-CtsPilotRunReview {
    <#
    .SYNOPSIS
    Collects a read-only review of the proposed characterization pilot.
    .DESCRIPTION
    Combines existing checks and capture baselines without reserving directories,
    starting processes, or authorizing a workload. Observations are point-in-time;
    this is not an execution preflight or a substitute for operator approval.
    FinitePilot selects the separate characterization-pilot input contract;
    ReviewInputsValid clears only these inputs and never authorizes traffic.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Scenario')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Scenario')][string]$ScenarioPath,
        [Parameter(Mandatory, ParameterSetName = 'FinitePilot')][switch]$FinitePilot,
        [Parameter(Mandatory)][string]$ReferenceSnapshotPath,
        [Parameter(Mandatory)][string]$CurrentSnapshotPath,
        [Parameter(Mandatory)][string]$SnapshotId,
        [Parameter(Mandatory)][string]$SystemClass,
        [Parameter(Mandatory)][string]$OutputDirectory,
        [Parameter(Mandatory)]$ServerSession,
        [Parameter(Mandatory)]$ClientSession,
        [Parameter(Mandatory)]$ServerSpec,
        [Parameter(Mandatory)]$ClientSpec,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][string]$ServerAddress,
        [Parameter(Mandatory)][string]$ClientAddress,
        [Parameter(Mandatory)][string]$ServerRunDirectory,
        [Parameter(Mandatory)][string]$ClientRunDirectory,
        [Parameter(Mandatory)][string]$WerDirectory,
        [Parameter(Mandatory)][string[]]$SystemDumpPaths,
        $Definition,
        [pscredential]$Credential,
        [ValidateRange(1, 600)][int]$ProbeTimeoutSeconds = 30
    )

    $start = [DateTime]::UtcNow.ToString('o')
    $blockers = [Collections.Generic.List[string]]::new()
    $network = [Collections.Generic.List[object]]::new()
    $baselines = $null
    $preflight = $null
    $serverTarget = Get-CtsProp $ServerSession 'VMName'
    $clientTarget = Get-CtsProp $ClientSession 'VMName'
    if ($serverTarget -isnot [string] -or [string]::IsNullOrWhiteSpace($serverTarget) -or
        $clientTarget -isnot [string] -or [string]::IsNullOrWhiteSpace($clientTarget) -or
        $serverTarget -ieq $clientTarget) {
        throw 'Run review requires distinct named server and client sessions.'
    }
    Assert-CtsPilotListenerAddress -Address $ServerAddress
    Assert-CtsPilotListenerAddress -Address $ClientAddress
    if ($ServerAddress -ceq $ClientAddress) { throw 'Pilot network addresses must be distinct.' }
    $addressFamily = (ConvertTo-CtsTestAddress -Address $ServerAddress).AddressFamily
    if ((ConvertTo-CtsTestAddress -Address $ClientAddress).AddressFamily -ne $addressFamily) {
        throw 'Pilot network addresses must be the same address family.'
    }
    $endpoint = $null
    $link = $null
    $isolation = $null
    $readiness = $null
    $reachability = $null
    if (@($SystemDumpPaths | Where-Object { $_ -ieq 'C:\Windows\MEMORY.DMP' }).Count -ne 1) {
        $blockers.Add('System-dump baseline must include C:\Windows\MEMORY.DMP exactly once')
    }

    try {
        $commandArguments = @{
            Server = $ServerSpec; Client = $ClientSpec; Executable = $Executable; ExpectedSha256 = $ExpectedSha256
            ServerAddress = $ServerAddress; ServerRunDirectory = $ServerRunDirectory; ClientRunDirectory = $ClientRunDirectory
            ClientAddress = $ClientAddress
        }
        $commandFindings = @(if ($FinitePilot) {
            Test-CtsPilotCommandTemplate @commandArguments
        } else {
            Test-CtsPilotCommandPlan @commandArguments
        })
        foreach ($finding in $commandFindings) {
            $blockers.Add("Command: $finding")
        }
    }
    catch { $blockers.Add("Command review failed: $($_.Exception.Message)") }

    try {
        $preflightArguments = @{
            ReferenceSnapshotPath = $ReferenceSnapshotPath; CurrentSnapshotPath = $CurrentSnapshotPath
            SnapshotId = $SnapshotId; SystemClass = $SystemClass; TargetAllowlist = @($serverTarget, $clientTarget)
            OutputDirectory = $OutputDirectory; ExecutablePath = $Executable; ExpectedSha256 = $ExpectedSha256
            GuestSessions = @($ServerSession, $ClientSession); ProbeTimeoutSeconds = $ProbeTimeoutSeconds
        }
        $preflight = if ($FinitePilot) {
            Test-CtsFinitePilotPreflight @preflightArguments
        }
        else {
            Test-CtsPilotPreflight -ScenarioPath $ScenarioPath @preflightArguments -Mode characterization
        }
        foreach ($finding in @($preflight.Blockers)) { $blockers.Add("Preflight: $finding") }
    }
    catch { $blockers.Add("Preflight failed: $($_.Exception.Message)") }

    # Test-network isolation, readiness and live reachability in both directions (RCH) before anything starts.
    if ($null -eq $Definition) { $blockers.Add('Test network: a lab definition is required for the isolation and reachability checks') }
    else {
        try {
            $topology = Get-CtsLabTopology -Definition $Definition
            $endpoint = Resolve-CtsTestEndpoint -Topology $topology -ServerVmName $serverTarget -ClientVmName $clientTarget -AddressFamily $addressFamily
            $link = $endpoint.Link
            if ($endpoint.ServerAddress -cne $ServerAddress -or $endpoint.ClientAddress -cne $ClientAddress) {
                $blockers.Add("Test network: pilot addresses are not the declared $addressFamily ends of link '$link'")
            }
            else {
                $observation = Get-CtsTestNetworkObservation -Definition $Definition -Topology $topology -Credential $Credential `
                    -GuestSessions @($ServerSession, $ClientSession) -TimeoutSeconds $ProbeTimeoutSeconds
                $isolation = Test-CtsExternalIsolation -Topology $topology -HostObservation $observation.Host -GuestObservations $observation.Guests
                if ($isolation.Status -cne 'Isolated') { $blockers.Add("Test network: isolation is $($isolation.Status)") }
                $readiness = Test-CtsTestNetworkReadiness -Topology $topology -Observation $observation -AddressFamily $addressFamily
                if ($readiness.Status -cne 'Ready') { $blockers.Add("Test network: readiness is $($readiness.Status)") }
                $reachability = Test-CtsTestNetworkReachability -Topology $topology -AddressFamily $addressFamily `
                    -Sessions @{ $serverTarget = $ServerSession; $clientTarget = $ClientSession } -Endpoints @($endpoint) -TimeoutSeconds $ProbeTimeoutSeconds
                if ($reachability.Status -cne 'Reachable') { $blockers.Add("Test network: reachability is $($reachability.Status)") }
            }
        }
        catch { $blockers.Add("Test network: $($_.Exception.Message)") }
    }

    $baselineInputs = [Collections.Generic.List[object]]::new()
    foreach ($entry in @(
        @{ Role = 'Server'; Session = $ServerSession; Target = $serverTarget; Address = $ServerAddress; Nic = (Get-CtsProp $endpoint 'ServerNic') },
        @{ Role = 'Client'; Session = $ClientSession; Target = $clientTarget; Address = $ClientAddress; Nic = (Get-CtsProp $endpoint 'ClientNic') }
    )) {
        $observations = @(if ($null -ne $preflight) {
            $preflight.LiveGuestObservations | Where-Object { $_.VMName -ieq $entry.Target -and $_.Valid -eq $true }
        })
        if ($observations.Count -ne 1) {
            $blockers.Add("$($entry.Role): a valid live guest and boot observation is required")
            continue
        }
        $sample = $observations[0].Sample
        try {
            $networkSample = Get-CtsPilotNetworkSample -GuestSession $entry.Session -Role $entry.Role `
                -ServerAddress $ServerAddress -TimeoutSeconds $ProbeTimeoutSeconds
            $findings = @(Test-CtsPilotNetworkSample -Sample $networkSample -Role $entry.Role `
                -ServerAddress $ServerAddress -ExpectedAddress $entry.Address `
                -ExpectedPrefix (Get-CtsProp $endpoint 'LinkPrefix') -ExpectedInterfaceAlias $entry.Nic)
            if ((Get-CtsProp $networkSample 'Guest') -ine (Get-CtsProp $sample 'Guest')) {
                $findings += 'Network sample guest does not match the live guest observation'
            }
            foreach ($finding in $findings) { $blockers.Add("$($entry.Role) network: $finding") }
            $network.Add([pscustomobject]@{ Role = $entry.Role; Target = $entry.Target; Sample = $networkSample; Findings = $findings })
        }
        catch { $blockers.Add("$($entry.Role) network: $($_.Exception.Message)") }
        $baselineInputs.Add(@{
            Role = $entry.Role; GuestSession = $entry.Session; Executable = $Executable
            WerDirectory = $WerDirectory; SystemDumpPaths = $SystemDumpPaths
            CrashContext = @{
                ExpectedGuest = (Get-CtsProp $sample 'Guest'); ExpectedBootUtc = (Get-CtsProp $sample 'BootUtc')
                Executable = $Executable; ObservationSeconds = 30
            }
        })
    }
    if ($baselineInputs.Count -eq 2) {
        try {
            $baselines = Get-CtsPilotCaptureBaselines -Endpoints @($baselineInputs) -TimeoutSeconds $ProbeTimeoutSeconds
            if ($baselines.Outcome -cne 'Ready') { $blockers.Add('Capture baselines are incomplete') }
        }
        catch { $blockers.Add("Capture baselines: $($_.Exception.Message)") }
    }
    else { $blockers.Add('Capture baselines were not attempted without both live guest observations') }

    [pscustomobject]@{
        Outcome = if ($FinitePilot -and $blockers.Count -eq 0) { 'ReviewInputsValid' } else { 'Blocked' }
        NoMutation = $true; WorkloadAuthorized = $false; ApprovalRequired = $true
        ReviewKind = if ($FinitePilot) { 'FiniteCharacterizationPilot' } else { 'Scenario' }
        StartUtc = $start; EndUtc = [DateTime]::UtcNow.ToString('o')
        ServerTarget = $serverTarget; ClientTarget = $clientTarget
        Executable = $Executable; ExpectedSha256 = $ExpectedSha256
        ServerAddress = $ServerAddress; ClientAddress = $ClientAddress
        AddressFamily = $addressFamily; Link = $link; Endpoint = $endpoint
        Isolation = $isolation; Readiness = $readiness; Reachability = $reachability
        ServerSpec = $ServerSpec; ClientSpec = $ClientSpec
        Preflight = $preflight; NetworkObservations = @($network); CaptureBaselines = $baselines
        Blockers = @($blockers)
    }
}
