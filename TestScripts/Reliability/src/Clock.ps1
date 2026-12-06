# UTC alignment for every VM declared by the lab definition. Apply is bound to
# a content-hashed plan and leaves a durable claim before the first clock write.

$script:CtsClockPreTrafficMaxSampleAgeMilliseconds = 510
$script:CtsClockPreTrafficMaxSampleSpanMilliseconds = 510
$script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds = 32
$script:CtsClockPreTrafficMaxDecisionAgeMilliseconds = 5000
$script:CtsClockMaxDriftRatePpm = 500
$script:CtsClockPreTrafficFreshnessBasis = 'Sample age and send-span bounds are 10x the highest 51 ms RTT observed in 12 read-only samples and apply at the end of a back-to-back sample burst over guest sessions opened and warmed beforehand; age and span start at host send. At the readiness decision and again after the Ready evidence write, each guest must satisfy abs(offset) + uncertainty + 500 ppm x decision age <= tolerance; this drift budget is the safety bound between sample and decision. The 5000 ms decision-age limit is a provisional operational stall limit, not a safety bound. Observed host UTC progression is checked against monotonic time through the final decision. A guest clock step between sample and decision is not detected; this is accepted only for lab guests whose Windows Time uses no external source and that Hyper-V time synchronization does not step. This does not establish external time accuracy or prevent later clock steps.'

$script:CtsClockGuestScript = {
    param(
        [string]$ExpectedComputerName,
        [string]$ExpectedMachineGuid,
        [string]$ExpectedTimeZoneId,
        [string]$ExpectedWindowsTimeState,
        [string]$ExpectedWindowsTimeStartMode,
        [bool]$SetClock,
        [long]$TargetUtcTicks
    )
    $ErrorActionPreference = 'Stop'

    function Get-ClockGuestState {
        $service = Get-CimInstance Win32_Service -Filter "Name='W32Time'"
        if (-not $service) { throw 'The Windows Time service state is unavailable.' }
        $utc = [DateTimeOffset]::UtcNow
        $monotonicTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()
        [pscustomobject]@{
            computerName = $env:COMPUTERNAME
            machineGuid = [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
            timeZoneId = (Get-TimeZone).Id
            windowsTimeState = [string]$service.State
            windowsTimeStartMode = [string]$service.StartMode
            utc = $utc.ToString('o')
            monotonicTimestamp = $monotonicTimestamp
        }
    }

    $before = Get-ClockGuestState
    if ($ExpectedComputerName -and $before.computerName -cne $ExpectedComputerName) {
        throw "Guest identity mismatch: expected '$ExpectedComputerName', found '$($before.computerName)'."
    }
    if ($ExpectedMachineGuid -and $before.machineGuid -cne $ExpectedMachineGuid) {
        throw "Guest machine identity mismatch for '$ExpectedComputerName'."
    }
    if ($SetClock) {
        if ($before.timeZoneId -cne $ExpectedTimeZoneId -or
            $before.windowsTimeState -cne $ExpectedWindowsTimeState -or
            $before.windowsTimeStartMode -cne $ExpectedWindowsTimeStartMode) {
            throw "Guest time zone or Windows Time policy changed for '$ExpectedComputerName'; no correction was applied."
        }
        $targetUtc = [DateTime]::new($TargetUtcTicks, [DateTimeKind]::Utc)
        # Convert on the guest so its own time-zone and DST rules are honored.
        Set-Date -Date $targetUtc.ToLocalTime() -ErrorAction Stop | Out-Null
    }
    $after = Get-ClockGuestState
    $monotonicGuestMilliseconds = ($after.monotonicTimestamp - $before.monotonicTimestamp) *
        1000.0 / [Diagnostics.Stopwatch]::Frequency
    [pscustomobject]@{
        before = $before
        after = $after
        monotonicGuestMilliseconds = $monotonicGuestMilliseconds
    }
}

function Get-CtsClockOffsetMeasurement {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][DateTimeOffset]$HostSendUtc,
        [Parameter(Mandatory)][DateTimeOffset]$GuestReceiveUtc,
        [Parameter(Mandatory)][DateTimeOffset]$GuestSendUtc,
        [Parameter(Mandatory)][DateTimeOffset]$HostReceiveUtc,
        [double]$MonotonicHostMilliseconds = -1,
        [double]$MonotonicGuestMilliseconds = -1
    )
    $hostElapsed = ($HostReceiveUtc - $HostSendUtc).TotalMilliseconds
    $guestElapsed = ($GuestSendUtc - $GuestReceiveUtc).TotalMilliseconds
    $networkDelay = $hostElapsed - $guestElapsed
    if ($hostElapsed -lt 0 -or $guestElapsed -lt 0 -or $networkDelay -lt -1 -or
        ($MonotonicHostMilliseconds -ge 0 -and
            [Math]::Abs($hostElapsed - $MonotonicHostMilliseconds) -gt
                $script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds) -or
        ($PSBoundParameters.ContainsKey('MonotonicGuestMilliseconds') -and
            ([double]::IsNaN($MonotonicGuestMilliseconds) -or [double]::IsInfinity($MonotonicGuestMilliseconds) -or
                $MonotonicGuestMilliseconds -lt 0 -or
                [Math]::Abs($guestElapsed - $MonotonicGuestMilliseconds) -gt
                    $script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds))) {
        throw 'Clock sample timestamps are inconsistent; offset is unknown.'
    }
    $networkDelay = [Math]::Max(0, $networkDelay)
    $offset = (($GuestReceiveUtc - $HostSendUtc).TotalMilliseconds +
        ($GuestSendUtc - $HostReceiveUtc).TotalMilliseconds) / 2
    [pscustomobject]@{
        OffsetMilliseconds = [Math]::Round($offset, 3)
        UncertaintyMilliseconds = [Math]::Ceiling(($networkDelay / 2) +
            (2 * $script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds))
        NetworkDelayMilliseconds = [Math]::Round($networkDelay, 3)
    }
}

function Test-CtsClockWithinTolerance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][double]$OffsetMilliseconds,
        [Parameter(Mandatory)][double]$UncertaintyMilliseconds,
        [Parameter(Mandatory)][ValidateRange(1, 300000)][int]$ToleranceMilliseconds
    )
    return ([Math]::Abs($OffsetMilliseconds) + $UncertaintyMilliseconds) -le $ToleranceMilliseconds
}

function Get-CtsClockHostIdentity {
    [CmdletBinding()]
    param()
    $vmHost = Get-VMHost -ErrorAction Stop
    $localName = [string]$env:COMPUTERNAME
    $hostShortName = ([string]$vmHost.Name).Split('.')[0]
    if (-not $localName -or $hostShortName -ine $localName) {
        throw "Hyper-V host '$($vmHost.Name)' is not this local host '$localName'; remote-host targeting is unsupported."
    }
    $product = Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop
    if (-not $product.UUID -or [string]$product.UUID -eq 'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF') {
        throw 'The Hyper-V host hardware UUID is unavailable.'
    }
    $timeService = Get-CimInstance Win32_Service -Filter "Name='W32Time'" -ErrorAction Stop
    if (-not $timeService) { throw 'Host Windows Time service policy is unavailable.' }
    [pscustomobject]@{
        name = [string]$vmHost.Name
        computerName = $localName
        machineUuid = ([string]$product.UUID).ToUpperInvariant()
        timeZoneId = (Get-TimeZone).Id
        windowsTimeState = [string]$timeService.State
        windowsTimeStartMode = [string]$timeService.StartMode
    }
}

function Assert-CtsClockHostPolicy {
    param([Parameter(Mandatory)]$Current, [Parameter(Mandatory)]$Approved)
    foreach ($property in 'name', 'machineUuid', 'timeZoneId', 'windowsTimeState', 'windowsTimeStartMode') {
        if ([string]$Current.$property -cne [string]$Approved.$property) {
            throw "Host identity, time zone, or Windows Time policy changed ($property)."
        }
    }
}

function Get-CtsClockHostHealth {
    [CmdletBinding()]
    param()
    $sourceOutput = @(& w32tm.exe /query /source 2>&1)
    $sourceExit = $LASTEXITCODE
    $statusOutput = @(& w32tm.exe /query /status 2>&1)
    $statusExit = $LASTEXITCODE
    $source = ($sourceOutput -join ' ').Trim()
    $status = ($statusOutput -join [Environment]::NewLine).Trim()
    if ($sourceExit -ne 0 -or $statusExit -ne 0 -or -not $source -or -not $status) {
        throw "Host Windows Time health is unavailable (source exit $sourceExit, status exit $statusExit)."
    }
    $stratumMatch = [regex]::Match($status, '(?im)^\s*Stratum:\s*(\d+)\b')
    if (-not $stratumMatch.Success -or [int]$stratumMatch.Groups[1].Value -gt 15) {
        throw 'Host Windows Time status is not healthy or cannot be interpreted; refusing clock alignment.'
    }
    $stratum = [int]$stratumMatch.Groups[1].Value
    $unsynchronizedSource = $source -match '^(Local CMOS Clock|Free-running System Clock)$'
    $unsynchronizedStatus = $stratum -eq 0 -or $status -match '(?im)^\s*Leap Indicator:\s*3\b'
    [pscustomobject]@{
        capturedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        source = $source
        stratum = $stratum
        synchronizationState = if ($unsynchronizedSource -or $unsynchronizedStatus) { 'Unsynchronized' } else { 'Synchronized' }
        status = $status
        sourceExitCode = $sourceExit
        statusExitCode = $statusExit
        externalAccuracyProven = $false
    }
}

function Test-CtsClockSampleFreshness {
    param(
        [Parameter(Mandatory)][object[]]$Targets,
        [ValidateRange(1, 600000)][int]$MaxSampleAgeMilliseconds = $script:CtsClockPreTrafficMaxSampleAgeMilliseconds
    )
    $checkedMonotonicTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()
    $checkedUtc = [DateTimeOffset]::UtcNow
    $sampleResults = @()
    $sendTimestamps = @()
    $hostClockPoints = [System.Collections.Generic.List[object]]::new()

    foreach ($target in $Targets) {
        $sample = $target.Observation
        $reasons = [System.Collections.Generic.List[string]]::new()
        $parsed = @{}
        foreach ($field in 'hostSendUtc', 'hostReceiveUtc', 'guestReceiveUtc', 'guestSendUtc') {
            $property = if ($sample) { $sample.PSObject.Properties[$field] } else { $null }
            $timestamp = [DateTimeOffset]::MinValue
            if (-not $property -or $null -eq $property.Value -or
                -not [DateTimeOffset]::TryParse(
                    [string]$property.Value,
                    [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::RoundtripKind,
                    [ref]$timestamp
                )) {
                $reasons.Add("Missing or invalid $field.")
            } else {
                $parsed[$field] = $timestamp
            }
        }
        if ($parsed.ContainsKey('hostSendUtc') -and $parsed.ContainsKey('hostReceiveUtc') -and
            $parsed.hostReceiveUtc -lt $parsed.hostSendUtc) {
            $reasons.Add('Host sample timestamps are out of order.')
        }
        if ($parsed.ContainsKey('guestReceiveUtc') -and $parsed.ContainsKey('guestSendUtc') -and
            $parsed.guestSendUtc -lt $parsed.guestReceiveUtc) {
            $reasons.Add('Guest sample timestamps are out of order.')
        }

        $sendTimestamp = 0L
        $receiveTimestamp = 0L
        $sendProperty = if ($sample) { $sample.PSObject.Properties['hostSendMonotonicTimestamp'] } else { $null }
        $receiveProperty = if ($sample) { $sample.PSObject.Properties['hostReceiveMonotonicTimestamp'] } else { $null }
        $sendValid = $sendProperty -and $null -ne $sendProperty.Value -and
            [long]::TryParse([string]$sendProperty.Value, [Globalization.NumberStyles]::Integer,
                [Globalization.CultureInfo]::InvariantCulture, [ref]$sendTimestamp) -and $sendTimestamp -ge 0
        $receiveValid = $sendValid -and $receiveProperty -and $null -ne $receiveProperty.Value -and
            [long]::TryParse([string]$receiveProperty.Value, [Globalization.NumberStyles]::Integer,
                [Globalization.CultureInfo]::InvariantCulture, [ref]$receiveTimestamp) -and $receiveTimestamp -ge $sendTimestamp
        if (-not $sendValid -or -not $receiveValid) {
            $reasons.Add('Missing or invalid host monotonic sample timestamps.')
        }
        if ($sendValid -and $parsed.ContainsKey('hostSendUtc')) {
            $sendTimestamps += $sendTimestamp
            $hostClockPoints.Add([pscustomobject]@{ Timestamp = $sendTimestamp; Utc = $parsed.hostSendUtc })
        }
        if ($receiveValid -and $parsed.ContainsKey('hostReceiveUtc')) {
            $hostClockPoints.Add([pscustomobject]@{ Timestamp = $receiveTimestamp; Utc = $parsed.hostReceiveUtc })
        }

        foreach ($field in 'monotonicHostMilliseconds', 'monotonicGuestMilliseconds') {
            $property = if ($sample) { $sample.PSObject.Properties[$field] } else { $null }
            $duration = [double]::NaN
            if (-not $property -or $null -eq $property.Value -or
                -not [double]::TryParse([string]$property.Value, [Globalization.NumberStyles]::Float,
                    [Globalization.CultureInfo]::InvariantCulture, [ref]$duration) -or
                [double]::IsNaN($duration) -or [double]::IsInfinity($duration) -or $duration -lt 0) {
                $reasons.Add("Missing or invalid $field.")
            }
        }

        $ageMilliseconds = $null
        if ($sendValid) {
            $ageMilliseconds = ($checkedMonotonicTimestamp - $sendTimestamp) *
                1000.0 / [Diagnostics.Stopwatch]::Frequency
            if ($ageMilliseconds -lt 0) {
                $reasons.Add('Host send timestamp is later than the final monotonic check.')
            } elseif ($ageMilliseconds -gt $MaxSampleAgeMilliseconds) {
                $reasons.Add("Sample age exceeds the $MaxSampleAgeMilliseconds ms bound.")
            }
        }
        $sampleResults += [pscustomobject]@{
            vmName = $target.Vm.Name
            sampleAgeMilliseconds = if ($null -eq $ageMilliseconds) { $null } else { [Math]::Round($ageMilliseconds, 3) }
            passed = ($reasons.Count -eq 0)
            reason = if ($reasons.Count -eq 0) { $null } else { $reasons -join ' ' }
        }
    }

    $hostClockPoints.Add([pscustomobject]@{ Timestamp = $checkedMonotonicTimestamp; Utc = $checkedUtc })
    $hostClockContinuityPassed = $hostClockPoints.Count -eq (($Targets.Count * 2) + 1)
    $maximumHostClockDeviationMilliseconds = $null
    if ($hostClockContinuityPassed) {
        $orderedHostClockPoints = @($hostClockPoints | Sort-Object -Property Timestamp)
        $baseline = $orderedHostClockPoints[0]
        $maximumHostClockDeviationMilliseconds = 0.0
        foreach ($point in $orderedHostClockPoints | Select-Object -Skip 1) {
            $utcElapsed = ($point.Utc - $baseline.Utc).TotalMilliseconds
            $monotonicElapsed = ($point.Timestamp - $baseline.Timestamp) *
                1000.0 / [Diagnostics.Stopwatch]::Frequency
            $deviation = [Math]::Abs($utcElapsed - $monotonicElapsed)
            $maximumHostClockDeviationMilliseconds = [Math]::Max(
                $maximumHostClockDeviationMilliseconds, $deviation)
            if ($deviation -gt $script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds) {
                $hostClockContinuityPassed = $false
            }
        }
    }
    if (-not $hostClockContinuityPassed) {
        $continuityReason = 'Host UTC progression is missing or differs from monotonic progression by more than the 32 ms bound.'
        foreach ($result in $sampleResults) {
            $result.passed = $false
            if ($result.reason) { $result.reason += ' ' }
            $result.reason += $continuityReason
        }
    }

    $spanMilliseconds = $null
    $spanPassed = $sendTimestamps.Count -eq $Targets.Count -and $sendTimestamps.Count -gt 0
    if ($spanPassed) {
        $spanMilliseconds = (($sendTimestamps | Measure-Object -Maximum).Maximum -
            ($sendTimestamps | Measure-Object -Minimum).Minimum) * 1000.0 / [Diagnostics.Stopwatch]::Frequency
        if ($spanMilliseconds -gt $script:CtsClockPreTrafficMaxSampleSpanMilliseconds) { $spanPassed = $false }
    }
    $overallPassed = $spanPassed -and $hostClockContinuityPassed -and
        @($sampleResults | Where-Object { -not $_.passed }).Count -eq 0
    [pscustomobject]@{
        checkedUtc = $checkedUtc.ToString('o')
        maxSampleAgeMilliseconds = $MaxSampleAgeMilliseconds
        maxSampleSpanMilliseconds = $script:CtsClockPreTrafficMaxSampleSpanMilliseconds
        maxHostUtcMonotonicDeviationMilliseconds = $script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds
        measuredMaxHostUtcMonotonicDeviationMilliseconds = if ($null -eq $maximumHostClockDeviationMilliseconds) {
            $null
        } else { [Math]::Round($maximumHostClockDeviationMilliseconds, 3) }
        hostClockContinuityPassed = $hostClockContinuityPassed
        sampleCount = $sampleResults.Count
        measuredMaxSampleAgeMilliseconds = if (@($sampleResults | Where-Object { $null -ne $_.sampleAgeMilliseconds }).Count -gt 0) {
            [Math]::Round((@($sampleResults | Where-Object { $null -ne $_.sampleAgeMilliseconds } |
                Measure-Object -Property sampleAgeMilliseconds -Maximum).Maximum), 3)
        } else { $null }
        measuredSampleSpanMilliseconds = if ($null -eq $spanMilliseconds) { $null } else { [Math]::Round($spanMilliseconds, 3) }
        sampleSpanPassed = $spanPassed
        passed = $overallPassed
        reason = if (-not $spanPassed) {
            "Sample span is missing, invalid, or exceeds the $($script:CtsClockPreTrafficMaxSampleSpanMilliseconds) ms bound."
        } elseif (-not $hostClockContinuityPassed) {
            'Host UTC progression is missing or differs from monotonic progression by more than the 32 ms bound.'
        } elseif (-not $overallPassed) {
            'At least one sample is missing, invalid, stale, or outside the freshness policy.'
        } else { $null }
        targets = $sampleResults
    }
}

function Get-CtsClockHyperVTarget {
    param(
        [Parameter(Mandatory)]$Vm,
        [Parameter(Mandatory)][string]$ExpectedVmName
    )
    $vmMatches = @(Get-VM -Name $ExpectedVmName -ErrorAction Stop)
    if ($vmMatches.Count -ne 1 -or $vmMatches[0].Name -cne $ExpectedVmName) {
        throw "Expected exactly one VM named '$ExpectedVmName'; found $($vmMatches.Count)."
    }
    $actual = $vmMatches[0]
    if ([string]$actual.State -ne 'Running') { throw "VM '$ExpectedVmName' is not running." }
    $vmId = ([guid]$actual.Id).ToString()
    $sync = @(Get-VMIntegrationService -VM $actual -Name 'Time Synchronization' -ErrorAction Stop)
    if ($sync.Count -ne 1) { throw "Time Synchronization policy for '$ExpectedVmName' is unavailable or ambiguous." }
    [pscustomobject]@{
        name = [string]$actual.Name
        id = $vmId
        state = [string]$actual.State
        timeSyncEnabled = [bool]$sync[0].Enabled
        timeSyncStatus = [string]$sync[0].PrimaryStatusDescription
        vm = $actual
    }
}

function Invoke-CtsClockGuestOperation {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$ExpectedComputerName,
        [string]$ExpectedMachineGuid,
        [string]$ExpectedTimeZoneId,
        [string]$ExpectedWindowsTimeState,
        [string]$ExpectedWindowsTimeStartMode,
        [switch]$SetClock,
        [long]$TargetUtcTicks,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60
    )
    $job = $null
    try {
        $arguments = @(
            $ExpectedComputerName, $ExpectedMachineGuid, $ExpectedTimeZoneId,
            $ExpectedWindowsTimeState, $ExpectedWindowsTimeStartMode,
            [bool]$SetClock, $TargetUtcTicks
        )
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsClockGuestScript `
            -ArgumentList $arguments -AsJob -ErrorAction Stop
    }
    catch {
        if ($SetClock) {
            return [pscustomobject]@{ outcome = 'Unknown'; reason = "Clock command submission failed: $($_.Exception.Message)" }
        }
        throw
    }
    try {
        $completed = Wait-Job -Job $job -Timeout $TimeoutSeconds
        if (-not $completed -or $job.State -ne 'Completed') {
            $null = Stop-Job -Job $job -ErrorAction SilentlyContinue
            if ($SetClock) {
                return [pscustomobject]@{ outcome = 'Unknown'; reason = "Clock command did not complete within $TimeoutSeconds seconds; guest clock outcome is unknown." }
            }
            throw "Guest clock observation did not complete within $TimeoutSeconds seconds."
        }
        $data = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($data.Count -ne 1 -or -not $data[0].before -or -not $data[0].after) {
            if ($SetClock) {
                return [pscustomobject]@{ outcome = 'Unknown'; reason = 'Clock command returned incomplete evidence; guest clock outcome is unknown.' }
            }
            throw 'Guest clock observation returned incomplete evidence.'
        }
        [pscustomobject]@{ outcome = 'Completed'; data = $data[0] }
    }
    catch {
        if ($SetClock) {
            return [pscustomobject]@{ outcome = 'Unknown'; reason = "Clock command result is uncertain: $($_.Exception.Message)" }
        }
        throw
    }
    finally {
        if ($job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}

function Get-CtsClockObservation {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$ExpectedComputerName,
        [string]$ExpectedMachineGuid,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60
    )
    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    $hostSendMonotonicTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()
    $hostSend = [DateTimeOffset]::UtcNow
    $result = Invoke-CtsClockGuestOperation -GuestSession $GuestSession `
        -ExpectedComputerName $ExpectedComputerName -ExpectedMachineGuid $ExpectedMachineGuid `
        -TimeoutSeconds $TimeoutSeconds
    $hostReceiveMonotonicTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()
    $hostReceive = [DateTimeOffset]::UtcNow
    $stopwatch.Stop()
    if ($result.outcome -ne 'Completed') { throw $result.reason }
    $state = $result.data.after
    if ($state.computerName -cne $ExpectedComputerName) { throw "Guest identity mismatch for '$ExpectedComputerName'." }
    if ($ExpectedMachineGuid -and $state.machineGuid -cne $ExpectedMachineGuid) { throw "Guest machine identity mismatch for '$ExpectedComputerName'." }
    $monotonicGuestProperty = $result.data.PSObject.Properties['monotonicGuestMilliseconds']
    if (-not $monotonicGuestProperty) {
        throw "Guest monotonic elapsed time is missing for '$ExpectedComputerName'; clock offset is unknown."
    }
    try { $monotonicGuestMilliseconds = [double]$monotonicGuestProperty.Value }
    catch { throw "Guest monotonic elapsed time is invalid for '$ExpectedComputerName'; clock offset is unknown." }
    if ([double]::IsNaN($monotonicGuestMilliseconds) -or
        [double]::IsInfinity($monotonicGuestMilliseconds) -or $monotonicGuestMilliseconds -lt 0) {
        throw "Guest monotonic elapsed time is invalid for '$ExpectedComputerName'; clock offset is unknown."
    }
    $guestReceive = [DateTimeOffset]::Parse([string]$result.data.before.utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
    $guestSend = [DateTimeOffset]::Parse([string]$result.data.after.utc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
    $measurement = Get-CtsClockOffsetMeasurement -HostSendUtc $hostSend -GuestReceiveUtc $guestReceive `
        -GuestSendUtc $guestSend -HostReceiveUtc $hostReceive `
        -MonotonicHostMilliseconds $stopwatch.Elapsed.TotalMilliseconds `
        -MonotonicGuestMilliseconds $monotonicGuestMilliseconds
    [pscustomobject]@{
        hostSendUtc = $hostSend.ToString('o')
        hostReceiveUtc = $hostReceive.ToString('o')
        hostSendMonotonicTimestamp = $hostSendMonotonicTimestamp
        hostReceiveMonotonicTimestamp = $hostReceiveMonotonicTimestamp
        guestReceiveUtc = $guestReceive.ToString('o')
        guestSendUtc = $guestSend.ToString('o')
        offsetMilliseconds = $measurement.OffsetMilliseconds
        uncertaintyMilliseconds = $measurement.UncertaintyMilliseconds
        networkDelayMilliseconds = $measurement.NetworkDelayMilliseconds
        monotonicHostMilliseconds = [Math]::Round($stopwatch.Elapsed.TotalMilliseconds, 3)
        monotonicGuestMilliseconds = [Math]::Round($monotonicGuestMilliseconds, 3)
        guestState = $state
    }
}

function Assert-CtsClockGuestPolicy {
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)]$ApprovedTarget
    )
    if ($State.computerName -cne $ApprovedTarget.guestComputerName -or
        $State.machineGuid -cne $ApprovedTarget.guestMachineGuid -or
        $State.timeZoneId -cne $ApprovedTarget.timeZoneId -or
        $State.windowsTimeStartMode -cne $ApprovedTarget.windowsTimeStartMode -or
        $State.windowsTimeState -cne $ApprovedTarget.windowsTimeState) {
        throw "Guest identity, time zone, or Windows Time policy changed for '$($ApprovedTarget.vmName)'."
    }
}

function Get-CtsGuestClockPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][ValidateRange(1, 300000)][int]$ToleranceMilliseconds,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60
    )
    $ErrorActionPreference = 'Stop'
    $hostIdentity = Get-CtsClockHostIdentity
    $hostHealth = Get-CtsClockHostHealth
    $topology = Get-CtsLabTopology -Definition $Definition -VmCount $Definition.vm.count
    $credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget
    $targets = [System.Collections.Generic.List[object]]::new()
    foreach ($vm in $topology.Vms) {
        $live = Get-CtsClockHyperVTarget -Vm $vm -ExpectedVmName $vm.Name
        $guestSession = $null
        try {
            $guestSession = New-CtsGuestSession -VMName $live.name -Channel Direct -Credential $credential
            $sample = Get-CtsClockObservation -GuestSession $guestSession -ExpectedComputerName $vm.ComputerName -TimeoutSeconds $TimeoutSeconds
            $state = $sample.guestState
            if (-not $state.machineGuid) { throw "Guest machine identity is unavailable for '$($vm.Name)'." }
            $targets.Add([ordered]@{
                vmName = $live.name
                vmId = $live.id
                guestComputerName = $vm.ComputerName
                guestMachineGuid = $state.machineGuid
                timeZoneId = $state.timeZoneId
                windowsTimeState = $state.windowsTimeState
                windowsTimeStartMode = $state.windowsTimeStartMode
                hyperVTimeSyncEnabled = $live.timeSyncEnabled
                hyperVTimeSyncStatus = $live.timeSyncStatus
                initialSample = [ordered]@{
                    hostSendUtc = $sample.hostSendUtc
                    hostReceiveUtc = $sample.hostReceiveUtc
                    guestReceiveUtc = $sample.guestReceiveUtc
                    guestSendUtc = $sample.guestSendUtc
                    offsetMilliseconds = $sample.offsetMilliseconds
                    uncertaintyMilliseconds = $sample.uncertaintyMilliseconds
                    networkDelayMilliseconds = $sample.networkDelayMilliseconds
                    monotonicHostMilliseconds = $sample.monotonicHostMilliseconds
                }
            })
        }
        finally {
            if ($guestSession -and $guestSession.Session) { Remove-PSSession -Session $guestSession.Session -ErrorAction SilentlyContinue }
        }
    }
    if ($targets.Count -ne $Definition.vm.count) { throw 'Clock plan does not contain every declared lab VM.' }
    Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $hostIdentity
    $finalHostHealth = Get-CtsClockHostHealth
    if ($finalHostHealth.source -cne $hostHealth.source) { throw 'Host time source changed while creating the plan.' }
    [ordered]@{
        schema = 'ctsReliability.clockAlignmentPlan/1'
        createdUtc = [DateTimeOffset]::UtcNow.ToString('o')
        labId = [string]$Definition.labId
        toleranceMilliseconds = $ToleranceMilliseconds
        host = $hostIdentity
        hostTimeHealth = $finalHostHealth
        targets = @($targets.ToArray())
    }
}

# Resolves against the PowerShell location, not the process directory that [IO.Path]::GetFullPath uses.
function Resolve-CtsClockPath {
    param([Parameter(Mandatory)][string]$Path)
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Get-CtsClockPlanBytes {
    param([Parameter(Mandatory)]$Plan)
    $json = ConvertTo-Json -InputObject $Plan -Depth 12
    return [Text.UTF8Encoding]::new($false).GetBytes($json)
}

function Get-CtsClockSha256 {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Save-CtsGuestClockPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Plan,
        [string]$Path
    )
    $ErrorActionPreference = 'Stop'
    $bytes = Get-CtsClockPlanBytes -Plan $Plan
    $hash = Get-CtsClockSha256 -Bytes $bytes
    $fullPath = $null
    if ($Path) {
        $fullPath = Resolve-CtsClockPath -Path $Path
        if (Test-Path -LiteralPath $fullPath) { throw "Plan file '$fullPath' already exists; plans are never overwritten." }
        $directory = Split-Path -Parent $fullPath
        if ($directory -and -not (Test-Path -LiteralPath $directory)) { $null = New-Item -ItemType Directory -Path $directory -Force }
        $stream = [IO.File]::Open($fullPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    }
    [pscustomobject]@{ Plan = $Plan; ApprovalSha256 = $hash; Path = $fullPath }
}

function Read-CtsApprovedClockPlan {
    param(
        [Parameter(Mandatory)][string]$PlanPath,
        [Parameter(Mandatory)][string]$ApprovedPlanSha256,
        [Parameter(Mandatory)][ValidateRange(1, 300000)][int]$ToleranceMilliseconds,
        [Parameter(Mandatory)]$Definition
    )
    if ($ApprovedPlanSha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'ApprovedPlanSha256 must be a 64-character SHA-256.' }
    $fullPath = Resolve-CtsClockPath -Path $PlanPath
    $bytes = [IO.File]::ReadAllBytes($fullPath)
    if ((Get-CtsClockSha256 -Bytes $bytes) -ine $ApprovedPlanSha256) { throw 'Approved plan hash does not match the plan file.' }
    $plan = [Text.UTF8Encoding]::new($false, $true).GetString($bytes) | ConvertFrom-Json
    if ($plan.schema -cne 'ctsReliability.clockAlignmentPlan/1' -or $plan.labId -cne $Definition.labId) {
        throw 'Approved plan schema or lab identity does not match this lab.'
    }
    if ([int]$plan.toleranceMilliseconds -ne $ToleranceMilliseconds) { throw 'The supplied tolerance differs from the approved plan tolerance.' }
    $topology = Get-CtsLabTopology -Definition $Definition -VmCount $Definition.vm.count
    if (@($plan.targets).Count -ne $Definition.vm.count) { throw 'Approved plan must include every declared lab VM.' }
    foreach ($vm in $topology.Vms) {
        $matches = @($plan.targets | Where-Object { $_.vmName -ceq $vm.Name -and $_.guestComputerName -ceq $vm.ComputerName })
        if ($matches.Count -ne 1 -or -not $matches[0].vmId -or -not $matches[0].guestMachineGuid) {
            throw "Approved plan does not pin exactly one host VM and guest identity for '$($vm.Name)'."
        }
    }
    [pscustomobject]@{ Plan = $plan; Hash = $ApprovedPlanSha256.ToUpperInvariant(); Topology = $topology }
}

function Open-CtsApprovedClockTargets {
    param(
        [Parameter(Mandatory)]$Approved,
        [Parameter(Mandatory)]$Definition,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60
    )
    $hostIdentity = Get-CtsClockHostIdentity
    Assert-CtsClockHostPolicy -Current $hostIdentity -Approved $Approved.Plan.host
    $hostHealth = Get-CtsClockHostHealth
    if ($hostHealth.source -cne $Approved.Plan.hostTimeHealth.source) {
        throw 'Current host time source differs from the approved plan.'
    }
    $credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget
    $opened = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($vm in $Approved.Topology.Vms) {
            $approvedTarget = @($Approved.Plan.targets | Where-Object vmName -CEQ $vm.Name)[0]
            $live = Get-CtsClockHyperVTarget -Vm $vm -ExpectedVmName $vm.Name
            if ($live.id -cne $approvedTarget.vmId -or $live.timeSyncEnabled -ne [bool]$approvedTarget.hyperVTimeSyncEnabled) {
                throw "Hyper-V VM identity or time-synchronization policy changed for '$($vm.Name)'."
            }
            $guestSession = New-CtsGuestSession -VMName $live.name -Channel Direct -Credential $credential
            $item = [pscustomobject]@{ Vm = $vm; Live = $live; Approved = $approvedTarget; Session = $guestSession }
            $opened.Add($item)
            $observation = Get-CtsClockObservation -GuestSession $guestSession -ExpectedComputerName $vm.ComputerName `
                -ExpectedMachineGuid $approvedTarget.guestMachineGuid -TimeoutSeconds $TimeoutSeconds
            Assert-CtsClockGuestPolicy -State $observation.guestState -ApprovedTarget $approvedTarget
            $item | Add-Member -NotePropertyName Observation -NotePropertyValue $observation -Force
        }
        if ($opened.Count -ne $Approved.Topology.Vms.Count) { throw 'Not every approved guest was reached.' }
        Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $hostIdentity
        $finalHostHealth = Get-CtsClockHostHealth
        if ($finalHostHealth.source -cne $hostHealth.source) { throw 'Host time source changed while validating guests.' }
        [pscustomobject]@{ HostIdentity = $hostIdentity; HostHealth = $finalHostHealth; Targets = @($opened.ToArray()) }
    }
    catch {
        foreach ($item in $opened) {
            if ($item.Session -and $item.Session.Session) { Remove-PSSession -Session $item.Session.Session -ErrorAction SilentlyContinue }
        }
        throw
    }
}

function Write-CtsClockEvidence {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Evidence,
        [switch]$Create
    )
    $ErrorActionPreference = 'Stop'
    $fullPath = Resolve-CtsClockPath -Path $Path
    $directory = Split-Path -Parent $fullPath
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        $null = New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop
    }
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $Evidence -Depth 14))
    if ($Create) {
        if (Test-Path -LiteralPath $fullPath) { throw "Evidence file '$fullPath' already exists; evidence is never overwritten." }
        $stream = [IO.File]::Open($fullPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        } finally { $stream.Dispose() }
        return
    }
    $temporary = "$fullPath.$([guid]::NewGuid().ToString('N')).writing"
    $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    if ([IO.File]::Exists($fullPath)) {
        # PowerShell converts $null to an empty string for a [string] argument; NullString passes a real null (no backup).
        [IO.File]::Replace($temporary, $fullPath, [NullString]::Value)
    } else {
        [IO.File]::Move($temporary, $fullPath)
    }
}

function Enter-CtsClockOperation {
    param([Parameter(Mandatory)][string]$LabRoot)
    $directory = Join-Path $LabRoot 'clock-alignment'
    if (-not (Test-Path -LiteralPath $directory)) { $null = New-Item -ItemType Directory -Path $directory -Force }
    try {
        return [IO.File]::Open((Join-Path $directory 'operation.lock'), [IO.FileMode]::OpenOrCreate,
            [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }
    catch [IO.IOException] { throw 'Another clock apply or pre-traffic check holds the lab operation lock.' }
}

function Get-CtsClockClaims {
    param([Parameter(Mandatory)][string]$LabRoot)
    $directory = Join-Path $LabRoot 'clock-alignment\claims'
    if (-not (Test-Path -LiteralPath $directory -PathType Container -ErrorAction Stop)) { return }
    $interruptedReplacements = @(Get-ChildItem -LiteralPath $directory -Filter '*.writing' -File -ErrorAction Stop)
    if ($interruptedReplacements.Count -gt 0) {
        $paths = ($interruptedReplacements | ForEach-Object FullName) -join ', '
        throw "Interrupted clock claim replacement '$paths' leaves the apply outcome unknown; do not retry."
    }
    foreach ($path in @(Get-ChildItem -LiteralPath $directory -Filter '*.json' -File -ErrorAction Stop)) {
        try {
            $claim = Get-Content -LiteralPath $path.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
            if ($claim.schema -cne 'ctsReliability.clockAlignmentClaim/1' -or
                $claim.planSha256 -notmatch '^[0-9A-Fa-f]{64}$' -or
                $claim.status -notin 'Applying', 'Unknown', 'Blocked', 'Ready') {
                throw 'Invalid claim contents.'
            }
        }
        catch { throw "Cannot interpret prior clock apply claim '$($path.FullName)'; outcome is unknown." }
        $claim
    }
}

function Assert-CtsClockNoUnresolvedClaim {
    param([Parameter(Mandatory)][string]$LabRoot)
    foreach ($claim in @(Get-CtsClockClaims -LabRoot $LabRoot)) {
        if ($claim.status -in 'Applying', 'Unknown') {
            throw "Prior clock apply claim '$($claim.planSha256)' is unresolved; outcome may be unknown. Do not retry."
        }
    }
}

function New-CtsClockApplyClaim {
    param([Parameter(Mandatory)][string]$LabRoot, [Parameter(Mandatory)][string]$PlanHash)
    $directory = Join-Path $LabRoot 'clock-alignment\claims'
    if (-not (Test-Path -LiteralPath $directory)) { $null = New-Item -ItemType Directory -Path $directory -Force }
    Assert-CtsClockNoUnresolvedClaim -LabRoot $LabRoot
    $path = Join-Path $directory "$($PlanHash.ToLowerInvariant()).json"
    $claim = [ordered]@{
        schema = 'ctsReliability.clockAlignmentClaim/1'
        planSha256 = $PlanHash.ToUpperInvariant()
        status = 'Applying'
        createdUtc = [DateTimeOffset]::UtcNow.ToString('o')
        note = 'An Applying claim is an unknown outcome after interruption; do not retry this plan.'
    }
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $claim -Depth 4))
    try {
        $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    }
    catch [IO.IOException] {
        throw "An apply claim already exists for plan $PlanHash. Its outcome may be unknown; do not retry."
    }
    [pscustomobject]@{ Path = $path; State = $claim }
}

function Update-CtsClockApplyClaim {
    param([Parameter(Mandatory)]$Claim, [Parameter(Mandatory)][string]$Status, [string]$Reason)
    $ErrorActionPreference = 'Stop'
    $Claim.State.status = $Status
    $Claim.State.updatedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    if ($Reason) { $Claim.State.reason = $Reason }
    Write-CtsClockEvidence -Path $Claim.Path -Evidence $Claim.State
}

function Set-CtsGuestClock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][string]$PlanPath,
        [Parameter(Mandatory)][string]$ApprovedPlanSha256,
        [Parameter(Mandatory)][ValidateRange(1, 300000)][int]$ToleranceMilliseconds,
        [Parameter(Mandatory)][string]$EvidencePath,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [ValidateRange(1, 300)][int]$StabilityDelaySeconds = 30,
        [switch]$Apply
    )
    $ErrorActionPreference = 'Stop'
    if (-not $Apply) { throw 'Clock correction requires explicit -Apply.' }
    $approved = Read-CtsApprovedClockPlan -PlanPath $PlanPath -ApprovedPlanSha256 $ApprovedPlanSha256 `
        -ToleranceMilliseconds $ToleranceMilliseconds -Definition $Definition
    $evidence = [ordered]@{
        schema = 'ctsReliability.clockAlignmentEvidence/1'
        operation = 'apply'
        createdUtc = [DateTimeOffset]::UtcNow.ToString('o')
        planSha256 = $approved.Hash
        toleranceMilliseconds = $ToleranceMilliseconds
        hostIdentity = $approved.Plan.host
        hostTimeHealth = $approved.Plan.hostTimeHealth
        status = 'Preflight'
        targets = @($approved.Plan.targets | ForEach-Object {
            [ordered]@{
                vmName = $_.vmName; vmId = $_.vmId; guestComputerName = $_.guestComputerName
                before = $null; applyStatus = 'Pending'; appliedHostUtc = $null
                beforeHostTimeHealth = $null; applyHostTimeHealth = $null
                after = $null; immediateCheckPassed = $null
                stabilityCheck = $null; stabilityHostTimeHealth = $null; reason = $null
            }
        })
    }
    Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence -Create
    $context = $null
    $claim = $null
    $operationLock = $null
    $cleanupFailures = [System.Collections.Generic.List[string]]::new()
    try {
        $operationLock = Enter-CtsClockOperation -LabRoot $Definition.labRoot
        Assert-CtsClockNoUnresolvedClaim -LabRoot $Definition.labRoot
        $context = Open-CtsApprovedClockTargets -Approved $approved -Definition $Definition -TimeoutSeconds $TimeoutSeconds
        $evidence.hostIdentity = $context.HostIdentity
        $evidence.hostTimeHealth = $context.HostHealth
        foreach ($target in $context.Targets) {
            $record = $evidence.targets | Where-Object vmName -CEQ $target.Vm.Name
            $record.before = $target.Observation
            $record.beforeHostTimeHealth = $context.HostHealth
        }
        $claim = New-CtsClockApplyClaim -LabRoot $Definition.labRoot -PlanHash $approved.Hash
        $evidence.status = 'Applying'
        Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
        for ($i = 0; $i -lt $context.Targets.Count; $i++) {
            $target = $context.Targets[$i]
            $record = $evidence.targets | Where-Object vmName -CEQ $target.Vm.Name
            $record.applyStatus = 'Applying'
            Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
            Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $approved.Plan.host
            $currentVm = Get-CtsClockHyperVTarget -Vm $target.Vm -ExpectedVmName $target.Vm.Name
            if ($currentVm.id -cne $target.Approved.vmId -or
                $currentVm.timeSyncEnabled -ne [bool]$target.Approved.hyperVTimeSyncEnabled) {
                throw "Hyper-V identity or time-synchronization policy changed for '$($target.Vm.Name)'."
            }
            $currentHostHealth = Get-CtsClockHostHealth
            if ($currentHostHealth.source -cne $approved.Plan.hostTimeHealth.source) {
                throw 'Host time source changed during clock alignment.'
            }
            $record.applyHostTimeHealth = $currentHostHealth
            $targetUtc = [DateTimeOffset]::UtcNow
            $result = Invoke-CtsClockGuestOperation -GuestSession $target.Session `
                -ExpectedComputerName $target.Approved.guestComputerName `
                -ExpectedMachineGuid $target.Approved.guestMachineGuid `
                -ExpectedTimeZoneId $target.Approved.timeZoneId `
                -ExpectedWindowsTimeState $target.Approved.windowsTimeState `
                -ExpectedWindowsTimeStartMode $target.Approved.windowsTimeStartMode -SetClock `
                -TargetUtcTicks $targetUtc.UtcDateTime.Ticks -TimeoutSeconds $TimeoutSeconds
            $record.appliedHostUtc = $targetUtc.ToString('o')
            if ($result.outcome -ne 'Completed') {
                $record.applyStatus = 'Unknown'
                $record.reason = $result.reason
                $evidence.status = 'Unknown'
                Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
                Update-CtsClockApplyClaim -Claim $claim -Status 'Unknown' -Reason $result.reason
                return $evidence
            }
            $record.applyStatus = 'Applied'
            $record.after = Get-CtsClockObservation -GuestSession $target.Session `
                -ExpectedComputerName $target.Approved.guestComputerName `
                -ExpectedMachineGuid $target.Approved.guestMachineGuid -TimeoutSeconds $TimeoutSeconds
            Assert-CtsClockGuestPolicy -State $record.after.guestState -ApprovedTarget $target.Approved
            $record.immediateCheckPassed = Test-CtsClockWithinTolerance `
                -OffsetMilliseconds $record.after.offsetMilliseconds `
                -UncertaintyMilliseconds $record.after.uncertaintyMilliseconds `
                -ToleranceMilliseconds $ToleranceMilliseconds
            if (-not $record.immediateCheckPassed) {
                $record.reason = 'Offset plus measurement uncertainty exceeds approved tolerance immediately after correction; later guests were not changed.'
                $evidence.status = 'Unknown'
                Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
                Update-CtsClockApplyClaim -Claim $claim -Status 'Unknown' -Reason $record.reason
                return $evidence
            }
            Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
        }
        $evidence.status = 'StabilityCheck'
        Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
        Start-Sleep -Seconds $StabilityDelaySeconds
        Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $approved.Plan.host
        $stabilityHostHealth = Get-CtsClockHostHealth
        if ($stabilityHostHealth.source -cne $approved.Plan.hostTimeHealth.source) {
            throw 'Host time source changed before the stability check.'
        }
        foreach ($target in $context.Targets) {
            $currentVm = Get-CtsClockHyperVTarget -Vm $target.Vm -ExpectedVmName $target.Vm.Name
            if ($currentVm.id -cne $target.Approved.vmId -or
                $currentVm.timeSyncEnabled -ne [bool]$target.Approved.hyperVTimeSyncEnabled) {
                throw "Hyper-V identity or time-synchronization policy changed for '$($target.Vm.Name)'."
            }
            $record = $evidence.targets | Where-Object vmName -CEQ $target.Vm.Name
            $record.stabilityHostTimeHealth = $stabilityHostHealth
            $sample = Get-CtsClockObservation -GuestSession $target.Session `
                -ExpectedComputerName $target.Approved.guestComputerName `
                -ExpectedMachineGuid $target.Approved.guestMachineGuid -TimeoutSeconds $TimeoutSeconds
            Assert-CtsClockGuestPolicy -State $sample.guestState -ApprovedTarget $target.Approved
            $record.stabilityCheck = $sample
            $record.stabilityCheckPassed = Test-CtsClockWithinTolerance -OffsetMilliseconds $sample.offsetMilliseconds `
                -UncertaintyMilliseconds $sample.uncertaintyMilliseconds -ToleranceMilliseconds $ToleranceMilliseconds
            if (-not $record.stabilityCheckPassed) {
                $record.reason = 'Offset plus measurement uncertainty exceeds approved tolerance after the stability delay.'
            }
            Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
        }
        Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $approved.Plan.host
        $finalHostHealth = Get-CtsClockHostHealth
        if ($finalHostHealth.source -cne $approved.Plan.hostTimeHealth.source) {
            throw 'Host time source changed during the stability check.'
        }
        $evidence.hostTimeHealth = $finalHostHealth
        foreach ($record in $evidence.targets) { $record.stabilityHostTimeHealth = $finalHostHealth }
        $evidence.status = if (@($evidence.targets | Where-Object { -not $_.stabilityCheckPassed }).Count -eq 0) { 'Ready' } else { 'Blocked' }
        Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
        Update-CtsClockApplyClaim -Claim $claim -Status $evidence.status
        return $evidence
    }
    catch {
        if ($claim) {
            $evidence.status = 'Unknown'
            $evidence.failure = $_.Exception.Message
            try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence } catch { }
            Update-CtsClockApplyClaim -Claim $claim -Status 'Unknown' -Reason $_.Exception.Message
            return $evidence
        }
        $evidence.status = 'Blocked'
        $evidence.failure = $_.Exception.Message
        try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence } catch { }
        return $evidence
    }
    finally {
        if ($context) {
            foreach ($target in $context.Targets) {
                if ($target.Session -and $target.Session.Session) {
                    try {
                        Remove-PSSession -Session $target.Session.Session -ErrorAction Stop
                    } catch {
                        $cleanupFailures.Add("Could not close the guest session for '$($target.Vm.Name)': $($_.Exception.Message)")
                    }
                }
            }
        }
        if ($operationLock) {
            try { $operationLock.Dispose() } catch {
                $cleanupFailures.Add("Could not release the lab operation lock: $($_.Exception.Message)")
            }
        }
        if ($cleanupFailures.Count -gt 0) {
            $cleanupReason = $cleanupFailures -join ' '
            $evidence.status = if ($claim) { 'Unknown' } else { 'Blocked' }
            $evidence.failure = if ($evidence.failure) { "$($evidence.failure) $cleanupReason" } else { $cleanupReason }
            if ($claim) {
                try {
                    Update-CtsClockApplyClaim -Claim $claim -Status 'Unknown' -Reason $evidence.failure
                } catch {
                    $evidence.failure += " Could not persist the unresolved claim: $($_.Exception.Message)"
                }
            }
            try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence } catch {
                $evidence.failure += " Could not persist cleanup failure evidence: $($_.Exception.Message)"
            }
        }
    }
}

function Get-CtsClockPreTrafficSample {
    param(
        [Parameter(Mandatory)][object[]]$Targets,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60
    )
    # Sessions were opened and warmed during setup, so only guest round trips separate host sends.
    # This rechecks guest name, MachineGuid and time policy, not the Hyper-V VM ID or time-sync setting.
    $samples = foreach ($target in $Targets) {
        $sample = Get-CtsClockObservation -GuestSession $target.Session `
            -ExpectedComputerName $target.Approved.guestComputerName `
            -ExpectedMachineGuid $target.Approved.guestMachineGuid -TimeoutSeconds $TimeoutSeconds
        Assert-CtsClockGuestPolicy -State $sample.guestState -ApprovedTarget $target.Approved
        $sample
    }
    $samples = @($samples)
    if ($samples.Count -ne $Targets.Count) { throw 'Not every approved guest returned a pre-traffic sample.' }
    for ($i = 0; $i -lt $Targets.Count; $i++) {
        $Targets[$i] | Add-Member -NotePropertyName SetupObservation -NotePropertyValue $Targets[$i].Observation -Force
        $Targets[$i] | Add-Member -NotePropertyName Observation -NotePropertyValue $samples[$i] -Force
    }
}

function Get-CtsClockDriftBudget {
    param(
        $Sample,
        $DecisionAgeMilliseconds,
        [Parameter(Mandatory)][int]$ToleranceMilliseconds
    )
    $budget = [ordered]@{
        maxDriftRatePpm = $script:CtsClockMaxDriftRatePpm
        decisionAgeMilliseconds = $DecisionAgeMilliseconds
        offsetMilliseconds = $null
        uncertaintyMilliseconds = $null
        driftAllowanceMilliseconds = $null
        totalMilliseconds = $null
        toleranceMilliseconds = $ToleranceMilliseconds
        passed = $false
    }
    $values = @{}
    foreach ($name in 'offsetMilliseconds', 'uncertaintyMilliseconds') {
        $property = if ($Sample) { $Sample.PSObject.Properties[$name] } else { $null }
        $value = [double]::NaN
        if ($property -and $null -ne $property.Value -and
            [double]::TryParse([string]$property.Value, [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture, [ref]$value) -and
            -not [double]::IsNaN($value) -and -not [double]::IsInfinity($value)) {
            $values[$name] = $value
            $budget[$name] = $value
        }
    }
    $age = [double]::NaN
    $ageValid = $null -ne $DecisionAgeMilliseconds -and
        [double]::TryParse([string]$DecisionAgeMilliseconds, [Globalization.NumberStyles]::Float,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$age) -and
        -not [double]::IsNaN($age) -and -not [double]::IsInfinity($age) -and $age -ge 0
    if ($ageValid -and $values.Count -eq 2 -and $values.uncertaintyMilliseconds -ge 0) {
        $allowance = $script:CtsClockMaxDriftRatePpm / 1000000.0 * $age
        $total = [Math]::Abs($values.offsetMilliseconds) + $values.uncertaintyMilliseconds + $allowance
        $budget.driftAllowanceMilliseconds = [Math]::Round($allowance, 3)
        $budget.totalMilliseconds = [Math]::Round($total, 3)
        $budget.passed = $total -le $ToleranceMilliseconds
    }
    [pscustomobject]$budget
}

function Set-CtsClockReadinessFromFreshness {
    param(
        [Parameter(Mandatory)]$Evidence,
        [Parameter(Mandatory)][object[]]$Targets,
        [Parameter(Mandatory)]$MeasurementFreshness,
        [Parameter(Mandatory)][ValidateRange(1, 300000)][int]$ToleranceMilliseconds
    )
    $Evidence.freshness = Test-CtsClockSampleFreshness -Targets $Targets `
        -MaxSampleAgeMilliseconds $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
    $driftFailures = [System.Collections.Generic.List[string]]::new()
    foreach ($targetResult in $Evidence.targets) {
        $measurement = @($MeasurementFreshness.targets | Where-Object vmName -CEQ $targetResult.vmName)[0]
        $decision = @($Evidence.freshness.targets | Where-Object vmName -CEQ $targetResult.vmName)[0]
        $targetResult.measurementFreshness = $measurement
        $targetResult.freshness = $decision
        $decisionAge = if ($decision) { $decision.sampleAgeMilliseconds } else { $null }
        $targetResult.driftBudget = Get-CtsClockDriftBudget -Sample $targetResult.sample `
            -DecisionAgeMilliseconds $decisionAge -ToleranceMilliseconds $ToleranceMilliseconds
        $targetReasons = [System.Collections.Generic.List[string]]::new()
        if (-not $measurement -or -not $measurement.passed) {
            $targetReasons.Add($(if ($measurement) { "Measurement freshness: $($measurement.reason)" } else {
                'Measurement freshness evidence for this guest is missing.' }))
        }
        if (-not $decision -or -not $decision.passed) {
            $targetReasons.Add($(if ($decision) { "Decision freshness: $($decision.reason)" } else {
                'Decision freshness evidence for this guest is missing.' }))
        }
        if (-not $targetResult.driftBudget.passed) {
            $driftFailures.Add($targetResult.vmName)
            $targetReasons.Add("Offset plus uncertainty plus the $($script:CtsClockMaxDriftRatePpm) ppm drift allowance over the decision age exceeds approved tolerance, or a budget term is invalid.")
        }
        if ($targetReasons.Count -gt 0) {
            $targetResult.passed = $false
            if ($targetResult.reason) { $targetResult.reason += ' ' }
            $targetResult.reason += $targetReasons -join ' '
        }
    }
    $passed = $MeasurementFreshness.passed -and $Evidence.freshness.passed -and
        @($Evidence.targets).Count -eq $Targets.Count -and
        @($Evidence.targets | Where-Object { -not $_.passed }).Count -eq 0
    $Evidence.status = if ($passed) { 'Ready' } else { 'Blocked' }
    $reason = $null
    if (-not $passed) {
        $reason = if (-not $MeasurementFreshness.passed) {
            "Measurement freshness failed: $($MeasurementFreshness.reason)"
        } elseif (-not $Evidence.freshness.passed) {
            "Decision freshness failed: $($Evidence.freshness.reason)"
        } elseif ($driftFailures.Count -gt 0) {
            "Drift budget exceeded for: $($driftFailures -join ', ')."
        } else { 'At least one guest is outside tolerance or failed validation.' }
    }
    [pscustomobject]@{ passed = $passed; freshness = $Evidence.freshness; reason = $reason }
}

function Test-CtsGuestClock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][string]$PlanPath,
        [Parameter(Mandatory)][string]$ApprovedPlanSha256,
        [Parameter(Mandatory)][ValidateRange(1, 300000)][int]$ToleranceMilliseconds,
        [Parameter(Mandatory)][string]$EvidencePath,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60
    )
    $ErrorActionPreference = 'Stop'
    $approved = Read-CtsApprovedClockPlan -PlanPath $PlanPath -ApprovedPlanSha256 $ApprovedPlanSha256 `
        -ToleranceMilliseconds $ToleranceMilliseconds -Definition $Definition
    $evidence = [ordered]@{
        schema = 'ctsReliability.clockAlignmentEvidence/1'
        operation = 'preTrafficCheck'
        createdUtc = [DateTimeOffset]::UtcNow.ToString('o')
        planSha256 = $approved.Hash
        toleranceMilliseconds = $ToleranceMilliseconds
        hostIdentity = $approved.Plan.host
        hostTimeHealth = $approved.Plan.hostTimeHealth
        status = 'Checking'
        freshnessPolicy = [ordered]@{
            maxSampleAgeMilliseconds = $script:CtsClockPreTrafficMaxSampleAgeMilliseconds
            maxSampleSpanMilliseconds = $script:CtsClockPreTrafficMaxSampleSpanMilliseconds
            maxHostUtcMonotonicDeviationMilliseconds = $script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds
            maxDriftRatePpm = $script:CtsClockMaxDriftRatePpm
            operationalMaxDecisionAgeMilliseconds = $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
            basis = $script:CtsClockPreTrafficFreshnessBasis
        }
        measurementFreshness = $null
        freshness = $null
        targets = @()
    }
    Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence -Create
    $context = $null
    $measurementFreshness = $null
    $operationLock = $null
    $failure = $null
    $cleanupFailures = [System.Collections.Generic.List[string]]::new()
    try {
        $operationLock = Enter-CtsClockOperation -LabRoot $Definition.labRoot
        Assert-CtsClockNoUnresolvedClaim -LabRoot $Definition.labRoot
        $matchingClaims = @(Get-CtsClockClaims -LabRoot $Definition.labRoot |
            Where-Object { $_.planSha256 -ceq $approved.Hash -and $_.status -ceq 'Ready' })
        if ($matchingClaims.Count -ne 1) { throw 'A completed stability-checked apply for this approved plan is required.' }
        $context = Open-CtsApprovedClockTargets -Approved $approved -Definition $Definition -TimeoutSeconds $TimeoutSeconds
        $evidence.hostIdentity = $context.HostIdentity
        $evidence.hostTimeHealth = $context.HostHealth
        Get-CtsClockPreTrafficSample -Targets $context.Targets -TimeoutSeconds $TimeoutSeconds
        $measurementFreshness = Test-CtsClockSampleFreshness -Targets $context.Targets
        $evidence.measurementFreshness = $measurementFreshness
        Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $context.HostIdentity
        $postSampleHostHealth = Get-CtsClockHostHealth
        if ($postSampleHostHealth.source -cne $context.HostHealth.source) {
            throw 'Host time source changed during the pre-traffic sample burst.'
        }
        $evidence.hostTimeHealth = $postSampleHostHealth
        foreach ($target in $context.Targets) {
            $sample = $target.Observation
            $passed = Test-CtsClockWithinTolerance -OffsetMilliseconds $sample.offsetMilliseconds `
                -UncertaintyMilliseconds $sample.uncertaintyMilliseconds -ToleranceMilliseconds $ToleranceMilliseconds
            $evidence.targets += [pscustomobject]@{
                vmName = $target.Vm.Name
                vmId = $target.Live.id
                guestComputerName = $target.Approved.guestComputerName
                hostTimeHealth = $postSampleHostHealth
                setupSample = $target.SetupObservation
                sample = $sample
                passed = $passed
                reason = if ($passed) { $null } else { 'Offset plus measurement uncertainty exceeds approved tolerance.' }
                measurementFreshness = $null
                freshness = $null
                driftBudget = $null
            }
        }
        Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
    }
    catch {
        $failure = $_.Exception.Message
        $evidence.status = 'Blocked'
        $evidence.failure = $failure
    }
    finally {
        if ($context) {
            foreach ($target in $context.Targets) {
                if ($target.Session -and $target.Session.Session) {
                    try {
                        Remove-PSSession -Session $target.Session.Session -ErrorAction Stop
                    } catch {
                        $cleanupFailures.Add("Could not close the guest session for '$($target.Vm.Name)': $($_.Exception.Message)")
                    }
                }
            }
        }
        if ($operationLock) {
            try { $operationLock.Dispose() } catch {
                $cleanupFailures.Add("Could not release the lab operation lock: $($_.Exception.Message)")
            }
        }
    }

    if ($cleanupFailures.Count -gt 0) {
        $cleanupReason = $cleanupFailures -join ' '
        $failure = if ($failure) { "$failure $cleanupReason" } else { $cleanupReason }
    }
    if ($failure) {
        $evidence.status = 'Blocked'
        $evidence.failure = $failure
        try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence } catch {
            $evidence.failure += " Evidence write failed: $($_.Exception.Message)"
        }
        return $evidence
    }

    try {
        $null = Set-CtsClockReadinessFromFreshness -Evidence $evidence -Targets $context.Targets `
            -MeasurementFreshness $measurementFreshness -ToleranceMilliseconds $ToleranceMilliseconds
        Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
        if ($evidence.status -eq 'Ready') {
            # Re-evaluate freshness and the drift budget after the Ready write; either can expire during it.
            $finalReadiness = Set-CtsClockReadinessFromFreshness -Evidence $evidence -Targets $context.Targets `
                -MeasurementFreshness $measurementFreshness -ToleranceMilliseconds $ToleranceMilliseconds
            if (-not $finalReadiness.passed -or $evidence.status -ne 'Ready') {
                $evidence.status = 'Blocked'
                $evidence.failure = "Final readiness check failed after evidence persistence: $($finalReadiness.reason)"
                try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence } catch {
                    $evidence.failure += " Blocked evidence replacement failed: $($_.Exception.Message)"
                }
            }
        }
    }
    catch {
        $evidence.status = 'Blocked'
        $evidence.failure = $_.Exception.Message
        try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence } catch {
            $evidence.failure += " Blocked evidence replacement failed: $($_.Exception.Message)"
        }
    }
    return $evidence
}
