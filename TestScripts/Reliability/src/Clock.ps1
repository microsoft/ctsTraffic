<#
Purpose:
    Dot-sourced helper library loaded by `CtsReliability.psm1` providing guest
    UTC clock-alignment planning, plan-bound apply, pre-traffic readiness
    verification, claim/lock custody, and atomic evidence persistence.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows, dot-sourced alongside
      the sibling `src\*.ps1` helpers in `CtsReliability.psm1`.
    - Live Hyper-V / PowerShell Direct operations require an elevated host with
      declared VMs and credentials; offline evidence/planning helpers require
      FullLanguage mode for local path validation.

Post-conditions:
    - Defines clock alignment functions and `$script:` policy constants in the
      module scope without executing live actions on import.
    - `Write-CtsClockEvidence` writes UTF-8 JSON to a flushed `.writing` temp
      file, boundedly retries transient sharing/lock/access-denied replacement
      contention, and intentionally leaves any `.writing` file on failure so
      `Get-CtsClockClaims` fails closed on interrupted replacements.
#>
# UTC alignment for every VM declared by the lab definition. Apply is bound to
# a content-hashed plan and leaves a durable claim before the first clock write.

$script:CtsClockPreTrafficMaxSampleAgeMilliseconds = 510
$script:CtsClockPreTrafficMaxSampleSpanMilliseconds = 510
$script:CtsClockMaxWallMonotonicDiscrepancyMilliseconds = 32
$script:CtsClockPreTrafficMaxDecisionAgeMilliseconds = 5000
$script:CtsClockMaxDriftRatePpm = 500
$script:CtsClockObservationSampleCount = 3
$script:CtsTimeSyncActivationRegistryPath = 'HKLM:\SOFTWARE\ctsReliability\TimeSyncActivation'
$script:CtsClockPreTrafficFreshnessBasis = 'Sample age and send-span bounds are 10x the highest 51 ms RTT observed in 12 read-only samples (to be replaced by the L0b/L1 lab measurements once recorded) and apply at the end of a back-to-back sample burst over guest sessions opened and warmed beforehand; age and span start at host send. Guest timestamps are the first and last statements of the guest command, so guest-side reads are inside the subtracted guest interval. Each guest sample is the minimum-delay candidate of ' + $script:CtsClockObservationSampleCount + ' back-to-back read-only invocations, so a burst costs that many invocations per guest; a guest count whose burst exceeds the span or age bound blocks readiness. At the readiness decision and again after the Ready evidence write, each guest must satisfy abs(offset) + uncertainty + 500 ppm x decision age <= tolerance; this drift budget is the safety bound between sample and decision. The 5000 ms decision-age limit is a provisional operational stall limit, not a safety bound. Observed host UTC progression is checked against monotonic time through the final decision. A guest clock step between sample and decision is not detected; this is accepted only for lab guests whose Windows Time uses only the Hyper-V time provider (no NTP client or other input provider, Secure Time Seeding off; checked on every sample) and that Hyper-V time synchronization does not step. This does not establish external time accuracy or prevent later clock steps.'

# Shared guest-side time-source reader. It is embedded in the clock guest command and the guest configuration
# script, and dot-sourced here so the host evaluates guest evidence with the same rules. A key counts as absent
# only on ItemNotFoundException; any other read failure is a readError. Local and policy values are recorded
# separately and each present decisive value must be compliant on its own (no precedence is assumed).
$script:CtsTimeSourceReaderScript = @'
function Get-CtsTsProp($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Read-CtsTimeRegistryKey([string]$Path) {
    $result = [ordered]@{ path = $Path; exists = $false; values = [ordered]@{}; subKeys = @(); error = $null }
    $key = $null
    try { $key = Get-Item -LiteralPath $Path -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return [pscustomobject]$result }
    catch { $result.error = "Cannot read '$Path': $($_.Exception.Message)"; return [pscustomobject]$result }
    try {
        if ($key -isnot [Microsoft.Win32.RegistryKey]) { throw 'The path is not a registry key.' }
        $result.exists = $true
        foreach ($name in $key.GetValueNames()) {
            $result.values[$name] = [pscustomobject]@{
                kind = [string]$key.GetValueKind($name)
                value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            }
        }
        $result.subKeys = @($key.GetSubKeyNames())
    }
    catch { $result.error = "Cannot read '$Path': $($_.Exception.Message)" }
    finally { if ($key -is [Microsoft.Win32.RegistryKey]) { $key.Close() } }
    [pscustomobject]$result
}

# $null: key absent; 'Missing': key present without the value; 0 or 1: valid DWORD; 'Malformed:<x>': anything else.
function ConvertTo-CtsTimeFlag($Key, [string]$Name) {
    if ($null -eq $Key -or -not $Key.exists) { return $null }
    $entry = Get-CtsTsProp $Key.values $Name
    if ($null -eq $entry) { return 'Missing' }
    if ([string]$entry.kind -ne 'DWord') { return "Malformed:$($entry.kind)" }
    $value = [int]$entry.value
    if ($value -eq 0 -or $value -eq 1) { return $value }
    return "Malformed:$value"
}

function Get-CtsTimeRawValue($Key, [string]$Name) {
    if ($null -eq $Key -or -not $Key.exists) { return $null }
    $entry = Get-CtsTsProp $Key.values $Name
    if ($null -eq $entry) { return $null }
    return [string]$entry.value
}

function ConvertTo-CtsServiceStartMode($Entry) {
    if ($null -eq $Entry) { return 'Invalid:missing' }
    if ([string]$Entry.kind -ne 'DWord') { return "Invalid:$($Entry.kind)" }
    switch ([int]$Entry.value) {
        0 { return 'Boot' }
        1 { return 'System' }
        2 { return 'Auto' }
        3 { return 'Manual' }
        4 { return 'Disabled' }
    }
    return "Invalid:$($Entry.value)"
}

# The marker key's presence means an activation is pending; its volatile CurrentBoot subkey is discarded at every boot.
function Get-CtsTimeSyncActivationState([string]$Path) {
    $marker = Read-CtsTimeRegistryKey $Path
    $state = if ($marker.error) { 'Unreadable' }
        elseif (-not $marker.exists) { 'None' }
        elseif (@($marker.subKeys) -contains 'CurrentBoot') { 'PendingSameBoot' }
        else { 'PendingRebooted' }
    [pscustomobject]@{
        state = $state
        error = $marker.error
        writtenUtc = Get-CtsTimeRawValue $marker 'WrittenUtc'
        reason = Get-CtsTimeRawValue $marker 'Reason'
        lastBootUpTime = Get-CtsTimeRawValue $marker 'LastBootUpTime'
    }
}

function Get-CtsTimeSourceState([string]$W32TimePath, [string]$PolicyPath, [string]$ActivationPath) {
    $errors = [System.Collections.Generic.List[string]]::new()
    $read = { param($p) $k = Read-CtsTimeRegistryKey $p; if ($k.error) { $errors.Add($k.error) }; $k }
    $localProviders = & $read "$W32TimePath\TimeProviders"
    $policyProviders = & $read "$PolicyPath\TimeProviders"
    $names = @(@($localProviders.subKeys) + @($policyProviders.subKeys) | Where-Object { $_ } | Sort-Object -Unique)
    $providers = @(foreach ($name in $names) {
        $localKey = if (@($localProviders.subKeys) -contains $name) { & $read "$W32TimePath\TimeProviders\$name" } else { $null }
        $policyKey = if (@($policyProviders.subKeys) -contains $name) { & $read "$PolicyPath\TimeProviders\$name" } else { $null }
        [pscustomobject]@{
            name = [string]$name
            localExists = [bool]($localKey -and $localKey.exists)
            policyExists = [bool]($policyKey -and $policyKey.exists)
            localEnabled = ConvertTo-CtsTimeFlag $localKey 'Enabled'
            localInputProvider = ConvertTo-CtsTimeFlag $localKey 'InputProvider'
            policyEnabled = ConvertTo-CtsTimeFlag $policyKey 'Enabled'
            policyInputProvider = ConvertTo-CtsTimeFlag $policyKey 'InputProvider'
        }
    })
    $config = & $read "$W32TimePath\Config"
    $policyConfig = & $read "$PolicyPath\Config"
    $parameters = & $read "$W32TimePath\Parameters"
    $policyParameters = & $read "$PolicyPath\Parameters"
    $policyNtpClient = & $read "$PolicyPath\TimeProviders\NtpClient"
    $activation = Get-CtsTimeSyncActivationState $ActivationPath
    if ($activation.error) { $errors.Add($activation.error) }
    [pscustomobject]@{
        w32TimeRegistryPath = $W32TimePath
        policyRegistryPath = $PolicyPath
        providers = $providers
        utilizeSslTimeData = [pscustomobject]@{
            local = ConvertTo-CtsTimeFlag $config 'UtilizeSslTimeData'
            policy = ConvertTo-CtsTimeFlag $policyConfig 'UtilizeSslTimeData'
        }
        ntp = [pscustomobject]@{
            localType = Get-CtsTimeRawValue $parameters 'Type'
            localNtpServer = Get-CtsTimeRawValue $parameters 'NtpServer'
            policyParametersType = Get-CtsTimeRawValue $policyParameters 'Type'
            policyParametersNtpServer = Get-CtsTimeRawValue $policyParameters 'NtpServer'
            policyNtpClientType = Get-CtsTimeRawValue $policyNtpClient 'Type'
            policyNtpClientNtpServer = Get-CtsTimeRawValue $policyNtpClient 'NtpServer'
        }
        activation = $activation.state
        readError = if ($errors.Count -gt 0) { $errors -join ' ' } else { $null }
    }
}

# Confirms the running service loaded the registry state (en-US w32tm output; anything unparsable fails closed).
# Some builds (seen on 10.0.26300) print no UtilizeSslTimeData line; then, only when $W32TimeRegistryPath is
# given, a readable Config\UtilizeSslTimeData DWORD 0 read here is accepted instead and recorded as the source.
function Get-CtsTimeSourceRuntime([int]$SourceWaitSeconds = 0, [string]$W32TimeRegistryPath) {
    $ErrorActionPreference = 'Continue'
    $problems = [System.Collections.Generic.List[string]]::new()
    $configuration = @(& w32tm.exe /query /configuration 2>&1 | ForEach-Object { [string]$_ })
    $configurationExit = $LASTEXITCODE
    $section = ''
    $provider = $null
    $providers = [ordered]@{}
    $sslTimeData = $null
    foreach ($line in $configuration) {
        $text = $line.Trim()
        if ($text -match '^\[(.+)\]$') { $section = $Matches[1]; $provider = $null; continue }
        if ($section -eq 'TimeProviders' -and $text -match '^(\S+) \((Local|Policy)\)$') {
            $provider = $Matches[1]
            $providers[$provider] = [pscustomobject]@{ name = $provider; enabled = $null; inputProvider = $null }
            continue
        }
        if ($text -match '^(\w+):\s*(\S+)') {
            $name = $Matches[1]; $value = $Matches[2]
            if ($section -eq 'Configuration' -and $name -eq 'UtilizeSslTimeData') { $sslTimeData = $value }
            elseif ($section -eq 'TimeProviders' -and $provider -and $name -eq 'Enabled') { $providers[$provider].enabled = $value }
            elseif ($section -eq 'TimeProviders' -and $provider -and $name -eq 'InputProvider') { $providers[$provider].inputProvider = $value }
        }
    }
    $sslTimeDataSource = if ($null -ne $sslTimeData) { 'w32tm' } else { $null }
    if ($configurationExit -eq 0 -and $providers.Count -gt 0 -and $null -eq $sslTimeData -and $W32TimeRegistryPath) {
        $sslKey = Read-CtsTimeRegistryKey "$W32TimeRegistryPath\Config"
        $sslFlag = if ($sslKey.error) { $null } else { ConvertTo-CtsTimeFlag $sslKey 'UtilizeSslTimeData' }
        if ($sslFlag -is [int] -and $sslFlag -eq 0) { $sslTimeData = '0'; $sslTimeDataSource = 'registry' }
    }
    if ($configurationExit -ne 0) { $problems.Add("w32tm /query /configuration exited with $configurationExit") }
    elseif ($providers.Count -eq 0) { $problems.Add('w32tm /query /configuration output could not be parsed') }
    elseif ($null -eq $sslTimeData) {
        $problems.Add('w32tm /query /configuration output could not be parsed (no UtilizeSslTimeData line, and no readable registry UtilizeSslTimeData DWORD 0 to fall back on)')
    }
    else {
        $ntp = Get-CtsTsProp $providers 'NtpClient'
        if (-not $ntp -or $ntp.enabled -ne '0') { $problems.Add("the running service reports NtpClient Enabled '$(if ($ntp) { $ntp.enabled })', not 0") }
        $vmic = Get-CtsTsProp $providers 'VMICTimeProvider'
        if (-not $vmic -or $vmic.enabled -ne '1' -or $vmic.inputProvider -ne '1') {
            $problems.Add('the running service does not report VMICTimeProvider as an enabled input provider')
        }
        foreach ($p in $providers.Values) {
            if ($p.name -ne 'VMICTimeProvider' -and $p.enabled -eq '1' -and $p.inputProvider -eq '1') {
                $problems.Add("the running service reports '$($p.name)' as an enabled input provider")
            }
        }
        if ($sslTimeData -ne '0') { $problems.Add("the running service reports UtilizeSslTimeData '$sslTimeData', not 0") }
    }
    $expectedSource = 'VM IC Time Synchronization Provider'
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    do {
        $source = (@(& w32tm.exe /query /source 2>&1 | ForEach-Object { [string]$_ }) -join ' ').Trim()
        $sourceExit = $LASTEXITCODE
        if ($sourceExit -eq 0 -and $source -eq $expectedSource) { break }
        if ($deadline.Elapsed.TotalSeconds -ge $SourceWaitSeconds) { break }
        Start-Sleep -Seconds 1
    } while ($true)
    if ($sourceExit -ne 0) { $problems.Add("w32tm /query /source exited with $sourceExit") }
    elseif ($source -ne $expectedSource) { $problems.Add("the running time source is '$source', not '$expectedSource'") }
    [pscustomobject]@{
        configurationExitCode = $configurationExit
        sourceExitCode = $sourceExit
        source = $source
        utilizeSslTimeData = $sslTimeData
        utilizeSslTimeDataSource = $sslTimeDataSource
        providers = @($providers.Values)
        configurationOutput = if ($problems.Count -gt 0) { $configuration -join "`n" } else { $null }
        problems = $problems.ToArray()
        passed = $problems.Count -eq 0
    }
}

# Pure evaluation of reader output. -AssumeLocalRepair evaluates the state the TimeSync setter would leave,
# so provisioning can refuse anything the setter cannot fix before it writes.
function Get-CtsTimeSourceProblems {
    param($TimeSource, [switch]$RequireRuntime, $Runtime, [switch]$AssumeLocalRepair, [switch]$IgnoreActivation)
    $problems = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $TimeSource) { $problems.Add('time-source evidence is missing'); return $problems.ToArray() }
    $readError = Get-CtsTsProp $TimeSource 'readError'
    if ($readError) { $problems.Add("the Windows Time configuration could not be read ($readError)") }
    if (-not $IgnoreActivation) {
        $activation = [string](Get-CtsTsProp $TimeSource 'activation')
        if ($activation -ne 'None') {
            $problems.Add("a time-source activation is pending or unreadable ('$activation'); a reboot and verification are required")
        }
    }
    $isPresent = { param($v) $null -ne $v -and -not ($v -is [string] -and $v -eq 'Missing') }
    $vmicEnabledInput = $false
    foreach ($provider in @(Get-CtsTsProp $TimeSource 'providers' | Where-Object { $null -ne $_ })) {
        $name = [string](Get-CtsTsProp $provider 'name')
        $localEnabled = Get-CtsTsProp $provider 'localEnabled'
        $localInput = Get-CtsTsProp $provider 'localInputProvider'
        if ($AssumeLocalRepair) {
            if ($name -eq 'NtpClient' -and (Get-CtsTsProp $provider 'localExists')) { $localEnabled = 0 }
            if ($name -eq 'VMICTimeProvider') { $localEnabled = 1; $localInput = 1 }
        }
        $enabled = @(@($localEnabled, (Get-CtsTsProp $provider 'policyEnabled')) | Where-Object { & $isPresent $_ })
        $inputs = @(@($localInput, (Get-CtsTsProp $provider 'policyInputProvider')) | Where-Object { & $isPresent $_ })
        if ($enabled.Count -eq 0 -or $inputs.Count -eq 0 -or
            @(@($enabled) + @($inputs) | Where-Object { $_ -isnot [int] }).Count -gt 0) {
            $problems.Add("time provider '$name' has a missing or malformed Enabled or InputProvider value")
            continue
        }
        $anyEnabledInput = @($enabled | Where-Object { $_ -eq 1 }).Count -gt 0 -and @($inputs | Where-Object { $_ -eq 1 }).Count -gt 0
        $allEnabledInput = @(@($enabled) + @($inputs) | Where-Object { $_ -ne 1 }).Count -eq 0
        if ($name -eq 'VMICTimeProvider') { $vmicEnabledInput = $allEnabledInput }
        elseif ($anyEnabledInput) {
            $detail = ''
            if ($name -eq 'NtpClient') {
                $ntp = Get-CtsTsProp $TimeSource 'ntp'
                $servers = @(@((Get-CtsTsProp $ntp 'localNtpServer'), (Get-CtsTsProp $ntp 'policyParametersNtpServer'),
                    (Get-CtsTsProp $ntp 'policyNtpClientNtpServer')) | Where-Object { $_ })
                if ($servers.Count -gt 0) { $detail = " (NtpServer $($servers -join ', '))" }
            }
            $problems.Add("external time source configured: '$name' is enabled as an input provider$detail")
        }
    }
    if (-not $vmicEnabledInput) { $problems.Add('VMICTimeProvider is not an enabled input provider') }
    $ssl = Get-CtsTsProp $TimeSource 'utilizeSslTimeData'
    $sslLocal = Get-CtsTsProp $ssl 'local'
    if ($AssumeLocalRepair) { $sslLocal = 0 }
    $sslValues = @(@(@('local', $sslLocal), @('policy', (Get-CtsTsProp $ssl 'policy'))) | Where-Object { & $isPresent $_[1] })
    if ($sslValues.Count -eq 0) { $problems.Add('UtilizeSslTimeData (Secure Time Seeding) is not set; the client default is enabled') }
    foreach ($entry in $sslValues) {
        if (-not ($entry[1] -is [int] -and $entry[1] -eq 0)) {
            $problems.Add("Secure Time Seeding is not disabled ($($entry[0]) UtilizeSslTimeData '$($entry[1])')")
        }
    }
    if ($RequireRuntime) {
        if ($null -eq $Runtime) { $problems.Add('runtime time-source verification evidence is missing') }
        elseif ((Get-CtsTsProp $Runtime 'passed') -ne $true) {
            $runtimeProblems = @(Get-CtsTsProp $Runtime 'problems' | Where-Object { $_ })
            if ($runtimeProblems.Count -eq 0) { $problems.Add('runtime time-source verification did not pass') }
            foreach ($p in $runtimeProblems) { $problems.Add("runtime: $p") }
        }
    }
    return $problems.ToArray()
}
'@
. ([scriptblock]::Create($script:CtsTimeSourceReaderScript))

$script:CtsClockGuestScriptText = @'
param(
    [string]$ExpectedComputerName,
    [string]$ExpectedMachineGuid,
    [string]$ExpectedTimeZoneId,
    [string]$ExpectedWindowsTimeState,
    [string]$ExpectedWindowsTimeStartMode,
    [bool]$SetClock,
    [long]$TargetUtcTicks,
    [bool]$VerifyTimeSourceRuntime,
    [string]$W32TimeRegistryPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time',
    [string]$PolicyRegistryPath = 'HKLM:\SOFTWARE\Policies\Microsoft\W32Time',
    [string]$ActivationRegistryPath = 'HKLM:\SOFTWARE\ctsReliability\TimeSyncActivation'
)
$ErrorActionPreference = 'Stop'
# Receive edge: everything below, including all guest reads, is inside the guest interval.
$receiveUtc = [DateTimeOffset]::UtcNow
$receiveTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()

#CtsTimeSourceReader

function Get-ClockGuestState {
    $service = Get-Service -Name W32Time
    if (-not $service) { throw 'The Windows Time service state is unavailable.' }
    $serviceKey = Read-CtsTimeRegistryKey $W32TimeRegistryPath
    if ($serviceKey.error) { throw "The Windows Time service start mode is unavailable: $($serviceKey.error)" }
    [pscustomobject]@{
        computerName = $env:COMPUTERNAME
        machineGuid = [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid
        timeZoneId = (Get-TimeZone).Id
        windowsTimeState = [string]$service.Status
        windowsTimeStartMode = ConvertTo-CtsServiceStartMode (Get-CtsTsProp $serviceKey.values 'Start')
        timeSource = Get-CtsTimeSourceState -W32TimePath $W32TimeRegistryPath -PolicyPath $PolicyRegistryPath `
            -ActivationPath $ActivationRegistryPath
    }
}

$state = Get-ClockGuestState
if ($ExpectedComputerName -and $state.computerName -cne $ExpectedComputerName) {
    throw "Guest identity mismatch: expected '$ExpectedComputerName', found '$($state.computerName)'."
}
if ($ExpectedMachineGuid -and $state.machineGuid -cne $ExpectedMachineGuid) {
    throw "Guest machine identity mismatch for '$ExpectedComputerName'."
}
$runtime = if ($VerifyTimeSourceRuntime) { Get-CtsTimeSourceRuntime -W32TimeRegistryPath $W32TimeRegistryPath } else { $null }
if ($SetClock) {
    if ($state.timeZoneId -cne $ExpectedTimeZoneId -or
        $state.windowsTimeState -cne $ExpectedWindowsTimeState -or
        $state.windowsTimeStartMode -cne $ExpectedWindowsTimeStartMode) {
        throw "Guest time zone or Windows Time policy changed for '$ExpectedComputerName'; no correction was applied."
    }
    $timeSourceProblems = @(Get-CtsTimeSourceProblems -TimeSource $state.timeSource)
    if ($timeSourceProblems.Count -gt 0) {
        throw "Guest time source is not Hyper-V only for '$ExpectedComputerName'; no correction was applied: $($timeSourceProblems -join '; ')"
    }
    # Compensate for the guest's own time between the receive edge and Set-Date.
    $elapsedTicks = [long](([Diagnostics.Stopwatch]::GetTimestamp() - $receiveTimestamp) *
        [TimeSpan]::TicksPerSecond / [Diagnostics.Stopwatch]::Frequency)
    $targetUtc = [DateTime]::new($TargetUtcTicks, [DateTimeKind]::Utc).AddTicks($elapsedTicks)
    # Convert on the guest so its own time-zone and DST rules are honored.
    Set-Date -Date $targetUtc.ToLocalTime() -ErrorAction Stop | Out-Null
}
$identity = [ordered]@{
    computerName = $state.computerName
    machineGuid = $state.machineGuid
    timeZoneId = $state.timeZoneId
    windowsTimeState = $state.windowsTimeState
    windowsTimeStartMode = $state.windowsTimeStartMode
}
$before = [ordered]@{}; foreach ($k in $identity.Keys) { $before[$k] = $identity[$k] }
$before.utc = $receiveUtc.ToString('o')
$after = [ordered]@{}; foreach ($k in $identity.Keys) { $after[$k] = $identity[$k] }
$after.timeSource = $state.timeSource
# Send edge: the last statements before the result.
$sendTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()
$sendUtc = [DateTimeOffset]::UtcNow
$after.utc = $sendUtc.ToString('o')
[pscustomobject]@{
    before = [pscustomobject]$before
    after = [pscustomobject]$after
    monotonicGuestMilliseconds = ($sendTimestamp - $receiveTimestamp) * 1000.0 / [Diagnostics.Stopwatch]::Frequency
    timeSourceRuntime = $runtime
}
'@
$script:CtsClockGuestScript = [scriptblock]::Create(
    $script:CtsClockGuestScriptText.Replace('#CtsTimeSourceReader', $script:CtsTimeSourceReaderScript))

function Get-CtsClockOffsetMeasurement {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][DateTimeOffset]$HostSendUtc,
        [Parameter(Mandatory)][DateTimeOffset]$GuestReceiveUtc,
        [Parameter(Mandatory)][DateTimeOffset]$GuestSendUtc,
        [Parameter(Mandatory)][DateTimeOffset]$HostReceiveUtc,
        [double]$MonotonicHostMilliseconds = -1,
        [double]$MonotonicGuestMilliseconds = -1,
        [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy'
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
        if ($Policy -eq 'Baseline') {
            return [pscustomobject]@{
                OffsetMilliseconds = $null; UncertaintyMilliseconds = $null; NetworkDelayMilliseconds = $networkDelay
                MeasurementStatus = 'Unavailable'; reason = 'Clock sample timestamps are inconsistent; offset is unknown.'
            }
        }
        throw 'Clock sample timestamps are inconsistent; offset is unknown.'
    }
    $networkDelay = [Math]::Max(0, $networkDelay)
    $offset = (($GuestReceiveUtc - $HostSendUtc).TotalMilliseconds +
        ($GuestSendUtc - $HostReceiveUtc).TotalMilliseconds) / 2
    [pscustomobject]@{
        OffsetMilliseconds = if ($Policy -eq 'Baseline') { $offset } else { [Math]::Round($offset, 3) }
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

function Get-CtsClockHostSyncAgeSeconds([double]$ReportedAgeSeconds, [long]$QueryStarted) {
    return $ReportedAgeSeconds + (([Diagnostics.Stopwatch]::GetTimestamp() - $QueryStarted) / [Diagnostics.Stopwatch]::Frequency)
}

function Assert-CtsClockHostHealthFresh($Health, [long]$QueryStarted) {
    if ((Get-CtsClockHostSyncAgeSeconds $Health.lastGoodSyncAgeSeconds $QueryStarted) -gt $Health.maxSyncAgeSeconds) {
        throw 'Host Windows Time last good synchronization is too old.'
    }
}

function Get-CtsClockHostHealth {
    [CmdletBinding()]
    param([switch]$RequireHealthy, [ref]$QueryStarted,
        [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy')

    if ($Policy -eq 'Baseline') {
        # External synchronization is diagnostic only for host-relative baseline alignment.
        $diagnostic = [ordered]@{
            capturedUtc = [DateTimeOffset]::UtcNow.ToString('o')
            synchronizationState = 'NotRequired'; source = $null; status = $null
            sourceExitCode = $null; statusExitCode = $null; reason = $null; externalAccuracyProven = $false
        }
        try {
            $diagnostic.source = (@(& w32tm.exe /query /source 2>&1) -join [Environment]::NewLine).Trim()
            $diagnostic.sourceExitCode = $LASTEXITCODE
            $diagnostic.status = (@(& w32tm.exe /query /status /verbose 2>&1) -join [Environment]::NewLine).Trim()
            $diagnostic.statusExitCode = $LASTEXITCODE
            if ($diagnostic.sourceExitCode -ne 0 -or $diagnostic.statusExitCode -ne 0 -or
                -not $diagnostic.source -or -not $diagnostic.status) {
                $diagnostic.synchronizationState = 'Unavailable'
                $diagnostic.reason = 'External time-health diagnostics are unavailable; external synchronization is not required.'
            }
        } catch {
            $diagnostic.synchronizationState = 'Unavailable'
            $diagnostic.reason = 'External time-health diagnostics could not be queried; external synchronization is not required.'
        }
        return [pscustomobject]$diagnostic
    }

    # Charge the entire query interval to the reported age to avoid underestimating it.
    $started = [Diagnostics.Stopwatch]::GetTimestamp()
    try {
        $sourceOutput = @(& w32tm.exe /query /source 2>&1)
        $sourceExit = $LASTEXITCODE
        $statusOutput = @(& w32tm.exe /query /status /verbose 2>&1)
        $statusExit = $LASTEXITCODE
    } catch {
        throw 'Host Windows Time health is unavailable (W32Time query failed).'
    }
    $source = ($sourceOutput -join [Environment]::NewLine).Trim()
    $status = ($statusOutput -join [Environment]::NewLine).Trim()
    if ($sourceExit -ne 0 -or $statusExit -ne 0 -or -not $source -or -not $status -or
        @($sourceOutput + $statusOutput | Where-Object { $_ -isnot [string] }).Count -ne 0) {
        throw 'Host Windows Time health is unavailable (W32Time query failed or returned no usable output).'
    }
    $invalidStatus = 'Host Windows Time source or verbose status is missing, ambiguous, or cannot be interpreted.'
    if ($source -match '[\p{Cc}\p{Zl}\p{Zp}]') { throw $invalidStatus }
    $code = '^([0-9]+)(?:[ \t]+\([^\r\n]*\))?$'
    $patterns = [ordered]@{
        'Source' = '^([^\p{Cc}\p{Zl}\p{Zp}]+)$'
        'Leap Indicator' = '^([0-9]+)(?:[ \t]*\([^\r\n]*\))?$'
        'Stratum' = $code
        'State Machine' = $code
        'Last Sync Error' = $code
        'Poll Interval' = '^[0-9]+[ \t]+\(([0-9]+)s\)$'
        'Time since Last Good Sync Time' = '^([0-9]+(?:\.[0-9]+)?)s$'
        'Phase Offset' = '^([+-]?[0-9]+(?:\.[0-9]+)?)s$'
    }
    $fields = @{}
    foreach ($label in $patterns.Keys) {
        $lines = [regex]::Matches($status, '(?im)^[ \t]*' + [regex]::Escape($label) + '[ \t]*:([^\r\n]*)')
        if ($lines.Count -ne 1) { throw $invalidStatus }
        $value = [regex]::Match($lines[0].Groups[1].Value.Trim(), $patterns[$label])
        if (-not $value.Success) { throw $invalidStatus }
        $fields[$label] = $value.Groups[1].Value
    }
    if ($fields['Source'] -cne $source) { throw 'Host Windows Time source and verbose status source disagree.' }
    $culture = [Globalization.CultureInfo]::InvariantCulture
    foreach ($label in 'Leap Indicator', 'Stratum', 'State Machine', 'Last Sync Error', 'Poll Interval') {
        $number = [uint32]0
        if (-not [uint32]::TryParse($fields[$label], [Globalization.NumberStyles]::None, $culture, [ref]$number)) {
            throw $invalidStatus
        }
        $fields[$label] = $number
    }
    $age = 0.0
    if ($fields['Poll Interval'] -eq 0 -or
        -not [double]::TryParse($fields['Time since Last Good Sync Time'], [Globalization.NumberStyles]::AllowDecimalPoint, $culture, [ref]$age) -or
        [double]::IsInfinity($age) -or [double]::IsNaN($age)) {
        throw $invalidStatus
    }
    $phaseOffsetSeconds = 0.0
    $phaseStyles = [Globalization.NumberStyles]::AllowLeadingSign -bor [Globalization.NumberStyles]::AllowDecimalPoint
    if (-not [double]::TryParse($fields['Phase Offset'], $phaseStyles, $culture, [ref]$phaseOffsetSeconds)) {
        throw $invalidStatus
    }
    $phaseOffsetMilliseconds = $phaseOffsetSeconds * 1000.0
    if ([double]::IsInfinity($phaseOffsetMilliseconds) -or [double]::IsNaN($phaseOffsetMilliseconds)) { throw $invalidStatus }

    $ageLimit = [Math]::Min(2.0 * $fields['Poll Interval'], 2048.0)
    $reason = if ($source -match '^(Local CMOS Clock|Free-running System Clock)$') {
        'Host Windows Time uses a local or free-running source.'
    } elseif ($source -ine 'time.windows.com,0x9') {
        'Host Windows Time source is not the approved time.windows.com,0x9 source.'
    } elseif ($fields['Leap Indicator'] -gt 2 -or $fields['Stratum'] -lt 1 -or $fields['Stratum'] -gt 15 -or
        $fields['State Machine'] -notin @(1, 2) -or $fields['Last Sync Error'] -ne 0) {
        'Host Windows Time does not report a healthy synchronization state.'
    } elseif ((Get-CtsClockHostSyncAgeSeconds $age $started) -gt $ageLimit) {
        'Host Windows Time last good synchronization is too old.'
    } elseif ([Math]::Abs($phaseOffsetMilliseconds) -gt 100.0) {
        'Host Windows Time phase offset exceeds 100 ms.'
    }
    if ($RequireHealthy -and $reason) { throw $reason }
    if ($PSBoundParameters.ContainsKey('QueryStarted')) { $QueryStarted.Value = $started }
    [pscustomobject]@{
        capturedUtc = [DateTimeOffset]::UtcNow.ToString('o')
        source = $source
        leapIndicator = $fields['Leap Indicator']
        stratum = $fields['Stratum']
        stateMachine = $fields['State Machine']
        holdAccepted = (-not $reason -and $fields['State Machine'] -eq 1)
        lastSyncError = $fields['Last Sync Error']
        lastGoodSyncAgeSeconds = $age
        phaseOffsetMilliseconds = $phaseOffsetMilliseconds
        pollIntervalSeconds = $fields['Poll Interval']
        maxSyncAgeSeconds = $ageLimit
        synchronizationState = if ($reason) { 'Unsynchronized' } else { 'Synchronized' }
        reason = $reason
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
        [switch]$VerifyTimeSourceRuntime,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy'
    )
    if ($SetClock -and $Policy -ne 'Legacy') { throw 'Baseline policy cannot set a guest clock.' }
    $job = $null
    try {
        $arguments = @(
            $ExpectedComputerName, $ExpectedMachineGuid, $ExpectedTimeZoneId,
            $ExpectedWindowsTimeState, $ExpectedWindowsTimeStartMode,
            [bool]$SetClock, $TargetUtcTicks, [bool]$VerifyTimeSourceRuntime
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
        if (-not $completed) {
            $null = Stop-Job -Job $job -ErrorAction SilentlyContinue
            if ($SetClock) {
                return [pscustomobject]@{ outcome = 'Unknown'; reason = "Clock command did not complete within $TimeoutSeconds seconds; guest clock outcome is unknown." }
            }
            throw "Guest clock observation did not complete within $TimeoutSeconds seconds."
        }
        if ($job.State -ne 'Completed') {
            # A job that ended early (for example a guest-side throw) is a failure, not a timeout; keep its reason.
            $failure = @($job.ChildJobs | ForEach-Object { $_.JobStateInfo.Reason } | Where-Object { $_ }) | Select-Object -First 1
            $detail = if ($failure) { $failure.Message } else { "the job ended in state '$($job.State)'" }
            $null = Stop-Job -Job $job -ErrorAction SilentlyContinue
            if ($SetClock) {
                return [pscustomobject]@{ outcome = 'Unknown'; reason = "Clock command failed: $detail; guest clock outcome is unknown." }
            }
            throw "Guest clock observation failed: $detail"
        }
        $data = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($data.Count -ne 1 -or -not (Get-CtsTsProp $data[0] 'after') -or
            ($Policy -ne 'Baseline' -and -not (Get-CtsTsProp $data[0] 'before'))) {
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

function Get-CtsClockObservationCandidate {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$ExpectedComputerName,
        [string]$ExpectedMachineGuid,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [switch]$VerifyTimeSourceRuntime,
        [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy'
    )
    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    $hostSendMonotonicTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()
    $hostSend = [DateTimeOffset]::UtcNow
    $operation = @{
        GuestSession = $GuestSession; ExpectedComputerName = $ExpectedComputerName
        ExpectedMachineGuid = $ExpectedMachineGuid; TimeoutSeconds = $TimeoutSeconds
    }
    if ($VerifyTimeSourceRuntime) { $operation.VerifyTimeSourceRuntime = $true }
    if ($Policy -eq 'Baseline') { $operation.Policy = $Policy }
    $result = Invoke-CtsClockGuestOperation @operation
    $hostReceiveMonotonicTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()
    $hostReceive = [DateTimeOffset]::UtcNow
    $stopwatch.Stop()
    if ($result.outcome -ne 'Completed') { throw $result.reason }
    $state = $result.data.after
    if ($state.computerName -cne $ExpectedComputerName) { throw "Guest identity mismatch for '$ExpectedComputerName'." }
    if ($ExpectedMachineGuid -and $state.machineGuid -cne $ExpectedMachineGuid) { throw "Guest machine identity mismatch for '$ExpectedComputerName'." }
    if ($Policy -eq 'Baseline') {
        $sample = [pscustomobject]@{
            hostSendUtc = $hostSend.ToString('o'); hostReceiveUtc = $hostReceive.ToString('o')
            hostSendMonotonicTimestamp = $hostSendMonotonicTimestamp
            hostReceiveMonotonicTimestamp = $hostReceiveMonotonicTimestamp
            guestReceiveUtc = Get-CtsTsProp (Get-CtsTsProp $result.data 'before') 'utc'
            guestSendUtc = Get-CtsTsProp $result.data.after 'utc'
            monotonicHostMilliseconds = $stopwatch.Elapsed.TotalMilliseconds
            monotonicGuestMilliseconds = Get-CtsTsProp $result.data 'monotonicGuestMilliseconds'
            guestState = $state; measurementStatus = 'Unavailable'
            offsetMilliseconds = $null; uncertaintyMilliseconds = $null; networkDelayMilliseconds = $null
            reason = 'Clock timing is missing or invalid; offset is unknown.'
        }
        $receive = [DateTimeOffset]::MinValue
        $send = [DateTimeOffset]::MinValue
        $elapsed = [double]::NaN
        if ([DateTimeOffset]::TryParse([string]$sample.guestReceiveUtc, [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::RoundtripKind, [ref]$receive) -and
            [DateTimeOffset]::TryParse([string]$sample.guestSendUtc, [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::RoundtripKind, [ref]$send) -and
            $null -ne $sample.monotonicGuestMilliseconds -and
            [double]::TryParse([string]$sample.monotonicGuestMilliseconds, [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture, [ref]$elapsed)) {
            $measurement = Get-CtsClockOffsetMeasurement -HostSendUtc $hostSend -HostReceiveUtc $hostReceive `
                -GuestReceiveUtc $receive -GuestSendUtc $send -MonotonicHostMilliseconds $stopwatch.Elapsed.TotalMilliseconds `
                -MonotonicGuestMilliseconds $elapsed -Policy Baseline
            $sample.offsetMilliseconds = $measurement.OffsetMilliseconds
            $sample.uncertaintyMilliseconds = $measurement.UncertaintyMilliseconds
            $sample.networkDelayMilliseconds = $measurement.NetworkDelayMilliseconds
            if ((Get-CtsTsProp $measurement 'MeasurementStatus') -eq 'Unavailable') {
                $sample.reason = $measurement.reason
            } else {
                $sample.measurementStatus = 'Available'
                $sample.reason = $null
            }
        }
        return [pscustomobject]@{
            Observation = $sample; TimeSourceRuntime = Get-CtsTsProp $result.data 'timeSourceRuntime'
        }
    }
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
        Observation = [pscustomobject]@{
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
        TimeSourceRuntime = Get-CtsTsProp $result.data 'timeSourceRuntime'
    }
}

# Policy and time-source fields every candidate of one observation must share.
function Get-CtsClockGuestPolicyKey {
    param($State)
    $key = [ordered]@{}
    foreach ($name in 'computerName', 'machineGuid', 'timeZoneId', 'windowsTimeState', 'windowsTimeStartMode', 'timeSource') {
        $key[$name] = Get-CtsTsProp $State $name
    }
    return ConvertTo-Json -InputObject $key -Depth 10 -Compress
}

# Takes $script:CtsClockObservationSampleCount back-to-back samples and returns the one with the smallest
# uncertainty (latest host send on a tie). Every candidate must be valid; the first bad one throws.
function Get-CtsClockObservation {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$ExpectedComputerName,
        [string]$ExpectedMachineGuid,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [switch]$VerifyTimeSourceRuntime,
        [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy'
    )
    $candidates = [System.Collections.Generic.List[object]]::new()
    $policyKey = $null
    $runtime = $null
    $policyOptions = @{}
    if ($Policy -eq 'Baseline') { $policyOptions.Policy = $Policy }
    for ($i = 0; $i -lt $script:CtsClockObservationSampleCount; $i++) {
        $verify = $VerifyTimeSourceRuntime -and $i -eq 0
        $candidate = Get-CtsClockObservationCandidate -GuestSession $GuestSession -ExpectedComputerName $ExpectedComputerName `
            -ExpectedMachineGuid $ExpectedMachineGuid -TimeoutSeconds $TimeoutSeconds -VerifyTimeSourceRuntime:$verify @policyOptions
        $sample = $candidate.Observation
        if ($verify) {
            # Validated before selection and kept apart from the timing sample, so selection cannot drop it.
            Assert-CtsClockGuestTimeSource -State $sample.guestState -VmName $ExpectedComputerName `
                -RequireRuntime -Runtime $candidate.TimeSourceRuntime
            $runtime = [pscustomobject]@{
                candidateIndex = 1
                hostSendMonotonicTimestamp = $sample.hostSendMonotonicTimestamp
                hostReceiveMonotonicTimestamp = $sample.hostReceiveMonotonicTimestamp
                result = $candidate.TimeSourceRuntime
            }
        }
        $key = Get-CtsClockGuestPolicyKey -State $sample.guestState
        if ($i -eq 0) { $policyKey = $key }
        elseif ($key -cne $policyKey) {
            throw "Guest identity, Windows Time policy or time source changed between clock samples for '$ExpectedComputerName'."
        }
        $candidates.Add($sample)
    }
    $selected = $candidates[0]
    foreach ($candidate in $candidates) {
        if ($Policy -eq 'Baseline') {
            if ($candidate.measurementStatus -ne 'Available') { continue }
            if ($selected.measurementStatus -ne 'Available') { $selected = $candidate; continue }
        }
        if ($candidate.uncertaintyMilliseconds -lt $selected.uncertaintyMilliseconds -or
            ($candidate.uncertaintyMilliseconds -eq $selected.uncertaintyMilliseconds -and
                $candidate.hostSendMonotonicTimestamp -gt $selected.hostSendMonotonicTimestamp)) {
            $selected = $candidate
        }
    }
    if ($Policy -eq 'Baseline') {
        # Keep separate objects: adding the burst to the selected candidate would create a JSON cycle.
        $selected = $selected.PSObject.Copy()
        $selected | Add-Member -NotePropertyName candidates -NotePropertyValue $candidates.ToArray() -Force
    }
    $selected | Add-Member -NotePropertyName sampleCount -NotePropertyValue $candidates.Count -Force
    $selected | Add-Member -NotePropertyName candidateNetworkDelaysMilliseconds `
        -NotePropertyValue @($candidates | ForEach-Object { $_.networkDelayMilliseconds }) -Force
    if ($VerifyTimeSourceRuntime) {
        $selected | Add-Member -NotePropertyName timeSourceRuntime -NotePropertyValue $runtime -Force
    }
    return $selected
}

# Guests may use only the Hyper-V time provider: no other input provider, Secure Time Seeding off, and no
# pending activation. With -RequireRuntime, the running service must also confirm it (no "when present" path).
function Assert-CtsClockGuestTimeSource {
    param(
        [Parameter(Mandatory)]$State,
        [Parameter(Mandatory)][string]$VmName,
        [switch]$RequireRuntime,
        $Runtime
    )
    $problems = @(Get-CtsTimeSourceProblems -TimeSource (Get-CtsTsProp $State 'timeSource') `
        -RequireRuntime:$RequireRuntime -Runtime $Runtime)
    if ($problems.Count -gt 0) {
        throw "Guest '$VmName' time source is not Hyper-V only: $($problems -join '; '). Only VMICTimeProvider is allowed, Secure Time Seeding must be off, and a pending time-source activation needs a reboot and verification."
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
    Assert-CtsClockGuestTimeSource -State $State -VmName $ApprovedTarget.vmName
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
            $sample = Get-CtsClockObservation -GuestSession $guestSession -ExpectedComputerName $vm.ComputerName `
                -TimeoutSeconds $TimeoutSeconds -VerifyTimeSourceRuntime
            $state = $sample.guestState
            if (-not $state.machineGuid) { throw "Guest machine identity is unavailable for '$($vm.Name)'." }
            if (-not $live.timeSyncEnabled) {
                throw "Hyper-V Time Synchronization is disabled for '$($live.name)'; the guest must use the Hyper-V time provider."
            }
            if ($state.windowsTimeState -cne 'Running' -or $state.windowsTimeStartMode -cne 'Auto') {
                throw "W32Time must be Automatic and Running so the Hyper-V time provider is active on '$($live.name)' (found $($state.windowsTimeState)/$($state.windowsTimeStartMode))."
            }
            $runtime = Get-CtsTsProp $sample 'timeSourceRuntime'
            Assert-CtsClockGuestTimeSource -State $state -VmName $live.name -RequireRuntime `
                -Runtime $(if ($runtime) { $runtime.result } else { $null })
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
                guestTimeSource = [ordered]@{
                    registry = Get-CtsTsProp $state 'timeSource'
                    runtime = $runtime
                }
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
    Open-CtsClockTargets -Approved $Approved -Definition $Definition -TimeoutSeconds $TimeoutSeconds
}

function Get-CtsClockValidationTargets {
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)]$Topology)

    $journal = Get-CtsOwnershipJournal -Definition $Definition
    if ($journal.labId -isnot [string] -or
        ($journal.schemaVersion -isnot [int] -and $journal.schemaVersion -isnot [long]) -or
        $journal.schemaVersion -ne 1 -or @($Topology.Vms).Count -ne $Definition.vm.count) {
        throw 'Cannot validate VM ownership for the declared lab topology.'
    }
    $records = @($journal.resources)
    $ids = [Collections.Generic.HashSet[guid]]::new()
    foreach ($vm in $Topology.Vms) {
        $matches = @($records | Where-Object { $_ -and $_.kind -eq 'VM' -and $_.name -eq $vm.Name })
        $id = [guid]::Empty
        if ($matches.Count -ne 1 -or $matches[0].kind -isnot [string] -or
            $matches[0].name -isnot [string] -or $matches[0].id -isnot [string] -or
            -not [guid]::TryParse($matches[0].id, [ref]$id) -or $id -eq [guid]::Empty -or -not $ids.Add($id)) {
            throw "Expected one unique provisioning journal VM ID for '$($vm.Name)'."
        }
        $live = Get-CtsClockHyperVTarget -Vm $vm -ExpectedVmName $vm.Name
        if ([guid]$live.id -ne $id -or -not $live.timeSyncEnabled) {
            throw "Hyper-V VM identity or enabled Time Synchronization does not match the requirements for '$($vm.Name)'."
        }
        [pscustomobject]@{ Vm = $vm; Live = $live; Id = $id }
    }
}

function Close-CtsBaselineClockSessions {
    param(
        [AllowEmptyCollection()][object[]]$Targets,
        [AllowEmptyCollection()][System.Collections.Generic.List[string]]$Failures
    )
    foreach ($target in $Targets) {
        if ($target.Session -and $target.Session.Session) {
            $prefix = "Guest session cleanup failed for '$($target.Vm.Name)'"
            try {
                Remove-PSSession -Session $target.Session.Session -ErrorAction Stop 2>&1 | ForEach-Object {
                    if ($_ -is [System.Management.Automation.ErrorRecord]) {
                        $Failures.Add("${prefix}: $($_.Exception.Message)")
                    }
                }
            } catch {
                $Failures.Add("${prefix}: $($_.Exception.Message)")
            }
        }
    }
}

function Open-CtsClockTargets {
    param(
        $Approved,
        [Parameter(Mandatory)]$Definition,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [ValidateNotNull()][pscredential]$Credential,
        [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy',
        [AllowEmptyCollection()][System.Collections.Generic.List[string]]$CleanupFailures = [System.Collections.Generic.List[string]]::new()
    )
    if ($Approved -and $Policy -ne 'Legacy') { throw 'Approved clock plans require Legacy policy.' }
    $policyOptions = @{}
    if ($Policy -eq 'Baseline') { $policyOptions.Policy = $Policy }
    $hostIdentity = Get-CtsClockHostIdentity
    if ($Approved) { Assert-CtsClockHostPolicy -Current $hostIdentity -Approved $Approved.Plan.host }
    $hostHealth = Get-CtsClockHostHealth -RequireHealthy @policyOptions
    if ($Approved -and $hostHealth.source -cne $Approved.Plan.hostTimeHealth.source) {
        throw 'Current host time source differs from the approved plan.'
    }
    $topology = if ($Approved) { $Approved.Topology } else {
        Get-CtsLabTopology -Definition $Definition -VmCount $Definition.vm.count
    }
    $validationTargets = @(if (-not $Approved) {
        # Materialize the entire ownership preflight before retrieving credentials or opening a session.
        Get-CtsClockValidationTargets -Definition $Definition -Topology $topology
    })
    $useExplicitCredential = $PSBoundParameters.ContainsKey('Credential')
    if (-not $useExplicitCredential) {
        $Credential = Get-CtsStoredCredential -Target $Definition.guest.credentialTarget
    }
    $opened = [System.Collections.Generic.List[object]]::new()
    try {
        for ($i = 0; $i -lt $topology.Vms.Count; $i++) {
            $vm = $topology.Vms[$i]
            $baseline = if ($Approved) { @($Approved.Plan.targets | Where-Object vmName -CEQ $vm.Name)[0] }
            if ($Approved) {
                $live = Get-CtsClockHyperVTarget -Vm $vm -ExpectedVmName $vm.Name
                if ($live.id -cne $baseline.vmId -or $live.timeSyncEnabled -ne [bool]$baseline.hyperVTimeSyncEnabled) {
                    throw "Hyper-V VM identity or time-synchronization policy changed for '$($vm.Name)'."
                }
                $guestSession = New-CtsGuestSession -VMName $live.name -Channel Direct -Credential $Credential
            } else {
                $target = $validationTargets[$i]
                $live = $target.Live
                try {
                    $session = New-PSSession -VMId $target.Id -Credential $Credential -ErrorAction Stop
                } catch {
                    if (-not $useExplicitCredential) { throw }
                    # Remoting errors may include the supplied account name.
                    throw "Could not open the guest clock validation session for '$($vm.Name)'."
                }
                $guestSession = [pscustomobject]@{ VMName = $vm.Name; Target = $vm.Name; Channel = 'Direct'; Session = $session; LogPath = '' }
            }
            $item = [pscustomobject]@{ Vm = $vm; Live = $live; Approved = $baseline; Session = $guestSession }
            $opened.Add($item)
            $expectedGuid = if ($baseline) { $baseline.guestMachineGuid }
            $observation = Get-CtsClockObservation -GuestSession $guestSession -ExpectedComputerName $vm.ComputerName `
                -ExpectedMachineGuid $expectedGuid -TimeoutSeconds $TimeoutSeconds -VerifyTimeSourceRuntime @policyOptions
            $state = $observation.guestState
            if (-not $baseline) {
                if (-not $state.machineGuid -or -not $state.timeZoneId) {
                    throw "Guest machine identity or time zone is unavailable for '$($vm.Name)'."
                }
                # The setup observation pins guest identity and time zone only for this check.
                $baseline = [pscustomobject]@{
                    vmName = $vm.Name
                    guestComputerName = $vm.ComputerName
                    guestMachineGuid = $state.machineGuid
                    timeZoneId = $state.timeZoneId
                    windowsTimeState = 'Running'
                    windowsTimeStartMode = 'Auto'
                }
                $item.Approved = $baseline
            }
            Assert-CtsClockGuestPolicy -State $state -ApprovedTarget $baseline
            $runtime = Get-CtsTsProp $observation 'timeSourceRuntime'
            Assert-CtsClockGuestTimeSource -State $state -VmName $vm.Name -RequireRuntime `
                -Runtime $(if ($runtime) { $runtime.result } else { $null })
            $item | Add-Member -NotePropertyName Observation -NotePropertyValue $observation -Force
        }
        if ($Approved) {
            if ($opened.Count -ne $Approved.Topology.Vms.Count) { throw 'Not every approved guest was reached.' }
        } elseif ($opened.Count -ne $Definition.vm.count) {
            throw 'Not every declared guest was reached.'
        }
        Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $hostIdentity
        $finalHostHealth = Get-CtsClockHostHealth -RequireHealthy @policyOptions
        if ($Policy -ne 'Baseline' -and $finalHostHealth.source -cne $hostHealth.source) { throw 'Host time source changed while validating guests.' }
        [pscustomobject]@{ HostIdentity = $hostIdentity; HostHealth = $finalHostHealth; Targets = @($opened.ToArray()) }
    }
    catch {
        if ($Policy -eq 'Baseline') {
            Close-CtsBaselineClockSessions -Targets $opened.ToArray() -Failures $CleanupFailures
        } else {
            foreach ($item in $opened) {
                if ($item.Session -and $item.Session.Session) { Remove-PSSession -Session $item.Session.Session -ErrorAction SilentlyContinue }
            }
        }
        throw
    }
}

function Write-CtsClockEvidence {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Evidence,
        [switch]$Create,
        $ValidationDefinition
    )
    $ErrorActionPreference = 'Stop'
    $fullPath = if ($ValidationDefinition) {
        Assert-CtsClockValidationEvidencePath -Path $Path -Definition $ValidationDefinition
    } else { Resolve-CtsClockPath -Path $Path }
    $directory = Split-Path -Parent $fullPath
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        if ($ValidationDefinition) {
            $null = [IO.Directory]::CreateDirectory($directory)
            $null = Assert-CtsClockValidationEvidencePath -Path $fullPath -Definition $ValidationDefinition
        } else {
            $null = New-Item -ItemType Directory -Path $directory -Force -ErrorAction Stop
        }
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
    if ($ValidationDefinition) {
        $null = Assert-CtsClockValidationEvidencePath -Path $temporary -Definition $ValidationDefinition
    }
    $stream = [IO.File]::Open($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    $retryDelaysMs = @(25, 50, 75, 100)
    for ($attempt = 0; $attempt -le $retryDelaysMs.Count; $attempt++) {
        if ($ValidationDefinition) {
            $null = Assert-CtsClockValidationEvidencePath -Path $temporary -Definition $ValidationDefinition
            $null = Assert-CtsClockValidationEvidencePath -Path $fullPath -Definition $ValidationDefinition
        }
        try {
            if ([IO.File]::Exists($fullPath)) {
                # PowerShell converts $null to an empty string for a [string] argument; NullString passes a real null (no backup).
                [IO.File]::Replace($temporary, $fullPath, [NullString]::Value)
            } else {
                [IO.File]::Move($temporary, $fullPath)
            }
            return
        }
        catch {
            $transient = $false
            for ($candidate = $_.Exception; $null -ne $candidate; $candidate = $candidate.InnerException) {
                if (($candidate -is [IO.IOException] -or $candidate -is [UnauthorizedAccessException]) -and
                    (([int64]$candidate.HResult -band 0xFFFFFFFFL) -in @(0x80070020L, 0x80070021L, 0x80070005L))) {
                    $transient = $true
                    break
                }
            }
            if (-not $transient -or $attempt -ge $retryDelaysMs.Count) { throw }
            [Threading.Thread]::Sleep($retryDelaysMs[$attempt])
        }
    }
}

function Resolve-CtsClockValidationLocalPath {
    param([Parameter(Mandatory)][string]$Path)

    $provider = $null
    $drive = $null
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref]$provider, [ref]$drive)
    if ($provider.Name -ne 'FileSystem' -or $resolved -notmatch '^[A-Za-z]:\\' -or
        $resolved.Substring(2) -match '[:*?"<>|\x00-\x1f]') {
        throw 'Planless clock paths must resolve to literal paths on a local drive.'
    }
    $fullPath = [IO.Path]::GetFullPath($resolved)
    $root = [IO.Path]::GetPathRoot($fullPath)
    $ambiguous = $resolved.Substring(3).Split('\') | Where-Object { $_ -notin '.', '..' -and $_ -match '[. ]$' }
    if ([IO.DriveInfo]::new($root).DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable) -or $ambiguous -or
        $fullPath.Substring($root.Length) -match '(?:^|\\)(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3])(?: *\.|\\|$)') {
        throw 'Planless clock paths must use unambiguous names on a local drive.'
    }
    return $fullPath
}

function Get-CtsClockValidationPathItem {
    param([string]$Path, [switch]$Directory)

    try { $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop }
    catch [System.Management.Automation.ItemNotFoundException] { return }
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Planless clock path '$Path' cannot traverse a reparse point."
    }
    if ($Directory -and -not $item.PSIsContainer) { throw "Planless clock path '$Path' is not a directory." }
    if (-not $Directory -and $item.PSIsContainer) { throw "Planless clock file path '$Path' is a directory." }
    return $item
}

function Get-CtsClockValidationPathIdentity {
    param([Parameter(Mandatory)][string]$Path, [switch]$Directory)

    $root = [IO.Path]::GetPathRoot($Path)
    $components = @($Path.Substring($root.Length).Split('\') | Where-Object { $_ })
    $current = $root
    $existing = $null
    $suffix = @()
    for ($i = 0; $i -le $components.Count; $i++) {
        if ($i -gt 0) { $current = [IO.Path]::Combine($current, $components[$i - 1]) }
        $isDirectory = $Directory -or $i -lt $components.Count
        if (-not (Get-CtsClockValidationPathItem -Path $current -Directory:$isDirectory)) {
            if ($i -eq 0) { throw "Cannot inspect planless clock path root '$root'." }
            $suffix = @($components[($i - 1)..($components.Count - 1)])
            # A missing short name cannot be normalized and may resolve after directory creation.
            if ($suffix -match '^[^.\\]{1,6}~[0-9]+(?:\.[^.\\]{1,3})?$') {
                throw "Cannot resolve a missing short name in planless clock path '$Path'."
            }
            break
        }
        $existing = $current
    }

    try {
        if (-not ('CtsReliability.ClockPathIdentity' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability {
    public static class ClockPathIdentity {
        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, AccessTime, WriteTime;
            public uint VolumeSerial, SizeHigh, SizeLow, LinkCount, FileIndexHigh, FileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint length, uint flags);

        public static string Read(string path, bool requireSingleLink) {
            // Metadata only; include directories and do not follow a final reparse point.
            using (SafeFileHandle file = CreateFile(path, 0, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
                if (file.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                FileInformation info;
                if (!GetFileInformationByHandle(file, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if ((info.Attributes & 0x400) != 0) throw new InvalidOperationException("The path is a reparse point.");
                if (requireSingleLink && info.LinkCount != 1)
                    throw new InvalidOperationException("Existing evidence must have exactly one filesystem link.");

                var name = new StringBuilder(512);
                // VOLUME_NAME_GUID with FILE_NAME_NORMALIZED avoids comparing drive-letter or short-name aliases.
                uint length = GetFinalPathNameByHandle(file, name, (uint)name.Capacity, 1);
                if (length == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (length >= name.Capacity && length <= 32768) {
                    name = new StringBuilder((int)length);
                    length = GetFinalPathNameByHandle(file, name, (uint)name.Capacity, 1);
                    if (length == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
                }
                if (length >= name.Capacity) throw new InvalidOperationException("The normalized path is too long.");
                return name.ToString();
            }
        }
    }
}
'@
        }
        $identity = [CtsReliability.ClockPathIdentity]::Read($existing, (-not $Directory -and $suffix.Count -eq 0))
        if ($identity -notmatch '^\\\\\?\\Volume\{[0-9a-f-]{36}\}\\') {
            throw 'Windows did not return a normalized path with a volume identity.'
        }
    }
    catch { throw "Cannot establish planless clock filesystem identity for '$Path': $($_.Exception.Message)" }
    $identity = $identity.TrimEnd('\')
    if ($suffix.Count) { return "$identity\$($suffix -join '\')" }
    return $identity
}

function Assert-CtsClockValidationEvidencePath {
    param([string]$Path, $Definition)
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        throw 'Planless clock evidence requires FullLanguage mode to establish local filesystem identity.'
    }
    $fullPath = Resolve-CtsClockValidationLocalPath -Path $Path
    $labPaths = Get-CtsLabPaths -Definition $Definition
    $clockDirectory = Resolve-CtsClockValidationLocalPath -Path (Join-Path $Definition.labRoot 'clock-alignment')
    $labDirectory = Resolve-CtsClockValidationLocalPath -Path $labPaths.LabDir
    $identity = Get-CtsClockValidationPathIdentity -Path $fullPath
    $comparison = [StringComparison]::OrdinalIgnoreCase
    foreach ($stateDirectory in $clockDirectory, $labDirectory) {
        $reserved = Get-CtsClockValidationPathIdentity -Path $stateDirectory -Directory
        if ($identity.Equals($reserved, $comparison) -or $identity.StartsWith("$reserved\", $comparison) -or
            $reserved.StartsWith("$identity\", $comparison)) {
            throw "Pre-traffic evidence must be outside reserved clock and provisioning state ('$stateDirectory')."
        }
    }
    $null = Get-CtsClockValidationPathItem -Path (Join-Path $clockDirectory 'claims') -Directory
    $null = Get-CtsClockValidationPathItem -Path (Join-Path $clockDirectory 'operation.lock')
    $null = Get-CtsClockValidationPathItem -Path $labPaths.Journal
    $null = Get-CtsClockValidationPathItem -Path "$($labPaths.Journal).tmp"
    return $fullPath
}

function Enter-CtsClockOperation {
    param([Parameter(Mandatory)][string]$LabRoot, [switch]$Validation)
    $directory = Join-Path $LabRoot 'clock-alignment'
    if ($Validation) {
        $directory = Resolve-CtsClockValidationLocalPath -Path $directory
        $null = [IO.Directory]::CreateDirectory($directory)
    } elseif (-not (Test-Path -LiteralPath $directory)) {
        $null = New-Item -ItemType Directory -Path $directory -Force
    }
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
        for ($i = 0; $i -lt $context.Targets.Count; $i++) {
            $target = $context.Targets[$i]
            $record = $evidence.targets | Where-Object vmName -CEQ $target.Vm.Name
            Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $approved.Plan.host
            $currentVm = Get-CtsClockHyperVTarget -Vm $target.Vm -ExpectedVmName $target.Vm.Name
            if ($currentVm.id -cne $target.Approved.vmId -or
                $currentVm.timeSyncEnabled -ne [bool]$target.Approved.hyperVTimeSyncEnabled) {
                throw "Hyper-V identity or time-synchronization policy changed for '$($target.Vm.Name)'."
            }
            $currentHostHealth = Get-CtsClockHostHealth -RequireHealthy
            if ($currentHostHealth.source -cne $approved.Plan.hostTimeHealth.source) {
                throw 'Host time source changed during clock alignment.'
            }
            if (-not $claim) {
                $claim = New-CtsClockApplyClaim -LabRoot $Definition.labRoot -PlanHash $approved.Hash
                $evidence.status = 'Applying'
                Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
            }
            $record.applyHostTimeHealth = $currentHostHealth
            $record.applyStatus = 'Applying'
            Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence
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
        $stabilityHostHealth = Get-CtsClockHostHealth -RequireHealthy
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
        $finalHostHealth = Get-CtsClockHostHealth -RequireHealthy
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
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy'
    )
    # Sessions were opened and warmed during setup, so only guest round trips separate host sends.
    # This rechecks guest name, MachineGuid and time policy, not the Hyper-V VM ID or time-sync setting.
    $policyOptions = @{}
    if ($Policy -eq 'Baseline') { $policyOptions.Policy = $Policy }
    $samples = foreach ($target in $Targets) {
        $sample = Get-CtsClockObservation -GuestSession $target.Session `
            -ExpectedComputerName $target.Approved.guestComputerName `
            -ExpectedMachineGuid $target.Approved.guestMachineGuid -TimeoutSeconds $TimeoutSeconds @policyOptions
        Assert-CtsClockGuestPolicy -State $sample.guestState -ApprovedTarget $target.Approved
        if ($Policy -eq 'Baseline') {
            # Mark each complete burst before a later guest can fail.
            $target | Add-Member -NotePropertyName SetupObservation -NotePropertyValue $target.Observation -Force
            $target.Observation = $sample
        } else {
            $sample
        }
    }
    if ($Policy -eq 'Baseline') { return }
    $samples = @($samples)
    if ($samples.Count -ne $Targets.Count) { throw 'Not every declared guest returned a pre-traffic sample.' }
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

function Update-CtsBaselineClockDecision {
    param($Evidence, [object[]]$Targets, [switch]$OnlyIfChanged)

    $freshness = Test-CtsClockSampleFreshness -Targets $Targets `
        -MaxSampleAgeMilliseconds $script:CtsClockPreTrafficMaxDecisionAgeMilliseconds
    $warnings = @()
    if (-not $freshness.sampleSpanPassed) {
        $warnings += "Decision freshness: $($freshness.reason)"
    }
    $diagnostics = foreach ($record in $Evidence.targets) {
        $decision = $freshness.targets | Where-Object vmName -CEQ $record.vmName
        $budget = Get-CtsClockDriftBudget -Sample $record.sample `
            -DecisionAgeMilliseconds $decision.sampleAgeMilliseconds -ToleranceMilliseconds $Evidence.toleranceMilliseconds
        $targetWarnings = @()
        if (-not $decision.passed) { $targetWarnings += "Decision freshness: $($decision.reason)" }
        if (-not $budget.passed) {
            $targetWarnings += 'Decision drift budget did not pass; baseline policy does not enforce this budget.'
        }
        foreach ($warning in $targetWarnings) { $warnings += "$($record.vmName): $warning" }
        [pscustomobject]@{ Record = $record; Freshness = $decision; DriftBudget = $budget; Warnings = $targetWarnings }
    }
    $newWarnings = @($warnings | Where-Object { $_ -notin $Evidence.warnings })
    if ($OnlyIfChanged -and $newWarnings.Count -eq 0) { return $false }

    $Evidence.freshness = $freshness
    foreach ($diagnostic in $diagnostics) {
        $record = $diagnostic.Record
        $record.freshness = $diagnostic.Freshness
        $record.driftBudget = $diagnostic.DriftBudget
        $record.warnings += @($diagnostic.Warnings | Where-Object { $_ -notin $record.warnings })
    }
    $Evidence.warnings += $newWarnings
    if ($Evidence.warnings.Count -gt 0) { $Evidence.status = 'ReadyWithWarnings' }
    return $true
}

function Test-CtsBaselineGuestClock {
    param(
        [Parameter(Mandatory)]$Definition,
        [Parameter(Mandatory)][int]$ToleranceMilliseconds,
        [Parameter(Mandatory)][string]$EvidencePath,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [ValidateNotNull()][pscredential]$Credential
    )
    $ErrorActionPreference = 'Stop'
    if ($ToleranceMilliseconds -ne 1000) { throw 'Baseline clock policy requires a 1000 ms tolerance.' }
    $EvidencePath = Assert-CtsClockValidationEvidencePath -Path $EvidencePath -Definition $Definition
    $evidence = [ordered]@{
        schema = 'ctsReliability.clockAlignmentEvidence/1'; operation = 'validatePreTraffic'
        policy = 'Baseline'; toleranceMilliseconds = 1000
        createdUtc = [DateTimeOffset]::UtcNow.ToString('o'); status = 'Checking'
        hostIdentity = $null; hostTimeHealth = $null; targets = @(); warnings = @(); failure = $null
        freshnessPolicy = [ordered]@{
            enforced = $false
            basis = 'Host-relative reported offset only: abs(offset) <= 1000 ms. Uncertainty, sample age/span, monotonic diagnostics and drift budgets do not gate baseline readiness. Missing or inconsistent timing is unavailable, not proof of alignment.'
        }
        measurementFreshness = $null; freshness = $null
    }
    try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence -Create -ValidationDefinition $Definition }
    catch {
        $evidence.status = 'Unknown'
        $evidence.failure = "Initial clock evidence write failed; evidence persistence is incomplete: $($_.Exception.Message)"
        return $evidence
    }
    $context = $null
    $operationLock = $null
    $cleanupFailures = [System.Collections.Generic.List[string]]::new()
    $options = @{}
    if ($PSBoundParameters.ContainsKey('Credential')) { $options.Credential = $Credential }
    try {
        $operationLock = Enter-CtsClockOperation -LabRoot $Definition.labRoot -Validation
        $context = Open-CtsClockTargets -Definition $Definition -TimeoutSeconds $TimeoutSeconds -Policy Baseline `
            -CleanupFailures $cleanupFailures @options
        $evidence.hostIdentity = $context.HostIdentity
        $evidence.hostTimeHealth = $context.HostHealth
        $burstAndHostVerified = $false
        try {
            Get-CtsClockPreTrafficSample -Targets $context.Targets -TimeoutSeconds $TimeoutSeconds -Policy Baseline
            Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $context.HostIdentity
            $burstAndHostVerified = $true
        } catch {
            $evidence.failure = $_.Exception.Message
        }
        foreach ($target in $context.Targets) {
            if (-not $target.PSObject.Properties['SetupObservation']) { continue }
            # VM ownership/session identity remains required even if no timing candidate is usable.
            $identityVerified = $false
            $recheckFailure = $null
            try {
                $live = Get-CtsClockHyperVTarget -Vm $target.Vm -ExpectedVmName $target.Vm.Name
                if ($live.id -cne $target.Live.id -or -not $live.timeSyncEnabled) {
                    throw "Hyper-V identity or time-synchronization policy changed for '$($target.Vm.Name)'."
                }
                $identityVerified = $true
            } catch {
                $recheckFailure = $_.Exception.Message
                $evidence.failure = (@($evidence.failure, $recheckFailure) | Where-Object { $_ }) -join ' '
            }
            $available = 0
            $outside = $false
            $warnings = @()
            foreach ($observation in @($target.SetupObservation, $target.Observation)) {
                $candidates = @(Get-CtsTsProp $observation 'candidates' | Where-Object { $null -ne $_ })
                if ($candidates.Count -eq 0) { $candidates = @($observation) }
                foreach ($candidate in $candidates) {
                    $value = Get-CtsTsProp $candidate 'offsetMilliseconds'
                    $offset = [double]::NaN
                    $usable = (Get-CtsTsProp $candidate 'measurementStatus') -ne 'Unavailable' -and
                        $null -ne $value -and [double]::TryParse([string]$value, [Globalization.NumberStyles]::Float,
                            [Globalization.CultureInfo]::InvariantCulture, [ref]$offset) -and
                        -not [double]::IsNaN($offset) -and -not [double]::IsInfinity($offset)
                    if ($usable) {
                        if ($observation -eq $target.Observation) { $available++ }
                        if ([Math]::Abs($offset) -gt 1000) { $outside = $true }
                    } else {
                        $warnings += 'A clock timing candidate is unavailable; alignment was not established by that candidate.'
                    }
                }
            }
            if ($available -eq 0) { $warnings += 'Current guest offset is unavailable; this is not successful alignment.' }
            $reason = $recheckFailure
            if ($outside) {
                $reason = (@($reason, 'A confirmed reported offset exceeds the 1000 ms baseline tolerance.') |
                    Where-Object { $_ }) -join ' '
            }
            $evidence.targets += [pscustomobject]@{
                vmName = $target.Vm.Name; vmId = $target.Live.id; guestComputerName = $target.Approved.guestComputerName
                identity = [pscustomobject]@{
                    vmName = $target.Vm.Name; vmId = $target.Live.id
                    guestComputerName = $target.Approved.guestComputerName
                    guestMachineGuid = $target.Approved.guestMachineGuid; verified = $identityVerified
                }
                setupSample = $target.SetupObservation; sample = $target.Observation
                measurementStatus = if ($available -gt 0) { 'Available' } else { 'Unavailable' }
                passed = if (-not $identityVerified -or $outside) { $false } elseif ($available -gt 0) { $true } else { $null }
                reason = $reason
                warnings = $warnings
                freshness = $null; driftBudget = $null
            }
            $evidence.warnings += $warnings
        }
        $allVerified = $burstAndHostVerified -and -not $evidence.failure -and
            $evidence.targets.Count -eq $Definition.vm.count -and
            @($evidence.targets | Where-Object { -not $_.identity.verified }).Count -eq 0
        if ($allVerified) {
            $evidence.measurementFreshness = Test-CtsClockSampleFreshness -Targets $context.Targets
            if (-not $evidence.measurementFreshness.passed) {
                $evidence.warnings += 'Timing freshness diagnostics did not pass; baseline policy does not enforce the precision bounds.'
            }
        } elseif (-not $evidence.failure) {
            $evidence.failure = 'Not every declared guest and the host passed baseline validation.'
        }
        $evidence.status = if (-not $allVerified -or @($evidence.targets | Where-Object { $_.passed -eq $false }).Count -gt 0) {
            'Blocked'
        } elseif ($evidence.warnings.Count -gt 0) { 'ReadyWithWarnings' } else { 'Ready' }
    } catch {
        $evidence.status = 'Blocked'
        $evidence.failure = (@($evidence.failure, $_.Exception.Message) | Where-Object { $_ }) -join ' '
    } finally {
        if ($context) {
            Close-CtsBaselineClockSessions -Targets $context.Targets -Failures $cleanupFailures
        }
    }
    if ($cleanupFailures.Count -gt 0) {
        $evidence.status = 'Unknown'
        $evidence.failure = (@($evidence.failure) + $cleanupFailures.ToArray() | Where-Object { $_ }) -join ' '
    }
    $readyStates = @('Ready', 'ReadyWithWarnings')
    $writeIncomplete = $false
    try {
        if ($evidence.status -in $readyStates) {
            $null = Update-CtsBaselineClockDecision -Evidence $evidence -Targets $context.Targets
        }
        $writeIncomplete = $true
        Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence -ValidationDefinition $Definition
        $writeIncomplete = $false
        if ($evidence.status -in $readyStates -and
            (Update-CtsBaselineClockDecision -Evidence $evidence -Targets $context.Targets -OnlyIfChanged)) {
            $writeIncomplete = $true
            Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence -ValidationDefinition $Definition
            $writeIncomplete = $false
        }
    } catch {
        $evidence.status = 'Unknown'
        $failure = if ($writeIncomplete) { 'Clock evidence write failed; evidence persistence is incomplete' }
            else { 'Clock decision diagnostics failed; final evidence is incomplete' }
        $evidence.failure = (@($evidence.failure, "${failure}: $($_.Exception.Message)") | Where-Object { $_ }) -join ' '
    } finally {
        if ($operationLock) {
            try { $operationLock.Dispose() }
            catch {
                $evidence.status = 'Unknown'
                $evidence.failure += " Could not release the lab operation lock: $($_.Exception.Message)"
                # Do not retry an uncertain atomic write; its artifact is evidence too.
                if (-not $writeIncomplete) {
                    try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence -ValidationDefinition $Definition }
                    catch { $evidence.failure += " Unknown evidence replacement failed; evidence persistence is incomplete: $($_.Exception.Message)" }
                }
            }
        }
    }
    return $evidence
}

function Test-CtsGuestClock {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Definition,
        [string]$PlanPath,
        [string]$ApprovedPlanSha256,
        [Parameter(Mandatory)][ValidateRange(1, 300000)][int]$ToleranceMilliseconds,
        [Parameter(Mandatory)][string]$EvidencePath,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 60,
        [ValidateNotNull()][pscredential]$Credential,
        [ValidateSet('Legacy', 'Baseline')][string]$Policy = 'Legacy'
    )
    if ($Policy -eq 'Baseline') {
        if ($PSBoundParameters.ContainsKey('PlanPath') -or $PSBoundParameters.ContainsKey('ApprovedPlanSha256')) {
            throw 'Baseline policy cannot use legacy clock plans or apply claims.'
        }
        $baselineOptions = @{}
        if ($PSBoundParameters.ContainsKey('Credential')) { $baselineOptions.Credential = $Credential }
        return Test-CtsBaselineGuestClock -Definition $Definition -ToleranceMilliseconds $ToleranceMilliseconds `
            -EvidencePath $EvidencePath -TimeoutSeconds $TimeoutSeconds @baselineOptions
    }
    $ErrorActionPreference = 'Stop'
    $approved = $null
    $evidencePathOptions = @{}
    $credentialOptions = @{}
    if ($PSBoundParameters.ContainsKey('Credential')) { $credentialOptions.Credential = $Credential }
    if ($PSBoundParameters.ContainsKey('PlanPath') -or $PSBoundParameters.ContainsKey('ApprovedPlanSha256')) {
        if ($credentialOptions.Count) {
            throw 'Explicit credentials are supported only for validation without -PlanPath or -ApprovedPlanSha256.'
        }
        if (-not $PlanPath -or -not $ApprovedPlanSha256) {
            throw 'Legacy -PreTrafficCheck requires both -PlanPath and -ApprovedPlanSha256; omit both for validation only.'
        }
        $approved = Read-CtsApprovedClockPlan -PlanPath $PlanPath -ApprovedPlanSha256 $ApprovedPlanSha256 `
            -ToleranceMilliseconds $ToleranceMilliseconds -Definition $Definition
    } else {
        $EvidencePath = Assert-CtsClockValidationEvidencePath -Path $EvidencePath -Definition $Definition
        $evidencePathOptions.ValidationDefinition = $Definition
    }
    $evidence = [ordered]@{
        schema = 'ctsReliability.clockAlignmentEvidence/1'
        operation = if ($approved) { 'preTrafficCheck' } else { 'validatePreTraffic' }
        createdUtc = [DateTimeOffset]::UtcNow.ToString('o')
        planSha256 = if ($approved) { $approved.Hash } else { $null }
        toleranceMilliseconds = $ToleranceMilliseconds
        hostIdentity = if ($approved) { $approved.Plan.host } else { $null }
        hostTimeHealth = if ($approved) { $approved.Plan.hostTimeHealth } else { $null }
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
    Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence -Create @evidencePathOptions
    $context = $null
    $measurementFreshness = $null
    $operationLock = $null
    $failure = $null
    $cleanupFailures = [System.Collections.Generic.List[string]]::new()
    try {
        $operationLock = Enter-CtsClockOperation -LabRoot $Definition.labRoot -Validation:(-not $approved)
        if ($approved) {
            Assert-CtsClockNoUnresolvedClaim -LabRoot $Definition.labRoot
            $matchingClaims = @(Get-CtsClockClaims -LabRoot $Definition.labRoot |
                Where-Object { $_.planSha256 -ceq $approved.Hash -and $_.status -ceq 'Ready' })
            if ($matchingClaims.Count -ne 1) { throw 'A completed stability-checked apply for this approved plan is required.' }
            $context = Open-CtsApprovedClockTargets -Approved $approved -Definition $Definition -TimeoutSeconds $TimeoutSeconds
        } else {
            $context = Open-CtsClockTargets -Definition $Definition -TimeoutSeconds $TimeoutSeconds @credentialOptions
        }
        $evidence.hostIdentity = $context.HostIdentity
        $evidence.hostTimeHealth = $context.HostHealth
        Get-CtsClockPreTrafficSample -Targets $context.Targets -TimeoutSeconds $TimeoutSeconds
        $measurementFreshness = Test-CtsClockSampleFreshness -Targets $context.Targets
        $evidence.measurementFreshness = $measurementFreshness
        Assert-CtsClockHostPolicy -Current (Get-CtsClockHostIdentity) -Approved $context.HostIdentity
        $postSampleHostQueryStarted = 0L
        $postSampleHostHealth = Get-CtsClockHostHealth -RequireHealthy -QueryStarted ([ref]$postSampleHostQueryStarted)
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
        Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence @evidencePathOptions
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
        # Preserve the legacy decision order; validation-only keeps the lock through its final check.
        if ($operationLock -and ($approved -or $failure -or $cleanupFailures.Count -gt 0)) {
            try { $operationLock.Dispose() } catch {
                $cleanupFailures.Add("Could not release the lab operation lock: $($_.Exception.Message)")
            }
            $operationLock = $null
        }
    }

    if ($cleanupFailures.Count -gt 0) {
        $cleanupReason = $cleanupFailures -join ' '
        $failure = if ($failure) { "$failure $cleanupReason" } else { $cleanupReason }
    }
    if ($failure) {
        $evidence.status = 'Blocked'
        $evidence.failure = $failure
        try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence @evidencePathOptions } catch {
            $evidence.failure += " Evidence write failed: $($_.Exception.Message)"
        }
        return $evidence
    }

    try {
        $null = Set-CtsClockReadinessFromFreshness -Evidence $evidence -Targets $context.Targets `
            -MeasurementFreshness $measurementFreshness -ToleranceMilliseconds $ToleranceMilliseconds
        Assert-CtsClockHostHealthFresh $postSampleHostHealth $postSampleHostQueryStarted
        Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence @evidencePathOptions
        if ($evidence.status -eq 'Ready') {
            # Re-evaluate freshness and the drift budget after the Ready write; these can expire during it.
            $finalReadiness = Set-CtsClockReadinessFromFreshness -Evidence $evidence -Targets $context.Targets `
                -MeasurementFreshness $measurementFreshness -ToleranceMilliseconds $ToleranceMilliseconds
            Assert-CtsClockHostHealthFresh $postSampleHostHealth $postSampleHostQueryStarted
            if (-not $finalReadiness.passed -or $evidence.status -ne 'Ready') {
                $evidence.status = 'Blocked'
                $evidence.failure = "Final readiness check failed after evidence persistence: $($finalReadiness.reason)"
                try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence @evidencePathOptions } catch {
                    $evidence.failure += " Blocked evidence replacement failed: $($_.Exception.Message)"
                }
            }
        }
    }
    catch {
        $evidence.status = 'Blocked'
        $evidence.failure = $_.Exception.Message
        try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence @evidencePathOptions } catch {
            $evidence.failure += " Blocked evidence replacement failed: $($_.Exception.Message)"
        }
    }
    finally {
        if ($operationLock) {
            try { $operationLock.Dispose() } catch {
                $releaseFailure = "Could not release the lab operation lock: $($_.Exception.Message)"
                $evidence.failure = if ($evidence.Contains('failure')) { "$($evidence.failure) $releaseFailure" } else { $releaseFailure }
                $evidence.status = 'Blocked'
                try { Write-CtsClockEvidence -Path $EvidencePath -Evidence $evidence @evidencePathOptions } catch {
                    $evidence.failure += " Blocked evidence replacement failed: $($_.Exception.Message)"
                }
            }
        }
    }
    return $evidence
}
