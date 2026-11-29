# Read-only crash observation; this does not stop a peer or authorize traffic.

function Assert-CtsPilotCrashContext {
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)][string]$Executable)
    $guest = Get-CtsProp $Context 'ExpectedGuest'
    $boot = Get-CtsProp $Context 'ExpectedBootUtc'
    $seconds = Get-CtsProp $Context 'ObservationSeconds'
    $parsed = [DateTimeOffset]::MinValue
    if ($guest -isnot [string] -or [string]::IsNullOrWhiteSpace($guest) -or $guest.Contains('.') -or
        $boot -isnot [string] -or $boot -notmatch 'Z$' -or -not [DateTimeOffset]::TryParse($boot, [ref]$parsed) -or
        (Get-CtsProp $Context 'Executable') -isnot [string] -or
        (Get-CtsProp $Context 'Executable') -ine $Executable -or
        $seconds -isnot [int] -or $seconds -lt 0 -or $seconds -gt 600) {
        throw 'Invalid pilot crash observation context.'
    }
}

function ConvertFrom-CtsPilotCrashHex {
    param([Parameter(Mandatory)][string]$Text)
    if ($Text -notmatch '^(?:0x)?[0-9a-f]{1,16}$') { throw 'Invalid crash event hexadecimal value.' }
    $digits = if ($Text.StartsWith('0x', [StringComparison]::OrdinalIgnoreCase)) { $Text.Substring(2) } else { $Text }
    $number = [long]0
    if (-not [long]::TryParse($digits, [Globalization.NumberStyles]::HexNumber,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -or $number -le 0) {
        throw 'Invalid crash event hexadecimal value.'
    }
    return $number
}

function ConvertFrom-CtsPilotCrashEvent {
    param([Parameter(Mandatory)][string]$Xml)
    if ($Xml.Length -gt 65536) { throw 'Crash event exceeds the size limit.' }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 65536
    $reader = [Xml.XmlReader]::Create([IO.StringReader]::new($Xml), $settings)
    try {
        $document = [Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
    }
    finally { $reader.Dispose() }
    $system = $document.SelectSingleNode("/*[local-name()='Event']/*[local-name()='System']")
    $provider = if ($null -ne $system) { $system.SelectSingleNode("*[local-name()='Provider']") } else { $null }
    $eventId = if ($null -ne $system) { $system.SelectSingleNode("*[local-name()='EventID']") } else { $null }
    $level = if ($null -ne $system) { $system.SelectSingleNode("*[local-name()='Level']") } else { $null }
    $channel = if ($null -ne $system) { $system.SelectSingleNode("*[local-name()='Channel']") } else { $null }
    $computer = if ($null -ne $system) { $system.SelectSingleNode("*[local-name()='Computer']") } else { $null }
    $record = if ($null -ne $system) { $system.SelectSingleNode("*[local-name()='EventRecordID']") } else { $null }
    $time = if ($null -ne $system) { $system.SelectSingleNode("*[local-name()='TimeCreated']") } else { $null }
    $recordId = [long]0
    $eventTime = [DateTimeOffset]::MinValue
    if ($null -eq $provider -or $provider.GetAttribute('Name') -cne 'Application Error' -or
        $null -eq $eventId -or $eventId.InnerText -cne '1000' -or
        $null -eq $level -or $level.InnerText -cne '2' -or
        $null -eq $channel -or $channel.InnerText -cne 'Application' -or
        $null -eq $computer -or [string]::IsNullOrWhiteSpace($computer.InnerText) -or
        $null -eq $record -or -not [long]::TryParse($record.InnerText, [ref]$recordId) -or $recordId -le 0 -or
        $null -eq $time -or $time.GetAttribute('SystemTime') -notmatch 'Z$' -or
        -not [DateTimeOffset]::TryParse($time.GetAttribute('SystemTime'), [ref]$eventTime)) {
        throw 'Invalid application crash event metadata.'
    }

    $fields = @{}
    foreach ($node in $document.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")) {
        $name = $node.GetAttribute('Name')
        if ($name -in @('ProcessId', 'ProcessCreationTime', 'AppPath', 'ExceptionCode')) {
            if ($fields.ContainsKey($name)) { throw 'Duplicate application crash event field.' }
            $fields[$name] = $node.InnerText
        }
    }
    foreach ($name in @('ProcessId', 'ProcessCreationTime', 'AppPath', 'ExceptionCode')) {
        if (-not $fields.ContainsKey($name) -or [string]::IsNullOrWhiteSpace($fields[$name])) {
            throw 'Application crash event is missing required fields.'
        }
    }
    $pidValue = ConvertFrom-CtsPilotCrashHex -Text $fields.ProcessId
    $creationTime = ConvertFrom-CtsPilotCrashHex -Text $fields.ProcessCreationTime
    try { $null = [DateTime]::FromFileTimeUtc($creationTime) }
    catch { throw 'Invalid application crash event creation time.' }
    if ($pidValue -gt [int]::MaxValue -or $fields.AppPath -notmatch '^[A-Za-z]:\\' -or
        $fields.ExceptionCode -notmatch '^(?:0x)?[0-9a-f]{8}$') {
        throw 'Invalid application crash event fields.'
    }
    [pscustomobject]@{
        RecordId = $recordId; Computer = $computer.InnerText; EventUtc = $eventTime.ToUniversalTime().ToString('o')
        ProcessId = [int]$pidValue; CreationFileTime = $creationTime; AppPath = $fields.AppPath
        ExceptionCode = $fields.ExceptionCode; Xml = $Xml
    }
}

$script:CtsPilotCrashObservationScript = {
    param($ChildStartFileTime, $MaxEvents)
    $ErrorActionPreference = 'Stop'
    $bootBefore = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
    $startFileTime = [Convert]::ToInt64($ChildStartFileTime.Substring(2), 16)
    $start = [DateTime]::FromFileTimeUtc($startFileTime).ToLocalTime()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
                LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000; StartTime = $start
            } -MaxEvents $MaxEvents -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
        $events = @()
    }
    $bootAfter = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
    [pscustomobject]@{
        Guest = $env:COMPUTERNAME; BootBeforeUtc = $bootBefore; BootAfterUtc = $bootAfter
        ObservedUtc = [DateTime]::UtcNow.ToString('o')
        LimitReached = ($events.Count -ge $MaxEvents)
        Events = @($events | ForEach-Object { $_.ToXml() })
    }
}

function Get-CtsPilotCrashObservation {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$ExpectedGuest,
        [Parameter(Mandatory)][string]$ExpectedBootUtc,
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)]$Evidence,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    $target = Get-CtsProp $GuestSession 'Target'
    $guestVM = Get-CtsProp $GuestSession 'VMName'
    $childId = Get-CtsProp $Evidence 'ChildProcessId'
    $exitCode = Get-CtsProp $Evidence 'ChildExitCode'
    $startHex = Get-CtsProp $Evidence 'ChildStartFileTime'
    $boot = [DateTimeOffset]::MinValue
    if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
        $guestVM -isnot [string] -or $guestVM -ine $target -or
        (Get-CtsProp $GuestSession 'Channel') -cne 'Direct' -or $null -eq (Get-CtsProp $GuestSession 'Session') -or
        [string]::IsNullOrWhiteSpace($ExpectedGuest) -or
        $ExpectedBootUtc -notmatch 'Z$' -or -not [DateTimeOffset]::TryParse($ExpectedBootUtc, [ref]$boot) -or
        $Executable -notmatch '^[A-Za-z]:\\' -or $Executable -match '[\x00-\x1f*?"<>|]' -or
        (Get-CtsProp $Evidence 'Reason') -cne 'Exited' -or
        ($childId -isnot [int] -and $childId -isnot [long]) -or $childId -le 0 -or $childId -gt [int]::MaxValue -or
        ($exitCode -isnot [int] -and $exitCode -isnot [long]) -or
        $exitCode -lt [int]::MinValue -or $exitCode -gt [int]::MaxValue -or $exitCode -eq 0 -or
        $startHex -isnot [string] -or $startHex -cnotmatch '^0x[0-9a-f]{16}$' -or
        $null -ne (Get-CtsProp $Evidence 'ChildStartTimeError')) {
        throw 'Crash observation requires matching guest and abnormal child-exit identity.'
    }
    $startFileTime = ConvertFrom-CtsPilotCrashHex -Text $startHex
    $childId = [int]$childId
    $exitCode = [int]$exitCode
    try { $startTime = [DateTimeOffset]([DateTime]::FromFileTimeUtc($startFileTime)) }
    catch { throw 'Invalid child creation time.' }
    if ($startTime -lt $boot) { throw 'Child creation precedes the expected guest boot.' }

    try {
        $values = @(Invoke-CtsLogged -Operation 'PilotCrash:Observe' -Channel $GuestSession.Channel -Target $target -LogPath $GuestSession.LogPath -Action {
            $job = $null
            try {
                $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotCrashObservationScript `
                    -ArgumentList @($startHex, 256) -AsJob -ErrorAction Stop
                if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'Crash observation wait timed out.' }
                if ($job.State -ne 'Completed') { throw "Crash observation job ended in state '$($job.State)'." }
                Receive-Job -Job $job -ErrorAction Stop
            }
            finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
        })
        if ($values.Count -ne 1 -or (Get-CtsProp $values[0] 'Guest') -ine $ExpectedGuest -or
            (Get-CtsProp $values[0] 'LimitReached') -isnot [bool] -or
            -not (Test-CtsHasProp $values[0] 'Events')) {
            throw 'Crash observation returned invalid guest or event metadata.'
        }
        $sample = $values[0]
        foreach ($name in 'BootBeforeUtc', 'BootAfterUtc', 'ObservedUtc') {
            $text = Get-CtsProp $sample $name
            $parsed = [DateTimeOffset]::MinValue
            if ($text -isnot [string] -or $text -notmatch 'Z$' -or -not [DateTimeOffset]::TryParse($text, [ref]$parsed)) {
                throw 'Crash observation returned an invalid timestamp.'
            }
            if ($name -ne 'ObservedUtc' -and $parsed -ne $boot) { throw 'Guest boot changed or does not match the baseline.' }
            if ($name -eq 'ObservedUtc') { $observed = $parsed }
        }
        if ($observed -lt $startTime) { throw 'Crash observation precedes child creation.' }
        $matches = [Collections.Generic.List[object]]::new()
        $invalid = 0
        $xmlRecords = @(Get-CtsProp $sample 'Events')
        if ($xmlRecords.Count -gt 256) { throw 'Crash observation exceeded the event limit.' }
        foreach ($xml in $xmlRecords) {
            try {
                if ($xml -isnot [string]) { throw 'Crash event is not XML text.' }
                $event = ConvertFrom-CtsPilotCrashEvent -Xml $xml
                $eventHost = ($event.Computer -split '\.')[0]
                if ($eventHost -ine $ExpectedGuest -or $event.ProcessId -ne $childId -or
                    $event.CreationFileTime -ne $startFileTime -or $event.AppPath -ine $Executable) { continue }
                $eventTime = [DateTimeOffset]::Parse($event.EventUtc)
                if ($eventTime -lt $startTime -or $eventTime -gt $observed) { throw 'Crash event time is inconsistent.' }
                $matches.Add($event)
            }
            catch { $invalid++ }
        }
        [pscustomobject]@{
            Outcome = if ($matches.Count -gt 0) { 'CrashObserved' } elseif ($invalid -gt 0 -or $sample.LimitReached) { 'Unknown' } else { 'NotObserved' }
            Target = $target; Guest = $ExpectedGuest; ChildProcessId = $childId
            ChildStartFileTime = $startHex; Executable = $Executable; ChildExitCode = $exitCode
            BootUtc = $ExpectedBootUtc; ObservedUtc = $sample.ObservedUtc; LimitReached = $sample.LimitReached
            Events = @($matches); InvalidEventCount = $invalid; Error = $null
        }
    }
    catch {
        [pscustomobject]@{
            Outcome = 'Unknown'; Target = $target; Guest = $ExpectedGuest; ChildProcessId = $childId
            ChildStartFileTime = $startHex; Executable = $Executable; ChildExitCode = $exitCode
            BootUtc = $ExpectedBootUtc; ObservedUtc = $null; LimitReached = $null
            Events = @(); InvalidEventCount = 0; Error = $_.Exception.Message
        }
    }
}
