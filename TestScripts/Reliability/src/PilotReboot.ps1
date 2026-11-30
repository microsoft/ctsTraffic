# Read-only reboot evidence; a changed wall-clock boot time alone is not confirmation.

$script:CtsPilotRebootSampleScript = {
    param($AnchorRecordId)
    $ErrorActionPreference = 'Stop'
    $latest = @(Get-WinEvent -FilterHashtable @{
        LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12
    } -MaxEvents 1 -ErrorAction Stop)
    $anchor = @()
    if ($null -ne $AnchorRecordId) {
        try {
            $anchor = @(Get-WinEvent -LogName 'System' `
                -FilterXPath "*[System[EventRecordID=$AnchorRecordId]]" -MaxEvents 2 -ErrorAction Stop)
        }
        catch {
            if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw }
        }
    }
    [pscustomobject]@{
        Guest = $env:COMPUTERNAME
        ObservedUtc = [DateTime]::UtcNow.ToString('o')
        LatestXml = if ($latest.Count -eq 1) { $latest[0].ToXml() } else { $null }
        AnchorXml = if ($anchor.Count -eq 1) { $anchor[0].ToXml() } else { $null }
    }
}

function ConvertFrom-CtsPilotRebootEvent {
    param([Parameter(Mandatory)][string]$Xml)
    if ($Xml.Length -gt 65536) { throw 'Reboot event exceeds the size limit.' }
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
    if ($null -eq $system) { throw 'Invalid reboot event metadata.' }
    $provider = $system.SelectSingleNode("*[local-name()='Provider']")
    $id = $system.SelectSingleNode("*[local-name()='EventID']")
    $channel = $system.SelectSingleNode("*[local-name()='Channel']")
    $computer = $system.SelectSingleNode("*[local-name()='Computer']")
    $record = $system.SelectSingleNode("*[local-name()='EventRecordID']")
    $recordId = [long]0
    if ($null -eq $provider -or $provider.GetAttribute('Name') -cne 'Microsoft-Windows-Kernel-General' -or
        $null -eq $id -or $id.InnerText -cne '12' -or
        $null -eq $channel -or $channel.InnerText -cne 'System' -or
        $null -eq $computer -or [string]::IsNullOrWhiteSpace($computer.InnerText) -or
        $null -eq $record -or -not [long]::TryParse($record.InnerText, [ref]$recordId) -or $recordId -le 0) {
        throw 'Invalid reboot event metadata.'
    }
    [pscustomobject]@{ RecordId = $recordId; Computer = $computer.InnerText; Xml = $Xml }
}

function Get-CtsPilotRebootSample {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Nullable[long]]$AnchorRecordId = $null,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    $target = Get-CtsProp $GuestSession 'Target'
    if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
        (Get-CtsProp $GuestSession 'VMName') -ine $target -or
        (Get-CtsProp $GuestSession 'Channel') -cne 'Direct' -or
        $null -eq (Get-CtsProp $GuestSession 'Session') -or
        ($null -ne $AnchorRecordId -and $AnchorRecordId -le 0)) {
        throw 'Reboot observation requires a named PowerShell Direct session.'
    }
    $job = $null
    try {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotRebootSampleScript `
            -ArgumentList (, $AnchorRecordId) -AsJob -ErrorAction Stop
        if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'Reboot observation timed out.' }
        if ($job.State -ne 'Completed') { throw "Reboot observation job ended in state '$($job.State)'." }
        $samples = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($samples.Count -ne 1) { throw 'Reboot observation did not return exactly one sample.' }
        return $samples[0]
    }
    finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
}

function New-CtsPilotRebootBaseline {
    param(
        [Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)][string]$ExpectedGuest,
        [Parameter(Mandatory)]$Sample, [guid]$VMId = [guid]::Empty
    )
    $guest = Get-CtsProp $Sample 'Guest'
    $observed = Get-CtsProp $Sample 'ObservedUtc'
    $parsed = [DateTimeOffset]::MinValue
    if ([string]::IsNullOrWhiteSpace($Target) -or [string]::IsNullOrWhiteSpace($ExpectedGuest) -or
        $ExpectedGuest.Contains('.') -or $guest -isnot [string] -or $guest -ine $ExpectedGuest -or
        $observed -isnot [string] -or $observed -notmatch 'Z$' -or
        -not [DateTimeOffset]::TryParse($observed, [ref]$parsed)) {
        throw 'Reboot baseline has invalid guest identity or observation time.'
    }
    $event = ConvertFrom-CtsPilotRebootEvent -Xml (Get-CtsProp $Sample 'LatestXml')
    if (($event.Computer -split '\.')[0] -ine $ExpectedGuest) { throw 'Reboot baseline event belongs to another guest.' }
    [pscustomobject]@{
        Target = $Target; Guest = $ExpectedGuest; VMId = $VMId; ObservedUtc = $observed
        RecordId = $event.RecordId; EventXml = $event.Xml
    }
}

function Test-CtsPilotRebootSample {
    param([Parameter(Mandatory)]$Baseline, [Parameter(Mandatory)][string]$Target, [Parameter(Mandatory)]$Sample)
    try {
        $baselineSample = [pscustomobject]@{
            Guest = Get-CtsProp $Baseline 'Guest'; ObservedUtc = Get-CtsProp $Baseline 'ObservedUtc'
            LatestXml = Get-CtsProp $Baseline 'EventXml'
        }
        $baseline = New-CtsPilotRebootBaseline -Target (Get-CtsProp $Baseline 'Target') `
            -ExpectedGuest (Get-CtsProp $Baseline 'Guest') -Sample $baselineSample `
            -VMId (Get-CtsProp $Baseline 'VMId')
        if ($baseline.Target -ine $Target -or (Get-CtsProp $Baseline 'RecordId') -ne $baseline.RecordId -or
            (Get-CtsProp $Sample 'Guest') -ine $baseline.Guest -or
            (Get-CtsProp $Sample 'AnchorXml') -cne $baseline.EventXml) {
            throw 'Reboot observation identity or retained event anchor does not match.'
        }

        $observed = [DateTimeOffset]::MinValue
        $text = Get-CtsProp $Sample 'ObservedUtc'
        if ($text -isnot [string] -or $text -notmatch 'Z$' -or
            -not [DateTimeOffset]::TryParse($text, [ref]$observed)) {
            throw 'Reboot observation time is invalid.'
        }
        $latest = ConvertFrom-CtsPilotRebootEvent -Xml (Get-CtsProp $Sample 'LatestXml')
        if (($latest.Computer -split '\.')[0] -ine $baseline.Guest -or $latest.RecordId -lt $baseline.RecordId -or
            ($latest.RecordId -eq $baseline.RecordId -and $latest.Xml -cne $baseline.EventXml)) {
            throw 'Reboot observation has inconsistent startup event evidence.'
        }
        [pscustomobject]@{
            Outcome = if ($latest.RecordId -gt $baseline.RecordId) { 'RebootConfirmed' } else { 'NotObserved' }
            Target = $Target; Guest = $baseline.Guest; Baseline = $baseline
            ObservedUtc = $text; LatestEvent = $latest; Error = $null
        }
    }
    catch {
        [pscustomobject]@{
            Outcome = 'Unknown'; Target = $Target; Guest = Get-CtsProp $Baseline 'Guest'
            Baseline = $Baseline; ObservedUtc = $null; LatestEvent = $null; Error = $_.Exception.Message
        }
    }
}

function New-CtsPilotRebootSession {
    param([Parameter(Mandatory)]$Baseline, [Parameter(Mandatory)][pscredential]$Credential)
    $vmId = [guid]::Empty
    if (-not [guid]::TryParse([string](Get-CtsProp $Baseline 'VMId'), [ref]$vmId) -or $vmId -eq [guid]::Empty) {
        throw 'Reboot monitoring requires a nonempty Hyper-V VM ID.'
    }
    $target = Get-CtsProp $Baseline 'Target'
    $vm = Get-VM -Id $vmId -ErrorAction Stop
    if ((Get-CtsProp $vm 'Name') -ine $target) { throw 'Reboot monitoring VM identity changed.' }
    $session = New-PSSession -VMId $vmId -Credential $Credential -ErrorAction Stop
    [pscustomobject]@{ Target = $target; VMName = $target; Channel = 'Direct'; Session = $session; LogPath = '' }
}

function Assert-CtsPilotRebootBeforeStart {
    param(
        [Parameter(Mandatory)]$Baseline, [Parameter(Mandatory)]$Worker,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    if ((Get-CtsProp $Baseline 'Target') -ine $Worker.VMName -or
        (Get-CtsProp $Baseline 'Guest') -ine (Get-CtsProp $Worker.CrashContext 'ExpectedGuest')) {
        throw 'Reboot baseline does not match the worker.'
    }
    $session = $null
    try {
        $session = New-CtsPilotRebootSession -Baseline $Baseline -Credential $Worker.Credential
        $sample = Get-CtsPilotRebootSample -GuestSession $session -AnchorRecordId $Baseline.RecordId -TimeoutSeconds $TimeoutSeconds
        $observation = Test-CtsPilotRebootSample -Baseline $Baseline -Target $Worker.VMName -Sample $sample
        if ($observation.Outcome -cne 'NotObserved') { throw 'Reboot baseline is stale or unavailable before launch.' }
    }
    finally { if ($null -ne $session) { Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue } }
}

function Start-CtsPilotRebootWatch {
    param(
        [Parameter(Mandatory)]$Baseline, [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds,
        [Parameter(Mandatory)][ValidateRange(1, 60)][int]$PollSeconds
    )
    $modulePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'CtsReliability.psm1'
    Start-Job -ScriptBlock {
        param($modulePath, $baseline, $credential, $timeout, $poll)
        $ErrorActionPreference = 'Stop'
        Import-Module $modulePath -Force -ErrorAction Stop
        & (Get-Module CtsReliability) {
            param($baseline, $credential, $timeout, $poll)
            $guest = $null
            try {
                while ($true) {
                    try {
                        if ($null -eq $guest) { $guest = New-CtsPilotRebootSession -Baseline $baseline -Credential $credential }
                        $sample = Get-CtsPilotRebootSample -GuestSession $guest -AnchorRecordId $baseline.RecordId -TimeoutSeconds $timeout
                        $observation = Test-CtsPilotRebootSample -Baseline $baseline -Target $baseline.Target -Sample $sample
                        if ($observation.Outcome -ceq 'RebootConfirmed') {
                            [pscustomobject]@{ Outcome = 'RebootConfirmed'; Sample = $sample }
                            return
                        }
                        if ($observation.Outcome -ceq 'NotObserved') {
                            [pscustomobject]@{ Outcome = 'NotObserved'; Sample = $sample }
                        }
                        else { [pscustomobject]@{ Outcome = 'Unknown'; Error = $observation.Error } }
                    }
                    catch {
                        [pscustomobject]@{ Outcome = 'Unknown'; Error = $_.Exception.Message }
                        if ($null -ne $guest) { Remove-PSSession -Session $guest.Session -ErrorAction SilentlyContinue }
                        $guest = $null
                    }
                    Start-Sleep -Seconds $poll
                }
            }
            finally { if ($null -ne $guest) { Remove-PSSession -Session $guest.Session -ErrorAction SilentlyContinue } }
        } $baseline $credential $timeout $poll
    } -ArgumentList @($modulePath, $Baseline, $Credential, $TimeoutSeconds, $PollSeconds)
}
