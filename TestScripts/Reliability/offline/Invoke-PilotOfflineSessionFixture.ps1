[CmdletBinding(DefaultParameterSetName = 'Launch')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Launch')][string]$ScratchDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Endpoint')][ValidateSet('Receiver', 'Requester')][string]$Endpoint,
    [ValidateSet('', 'WrongPeerPin', 'WrongSelfPin', 'WrongSession', 'WrongRole', 'WrongDirection', 'WrongSequence',
        'WrongPhase', 'WrongStore', 'WrongRun', 'WrongAttempt', 'WrongEpoch', 'WrongId', 'WrongParent', 'Replay',
        'Short', 'Oversized', 'Disconnect', 'Stall')][string]$FixtureFault = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows-only offline session fixture.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $identity.IsSystem -or
        $identity.User.IsWellKnown([Security.Principal.WellKnownSidType]::LocalServiceSid) -or
        $identity.User.IsWellKnown([Security.Principal.WellKnownSidType]::NetworkServiceSid)) {
        throw 'The offline session fixture requires an unelevated user token.'
    }
    $sid = $identity.User.Value
}
finally { $identity.Dispose() }

function Initialize-SessionInterop {
    if ('CtsReliability.PilotOfflinePipe' -as [type]) { throw 'Session fixture requires a fresh PowerShell process.' }
    Add-Type -LiteralPath @((Join-Path $PSScriptRoot 'PilotOfflinePipe.cs'), (Join-Path $PSScriptRoot 'PilotOfflineSession.cs'))
}

if ($PSCmdlet.ParameterSetName -eq 'Endpoint') {
    try {
        if (-not [Console]::IsInputRedirected -or -not [Console]::IsOutputRedirected -or
            $FixtureFault -in 'WrongPeerPin', 'WrongSelfPin' -or
            ($Endpoint -eq 'Receiver' -and $FixtureFault)) { exit 21 }
        $inputStream = [Console]::OpenStandardInput()
        $line = [Text.StringBuilder]::new(700)
        $complete = $false
        for ($i = 0; $i -lt 700; $i++) {
            $b = $inputStream.ReadByte()
            if ($b -eq 10) { $complete = $true; break }
            if ($b -lt 32 -or $b -gt 126) { exit 21 }
            $null = $line.Append([char]$b)
        }
        if (-not $complete -or $inputStream.ReadByte() -ne -1) { exit 21 }
        $fields = $line.ToString().Split('|')
        if ($fields.Count -ne 15 -or $fields[0] -cne 'V2' -or $fields[7] -cne $sid -or
            $fields[3] -cnotmatch '\A[1-9][0-9]{0,9}\z' -or $fields[5] -cnotmatch '\A[1-9][0-9]{0,9}\z' -or
            $fields[4] -cnotmatch '\A[1-9][0-9]{0,18}\z' -or $fields[6] -cnotmatch '\A[1-9][0-9]{0,18}\z') { exit 21 }
        foreach ($index in 1, 2, 8, 9, 10, 11, 12, 13, 14) {
            if ($fields[$index] -cnotmatch '\A[a-f0-9]{32}\z' -or [guid]::ParseExact($fields[$index], 'N') -eq [guid]::Empty) { exit 21 }
        }
        $selfId = [uint32]$fields[3]
        $peerId = [uint32]$fields[5]
        $peerCreated = [long]$fields[6]
        if ($selfId -eq $peerId -or $selfId -ne $PID) { exit 21 }
        Initialize-SessionInterop
        $self = [Diagnostics.Process]::GetCurrentProcess()
        try {
            if ([CtsReliability.PilotOfflinePipe]::Pin($self.Handle, $selfId, $sid) -cne "$($fields[3])|$($fields[4])") { exit 21 }
        }
        finally { $self.Dispose() }
        [guid[]]$correlations = @(foreach ($index in 11..14) { [guid]::ParseExact($fields[$index], 'N') })
        $report = [CtsReliability.PilotOfflinePipe]::ExchangeSession(($Endpoint -eq 'Receiver'),
            [guid]::ParseExact($fields[1], 'N'), [guid]::ParseExact($fields[2], 'N'), $peerId, $peerCreated, $sid,
            [guid]::ParseExact($fields[8], 'N'), [guid]::ParseExact($fields[9], 'N'), [guid]::ParseExact($fields[10], 'N'),
            $correlations, $FixtureFault)
        [Console]::WriteLine(('REPORT|{0}|{1}|{2}|{3}|{4}' -f [int]$report.PeerAuthenticated, $report.LastAcceptedSequence,
            $report.RequestsReceived, $report.ObservationsSent, $report.Result))
        if ($report.Result -ceq 'Accepted') { exit 0 }
        exit 22
    }
    catch { exit 21 }
}

$scratch = Get-Item -LiteralPath $ScratchDirectory
if ($scratch -isnot [IO.DirectoryInfo] -or $scratch.FullName -cnotmatch '\A[A-Za-z]:\\.+\z' -or
    [IO.DriveInfo]::new($scratch.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) { throw 'Invalid session scratch.' }
for ($dir = $scratch; $null -ne $dir; $dir = $dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in session scratch.' }
}
$self = [Diagnostics.Process]::GetCurrentProcess()
try { $image = $self.MainModule.FileName }
finally { $self.Dispose() }
if ([IO.Path]::GetFileName($image) -notin 'powershell.exe', 'pwsh.exe') { throw 'Use a PowerShell console executable.' }
$encoding = [Text.Encoding]::GetEncoding(20127, [Text.EncoderFallback]::ExceptionFallback, [Text.DecoderFallback]::ExceptionFallback)

function Get-SessionRemaining {
    $left = 30000 - $budget.ElapsedMilliseconds
    if ($left -le 0) { throw 'Offline session fixture timed out.' }
    return [int]$left
}

function Wait-SessionTask($Task) {
    if (-not $Task.Wait((Get-SessionRemaining))) { throw 'Offline session fixture timed out.' }
    $null = Get-SessionRemaining
    if ($Task -is [Threading.Tasks.Task[string]]) { return $Task.Result }
}

function Start-SessionEndpoint($Process, [string]$Role, [string]$Fault) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $image
    $info.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Endpoint {1}' -f $PSCommandPath, $Role
    if ($Fault) { $info.Arguments += " -FixtureFault $Fault" }
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.WorkingDirectory = $scratch.FullName
    if ($null -ne $info.PSObject.Properties['StandardInputEncoding']) { $info.StandardInputEncoding = $encoding }
    $Process.StartInfo = $info
    $null = Get-SessionRemaining
    $null = $attempted.Add($Process)
    if (-not $Process.Start()) { throw "Session $Role failed to start." }
    return [CtsReliability.PilotOfflinePipe]::Pin($Process.Handle, [uint32]$Process.Id, $sid)
}

function Send-SessionBootstrap($Process, [string]$SelfPin, [string]$PeerPin) {
    $bytes = $encoding.GetBytes("V2|$locator|$session|$SelfPin|$PeerPin|$sid|$context`n")
    $stream = $Process.StandardInput.BaseStream
    Wait-SessionTask ($stream.WriteAsync($bytes, 0, $bytes.Length))
    $stream.Close()
}

function Read-SessionReport($Process, $Task, [string]$Pin) {
    $line = Wait-SessionTask $Task
    if (-not $Process.WaitForExit((Get-SessionRemaining))) { throw 'Session endpoint exit unconfirmed.' }
    $null = Get-SessionRemaining
    if ($line -cmatch '\AREPORT\|([01])\|(1[0-2]|[0-9])\|([0-4])\|([0-4])\|([A-Za-z]{1,32})\z') {
        return [pscustomobject]@{
            Pin = $Pin; ExitCode = $Process.ExitCode; PeerAuthenticated = $Matches[1] -eq '1'
            LastAcceptedSequence = [int]$Matches[2]; RequestsReceived = [int]$Matches[3]
            ObservationsSent = [int]$Matches[4]; Result = $Matches[5]
        }
    }
    return [pscustomobject]@{
        Pin = $Pin; ExitCode = $Process.ExitCode; PeerAuthenticated = $null
        LastAcceptedSequence = $null; RequestsReceived = $null; ObservationsSent = $null; Result = 'NoValidReport'
    }
}

$receiver = [Diagnostics.Process]::new()
$requester = [Diagnostics.Process]::new()
$attempted = [Collections.Generic.HashSet[Diagnostics.Process]]::new()
$cleanup = [Collections.Generic.List[string]]::new()
$failure = $null
$oldTemp, $oldTmp = $env:TEMP, $env:TMP
try {
    $env:TEMP = $env:TMP = $scratch.FullName
    Initialize-SessionInterop
    $locator = [guid]::NewGuid().ToString('N')
    $session = [guid]::NewGuid().ToString('N')
    # Store ID plus transient run, attempt and four fixture correlations. No store is opened.
    $context = (@('c1556aa344314ab8bfc5def1d0f62526') + @(1..6 | ForEach-Object { [guid]::NewGuid().ToString('N') })) -join '|'
    $budget = [Diagnostics.Stopwatch]::StartNew()
    $inputEncodingField = $null
    if ($PSVersionTable.PSEdition -eq 'Desktop' -and
        ($oldInputEncoding = [Console]::InputEncoding).GetPreamble().Length -ne 0) {
        # Match the v1 fixture's process-local managed cache workaround for redirected stdin.
        $inputEncodingField = [Console].GetField('_inputEncoding', [Reflection.BindingFlags]'Static,NonPublic')
        if ($null -eq $inputEncodingField -or $inputEncodingField.FieldType -ne [Text.Encoding] -or
            -not [object]::ReferenceEquals($inputEncodingField.GetValue($null), $oldInputEncoding)) {
            throw 'Cannot configure preamble-free session bootstrap.'
        }
    }
    try {
        if ($null -ne $inputEncodingField) {
            $inputEncodingField.SetValue($null, $encoding)
            if ([Console]::InputEncoding.GetPreamble().Length -ne 0) { throw 'Session bootstrap is not preamble-free.' }
        }
        $receiverPin = Start-SessionEndpoint $receiver Receiver ''
        $wireFault = if ($FixtureFault -notin 'WrongPeerPin', 'WrongSelfPin') { $FixtureFault } else { '' }
        $requesterPin = Start-SessionEndpoint $requester Requester $wireFault
    }
    finally { if ($null -ne $inputEncodingField) { $inputEncodingField.SetValue($null, $oldInputEncoding) } }

    $boundPeer = $requesterPin
    if ($FixtureFault -eq 'WrongPeerPin') {
        $pieces = $requesterPin.Split('|')
        $boundPeer = "$($pieces[0])|$([long]$pieces[1] - 1)"
    }
    Send-SessionBootstrap $receiver $receiverPin $boundPeer
    if ((Wait-SessionTask ($receiver.StandardOutput.ReadLineAsync())) -cne 'READY') { throw 'Receiver did not become ready.' }
    $receiverResult = $receiver.StandardOutput.ReadLineAsync()
    $requesterResult = $requester.StandardOutput.ReadLineAsync()
    $boundSelf = $requesterPin
    if ($FixtureFault -eq 'WrongSelfPin') {
        $pieces = $requesterPin.Split('|')
        $boundSelf = "$($pieces[0])|$([long]$pieces[1] - 1)"
    }
    Send-SessionBootstrap $requester $boundSelf $receiverPin
    $received = Read-SessionReport $receiver $receiverResult $receiverPin
    $requested = Read-SessionReport $requester $requesterResult $requesterPin
    $accepted = $received.ExitCode -eq 0 -and $requested.ExitCode -eq 0 -and
        $received.Result -ceq 'Accepted' -and $requested.Result -ceq 'Accepted' -and
        $received.PeerAuthenticated -and $requested.PeerAuthenticated -and
        $received.LastAcceptedSequence -eq 11 -and $requested.LastAcceptedSequence -eq 12 -and
        $received.RequestsReceived -eq 4 -and $received.ObservationsSent -eq 4 -and
        $requested.RequestsReceived -eq 0 -and $requested.ObservationsSent -eq 0
    $outcome = [pscustomobject]@{
        Result = if ($accepted) { 'SessionAccepted' } else { 'SessionFault' }
        Receiver = $received; Requester = $requested; ElapsedMilliseconds = $budget.ElapsedMilliseconds
    }
}
catch { $failure = $_ }
finally {
    try {
        foreach ($process in $receiver, $requester) {
            try {
                if ($attempted.Contains($process) -and -not $process.HasExited) {
                    $process.Kill()
                    if (-not $process.WaitForExit(1000)) { $cleanup.Add('Session endpoint exit unconfirmed.') }
                }
            }
            catch { $cleanup.Add('Session endpoint cleanup uncertain.') }
            finally { $process.Dispose() }
        }
    }
    finally {
        $env:TEMP = $oldTemp
        $env:TMP = $oldTmp
    }
}
if ($failure) {
    if ($cleanup.Count) {
        $failure.ErrorDetails = [Management.Automation.ErrorDetails]::new("$($failure.Exception.Message) $($cleanup -join ' ')")
    }
    $PSCmdlet.ThrowTerminatingError($failure)
}
if ($cleanup.Count) { throw ($cleanup -join ' ') }
$outcome
