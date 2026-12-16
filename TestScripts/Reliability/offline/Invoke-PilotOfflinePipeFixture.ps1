[CmdletBinding(DefaultParameterSetName = 'Launch')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Launch')][string]$ScratchDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Endpoint')][ValidateSet('Server', 'Client')][string]$Endpoint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows-only offline pipe fixture.' }

function Initialize-FixtureInterop {
    if ('CtsReliability.PilotOfflinePipe' -as [type]) { throw 'Fixture requires a fresh PowerShell process.' }
    Add-Type -LiteralPath (Join-Path $PSScriptRoot 'PilotOfflinePipe.cs')
}

function Get-FixtureSid {
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($current)
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            $current.IsSystem -or $current.User.IsWellKnown([Security.Principal.WellKnownSidType]::LocalServiceSid) -or
            $current.User.IsWellKnown([Security.Principal.WellKnownSidType]::NetworkServiceSid)) {
            throw 'The offline fixture requires an unelevated user token.'
        }
        return $current.User.Value
    }
    finally { $current.Dispose() }
}

if ($PSCmdlet.ParameterSetName -eq 'Endpoint') {
    try {
        if (-not [Console]::IsInputRedirected -or -not [Console]::IsOutputRedirected) { exit 21 }
        $inputStream = [Console]::OpenStandardInput()
        $line = [Text.StringBuilder]::new(192)
        $complete = $false
        for ($i = 0; $i -lt 256; $i++) {
            $b = $inputStream.ReadByte()
            if ($b -eq 10) { $complete = $true; break }
            if ($b -lt 32 -or $b -gt 126) { exit 21 }
            $null = $line.Append([char]$b)
        }
        $grammar = '\AV1\|([a-f0-9]{32})\|([a-f0-9]{32})\|([1-9][0-9]{0,9})\|([1-9][0-9]{0,18})\|([1-9][0-9]{0,9})\|([1-9][0-9]{0,18})\|(S-1-[0-9]+(?:-[0-9]+){1,15})\z'
        if (-not $complete -or $inputStream.ReadByte() -ne -1 -or $line.ToString() -cnotmatch $grammar) { exit 21 }
        $locator = [guid]::ParseExact($Matches[1], 'N')
        $session = [guid]::ParseExact($Matches[2], 'N')
        $selfId = [uint32]$Matches[3]
        $selfCreated = [long]$Matches[4]
        $peerId = [uint32]$Matches[5]
        $peerCreated = [long]$Matches[6]
        $sid = $Matches[7]
        if ($selfId -eq $peerId -or $sid -cne (Get-FixtureSid)) { exit 21 }
        Initialize-FixtureInterop
        $self = [Diagnostics.Process]::GetCurrentProcess()
        try {
            if ($selfId -ne $self.Id -or
                [CtsReliability.PilotOfflinePipe]::Pin($self.Handle, $selfId, $sid) -cne "$selfId|$selfCreated") { exit 21 }
        }
        finally { $self.Dispose() }
        [CtsReliability.PilotOfflinePipe]::Exchange(($Endpoint -eq 'Server'), $locator, $session, $peerId, $peerCreated, $sid)
        [Console]::WriteLine("OK|$Endpoint|$($PSVersionTable.PSVersion)")
        exit 0
    }
    catch {
        [Console]::Error.WriteLine($_.Exception.GetBaseException().Message)
        exit 22
    }
}

# The trusted caller supplies a dedicated existing scratch directory on a direct fixed drive.
$scratchItem = Get-Item -LiteralPath $ScratchDirectory
if ($scratchItem -isnot [IO.DirectoryInfo] -or $scratchItem.FullName -cnotmatch '\A[A-Za-z]:\\.+\z' -or
    [IO.DriveInfo]::new($scratchItem.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) { throw 'Invalid fixture scratch.' }
for ($dir = $scratchItem; $null -ne $dir; $dir = $dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in fixture scratch.' }
}

function Get-FixtureTimeRemaining {
    $left = 30000 - $budget.ElapsedMilliseconds
    if ($left -le 0) { throw 'Offline pipe fixture timed out.' }
    return [int]$left
}

function Wait-FixtureTask($Task) {
    if (-not $Task.Wait((Get-FixtureTimeRemaining))) { throw 'Offline pipe fixture timed out.' }
    $null = Get-FixtureTimeRemaining
    if ($Task -is [Threading.Tasks.Task[string]]) { return $Task.Result }
}

function Start-FixtureEndpoint([Diagnostics.Process]$Process, [string]$Role) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $image
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Endpoint {1}' -f $PSCommandPath, $Role
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.WorkingDirectory = $scratchItem.FullName
    if ($null -ne $start.PSObject.Properties['StandardInputEncoding']) {
        $start.StandardInputEncoding = $bootstrapEncoding
    }
    $Process.StartInfo = $start
    $null = Get-FixtureTimeRemaining
    $null = $attempted.Add($Process)
    if (-not $Process.Start()) { throw "Fixture $Role failed to start." }
    return [CtsReliability.PilotOfflinePipe]::Pin($Process.Handle, [uint32]$Process.Id, $sid)
}

function Send-FixtureBootstrap([Diagnostics.Process]$Process, [string]$SelfPin, [string]$PeerPin) {
    $bytes = $bootstrapEncoding.GetBytes("V1|$locator|$session|$SelfPin|$PeerPin|$sid`n")
    $stream = $Process.StandardInput.BaseStream
    $null = Get-FixtureTimeRemaining
    Wait-FixtureTask ($stream.WriteAsync($bytes, 0, $bytes.Length))
    $stream.Close()
}

function Close-FixtureEndpoint([Diagnostics.Process]$Process, [string]$Role) {
    try {
        if ($attempted.Contains($Process)) {
            # Start can throw before exposing an association. Don't assume that means no child was created.
            $exited = $false
            $detail = 'Exit wait expired.'
            try { $exited = $Process.HasExited }
            catch { $detail = $_.Exception.GetBaseException().Message }
            if (-not $exited) {
                try { $Process.Kill() }
                catch { $detail = $_.Exception.GetBaseException().Message }
                try { $exited = $Process.WaitForExit(1000) }
                catch { $detail = $_.Exception.GetBaseException().Message }
            }
            if (-not $exited) { $cleanupErrors.Add("Fixture $Role exit unknown: $detail") }
        }
    }
    finally {
        try { $Process.Dispose() }
        catch { $cleanupErrors.Add("Fixture $Role disposal failed: $($_.Exception.GetBaseException().Message)") }
    }
}

$sid = Get-FixtureSid
$self = [Diagnostics.Process]::GetCurrentProcess()
try { $image = $self.MainModule.FileName }
finally { $self.Dispose() }
if ([IO.Path]::GetFileName($image) -notin 'powershell.exe', 'pwsh.exe') { throw 'Run the fixture from a PowerShell console executable.' }
$bootstrapEncoding = [Text.Encoding]::GetEncoding(20127, [Text.EncoderFallback]::ExceptionFallback, [Text.DecoderFallback]::ExceptionFallback)
$server = [Diagnostics.Process]::new()
$client = [Diagnostics.Process]::new()
$attempted = [Collections.Generic.HashSet[Diagnostics.Process]]::new()
$cleanupErrors = [Collections.Generic.List[string]]::new()
$primaryFailure = $null
$oldTemp, $oldTmp = $env:TEMP, $env:TMP
try {
    $env:TEMP = $env:TMP = $scratchItem.FullName
    Initialize-FixtureInterop
    $locator = [guid]::NewGuid().ToString('N')
    $session = [guid]::NewGuid().ToString('N')
    $encodingField = $null
    if ($PSVersionTable.PSEdition -eq 'Desktop' -and
        ($oldInputEncoding = [Console]::InputEncoding).GetPreamble().Length -ne 0) {
        # Framework auto-flushes a writer using Console.InputEncoding during Start.
        # Its public setter calls SetConsoleCP; change only the managed cache in this fresh process.
        $encodingField = [Console].GetField('_inputEncoding', [Reflection.BindingFlags]'Static,NonPublic')
        if ($null -eq $encodingField -or $encodingField.FieldType -ne [Text.Encoding] -or
            -not [object]::ReferenceEquals($encodingField.GetValue($null), $oldInputEncoding)) {
            throw 'Cannot configure preamble-free fixture input on this .NET Framework runtime.'
        }
    }
    try {
        if ($null -ne $encodingField) {
            $encodingField.SetValue($null, $bootstrapEncoding)
            if ([Console]::InputEncoding.GetPreamble().Length -ne 0) {
                throw 'Cannot configure preamble-free fixture input on this .NET Framework runtime.'
            }
        }
        $budget = [Diagnostics.Stopwatch]::StartNew()
        $serverPin = Start-FixtureEndpoint $server 'Server'
        $clientPin = Start-FixtureEndpoint $client 'Client'
    }
    finally {
        if ($null -ne $encodingField) {
            try { $encodingField.SetValue($null, $oldInputEncoding) }
            catch { $cleanupErrors.Add("Fixture input encoding restoration failed: $($_.Exception.GetBaseException().Message)") }
        }
    }
    if ($cleanupErrors.Count -ne 0) { throw 'Fixture input encoding could not be restored.' }
    Send-FixtureBootstrap $server $serverPin $clientPin
    if ((Wait-FixtureTask ($server.StandardOutput.ReadLineAsync())) -cne 'READY') { throw 'Pipe server did not become ready.' }
    $serverResult = $server.StandardOutput.ReadLineAsync()
    $clientResult = $client.StandardOutput.ReadLineAsync()
    Send-FixtureBootstrap $client $clientPin $serverPin
    foreach ($role in 'Server', 'Client') {
        $process, $result = if ($role -eq 'Server') { $server, $serverResult } else { $client, $clientResult }
        $expected = "OK|$role|$($PSVersionTable.PSVersion)"
        if ((Wait-FixtureTask $result) -cne $expected -or
            -not $process.WaitForExit((Get-FixtureTimeRemaining)) -or $process.ExitCode -ne 0) {
            throw "Fixture $role did not complete successfully."
        }
    }
}
catch { $primaryFailure = $_ }
finally {
    try {
        foreach ($role in 'Server', 'Client') {
            $process = if ($role -eq 'Server') { $server } else { $client }
            try { Close-FixtureEndpoint $process $role }
            catch { $cleanupErrors.Add("Fixture $role cleanup failed; exit unknown: $($_.Exception.GetBaseException().Message)") }
        }
    }
    finally {
        try { $env:TEMP = $oldTemp }
        catch { $cleanupErrors.Add("Fixture TEMP restoration failed: $($_.Exception.GetBaseException().Message)") }
        try { $env:TMP = $oldTmp }
        catch { $cleanupErrors.Add("Fixture TMP restoration failed: $($_.Exception.GetBaseException().Message)") }
    }
}

if ($null -ne $primaryFailure) {
    if ($cleanupErrors.Count -ne 0) {
        $message = if ($null -ne $primaryFailure.ErrorDetails) { $primaryFailure.ErrorDetails.Message } else { $primaryFailure.Exception.Message }
        $primaryFailure.ErrorDetails = [Management.Automation.ErrorDetails]::new("$message Cleanup: $($cleanupErrors -join ' ')")
    }
    $PSCmdlet.ThrowTerminatingError($primaryFailure)
}
if ($cleanupErrors.Count -ne 0) { throw ($cleanupErrors -join ' ') }
$elapsed = [long](30000 - (Get-FixtureTimeRemaining))
[pscustomobject]@{ Result = 'FixtureAccepted'; ServerPowerShell = $PSVersionTable.PSVersion.ToString()
    ClientPowerShell = $PSVersionTable.PSVersion.ToString(); ElapsedMilliseconds = $elapsed }
