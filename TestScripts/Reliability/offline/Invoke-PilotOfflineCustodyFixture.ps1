[CmdletBinding(DefaultParameterSetName = 'Launch')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Launch')][string]$ScratchDirectory,
    [Parameter(Mandatory, ParameterSetName = 'Launch')][string]$EnrolledRoot,
    [Parameter(Mandatory, ParameterSetName = 'Launch')][ValidatePattern('\A[a-f0-9]{64}\z')][string]$EnrollmentDigest,
    [Parameter(Mandatory, ParameterSetName = 'Actor')][ValidateSet('Supervisor', 'Writer')][string]$Actor,
    [Parameter(ParameterSetName = 'Launch')]
    [ValidateSet('AttemptOnly', 'WrongWriterPin', 'RestartWriter', 'HoldClaim', 'HoldAck', 'WrongAck', 'SaturateAck',
        'WriterExit', 'ProvisionerInputLost')]
    [string]$FixtureCase = 'AttemptOnly'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows-only custody fixture.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $identity.IsSystem -or
        $identity.User.IsWellKnown([Security.Principal.WellKnownSidType]::LocalServiceSid) -or
        $identity.User.IsWellKnown([Security.Principal.WellKnownSidType]::NetworkServiceSid)) {
        throw 'Custody fixture requires an unelevated user token.'
    }
    $sid = $identity.User.Value
}
finally { $identity.Dispose() }

$guidText = '[a-f0-9]{32}'
$pinText = '[1-9][0-9]{0,9}\|[1-9][0-9]{0,18}'
$caseText = 'AttemptOnly|WrongWriterPin|RestartWriter|HoldClaim|HoldAck|WrongAck|SaturateAck|WriterExit|ProvisionerInputLost'
$rootText = '[A-Za-z]:\\(?:[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\\)+cts-pilot-offline-store-[a-f0-9]{32}'
$store = 'c1556aa344314ab8bfc5def1d0f62526'
$empty = '00000000000000000000000000000000'

function Initialize-CustodyInterop {
    if ('CtsReliability.PilotOfflinePipe' -as [type]) { throw 'Use a fresh PowerShell process for custody.' }
    Add-Type -LiteralPath @((Join-Path $PSScriptRoot 'PilotOfflinePipe.cs'), (Join-Path $PSScriptRoot 'PilotOfflineCustody.cs'))
}

function Read-CustodyBootstrap([IO.Stream]$Stream) {
    # Wait for the provisioner to pin the actor (and place the writer in its job) before compiling interop.
    $line = [Text.StringBuilder]::new(700)
    for ($i = 0; $i -le 700; $i++) {
        $b = $Stream.ReadByte()
        if ($b -eq 10 -and $line.Length) { return $line.ToString() }
        if ($i -eq 700 -or $b -lt 32 -or $b -gt 126) { throw 'Invalid custody bootstrap.' }
        $null = $line.Append([char]$b)
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Actor') {
    $parentHandle = $claim = $null
    try {
        if (-not [Console]::IsInputRedirected -or -not [Console]::IsOutputRedirected) { exit 21 }
        $fromParent = [Console]::OpenStandardInput()
        $toParent = [Console]::OpenStandardOutput()
        $bootstrap = Read-CustodyBootstrap $fromParent
        $tail = if ($Actor -eq 'Writer') { $rootText } else { $pinText }
        $grammar = "\AC1\|$Actor\|$pinText\|$pinText\|$guidText\|[a-f0-9]{64}\|(?:$caseText)\|$tail\z"
        if ($bootstrap -cnotmatch $grammar) { exit 21 }
        $fields = $bootstrap.Split('|')
        $selfId = [uint32]$fields[2]
        $parentId = [uint32]$fields[4]
        if ($selfId -ne $PID -or $selfId -eq $parentId) { exit 21 }
        Initialize-CustodyInterop
        $self = [Diagnostics.Process]::GetCurrentProcess()
        try {
            if ([CtsReliability.PilotOfflinePipe]::Pin($self.Handle, $selfId, $sid) -cne "$($fields[2])|$($fields[3])") { exit 21 }
        }
        finally { $self.Dispose() }
        $parentCreated = [long]$fields[5]
        $run = $fields[6]
        $digest = $fields[7]
        $scenario = $fields[8]
        if ($run -ceq $empty) { exit 21 }
        if ($Actor -eq 'Writer') {
            $parentHandle = [CtsReliability.PilotOfflineCustody]::HoldProvisioner($parentId, $parentCreated, $sid)
            if ($scenario -ceq 'HoldClaim') {
                [CtsReliability.PilotOfflineCustody]::Write($toParent, 'BARRIER|Claim')
                [Threading.Thread]::Sleep([Threading.Timeout]::Infinite)
            }
            . (Join-Path $PSScriptRoot 'PilotOfflineStore.ps1')
            $open = Open-CtsPilotOfflineWritableStoreClaim $fields[9] $digest
            if ($open.Disposition -cne 'WritablePristineClaimed') {
                [CtsReliability.PilotOfflineCustody]::Write($toParent, "REJECT|$($open.Reason)")
                $null = [CtsReliability.PilotOfflineCustody]::Read($fromParent)
                exit 22
            }
            $claim = $open.Claim
            [CtsReliability.PilotOfflineCustody]::Write($toParent, "CLAIM|$run|$digest")
            $intent = [CtsReliability.PilotOfflineCustody]::Read($fromParent)
            if ($intent -cnotmatch "\AWRITE\|$run\|($guidText)\|($guidText)\z" -or
                $Matches[1] -ceq $empty -or $Matches[2] -ceq $empty -or
                -not [CtsReliability.PilotOfflineCustody]::IsLive($parentHandle)) { exit 21 }
            if ($scenario -ceq 'WriterExit') { exit 24 }
            $effect = @{
                Kind = 'PersistAttempt'; StoreId = [guid]$store; RunId = [guid]$run
                AttemptId = [guid]$Matches[1]; Id = [guid]$Matches[2]; Epoch = 1
                Role = 'None'; Binding = $null; ParentId = [guid]::Empty
            }
            $receipt = Write-CtsPilotOfflineEnrolledJournalRecord $claim 1 $effect
            if ($scenario -ceq 'HoldAck') {
                [CtsReliability.PilotOfflineCustody]::Write($toParent, 'BARRIER|Ack')
                [Threading.Thread]::Sleep([Threading.Timeout]::Infinite)
            }
            $receiptId = if ($scenario -ceq 'WrongAck') { [guid]::NewGuid() } else { $receipt.Id }
            $ack = '{0}|{1}|{2:N}|{3:N}|{4:N}|{5}|{6}|{7:N}|{8:N}|-' -f $receipt.Kind, $receipt.Record,
                $receipt.StoreId, $receipt.RunId, $receipt.AttemptId, $receipt.Epoch, $receipt.Role, $receiptId, $receipt.ParentId
            [CtsReliability.PilotOfflineCustody]::Write($toParent, $ack)
            if ([CtsReliability.PilotOfflineCustody]::Read($fromParent) -cne 'END') { exit 21 }
            exit 0
        }

        $writerId = [uint32]$fields[9]
        if ($writerId -eq $selfId -or $writerId -eq $parentId) { exit 21 }
        # All pin opens and actor setup precede the deadline loop. The loop never calls a stream or a process API.
        $signals = [CtsReliability.PilotOfflineCustody]::new()
        $egress = $signals.Start($fromParent, $toParent, $parentId, $parentCreated, $writerId, [long]$fields[10], $sid)
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $limit = 12000
        $sent = $false
        $sample = $previousSample = -1L
        $disposition = 'Pending'
        while ($disposition -ceq 'Pending') {
            $previousSample = $sample
            $sample = $clock.ElapsedMilliseconds
            if ($signals.Loss) { $disposition = 'ControlLost'; break }
            if ($sample -ge $limit) {
                $disposition = if ($sent) { 'AckDeadline' } else { 'ClaimDeadline' }
                break
            }
            [string]$line = $null
            if ((-not $sent -or $scenario -cne 'SaturateAck') -and $signals.TryReceive([ref]$line)) {
                if (-not $sent -and $line -ceq "CLAIM|$run|$digest") {
                    $attempt = [guid]::NewGuid().ToString('N')
                    $record = [guid]::NewGuid().ToString('N')
                    $expected = "FlushReadBack|PersistAttempt|$store|$run|$attempt|1|None|$record|$empty|-"
                    $limit = $clock.ElapsedMilliseconds + 1500
                    $sent = $true
                    $signals.Send("WRITE|$run|$attempt|$record")
                }
                elseif ($sent -and $line -ceq $expected) {
                    $previousSample = $sample
                    $sample = $clock.ElapsedMilliseconds
                    if ($sample -ge $limit) { $disposition = 'AckDeadline' }
                    elseif ($signals.TryObserveAttempt()) { $disposition = 'AttemptObserved' }
                    else { $disposition = 'ControlLost' }
                }
                else {
                    $signals.Reject()
                    $disposition = if ($sent) { 'ReceiptMismatch' } else { 'ClaimRejected' }
                }
            }
            if ($disposition -ceq 'Pending') { [Threading.Thread]::Sleep(5) }
        }
        $elapsed = $clock.ElapsedMilliseconds
        $signals.Send("RESULT|$disposition|$([int]$sent)|$($signals.Loss)|$limit|$previousSample|$sample|$elapsed")
        # Bounded report drain after the owner has finished. The input reader is never joined.
        $signals.Finish()
        [CtsReliability.PilotOfflineCustody]::EndSupervisor($egress.Wait(500))
    }
    catch { exit 21 }
    finally {
        if ($claim) { $claim.Dispose() }
        if ($parentHandle) { $parentHandle.Dispose() }
    }
}

$scratch = Get-Item -LiteralPath $ScratchDirectory
if ($scratch -isnot [IO.DirectoryInfo] -or $scratch.FullName -cnotmatch '\A[A-Za-z]:\\.+\z' -or
    [IO.DriveInfo]::new($scratch.Root.FullName).DriveType -ne [IO.DriveType]::Fixed -or
    $EnrolledRoot -cnotmatch "\A$rootText\z" -or
    -not $EnrolledRoot.StartsWith($scratch.FullName.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The enrolled store must be under dedicated fixture scratch.'
}
for ($dir = $scratch; $null -ne $dir; $dir = $dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in fixture scratch.' }
}
$self = [Diagnostics.Process]::GetCurrentProcess()
try { $image = $self.MainModule.FileName }
finally { $self.Dispose() }
if ([IO.Path]::GetFileName($image) -notin 'powershell.exe', 'pwsh.exe') { throw 'Use a PowerShell console executable.' }

function Start-CustodyActor($Process, [string]$Role) {
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $image
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Actor {1}' -f $PSCommandPath, $Role
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.WorkingDirectory = $scratch.FullName
    if ($null -ne $start.PSObject.Properties['StandardInputEncoding']) { $start.StandardInputEncoding = [Text.Encoding]::ASCII }
    $Process.StartInfo = $start
    $null = $attempted.Add($Process)
    if (-not $Process.Start()) { throw "Cannot start custody actor $Role." }
    $null = $Process.Handle
    $null = $owned.Add($Process)
    if ($Role -ceq 'Writer') { [CtsReliability.PilotOfflineCustody]::BindWriter($writerJob, $Process.SafeHandle) }
    return [CtsReliability.PilotOfflinePipe]::Pin($Process.Handle, [uint32]$Process.Id, $sid)
}

function Send-CustodyActor($Process, [string]$Line) {
    # Provisioner only. The supervisor never executes this wait.
    $frame = [CtsReliability.PilotOfflineCustody]::Frame($Line)
    $stream = $Process.StandardInput.BaseStream
    $wait = [Diagnostics.Stopwatch]::StartNew()
    if (-not $stream.WriteAsync($frame, 0, $frame.Length).Wait(2000)) {
        throw 'Custody actor input stalled.'
    }
    # Desktop's redirected FileStream may buffer a short write until flush or close.
    $remaining = 2000 - $wait.ElapsedMilliseconds
    if ($remaining -le 0 -or -not $stream.FlushAsync().Wait([int]$remaining)) {
        throw 'Custody actor input flush stalled.'
    }
}

$attempted = [Collections.Generic.HashSet[Diagnostics.Process]]::new()
$owned = [Collections.Generic.HashSet[Diagnostics.Process]]::new()
$writer = [Diagnostics.Process]::new()
$supervisor = [Diagnostics.Process]::new()
$replacement = [Diagnostics.Process]::new()
$oldTemp, $oldTmp = $env:TEMP, $env:TMP
$cleanupUnconfirmed = $false
$writerJob = $null
$result = $null
try {
    $env:TEMP = $env:TMP = $scratch.FullName
    Initialize-CustodyInterop
    $writerJob = [CtsReliability.PilotOfflineCustody]::OpenWriterJob()
    $self = [Diagnostics.Process]::GetCurrentProcess()
    try { $parentPin = [CtsReliability.PilotOfflinePipe]::Pin($self.Handle, [uint32]$self.Id, $sid) }
    finally { $self.Dispose() }
    $run = [guid]::NewGuid().ToString('N')
    $field = $null
    if ($PSVersionTable.PSEdition -eq 'Desktop' -and ($savedEncoding = [Console]::InputEncoding).GetPreamble().Length) {
        $field = [Console].GetField('_inputEncoding', [Reflection.BindingFlags]'Static,NonPublic')
        if ($null -eq $field -or $field.FieldType -ne [Text.Encoding] -or
            -not [object]::ReferenceEquals($field.GetValue($null), $savedEncoding)) { throw 'Cannot configure custody stdin.' }
    }
    try {
        if ($field) { $field.SetValue($null, [Text.Encoding]::ASCII) }
        $writerPin = Start-CustodyActor $writer Writer
        if ($FixtureCase -ceq 'RestartWriter') {
            $writer.StandardInput.Close()
            if (-not $writer.WaitForExit(10000) -or $writer.ExitCode -ne 21) { throw 'Original writer exit unverified.' }
            $null = Start-CustodyActor $replacement Writer
        }
        else { $ownerPin = Start-CustodyActor $supervisor Supervisor }
    }
    finally { if ($field) { $field.SetValue($null, $savedEncoding) } }
    $writerBootstrap = "C1|Writer|$writerPin|$parentPin|$run|$EnrollmentDigest|$FixtureCase|$EnrolledRoot"
    if ($FixtureCase -ceq 'RestartWriter') {
        Send-CustodyActor $replacement $writerBootstrap
        if (-not $replacement.WaitForExit(10000) -or $replacement.ExitCode -ne 21) { throw 'Replacement writer was not refused.' }
        $read = [CtsReliability.PilotOfflineCustody]::ReadAsync($replacement.StandardOutput.BaseStream)
        if (-not $read.Wait(1000) -or $null -ne $read.Result) { throw 'Replacement writer published unexpected data.' }
        $result = @{ Disposition = 'OriginalPinRefused'; AttemptIntent = $false; MockActions = 0; WriterPin = $writerPin }
    }
    else {
        $ownerWriterPin = $writerPin
        if ($FixtureCase -ceq 'WrongWriterPin') {
            $parts = $writerPin.Split('|')
            $ownerWriterPin = "$($parts[0])|$([long]$parts[1] - 1)"
        }
        Send-CustodyActor $writer $writerBootstrap
        Send-CustodyActor $supervisor "C1|Supervisor|$ownerPin|$parentPin|$run|$EnrollmentDigest|$FixtureCase|$ownerWriterPin"
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $writerRead = [CtsReliability.PilotOfflineCustody]::ReadAsync($writer.StandardOutput.BaseStream)
        $ownerRead = [CtsReliability.PilotOfflineCustody]::ReadAsync($supervisor.StandardOutput.BaseStream)
        $claimed = $sent = $ack = $refused = $false
        $attemptId = $recordId = $null
        $barrier = $null
        $signals = 0
        while ($null -eq $result -and $watch.ElapsedMilliseconds -lt 25000) {
            if ($ownerRead.IsCompleted) {
                $line = $ownerRead.GetAwaiter().GetResult()
                if ($null -eq $line) {
                    if (-not $supervisor.WaitForExit(500) -or $supervisor.ExitCode -ne 21 -or $sent) { throw 'Supervisor exit or evidence uncertain.' }
                    $result = @{ Disposition = 'SupervisorRejected'; AttemptIntent = $false; MockActions = 0 }
                    break
                }
                if (-not $sent -and $claimed -and $line -cmatch "\AWRITE\|$run\|($guidText)\|($guidText)\z") {
                    $attemptId = $Matches[1]
                    $recordId = $Matches[2]
                    $sent = $true
                    Send-CustodyActor $writer $line
                }
                elseif ($line -cmatch '\ARESULT\|([A-Za-z]+)\|([01])\|([0-9]{1,3})\|([0-9]{1,6})\|(-1|[0-9]{1,6})\|([0-9]{1,6})\|([0-9]{1,6})\z') {
                    $signals = [int]$Matches[3]
                    $result = @{ Disposition = $Matches[1]; AttemptIntent = $Matches[2] -ceq '1'; MockActions = 0
                        Loss = $signals; LimitMilliseconds = [int]$Matches[4]; PreviousSampleMilliseconds = [int]$Matches[5]
                        InputMilliseconds = [int]$Matches[6]; CompletionMilliseconds = [int]$Matches[7] }
                    break
                }
                else { throw 'Unexpected supervisor output.' }
                $ownerRead = [CtsReliability.PilotOfflineCustody]::ReadAsync($supervisor.StandardOutput.BaseStream)
            }
            if ($null -ne $writerRead -and $writerRead.IsCompleted) {
                $line = $writerRead.GetAwaiter().GetResult()
                if ($null -eq $line) { $writerRead = $null }
                else {
                    if (-not $claimed -and $line -ceq "CLAIM|$run|$EnrollmentDigest") {
                        if ([CtsReliability.PilotOfflinePipe]::Pin($writer.Handle, [uint32]$writer.Id, $sid) -cne $writerPin) {
                            throw 'Writer claim pin mismatch.'
                        }
                        $claimed = $true
                        if ($FixtureCase -ceq 'ProvisionerInputLost') { $supervisor.StandardInput.Close() }
                        elseif ($FixtureCase -cne 'WrongWriterPin') { Send-CustodyActor $supervisor $line }
                    }
                    elseif (-not $claimed -and $line -cmatch '\AREJECT\|[A-Za-z]{1,32}\z') {
                        $refused = $true
                        $barrier = $line
                        Send-CustodyActor $supervisor $line
                    }
                    elseif ($null -eq $barrier -and $line -cin 'BARRIER|Claim', 'BARRIER|Ack') { $barrier = $line }
                    elseif ($sent -and -not $ack -and
                        $line -cmatch "\AFlushReadBack\|PersistAttempt\|$store\|$run\|$guidText\|1\|None\|$guidText\|$empty\|-\z") {
                        if ([CtsReliability.PilotOfflinePipe]::Pin($writer.Handle, [uint32]$writer.Id, $sid) -cne $writerPin) {
                            throw 'Writer acknowledgment pin mismatch.'
                        }
                        $ack = $true
                        Send-CustodyActor $supervisor $line
                        if ($FixtureCase -ceq 'SaturateAck') {
                            for ($i = 0; $i -lt 4; $i++) { Send-CustodyActor $supervisor $line }
                        }
                    }
                    else { throw 'Unexpected output on the pinned writer channel.' }
                    $writerRead = [CtsReliability.PilotOfflineCustody]::ReadAsync($writer.StandardOutput.BaseStream)
                }
            }
            [Threading.Thread]::Sleep(5)
        }
        if ($null -eq $result) { throw 'Custody evidence wait ended without a supervisor report.' }
        if (-not $supervisor.WaitForExit(1000)) { throw 'Supervisor exit unverified.' }
        if ($supervisor.ExitCode -notin 0, 21) { throw "Supervisor exited unexpectedly ($($supervisor.ExitCode))." }
        if ($result.Disposition -ceq 'AttemptObserved' -and (-not $ack -or -not $result.AttemptIntent -or $supervisor.ExitCode -ne 0)) {
            throw 'Observed-attempt report does not match the provisioner transcript.'
        }
        if ($ack -or $refused) {
            Send-CustodyActor $writer 'END'
            $expectedExit = if ($refused) { 22 } else { 0 }
            $ended = $writer.WaitForExit(1000) -and $writer.ExitCode -eq $expectedExit
            if (-not $ended) { throw 'Writer exit unverified.' }
        }
        $result.WriterPin = $writerPin
        $result.OwnerPin = $ownerPin
        $result.RunId = $run
        $result.AttemptId = $attemptId
        $result.RecordId = $recordId
        $result.WriterClaimObserved = $claimed
        $result.WriterAckRelayed = $ack
        $result.Barrier = $barrier
    }
}
finally {
    foreach ($process in $writer, $supervisor, $replacement) {
        try {
            if ($attempted.Contains($process) -and -not $owned.Contains($process)) { $cleanupUnconfirmed = $true }
            elseif ($owned.Contains($process) -and -not $process.HasExited) {
                $process.Kill()
                if (-not $process.WaitForExit(1000)) { $cleanupUnconfirmed = $true }
            }
        }
        catch { $cleanupUnconfirmed = $true }
        finally { $process.Dispose() }
    }
    if ($writerJob) { $writerJob.Dispose() }
    $env:TEMP = $oldTemp
    $env:TMP = $oldTmp
    if ($cleanupUnconfirmed) { throw 'Actor exit unconfirmed. Keep the fixture scratch and original enrollment; do not retry.' }
}
[pscustomobject]$result
