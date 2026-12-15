# Transfers pilot evidence and writes a machine-readable closeout record.

$script:CtsPilotGuestArtifactReceiptScript = {
    param($Path, $RunDirectory)

    $ErrorActionPreference = 'Stop'
    $fullPath = [IO.Path]::GetFullPath($Path)
    if ([IO.Path]::GetDirectoryName($fullPath).TrimEnd('\') -ine
        [IO.Path]::GetFullPath($RunDirectory).TrimEnd('\')) {
        throw 'Artifact path is outside the reserved guest run directory.'
    }
    if (-not [IO.Directory]::Exists($RunDirectory)) { throw 'Reserved guest run directory is unavailable.' }
    if (-not [IO.File]::Exists($fullPath)) {
        return [pscustomobject]@{ Path = $fullPath; Exists = $false }
    }
    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Guest artifact is not a regular file.'
    }
    $stream = [IO.File]::Open($fullPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $opened = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
        if (($opened.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Guest artifact became a reparse point.'
        }
        $bytes = [long]$stream.Length
        $created = $opened.CreationTimeUtc.ToString('o')
        $modified = $opened.LastWriteTimeUtc.ToString('o')
        $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '')
        $after = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
        if ($after.Length -ne $bytes -or $after.CreationTimeUtc.ToString('o') -cne $created -or
            $after.LastWriteTimeUtc.ToString('o') -cne $modified) {
            throw 'Guest artifact changed while hashing.'
        }
        [pscustomobject]@{
            Path = $fullPath; Exists = $true; Bytes = $bytes; Sha256 = $hash
            CreatedUtc = $created; ModifiedUtc = $modified
        }
    }
    finally { $sha.Dispose(); $stream.Dispose() }
}

function Get-CtsPilotGuestArtifactReceipt {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$GuestRunDirectory,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    Assert-CtsPilotGuardianDirectory -Directory $GuestRunDirectory
    $target = Get-CtsProp $GuestSession 'Target'
    if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target)) { throw 'Guest artifact requires a target.' }
    try {
        $values = @(
            Invoke-CtsLogged -Operation 'PilotArtifact:Inspect' -Channel $GuestSession.Channel -Target $target `
                -LogPath $GuestSession.LogPath -Action {
                $job = $null
                try {
                    $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotGuestArtifactReceiptScript `
                        -ArgumentList @($Path, $GuestRunDirectory) -AsJob -ErrorAction Stop
                    if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'Guest artifact inspection wait timed out.' }
                    if ($job.State -ne 'Completed') { throw "Guest artifact inspection ended in state '$($job.State)'." }
                    Receive-Job -Job $job -ErrorAction Stop
                }
                finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
            }
        )
        if ($values.Count -ne 1 -or (Get-CtsProp $values[0] 'Path') -ine [IO.Path]::GetFullPath($Path)) {
            throw 'Guest artifact inspection returned an invalid receipt.'
        }
        $receipt = $values[0]
        if ((Get-CtsProp $receipt 'Exists') -isnot [bool]) { throw 'Guest artifact receipt has an invalid existence state.' }
        if ($receipt.Exists) {
            $bytes = Get-CtsProp $receipt 'Bytes'
            $hash = Get-CtsProp $receipt 'Sha256'
            if (($bytes -isnot [int] -and $bytes -isnot [long]) -or $bytes -lt 0 -or
                $hash -isnot [string] -or $hash -cnotmatch '^[0-9A-F]{64}$') {
                throw 'Guest artifact receipt has invalid size or hash.'
            }
        }
        return $receipt
    }
    catch { throw "Guest artifact inspection is unknown: $($_.Exception.Message)" }
}

function Copy-CtsPilotGuestArtifactToHost {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$GuestRunDirectory,
        [Parameter(Mandatory)][string]$HostRunDirectory,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
    $receipt = Get-CtsPilotGuestArtifactReceipt -GuestSession $GuestSession -GuestRunDirectory $GuestRunDirectory `
        -Path $Path -TimeoutSeconds $TimeoutSeconds
    if (-not $receipt.Exists) {
        return [pscustomobject]@{
            Outcome = 'Missing'; GuestPath = $receipt.Path; HostPath = $null
            Bytes = $null; Sha256 = $null; Error = 'Expected guest artifact is missing.'
        }
    }
    $token = [guid]::NewGuid().ToString('N')
    $hostDirectory = New-CtsPilotHostRunDirectory -RootPath $HostRunDirectory -Token $token
    $hostPath = [IO.Path]::Combine($hostDirectory, [IO.Path]::GetFileName($receipt.Path))
    try {
        Copy-CtsPilotGuestFile -GuestSession $GuestSession -SourcePath $receipt.Path -DestinationDirectory $hostDirectory
        $item = Get-Item -LiteralPath $hostPath -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Transferred guest artifact is not a regular file.'
        }
        $stream = [IO.File]::Open($hostPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            if ($stream.Length -ne $receipt.Bytes) { throw 'Transferred guest artifact length does not match.' }
            $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '')
            if ($hash -cne $receipt.Sha256) { throw 'Transferred guest artifact hash does not match.' }
        }
        finally { $sha.Dispose(); $stream.Dispose() }
        [pscustomobject]@{
            Outcome = 'Transferred'; GuestPath = $receipt.Path; HostDirectory = $hostDirectory
            HostPath = $hostPath; Bytes = $receipt.Bytes; Sha256 = $receipt.Sha256; Error = $null
        }
    }
    catch { throw "Guest artifact transfer outcome is unknown; preserve '$hostDirectory' and do not retry there: $($_.Exception.Message)" }
}

function Copy-CtsPilotHostArtifactToRun {
    param(
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$HostRunDirectory
    )
    Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
    $sourcePath = [IO.Path]::GetFullPath($SourcePath)
    if (-not [IO.File]::Exists($sourcePath)) {
        return [pscustomobject]@{ Outcome = 'Missing'; SourcePath = $sourcePath; HostPath = $null; Bytes = $null; Sha256 = $null; Error = 'Expected host artifact is missing.' }
    }
    $sourceItem = Get-Item -LiteralPath $sourcePath -Force -ErrorAction Stop
    if ($sourceItem.PSIsContainer -or ($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Host artifact is not a regular file.'
    }
    $source = [IO.File]::Open($sourcePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $sourceHash = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [long]$source.Length
        $hash = [BitConverter]::ToString($sourceHash.ComputeHash($source)).Replace('-', '')
        $source.Position = 0
        $token = [guid]::NewGuid().ToString('N')
        $hostDirectory = New-CtsPilotHostRunDirectory -RootPath $HostRunDirectory -Token $token
        $hostPath = [IO.Path]::Combine($hostDirectory, [IO.Path]::GetFileName($sourcePath))
        $destination = [IO.File]::Open($hostPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $source.CopyTo($destination); $destination.Flush($true) }
        finally { $destination.Dispose() }
        $copy = [IO.File]::Open($hostPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $copyHash = [Security.Cryptography.SHA256]::Create()
        try {
            $copiedHash = [BitConverter]::ToString($copyHash.ComputeHash($copy)).Replace('-', '')
            if ($copy.Length -ne $bytes -or $copiedHash -cne $hash) { throw 'Transferred host artifact does not match its source.' }
        }
        finally { $copyHash.Dispose(); $copy.Dispose() }
        [pscustomobject]@{
            Outcome = 'Transferred'; SourcePath = $sourcePath; HostDirectory = $hostDirectory
            HostPath = $hostPath; Bytes = $bytes; Sha256 = $hash; Error = $null
        }
    }
    catch { throw "Host artifact transfer outcome is unknown; preserve the created run subdirectory: $($_.Exception.Message)" }
    finally { $sourceHash.Dispose(); $source.Dispose() }
}

function Get-CtsPilotRunEndpointArtifactSpecs {
    param(
        [Parameter(Mandatory)][string]$Role,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)]$ProcessSpec,
        $Launch,
        $PeerStop
    )
    $role = $Role.ToLowerInvariant()
    $prefix = "g1b-pilot-$role"
    $expected = [ordered]@{
        StdoutPath = "$prefix-stdout.txt"
        StderrPath = "$prefix-stderr.txt"
        ConnectionPath = "$prefix-connection.csv"
        ErrorPath = "$prefix-error.log"
        StatusPath = "$prefix-status.csv"
    }
    foreach ($name in $expected.Keys) {
        $path = Get-CtsProp $ProcessSpec $name
        if ($path -isnot [string] -or $path -ine [IO.Path]::Combine($Directory, $expected[$name])) {
            throw "Pilot process specification has an invalid $name."
        }
    }
    $executable = Get-CtsProp $ProcessSpec 'FilePath'
    $arguments = @(Get-CtsProp $ProcessSpec 'Arguments')
    if ($executable -isnot [string] -or $executable -notmatch '^[A-Za-z]:\\' -or
        $arguments.Count -eq 0 -or @($arguments | Where-Object { $_ -isnot [string] -or $_ -eq '' }).Count -gt 0) {
        throw 'Pilot process specification has an invalid executable or argument vector.'
    }
    $specs = [Collections.Generic.List[object]]::new()
    foreach ($name in $expected.Keys) {
        $specs.Add([pscustomobject]@{ Name = $name; Path = [IO.Path]::Combine($Directory, $expected[$name]); Category = 'TrafficOutput' })
    }
    $guardianPrefix = "$prefix-guardian-process"
    foreach ($name in @("$guardianPrefix-stdout.txt", "$guardianPrefix-stderr.txt")) {
        $specs.Add([pscustomobject]@{ Name = $name; Path = [IO.Path]::Combine($Directory, $name); Category = 'GuardianOutput' })
    }
    foreach ($name in @('heartbeat.txt', "$prefix-guardian.jsonl", "$prefix-guardian-result.json",
        'spec.json', 'PilotGuardian.ps1', 'PilotSelfJob.cs')) {
        $specs.Add([pscustomobject]@{ Name = $name; Path = [IO.Path]::Combine($Directory, $name); Category = 'GuardianEvidence' })
    }
    if ((Get-CtsProp $PeerStop 'Outcome') -ceq 'Requested') {
        $receipt = Get-CtsProp $PeerStop 'Receipt'
        $stopToken = Get-CtsProp $receipt 'StopToken'
        if ($stopToken -isnot [string] -or $stopToken -cnotmatch '^[0-9a-f]{32}$' -or
            (Get-CtsProp $receipt 'GuardianToken') -cne (Get-CtsProp $Launch 'Token') -or
            (Get-CtsProp $receipt 'GuardianProcessId') -ne (Get-CtsProp $Launch 'ProcessId') -or
            (Get-CtsProp $receipt 'Path') -ine [IO.Path]::Combine($Directory, "stop-$stopToken.request")) {
            throw 'Invalid guardian stop request receipt in worker result.'
        }
        $name = "stop-$stopToken.request"
        $specs.Add([pscustomobject]@{ Name = $name; Path = [IO.Path]::Combine($Directory, $name); Category = 'GuardianEvidence' })
    }
    if ($null -ne $Launch) {
        if ((Get-CtsProp $Launch 'HeartbeatPath') -ine [IO.Path]::Combine($Directory, 'heartbeat.txt') -or
            (Get-CtsProp $Launch 'StdoutPath') -ine [IO.Path]::Combine($Directory, "$guardianPrefix-stdout.txt") -or
            (Get-CtsProp $Launch 'StderrPath') -ine [IO.Path]::Combine($Directory, "$guardianPrefix-stderr.txt")) {
            throw 'Guardian launch receipt paths do not match the endpoint run directory.'
        }
    }
    return @($specs)
}

function Invoke-CtsPilotRunCloseout {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Coordinator,
        [Parameter(Mandatory)][string]$HostRunDirectory,
        [Parameter(Mandatory)][System.Collections.IDictionary[]]$Endpoints,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds,
        [switch]$EnableRebootRecovery,
        [ValidateRange(1, 600)][int]$RecoveryWaitSeconds = 60,
        [string]$ExpectedRunToken
    )
    Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
    $runToken = Get-CtsProp $Coordinator 'RunToken'
    $eventPath = Get-CtsProp $Coordinator 'EventLogPath'
    if ($runToken -isnot [string] -or $runToken -cnotmatch '^[0-9a-f]{32}$' -or
        $eventPath -isnot [string] -or $eventPath -notmatch '^[A-Za-z]:\\' -or
        [IO.Path]::GetExtension($eventPath) -ine '.jsonl' -or
        $Endpoints.Count -ne 2) {
        throw 'Run closeout requires a coordinator receipt, event log, and exactly two endpoints.'
    }
    if ($PSBoundParameters.ContainsKey('ExpectedRunToken') -and
        ($ExpectedRunToken -cnotmatch '\A[0-9a-f]{32}\z' -or $runToken -cne $ExpectedRunToken)) {
        throw 'Run closeout coordinator token does not match the dispatched run.'
    }
    $boundEventPath = $PSBoundParameters.ContainsKey('ExpectedRunToken') -or $HostRunDirectory -notmatch '\AC:\\'
    if ($boundEventPath -and $eventPath -cne [IO.Path]::Combine($HostRunDirectory, 'worker-events.jsonl')) {
        throw 'Run closeout event log is not the bound host run event log.'
    }
    $roles = @($Endpoints | ForEach-Object { Get-CtsProp $_ 'Role' })
    if (@($roles | Where-Object { $_ -cnotin @('Server', 'Client') }).Count -gt 0 -or
        @($roles | Select-Object -Unique).Count -ne 2) {
        throw 'Run closeout endpoints must include one server and one client.'
    }
    $sessions = @($Endpoints | ForEach-Object { Get-CtsProp $_ 'GuestSession' })
    foreach ($endpoint in $Endpoints) {
        $session = Get-CtsProp $endpoint 'GuestSession'
        $target = Get-CtsProp $session 'Target'
        $vmName = Get-CtsProp $session 'VMName'
        $directory = Get-CtsProp $endpoint 'GuestRunDirectory'
        if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
            $vmName -isnot [string] -or $vmName -ine $target -or
            (Get-CtsProp $session 'Channel') -cne 'Direct' -or
            $null -eq (Get-CtsProp $session 'Session') -or $directory -isnot [string]) {
            throw 'Run closeout endpoints require named PowerShell Direct guest sessions and local run directories.'
        }
        Assert-CtsPilotGuardianDirectory -Directory $directory
        if ($EnableRebootRecovery -and
            ((Get-CtsProp $endpoint 'RecoveryCredential') -isnot [pscredential] -or
                $null -eq (Get-CtsProp $endpoint 'RebootBaseline') -or
                (Get-CtsProp (Get-CtsProp $endpoint 'RebootBaseline') 'Target') -ine $target)) {
            throw 'Reboot recovery requires a matching baseline and credential for each endpoint.'
        }
    }
    $first = Get-CtsProp $sessions[0] 'Session'
    $second = Get-CtsProp $sessions[1] 'Session'
    $firstId = Get-CtsProp $first 'InstanceId'
    $secondId = Get-CtsProp $second 'InstanceId'
    if ($sessions[0].Target -ieq $sessions[1].Target -or
        [object]::ReferenceEquals($first, $second) -or
        ($firstId -is [guid] -and $firstId -ne [guid]::Empty -and $firstId -eq $secondId)) {
        throw 'Run closeout endpoints must have distinct guest targets and sessions.'
    }
    foreach ($endpoint in $Endpoints) {
        $role = Get-CtsProp $endpoint 'Role'
        $expectedTarget = Get-CtsProp $Coordinator "${role}VMName"
        $expectedDirectory = Get-CtsProp $Coordinator "${role}Directory"
        if ($expectedTarget -isnot [string] -or [string]::IsNullOrWhiteSpace($expectedTarget) -or
            $expectedDirectory -isnot [string]) {
            throw 'Run closeout requires coordinator VM and directory bindings for both endpoints.'
        }
        Assert-CtsPilotGuardianDirectory -Directory $expectedDirectory
        $session = Get-CtsProp $endpoint 'GuestSession'
        $directory = Get-CtsProp $endpoint 'GuestRunDirectory'
        if ($session.Target -ine $expectedTarget -or
            $directory.TrimEnd('\') -ine $expectedDirectory.TrimEnd('\')) {
            throw "Run closeout $role endpoint does not match the coordinator VM and directory."
        }
    }
    $observations = @{}
    foreach ($role in 'Server', 'Client') { $observations[$role] = Get-CtsProp $Coordinator $role }
    $serverSettled = (Get-CtsProp $observations.Server 'State') -ceq 'Finished'
    $clientSettled = (Get-CtsProp $observations.Client 'State') -ceq 'Finished' -or
        ($null -eq $observations.Client -and (Get-CtsProp $Coordinator 'ClientWorkerStartInvoked') -is [bool] -and
            -not (Get-CtsProp $Coordinator 'ClientWorkerStartInvoked') -and
            -not [string]::IsNullOrWhiteSpace([string](Get-CtsProp $Coordinator 'ClientStartError')))
    $safeToCollect = $serverSettled -and $clientSettled
    $workersCompleted = $serverSettled -and
        (Get-CtsProp (Get-CtsProp $observations.Server 'Result') 'Outcome') -ceq 'Completed' -and
        $null -ne $observations.Client -and $clientSettled -and
        (Get-CtsProp (Get-CtsProp $observations.Client 'Result') 'Outcome') -ceq 'Completed'
    $manifestPath = [IO.Path]::Combine($HostRunDirectory, 'closeout.json')
    $startPath = [IO.Path]::Combine($HostRunDirectory, 'closeout.started')
    if ([IO.File]::Exists($manifestPath) -or [IO.File]::Exists($startPath)) {
        throw 'Run closeout has already been attempted in this run directory; do not retry.'
    }
    $startFile = $null
    try {
        $startFile = [IO.File]::Open($startPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        $startBytes = [Text.UTF8Encoding]::new($false).GetBytes("$runToken $([DateTime]::UtcNow.ToString('o'))")
        $startFile.Write($startBytes, 0, $startBytes.Length)
        $startFile.Flush($true)
    }
    catch { throw "Closeout reservation outcome is unknown; preserve '$startPath' and do not retry: $($_.Exception.Message)" }
    finally { if ($null -ne $startFile) { $startFile.Dispose() } }

    $artifacts = [Collections.Generic.List[object]]::new()
    $errors = [Collections.Generic.List[string]]::new()
    try {
        if ($boundEventPath -and [IO.File]::Exists($eventPath)) {
            # Reject an existing event file with another hard link or a reparse point.
            $null = Get-CtsClockValidationPathIdentity -Path $eventPath
        }
        $eventCopy = Copy-CtsPilotHostArtifactToRun -SourcePath $eventPath -HostRunDirectory $HostRunDirectory
        $artifacts.Add([pscustomobject]@{
            Role = 'Host'; Name = 'worker-events.jsonl'; Category = 'WorkerEvents'
            SourcePath = $eventPath; Outcome = $eventCopy.Outcome; HostPath = $eventCopy.HostPath
            Bytes = $eventCopy.Bytes; Sha256 = $eventCopy.Sha256; Error = $eventCopy.Error
        })
    }
    catch {
        $errors.Add("Worker event transfer is unknown: $($_.Exception.Message)")
        $artifacts.Add([pscustomobject]@{
            Role = 'Host'; Name = 'worker-events.jsonl'; Category = 'WorkerEvents'
            SourcePath = $eventPath; Outcome = 'Unknown'; HostPath = $null; Bytes = $null; Sha256 = $null
            Error = $_.Exception.Message
        })
    }
    if (-not $safeToCollect) { $errors.Add('Guest collection was withheld because both endpoint workers are not confirmed finished.') }

    $endpointRecords = [Collections.Generic.List[object]]::new()
    foreach ($endpoint in $Endpoints) {
        $role = Get-CtsProp $endpoint 'Role'
        $session = Get-CtsProp $endpoint 'GuestSession'
        $directory = Get-CtsProp $endpoint 'GuestRunDirectory'
        $processSpec = Get-CtsProp $endpoint 'ProcessSpec'
        $observation = $observations[$role]
        $record = [pscustomobject]@{
            Role = $role; Target = Get-CtsProp $session 'Target'; GuestRunDirectory = $directory
            WorkerState = Get-CtsProp $observation 'State'; Startup = Get-CtsProp $observation 'Startup'
            WorkerResult = Get-CtsProp $observation 'Result'
            Process = [pscustomobject]@{ FilePath = Get-CtsProp $processSpec 'FilePath'; Arguments = @(Get-CtsProp $processSpec 'Arguments') }
            Wer = $null; SystemDumps = $null; RebootObservation = $null; RebootRecovery = $null
            Errors = [Collections.Generic.List[string]]::new()
        }
        $endpointRecords.Add($record)
        try {
            Assert-CtsPilotGuardianDirectory -Directory $directory
            if ((Get-CtsProp $session 'Channel') -cne 'Direct' -or
                [string]::IsNullOrWhiteSpace([string](Get-CtsProp $session 'Target')) -or
                (Get-CtsProp $session 'Session') -eq $null) {
                throw 'Endpoint requires a valid PowerShell Direct guest session.'
            }
            $specs = @(Get-CtsPilotRunEndpointArtifactSpecs -Role $role -Directory $directory `
                -ProcessSpec $processSpec -Launch (Get-CtsProp $observation 'Launch') `
                -PeerStop (Get-CtsProp (Get-CtsProp $observation 'Result') 'PeerStop'))
            foreach ($spec in $specs) {
                if (-not $safeToCollect) {
                    $artifact = [pscustomobject]@{
                        Role = $role; Name = $spec.Name; Category = $spec.Category
                        SourcePath = $spec.Path; Outcome = 'NotAttempted'; HostPath = $null
                        Bytes = $null; Sha256 = $null; Error = 'Endpoint workers are not confirmed finished.'
                    }
                }
                else {
                    try {
                        $transfer = Copy-CtsPilotGuestArtifactToHost -GuestSession $session -GuestRunDirectory $directory `
                            -HostRunDirectory $HostRunDirectory -Path $spec.Path -TimeoutSeconds $TimeoutSeconds
                        $artifact = [pscustomobject]@{
                            Role = $role; Name = $spec.Name; Category = $spec.Category
                            SourcePath = $transfer.GuestPath; Outcome = $transfer.Outcome; HostPath = $transfer.HostPath
                            Bytes = $transfer.Bytes; Sha256 = $transfer.Sha256; Error = $transfer.Error
                        }
                    }
                    catch {
                        $artifact = [pscustomobject]@{
                            Role = $role; Name = $spec.Name; Category = $spec.Category
                            SourcePath = $spec.Path; Outcome = 'Unknown'; HostPath = $null
                            Bytes = $null; Sha256 = $null; Error = $_.Exception.Message
                        }
                    }
                }
                $artifacts.Add($artifact)
                if ($artifact.Outcome -ne 'Transferred') { $record.Errors.Add("$($spec.Name): $($artifact.Error)") }
            }
            if ($safeToCollect) {
                foreach ($entry in @(
                    [pscustomobject]@{ Name = 'Wer'; Before = Get-CtsProp $endpoint 'WerBefore'; Action = 'WER' },
                    [pscustomobject]@{ Name = 'SystemDumps'; Before = Get-CtsProp $endpoint 'SystemDumpBefore'; Action = 'SystemDump' }
                )) {
                    try {
                        if ($null -eq $entry.Before) { throw "$($entry.Action) baseline is missing." }
                        if ($entry.Action -eq 'WER') {
                            $cleanup = Invoke-CtsPilotWerCleanup -GuestSession $session -Before $entry.Before `
                                -GuestRunDirectory $directory -HostRunDirectory $HostRunDirectory -TimeoutSeconds $TimeoutSeconds
                        }
                        else {
                            $cleanup = Invoke-CtsPilotSystemDumpCleanup -GuestSession $session -Before $entry.Before `
                                -GuestRunDirectory $directory -HostRunDirectory $HostRunDirectory -TimeoutSeconds $TimeoutSeconds
                        }
                        $record.($entry.Name) = $cleanup
                        foreach ($copy in $cleanup.Copies) {
                            $hostReceipt = Get-CtsProp $copy 'HostReceipt'
                            $artifactOutcome = Get-CtsProp $copy 'Outcome'
                            $hostPath = Get-CtsProp $hostReceipt 'HostPath'
                            $artifacts.Add([pscustomobject]@{
                                Role = $role
                                Name = if ($entry.Action -eq 'WER') { Get-CtsProp $copy 'Name' } else { [IO.Path]::GetFileName([string](Get-CtsProp $copy 'SourcePath')) }
                                Category = $entry.Action
                                SourcePath = if ($entry.Action -eq 'WER') {
                                    [IO.Path]::Combine([string](Get-CtsProp $entry.Before 'Directory'), [string](Get-CtsProp $copy 'Name'))
                                } else { Get-CtsProp $copy 'SourcePath' }
                                Outcome = $artifactOutcome; HostPath = $hostPath
                                Bytes = Get-CtsProp $hostReceipt 'Bytes'; Sha256 = Get-CtsProp $hostReceipt 'Sha256'
                                Error = Get-CtsProp $copy 'Error'
                            })
                        }
                        if ($cleanup.Outcome -ne 'Completed') { $record.Errors.Add("$($entry.Action) cleanup is $($cleanup.Outcome).") }
                    }
                    catch {
                        $record.($entry.Name) = [pscustomobject]@{ Outcome = 'Unknown'; Error = $_.Exception.Message }
                        $record.Errors.Add("$($entry.Action) cleanup is unknown: $($_.Exception.Message)")
                    }
                }
            }
            else {
                $record.Wer = [pscustomobject]@{ Outcome = 'NotAttempted'; Error = 'Endpoint workers are not confirmed finished.' }
                $record.SystemDumps = [pscustomobject]@{ Outcome = 'NotAttempted'; Error = 'Endpoint workers are not confirmed finished.' }
            }
        }
        catch {
            $record.Errors.Add($_.Exception.Message)
            $errors.Add("$role endpoint closeout failed: $($_.Exception.Message)")
        }
        $confirmedReboot = @((Get-CtsProp $Coordinator 'RebootObservations') | Where-Object {
            (Get-CtsProp $_ 'Role') -ceq $role -and (Get-CtsProp $_ 'Outcome') -ceq 'RebootConfirmed'
        }).Count -gt 0
        if ($EnableRebootRecovery) {
            $recoverySession = $null
            try {
                $baseline = Get-CtsProp $endpoint 'RebootBaseline'
                if ((Get-CtsProp $observation 'State') -ceq 'Unknown' -or $confirmedReboot) {
                    $reconnected = Wait-CtsPilotRebootRecoverySession -Baseline $baseline `
                        -Credential (Get-CtsProp $endpoint 'RecoveryCredential') -WaitSeconds $RecoveryWaitSeconds `
                        -ProbeTimeoutSeconds $TimeoutSeconds
                    if ($reconnected.Outcome -cne 'RebootConfirmed') {
                        throw "Reboot recovery is unknown: $($reconnected.Error)"
                    }
                    $recoverySession = $reconnected.GuestSession
                    $record.RebootObservation = Get-CtsProp $reconnected 'Observation'
                }
                else {
                    $recoverySession = New-CtsPilotRebootSession -Baseline $baseline `
                        -Credential (Get-CtsProp $endpoint 'RecoveryCredential')
                    $sample = Get-CtsPilotRebootSample -GuestSession $recoverySession `
                        -AnchorRecordId (Get-CtsProp $baseline 'RecordId') -TimeoutSeconds $TimeoutSeconds
                    $record.RebootObservation = Test-CtsPilotRebootSample -Baseline $baseline `
                        -Target $session.Target -Sample $sample
                    if ($record.RebootObservation.Outcome -cnotin @('NotObserved', 'RebootConfirmed')) {
                        throw "Reboot closeout check is unknown: $($record.RebootObservation.Error)"
                    }
                    $confirmedReboot = $record.RebootObservation.Outcome -ceq 'RebootConfirmed'
                }
                if ($confirmedReboot -or (Get-CtsProp $observation 'State') -ceq 'Unknown') {
                    $record.Errors.Add('A reboot was confirmed after the capture baseline; the run is incomplete.')
                    $record.RebootRecovery = Invoke-CtsPilotRebootRecovery -Coordinator $Coordinator -Role $role `
                    -GuestSession $recoverySession -RebootBaseline $baseline -HostRunDirectory $HostRunDirectory `
                    -TimeoutSeconds $TimeoutSeconds
                    $hostCopy = Get-CtsProp $record.RebootRecovery 'HostCopy'
                    if ($null -ne $hostCopy) {
                        $artifacts.Add([pscustomobject]@{
                            Role = $role; Name = 'MEMORY.DMP'; Category = 'SystemDumpRecovery'
                            SourcePath = 'C:\Windows\MEMORY.DMP'
                            Outcome = if ((Get-CtsProp $record.RebootRecovery 'DumpVerified') -eq $true) { 'Transferred' } else { 'Unknown' }
                            HostPath = Get-CtsProp $hostCopy 'HostPath'; Bytes = Get-CtsProp $hostCopy 'Bytes'
                            Sha256 = Get-CtsProp $hostCopy 'Sha256'
                            Error = if ((Get-CtsProp $record.RebootRecovery 'DumpVerified') -eq $true) {
                                Get-CtsProp $hostCopy 'Error'
                            } else { Get-CtsProp $record.RebootRecovery 'Error' }
                        })
                    }
                    if ($record.RebootRecovery.Outcome -cne 'EvidencePreserved') {
                        $record.Errors.Add('Reboot recovery evidence is incomplete.')
                    }
                }
            }
            catch {
                $record.RebootRecovery = [pscustomobject]@{ Outcome = 'Unknown'; Error = $_.Exception.Message }
                $record.Errors.Add("Reboot recovery is unknown: $($_.Exception.Message)")
            }
            finally {
                if ($null -ne $recoverySession) { Remove-PSSession -Session $recoverySession.Session -ErrorAction SilentlyContinue }
            }
        }
        foreach ($message in $record.Errors) { $errors.Add("${role}: $message") }
    }

    $coordinatorOutcome = Get-CtsProp $Coordinator 'Outcome'
    $allTransferred = @($artifacts | Where-Object Outcome -ne 'Transferred').Count -eq 0
    $endpointCleanupComplete = @($endpointRecords | Where-Object {
        $_.Errors.Count -gt 0 -or (Get-CtsProp $_.Wer 'Outcome') -ne 'Completed' -or
            (Get-CtsProp $_.SystemDumps 'Outcome') -ne 'Completed'
    }).Count -eq 0
    $outcome = if ($safeToCollect -and $workersCompleted -and $coordinatorOutcome -ceq 'Completed' -and
        $allTransferred -and $endpointCleanupComplete -and $errors.Count -eq 0) { 'Completed' } else { 'Incomplete' }
    $summary = "Evidence closeout $outcome for run $runToken. Transferred $(@($artifacts | Where-Object Outcome -eq 'Transferred').Count) of $($artifacts.Count) artifacts. This is not a traffic pass/fail decision."
    $manifest = [ordered]@{
        schemaVersion = 1; runToken = $runToken; createdUtc = [DateTime]::UtcNow.ToString('o')
        outcome = $outcome; summary = $summary; coordinatorOutcome = $coordinatorOutcome
        workersCompleted = $workersCompleted; collectionSafe = $safeToCollect
        rebootMonitorHealth = Get-CtsProp $Coordinator 'RebootMonitorHealth'
        rebootMonitoringIncomplete = Get-CtsProp $Coordinator 'RebootMonitoringIncomplete'
        rebootObservations = @(Get-CtsProp $Coordinator 'RebootObservations')
        artifacts = @($artifacts); endpoints = @($endpointRecords)
        errors = @($errors)
    }
    $json = ConvertTo-Json -InputObject $manifest -Depth 20
    $stream = $null
    try {
        Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
        $stream = [IO.File]::Open($manifestPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    catch { throw "Closeout manifest write outcome is unknown; preserve '$manifestPath' and do not retry this run directory: $($_.Exception.Message)" }
    finally { if ($null -ne $stream) { $stream.Dispose() } }
    [pscustomobject]@{
        Outcome = $outcome; RunToken = $runToken; ManifestPath = $manifestPath
        Summary = $summary; Artifacts = @($artifacts); Endpoints = @($endpointRecords); Errors = @($errors)
    }
}
