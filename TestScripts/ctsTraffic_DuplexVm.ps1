<#
.SYNOPSIS
    Opt-in two-VM backend for ctsTraffic_DuplexStress.ps1; no provisioning or policy mutation.
.NOTES
    Supervisor owns a kill-on-close job containing the controller. Each disconnected
    guest worker owns another job containing CDB and all descendants. A native timer
    enforces an immutable lifetime and a host-heartbeat lease independently of the
    PowerShell monitor. Unknown starts are never retried. The lab-root admission
    record remains blocked after any unsuccessful invocation; reconciliation is manual.
    Local operator/guest administrators are trusted. Evidence and full-memory dumps
    must remain private. Do not copy this backend into an untrusted writable directory.
#>
[CmdletBinding()]
param(
    [switch] $Library,
    [ValidateSet('Controller', 'Guest')] [string] $Internal,
    [string] $RequestPath,
    [string] $RequestSha256
)

function Write-VmJson {
    param([string] $Path, $Value)
    $pending = "$Path.pending"
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 20))
    $file = [IO.File]::Open($pending, 'CreateNew', 'Write', 'None')
    try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($pending, $Path, [NullString]::Value) }
    else { [IO.File]::Move($pending, $Path) }
}

function Read-VmJson {
    param([string] $Path, [switch] $Poll)
    try { $stream = [IO.File]::Open($Path, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete') }
    catch [IO.IOException] {
        $code = $_.Exception.GetBaseException().HResult -band 0xffff
        if ($Poll -and $code -in 2, 32, 33) { return }
        throw
    }
    $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
    try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
    return $text | ConvertFrom-Json
}

function Test-VmFullDump {
    param([string] $Path)
    $reader = $null
    try {
        $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($Path))
        $length = $reader.BaseStream.Length
        if ($length -lt 32 -or $reader.ReadUInt32() -ne 0x504d444d) { return $false }
        $null = $reader.ReadUInt32()
        $count = $reader.ReadUInt32(); $directory = $reader.ReadUInt32()
        $reader.BaseStream.Position = 24
        if (($reader.ReadUInt64() -band 2) -ne 2 -or $count -eq 0 -or $count -gt 65536 -or
            $directory -lt 32 -or [long]$directory + 12L * $count -gt $length) { return $false }
        $memory = $false
        for ($i = 0; $i -lt $count; $i++) {
            $reader.BaseStream.Position = [long]$directory + 12L * $i
            $kind = $reader.ReadUInt32(); $size = $reader.ReadUInt32(); $rva = $reader.ReadUInt32()
            if ([long]$rva + $size -gt $length) { return $false }
            if ($kind -eq 9) {
                if ($memory -or $size -lt 16) { return $false }
                $reader.BaseStream.Position = $rva
                $ranges = $reader.ReadUInt64(); $data = $reader.ReadUInt64()
                if ($ranges -eq 0 -or $ranges -gt [Math]::Floor(($size - 16) / 16) -or
                    $data -lt 32 -or $data -gt $length) { return $false }
                for ($n = 0L; $n -lt $ranges; $n++) {
                    $null = $reader.ReadUInt64()
                    $bytes = $reader.ReadUInt64()
                    if ($bytes -gt $length - $data) { return $false }
                    $data += $bytes
                }
                $memory = $true
            }
        }
        return $memory
    } catch { return $false }
    finally { if ($reader) { $reader.Dispose() } }
}

function Assert-VmHash {
    param([string] $Path, [string] $Hash)
    if ($Hash -notmatch '^[a-fA-F0-9]{64}$' -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash -ne $Hash) {
        throw "Artifact pin mismatch: $Path"
    }
}

function ConvertTo-VmArguments {
    param([string[]] $Values)
    (($Values | ForEach-Object {
        if ($_ -match '["\x00-\x1f]' -or $_.EndsWith('\')) { throw 'Noncanonical generated argument' }
        '"' + $_ + '"'
    }) -join ' ')
}

function Get-VmExitCode {
    param($Result)
    if ($Result.Cleanup -ne 'CONFIRMED' -or $Result.Execution -eq 'UNKNOWN' -or
        $Result.Dump -notin 'NOT_REQUIRED', 'COLLECTED', 'COLLECTION_FAILED') { return 3 }
    if ($Result.Dump -eq 'COLLECTION_FAILED' -or $Result.Execution -eq 'FAIL') { return 1 }
    if ($Result.Execution -eq 'BLOCKED') { return 2 }
    if ($Result.Execution -eq 'PASS') { return 0 }
    return 3
}

function Get-VmBuildInputs {
    param($Options)
    Assert-VmHash $Options.BuildManifest $Options.ExpectedBuildManifestSha256
    $receipt = Read-VmJson $Options.BuildManifest
    if ($receipt.schema -ne 'ctsTraffic-build-receipt/v1' -or
        -not $receipt.source_and_pinned_dependencies_unchanged -or -not $receipt.product_clean_vs_HEAD -or
        -not $receipt.release_appverifier_uses_same_release_bytes) { throw 'Build receipt is not an eligible independent rebuild' }
    $repo = Split-Path -Parent $PSScriptRoot
    if ([IO.Path]::GetFullPath($receipt.repository).TrimEnd('\') -ne $repo) { throw 'Build receipt repository mismatch' }
    $before = Read-VmJson $receipt.source_before
    $after = Read-VmJson $receipt.source_after
    foreach ($snapshot in $before, $after) {
        $canonical = @($snapshot.files | ForEach-Object {
            [ordered]@{ path = [string]$_.path; sha256 = [string]$_.sha256; size = [long]$_.size }
        }) | ConvertTo-Json -Compress -Depth 3
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $digest = [BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($canonical))).Replace('-', '') }
        finally { $hasher.Dispose() }
        if ($digest -ne $receipt.source_manifest_sha256) { throw 'Source snapshot contents do not match independently pinned manifest digest' }
    }
    if ($before.source_manifest_sha256 -ne $receipt.source_manifest_sha256 -or
        $after.source_manifest_sha256 -ne $receipt.source_manifest_sha256 -or
        $before.revision -ne $receipt.revision -or $after.revision -ne $receipt.revision -or
        $before.files.Count -ne $after.files.Count) { throw 'Build source snapshots disagree' }
    $root = $repo.TrimEnd('\') + '\'
    foreach ($entry in $before.files) {
        $path = [IO.Path]::GetFullPath((Join-Path $repo $entry.path.Replace('/', '\')))
        if (-not $path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw 'Build source path escaped repository' }
        $paired = @($after.files | Where-Object path -eq $entry.path)
        if ($paired.Count -ne 1 -or $paired[0].sha256 -ne $entry.sha256) { throw 'Build source changed during rebuild' }
        Assert-VmHash $path $entry.sha256
    }
    $builds = @{}
    foreach ($configuration in 'Release', 'Debug') {
        $item = @($receipt.builds | Where-Object { $_.configuration -eq $configuration -and $_.platform -eq 'x64' })
        if ($item.Count -ne 1) { throw "Missing unique $configuration x64 rebuild" }
        $item = $item[0]
        if ($item.execution.exit_code -ne 0 -or $item.errors -ne 0 -or
            '/t:ctsTraffic:Rebuild' -notin $item.execution.arguments -or
            -not $item.pdb_pairing_verified -or $item.exe.machine -ne 'AMD64' -or
            $item.exe.codeview.guid -ne $item.pdb.identity.guid -or
            $item.exe.codeview.age -ne $item.pdb.identity.age) { throw "Ineligible $configuration build receipt" }
        foreach ($artifact in $item.exe, $item.pdb, $item.log) { Assert-VmHash $artifact.path $artifact.sha256 }
        $builds[$configuration] = $item
    }
    return $builds
}

function Import-VmLabHelpers {
    param($Options)
    foreach ($name in 'Lab.ps1', 'Credential.ps1', 'Transport.ps1') {
        . (Join-Path $Options.LabHelpersRoot "src\$name")
    }
    # Dot-source only inspected helpers, not the module's unrelated src wildcard.
    Get-Command Get-CtsStoredCredential, New-CtsGuestSession, Invoke-CtsGuestCommand, Copy-CtsToGuest, Copy-CtsFromGuest |
        ForEach-Object { Set-Item -Path ("function:script:" + $_.Name) -Value $_.ScriptBlock }
    foreach ($name in 'Get-CtsLabDefinition', 'Merge-CtsObject', 'ConvertTo-CtsGuestRootPath', 'ConvertTo-CtsIPv4Network',
        'Test-CtsIPv4InSubnet', 'Write-CtsLogEntry', 'Invoke-CtsLogged') {
        $command = Get-Command $name -CommandType Function
        Set-Item -Path ("function:script:" + $name) -Value $command.ScriptBlock
    }
    $script:CtsGuestRootPathReserved = @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users',
        'Documents and Settings', 'System Volume Information', 'Recovery', 'Boot', 'EFI', 'PerfLogs', 'Config.Msi')
}

function Get-VmGuestObservation {
    param($Session, $Lane, [string] $Marker, [string] $ExpectedBoot = '')
    $start = [DateTime]::UtcNow
    $observation = Invoke-CtsGuestCommand -GuestSession $Session -Operation StressAdmission -ArgumentList @($Lane, $Marker, $ExpectedBoot) -ScriptBlock {
        param($lane, $marker, $expectedBoot)
        $ErrorActionPreference = 'Stop'
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
        if ($expectedBoot -and $boot -ne $expectedBoot) { throw 'Guest boot identity changed' }
        if ($marker) {
            $m = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
            if ($m.RunId -ne $lane.RunId -or $m.Boot -ne $boot) { throw 'Guest run marker mismatch' }
        }
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        $badProfiles = @($profiles | Where-Object {
            [string]$_.Enabled -ne 'True' -or [string]$_.DefaultInboundAction -ne 'Allow' -or
            [string]$_.DefaultOutboundAction -ne 'Allow' -or [string]$_.NotifyOnListen -ne 'False'
        })
        if ($profiles.Count -ne 3 -or $badProfiles.Count) { throw 'Guest-only Allow/Allow and notifications-off policy is not effective' }
        $address = @(Get-NetIPAddress -IPAddress $lane.Address -ErrorAction Stop)
        if ($address.Count -ne 1 -or [string]$address[0].AddressState -ne 'Preferred') { throw 'Private test address unavailable' }
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\' + $lane.Image
        $global = $flags = 0L
        $dlls = ''
        if (Test-Path -LiteralPath $key) {
            $p = Get-ItemProperty -LiteralPath $key
            foreach ($value in 'GlobalFlag', 'VerifierFlags') {
                $n = 0L
                if ($p.PSObject.Properties[$value]) {
                    $v = $p.$value
                    $n = if ($v -is [string]) { [Convert]::ToInt64($v.Replace('0x', ''), 16) } else { [long]$v }
                }
                if ($value -eq 'GlobalFlag') { $global = $n } else { $flags = $n }
            }
            if ($p.PSObject.Properties['VerifierDlls']) { $dlls = [string]$p.VerifierDlls }
            if (($p.PSObject.Properties['Debugger'] -and $p.Debugger) -or
                ($p.PSObject.Properties['UseFilter'] -and $p.UseFilter)) { throw 'Unsupported IFEO debugger/filter override' }
        }
        if ($lane.Verifier) {
            if (-not ($global -band 0x100) -or $flags -ne $lane.VerifierFlags -or -not $flags) {
                throw 'ReleaseVerifier IFEO profile mismatch'
            }
        } elseif (($global -band 0x100) -or $flags -or $dlls) { throw 'AppVerifier must be OFF for this image/flavor' }
        if ((Get-FileHash -LiteralPath $lane.Debugger).Hash -ne $lane.DebuggerHash) { throw 'Guest CDB pin mismatch' }
        $signature = Get-AuthenticodeSignature -LiteralPath $lane.Debugger
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
            throw 'Guest CDB is not Microsoft-signed'
        }
        $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($lane.Root))
        if ($drive.AvailableFreeSpace -lt $lane.MinFreeGiB * 1GB) { throw 'Guest disk reserve insufficient' }
        [pscustomobject]@{ Boot = $boot; ComputerName = $env:COMPUTERNAME; GuestUtc = [DateTime]::UtcNow.ToString('o')
            Qpc = [Diagnostics.Stopwatch]::GetTimestamp(); Frequency = [Diagnostics.Stopwatch]::Frequency
            GlobalFlag = $global; VerifierFlags = $flags; Address = $lane.Address; FreeBytes = $drive.AvailableFreeSpace }
    }
    $end = [DateTime]::UtcNow
    $midpoint = $start.AddTicks([long](($end - $start).Ticks / 2))
    $offset = ([DateTime]::Parse($observation.GuestUtc).ToUniversalTime() - $midpoint).TotalMilliseconds
    if ([Math]::Abs($offset) -gt 1000) { throw 'Reported guest/host clock offset exceeds the 1000ms baseline' }
    $observation | Add-Member -NotePropertyName ReportedOffsetMilliseconds -NotePropertyValue $offset
    return $observation
}

function Update-VmController {
    if (Test-Path -LiteralPath $request.BlockFile) { throw 'Supervisor inhibited launches' }
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($request.RunRoot)).AvailableFreeSpace -lt
        $request.Options.MinFreeGiB * 1GB) { throw 'Host evidence disk reserve insufficient' }
    $script:controllerSequence++
    Write-VmJson (Join-Path $request.RunRoot 'controller-heartbeat.json') @{
        RunId = $request.RunId; Sequence = $script:controllerSequence
        Flavor = $script:controllerFlavor; Phase = $script:controllerPhase
        Row = $script:controllerRow; CompletedRows = $script:controllerCompletedRows
    }
}

function Assert-VmIdentity {
    param($Endpoint)
    $vm = @(Get-VM -Name $Endpoint.Name -ErrorAction Stop)
    if ($vm.Count -ne 1 -or [string]$vm[0].Id -ne $Endpoint.VmId -or [string]$vm[0].State -ne 'Running') {
        throw "VM identity/state mismatch: $($Endpoint.Name)"
    }
}

function Invoke-VmHeartbeat {
    param($Worker, [switch] $Stop, [switch] $Withhold)
    Update-VmController
    # Status reads still gate launches and short fault epochs; renew steady-state leases separately.
    $renew = -not $Withhold -and ($Stop -or -not $Worker.HeartbeatClock.IsRunning -or
        $Worker.HeartbeatClock.ElapsedMilliseconds -ge $Worker.RenewalIntervalMs)
    if ($renew) { $Worker.Sequence++ }
    $packet = [pscustomobject]@{ RunId = $request.RunId; WorkerId = $Worker.Id; Sequence = $Worker.Sequence; Stop = $Stop.IsPresent }
    $status = Invoke-CtsGuestCommand -GuestSession $Worker.Endpoint.Session -Operation StressHeartbeat `
        -ArgumentList @($Worker.Directory, $packet, $renew) -ScriptBlock {
        param($directory, $packet, $renew)
        $ErrorActionPreference = 'Stop'
        $resultPath = Join-Path $directory 'result.json'
        if ($renew -and -not (Test-Path -LiteralPath $resultPath)) {
            $next = Join-Path $directory 'heartbeat.pending'
            [IO.File]::WriteAllText($next, ($packet | ConvertTo-Json -Compress))
            $path = Join-Path $directory 'heartbeat.json'
            if ([IO.File]::Exists($path)) { [IO.File]::Replace($next, $path, [NullString]::Value) } else { [IO.File]::Move($next, $path) }
        }
        $path = if (Test-Path -LiteralPath $resultPath) { $resultPath } else { Join-Path $directory 'running.json' }
        $stream = $null
        try { $stream = [IO.File]::Open($path, 'Open', 'Read', [IO.FileShare]'ReadWrite, Delete') }
        catch [IO.IOException] {
            if (($_.Exception.GetBaseException().HResult -band 0xffff) -notin 2, 32, 33) { throw }
        }
        if ($stream) {
            $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::UTF8, $true)
            try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
            $text | ConvertFrom-Json
        } else { [pscustomobject]@{ State = 'Starting'; WorkerId = $packet.WorkerId; RunId = $packet.RunId
            Crash = $false; Cleanup = 'UNKNOWN'; ProcessIdentity = $null; Reason = ''; Ready = $false } }
    }
    Update-VmController
    if ($status.RunId -ne $request.RunId -or $status.WorkerId -ne $Worker.Id) { throw 'Remote receipt identity mismatch' }
    if ($renew) { $Worker.HeartbeatClock.Restart() }
    $Worker.Last = $status
    return $status
}

function Start-VmWorker {
    param($Endpoint, $Lane, $Case, [string] $Role, [int] $Budget, [int] $LimitMs,
        [bool] $Baseline, [int] $HardMs, [switch] $Rehearsal)
    # Observe all admitted peers immediately before each possible new process.
    foreach ($active in $script:rowWorkers) {
        if ($active.Last.State -eq 'Failed' -or $active.Last.Crash -or $active.Last.Reason) { throw 'Previously failed peer inhibits launches' }
        if ($active.Last.State -eq 'Exited') {
            if ($active.Last.Cleanup -ne 'CONFIRMED') { throw 'Unconfirmed exit inhibits launches' }
            continue
        }
        $state = Invoke-VmHeartbeat $active
        if ($state.State -eq 'Failed' -or $state.Crash -or $state.Reason) { throw 'Crash/failure fenced a subsequent launch' }
    }
    Assert-VmIdentity $Endpoint
    $admission = Get-VmGuestObservation $Endpoint.Session $Endpoint.Lane $Endpoint.Marker $Endpoint.Boot
    Update-VmController
    $id = [guid]::NewGuid().ToString('N')
    $dir = Join-Path $Endpoint.Stage ("row-{0}-{1}-{2}" -f $Case.Row, $Role, $id)
    $arguments = @(Get-TrafficArguments $Case $Role 4444 $Budget $LimitMs $Baseline $Endpoint.Lane.ServerAddress $Endpoint.Lane.ClientAddress)
    if ($Rehearsal) {
        $arguments = @($arguments | Where-Object { $_ -notmatch '^-ServerExitLimit:|^-TimeLimit:' })
    }
    $renewalIntervalMs = if ($Rehearsal) { 0 }
        elseif ($Role -eq 'client' -and $LimitMs -gt 0 -and $LimitMs -le 120000) { 150000 }
        else { 300000 }
    $heartbeatMs = if ($Rehearsal) { 15000 } else { $renewalIntervalMs + 30000 }
    $spec = [ordered]@{
        RunId = $request.RunId; WorkerId = $id; Flavor = $Lane; Row = $Case.Row; Role = $Role
        VmId = $Endpoint.VmId; Boot = $Endpoint.Boot; Marker = $Endpoint.Marker; Directory = $dir
        Harness = Join-Path $Endpoint.Stage 'ctsTraffic_DuplexStress.ps1'
        PeerHelper = Join-Path $Endpoint.Stage 'ctsTraffic_AcceptancePeer.ps1'
        HarnessOptions = $request.HarnessOptions; Pins = $Endpoint.Pins; Lane = $Endpoint.Lane
        Arguments = $arguments; LimitMs = $LimitMs; HardMs = $HardMs
        HeartbeatMs = $heartbeatMs; Baseline = $Baseline
        LatestStartQpc = [long]($admission.Qpc + 15L * $admission.Frequency)
        LatestStartUtc = [DateTime]::UtcNow.AddSeconds(15).ToString('o'); Rehearsal = $Rehearsal.IsPresent
    }
    $local = Join-Path $request.RunRoot "$id-request.json"
    Write-VmJson $local $spec
    $worker = @{ Id = $id; Directory = $dir; Endpoint = $Endpoint; Role = $Role; Sequence = 0; LimitMs = $LimitMs
        HeartbeatClock = [Diagnostics.Stopwatch]::new(); RenewalIntervalMs = $renewalIntervalMs
        LocalDirectory = Join-Path $request.RunRoot $id
        Last = [pscustomobject]@{ State = 'Starting'; Crash = $false; Cleanup = 'UNKNOWN'; Reason = ''; Ready = $false } }
    # Register possible custody BEFORE submitting the uncertain remote launch.
    $script:rowWorkers.Add($worker)
    $script:allWorkers.Add($worker)
    $null = Invoke-CtsGuestCommand -GuestSession $Endpoint.Session -Operation ReserveWorker -ArgumentList @($dir) -ScriptBlock {
        param($dir)
        if (Test-Path -LiteralPath $dir) { throw 'Worker directory is not fresh' }
        $null = New-Item -ItemType Directory -Path $dir
    }
    Copy-CtsToGuest -GuestSession $Endpoint.Session -Path $local -Destination $dir
    $remoteRequest = Join-Path $dir (Split-Path -Leaf $local)
    $hash = (Get-FileHash -LiteralPath $local).Hash
    $null = Invoke-CtsGuestCommand -GuestSession $Endpoint.Session -Operation LaunchDisconnectedWorker `
        -ArgumentList @($remoteRequest, $hash, (Join-Path $Endpoint.Stage 'ctsTraffic_DuplexVm.ps1')) -ScriptBlock {
        param($spec, $hash, $helper)
        $ErrorActionPreference = 'Stop'
        if ((Get-FileHash -LiteralPath $spec).Hash -ne $hash) { throw 'Worker request pin mismatch' }
        $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $args = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Internal Guest -RequestPath "{1}" -RequestSha256 {2}' -f $helper, $spec, $hash
        $started = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ('"{0}" {1}' -f $exe, $args) }
        if ($started.ReturnValue -ne 0) { throw "Disconnected worker creation failed: $($started.ReturnValue)" }
        # A PID is diagnostic only; cleanup is performed by the worker's owned job.
        [pscustomobject]@{ SubmissionPid = $started.ProcessId }
    }
    Update-VmController
    return $worker
}

function Wait-VmListener {
    param($Worker, [Diagnostics.Stopwatch] $Clock, [long] $Deadline)
    while ($Clock.ElapsedMilliseconds -lt $Deadline) {
        $s = Invoke-VmHeartbeat $Worker
        if ($s.State -eq 'Failed' -or $s.Crash -or $s.Reason) { throw 'Server failed before listener admission' }
        if ($s.State -eq 'Running' -and $s.ProcessIdentity -and $s.Ready) {
            $owner = Invoke-CtsGuestCommand -GuestSession $Worker.Endpoint.Session -Operation ListenerOwnership `
                -ArgumentList @($s.ProcessIdentity, $Worker.Endpoint.Lane.Address) -ScriptBlock {
                param($identity, $address)
                $ErrorActionPreference = 'Stop'
                $p = [Diagnostics.Process]::GetProcessById([int]$identity.Pid)
                try {
                    $null = $p.Handle
                    if ($p.StartTime.ToUniversalTime().ToString('o') -ne $identity.CreationUtc -or
                        $p.MainModule.FileName -ne $identity.ImagePath) { throw 'Listener process identity changed' }
                    $listeners = @(Get-NetTCPConnection -LocalAddress $address -LocalPort 4444 -State Listen -ErrorAction SilentlyContinue)
                    return $listeners.Count -eq 1 -and $listeners[0].OwningProcess -eq $p.Id -and -not $p.HasExited
                } finally { $p.Dispose() }
            }
            if ($owner) { return }
        }
        Start-Sleep -Milliseconds 100
    }
    throw 'Owned private listener was not confirmed before startup deadline'
}

function Receive-VmWorker {
    param($Worker)
    if ($Worker.Last.State -notin 'Exited', 'Failed' -or $Worker.Last.Cleanup -ne 'CONFIRMED') {
        throw 'Artifact collection blocked: worker exit/custody unconfirmed'
    }
    Update-VmController
    Copy-CtsFromGuest -GuestSession $Worker.Endpoint.Session -Path (Join-Path $Worker.Directory '*') -Destination $Worker.LocalDirectory
    $remote = $Worker.Last
    $local = Read-VmJson (Join-Path $Worker.LocalDirectory 'result.json')
    if ($local.RunId -ne $request.RunId -or $local.WorkerId -ne $Worker.Id -or $local.VmId -ne $Worker.Endpoint.VmId -or
        $local.Boot -ne $Worker.Endpoint.Boot -or $local.Cleanup -ne 'CONFIRMED') { throw 'Collected worker receipt mismatch' }
    foreach ($file in $remote.Artifacts) {
        if ($file.Name -ne [IO.Path]::GetFileName($file.Name)) { throw 'Non-leaf artifact name' }
        Assert-VmHash (Join-Path $Worker.LocalDirectory $file.Name) $file.SHA256
    }
    Update-VmController
    return $local
}

function Stop-VmRow {
    param([switch] $Withhold)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $settled = $false
    do {
        $settled = $true
        foreach ($worker in $script:rowWorkers) {
            if ($worker.Last.State -in 'Exited', 'Failed') { continue }
            try {
                $dumping = $worker.Last.Crash -and $clock.Elapsed.TotalSeconds -lt $DumpGraceSeconds
                $null = Invoke-VmHeartbeat $worker -Stop:(-not $dumping) -Withhold:$Withhold
            } catch { $worker.Last = [pscustomobject]@{ State = 'Unknown'; Cleanup = 'UNKNOWN'; Crash = $false; Reason = 'Guest status unreachable' } }
            if ($worker.Last.State -notin 'Exited', 'Failed') { $settled = $false }
        }
        if (-not $settled) { Start-Sleep -Milliseconds 100 }
    } while (-not $settled -and $clock.Elapsed.TotalSeconds -lt $DumpGraceSeconds + 25)
    return $settled -and -not @($script:rowWorkers | Where-Object { $_.Last.Cleanup -ne 'CONFIRMED' }).Count
}

function Wait-VmRowActivity {
    param([int] $Milliseconds)
    if ($Milliseconds -le 0) { return $false }
    $pending = @($script:rowWorkers | Where-Object { $_.Last.State -notin 'Exited', 'Failed' })
    $worker = $pending | Where-Object { $_.Role -eq 'client' } | Select-Object -First 1
    if (-not $worker) { $worker = $pending | Select-Object -First 1 }
    if (-not $worker) { return $false }
    $directories = @($pending | Where-Object { $_.Endpoint.Name -eq $worker.Endpoint.Name } |
        ForEach-Object { $_.Directory })
    Invoke-CtsGuestCommand -GuestSession $worker.Endpoint.Session -Operation WaitForWorkerReceipt `
        -ArgumentList @($worker.Endpoint.Stage, $directories, $Milliseconds) -ScriptBlock {
        param($stage, $directories, $milliseconds)
        $watcher = [IO.FileSystemWatcher]::new($stage)
        try {
            $watcher.IncludeSubdirectories = $true
            $watcher.NotifyFilter = [IO.NotifyFilters]::FileName
            $clock = [Diagnostics.Stopwatch]::StartNew()
            do {
                foreach ($directory in $directories) {
                    if ([IO.File]::Exists((Join-Path $directory 'result.json'))) { return $true }
                }
                $remaining = $milliseconds - $clock.ElapsedMilliseconds
                if ($remaining -le 0) { return $false }
                $null = $watcher.WaitForChanged([IO.WatcherChangeTypes]'Created, Renamed', [int]$remaining)
            } while ($true)
        } finally { $watcher.Dispose() }
    }
}

function Test-VmRowEvidence {
    param($Case, [bool] $Baseline, [int] $Count, [object[]] $Workers)
    $ids = @{}; $paired = [Collections.Generic.HashSet[string]]::new()
    $semantic = 'UNVERIFIED'; $serverSuccess = 0
    $endpoint = '(?:192\.168\.1\.[12]):\d{1,5}'
    foreach ($worker in @($Workers | Sort-Object { $_.Role -eq 'server' })) {
        $receipt = Receive-VmWorker $worker
        if ($receipt.State -ne 'Exited' -or $receipt.Crash -or $receipt.Dump -eq 'COLLECTION_FAILED' -or $receipt.Reason) {
            throw "Worker failed: $($receipt.Reason)"
        }
        $peer = @{ Role = $worker.Role; Directory = $worker.LocalDirectory; DebuggeeId = $receipt.ProcessIdentity.Pid; Forced = $false }
        $debug = Read-DebuggerEvidence $peer
        if ($debug.Crash -or $debug.Diagnostic -or $debug.Initial -ne 1 -or $debug.Resume -ne 1 -or $debug.Exit -ne 1 -or
            $debug.InitialPid -ne $debug.ExitPid -or $debug.InitialPid -ne $receipt.ProcessIdentity.Pid -or
            $debug.Verifier -ne $worker.Endpoint.Lane.Verifier -or
            ($receipt.CdbExit -ne 0 -and $receipt.CdbExit -ne $debug.TargetExit)) { throw 'Debugger/target/verifier evidence invalid' }
        $prefix = Join-Path $worker.LocalDirectory $worker.Role
        $stdout = [IO.File]::ReadAllText("$prefix-stdout.log")
        if ($stdout -notmatch 'private pdb symbols' -or
            $stdout -notmatch [regex]::Escape($worker.Endpoint.Lane.Pdb)) { throw 'Matching private PDB load not confirmed' }
        foreach ($line in [IO.File]::ReadLines("$prefix-errors.log")) {
            if ((Get-ErrorKind $line $Case $Baseline) -eq 'Unexpected') { throw 'Unexpected product error log entry' }
            if ($Baseline -and $line.Trim()) { throw 'Control error log is not empty' }
        }
        $success = $network = $protocol = $cutoffs = $records = 0
        $summary = $null; $sent = $received = -1L
        $settings = @('PatternEngine: template', 'IO function: rioiocp \(', 'IoPattern: Duplex ',
            'Level of verification: Connections & Data\s*$', "PrePostRecvs: $($Case.Depth)\s*$", 'PrePostSends: 8\s*$')
        $transfer = Get-Transfer $Case $worker.Role $Baseline
        $settings += 'Total transfer per connection: ' + [regex]::Escape($transfer.Replace(',', ', ')) + ' bytes\s*$'
        $settings += 'Buffer used for each IO request: ' + [regex]::Escape($bufferRange.Replace(',', ', ')) + ' bytes\s*$'
        if ($Case.Pacing -eq 'ranged') {
            $settings += 'Sending throughput rate limited down to a range of ' + [regex]::Escape($rateRange.Replace(',', ', ')) + ' bytes/second\s*$'
        }
        $seen = @{}
        $readLines = 0
        foreach ($line in [IO.File]::ReadLines("$prefix-connections.log")) {
            if (($readLines++ % 512) -eq 0) { Update-VmController }
            $pattern = "^\[(?<elapsed>\d+[.,]\d{3})\]\s+TCP connection (?<kind>succeeded|failed with the (?:protocol error|error) .+?) : \[(?<local>$endpoint) - (?<remote>$endpoint)\] \[(?<id>$guidPattern)\]\s*:\s*SendBytes\[(?<sent>\d+)\]\s+SendBps\[\d+\]\s+RecvBytes\[(?<received>\d+)\]\s+RecvBps\[\d+\]\s+Time\[\d+ ms\]\s*$"
            if ($line -match $pattern) {
                $m = @{} + $Matches
                $records++
                if ($records -gt $maxConnectionRecords) { throw 'Connection evidence cap exceeded' }
                $tx = [long]$m.sent; $rx = [long]$m.received
                if ($m.kind -eq 'succeeded') {
                    $success++
                    if ((-not $Baseline -and $Case.Fault -ne 'broker') -or $tx -ne 50000000 -or $rx -ne 50000000) {
                        throw 'Unexpected success or incorrect directional payload'
                    }
                } elseif (-not $Baseline -and $m.kind -match "^failed with the error ${abortCode}:\s") { $network++ }
                elseif (-not $Baseline -and $m.kind -match "^failed with the protocol error (?:$shortError|$boundaryError)$") { $protocol++ }
                else { throw 'Unexpected connection error class' }
                if ($worker.Role -eq 'client') {
                    if ($ids.Count -ge $maxConnectionRecords -or $ids.ContainsKey($m.id) -or
                        $m.remote -ne '192.168.1.1:4444' -or $m.local -notmatch '^192\.168\.1\.2:') {
                        throw 'Client completion identity invalid'
                    }
                    $ids[$m.id] = "$($m.remote)/$($m.local)"
                } else {
                    if ($paired.Count -ge $maxConnectionRecords -or -not $paired.Add($m.id) -or
                        $m.local -ne '192.168.1.1:4444' -or $m.remote -notmatch '^192\.168\.1\.2:' -or
                        ($ids.ContainsKey($m.id) -and $ids[$m.id] -ne "$($m.local)/$($m.remote)")) {
                        throw 'Server completion identity invalid'
                    }
                }
            } elseif ($line -match '^\s*SuccessfulConnections \[(\d+)\]\s+NetworkErrors \[(\d+)\]\s+ProtocolErrors \[(\d+)\]\s*$') {
                if ($summary) { throw 'Duplicate exit summary' }
                $summary = @([long]$Matches[1], [long]$Matches[2], [long]$Matches[3])
            } elseif ($line -match '^\s*\*{4} Time-limit of (\d+) reached \*{4}\s*$') {
                if ([int]$Matches[1] -ne $worker.LimitMs) { throw 'Wrong product TimeLimit marker' }
                $cutoffs++
            } elseif ($line -match '^\s*Total Bytes Sent : (\d+)\s*$') { $sent = [long]$Matches[1] }
            elseif ($line -match '^\s*Total Bytes Recv : (\d+)\s*$') { $received = [long]$Matches[1] }
            elseif ($line -match '^\[\d+[.,]\d{3}\]\s+TCP connection (?:succeeded|failed)\b') {
                throw 'Malformed/unowned completion record'
            } else {
                foreach ($setting in $settings) { if ($line -match "^\s*$setting") { $seen[$setting] = $true } }
            }
        }
        if ($seen.Count -ne $settings.Count -or -not $summary -or $summary[0] -ne $success -or $summary[1] -ne $network -or
            $summary[2] -ne $protocol -or $debug.TargetExit -ne [Math]::Min([int]::MaxValue, ($network + $protocol))) {
            throw 'Settings, completion records, summary and target exit disagree'
        }
        if ($Baseline) {
            if ($cutoffs -or $success -ne $Count -or $network -or $protocol -or
                $sent -lt 50000000L * $Count -or $received -lt 50000000L * $Count) { throw 'Control counts/bytes/errors invalid' }
        } elseif ($cutoffs -ne 1) { throw 'Fault peer did not reach exactly one configured TimeLimit' }
        if (-not [IO.File]::Exists("$prefix-status.csv")) { throw 'Status evidence missing' }
        if ($worker.Role -eq 'server') { $serverSuccess = $success }
    }
    if ($Baseline -and ($ids.Count -ne $Count -or $paired.Count -ne $Count -or
        @($ids.Keys | Where-Object { -not $paired.Contains($_) }).Count)) { throw 'Control paired ownership incomplete' }
    if ($Baseline -and $Case.Pacing -eq 'off') { $semantic = 'VERIFIED' }
    if (-not $Baseline -and $Case.Fault -eq 'broker' -and $serverSuccess -eq 0) {
        throw 'Broker-only row did not complete any Data-verified connections'
    }
    [pscustomobject]@{ Execution = 'PASS'; SemanticCoverage = $semantic; Cleanup = 'CONFIRMED'; Dump = 'NOT_REQUIRED'
        Row = $Case.Row; Baseline = $Baseline; ClientRecords = $ids.Count; ServerRecords = $paired.Count
        Reason = if (-not $Baseline) { 'Expected-error workload completed; broker causation and timer overlap UNVERIFIED; cross-VM QPC origins are not correlated' }
            elseif ($Case.Pacing -eq 'ranged') { 'Data-verified control completed; pending-timer overlap UNVERIFIED' } else { '' } }
}

function Invoke-VmRow {
    param($Case, [string] $Lane, [bool] $Baseline, [switch] $Smoke)
    $script:rowWorkers = [Collections.Generic.List[hashtable]]::new()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $baselineCount = if ($Smoke) { 1 } else { $BaselineConnections * $BaselineIterations }
    $baselineIterationsSaved = $BaselineIterations
    if ($Smoke) { $BaselineIterations = 1 }
    $result = $null
    try {
        foreach ($e in $script:endpoints) {
            Assert-VmIdentity $e
            $null = Get-VmGuestObservation $e.Session $e.Lane $e.Marker $e.Boot
        }
        $serverMs = if ($Baseline) { 0 } else { 1000 * ($StartupSeconds + $DurationSeconds + $DrainSeconds) }
        $hard = if ($Baseline) { 1000 * ($BaselineTimeoutSeconds + $DumpGraceSeconds + 10) }
            else { $serverMs + 1000 * ($WatchdogSeconds + $DumpGraceSeconds + 10) }
        $server = Start-VmWorker $script:endpoints[0] $Lane $Case server 0 $serverMs $Baseline $hard
        Wait-VmListener $server $clock (1000L * $StartupSeconds)
        $deadline = $clock.ElapsedMilliseconds + 1000L * $(if ($Baseline) { $BaselineTimeoutSeconds } else { $DurationSeconds })
        $budget = if ($Baseline) { $(if ($Smoke) { 1 } else { $BaselineConnections }) } else { $Connections }
        $broker = -not $Baseline -and $Case.Fault -ne 'mismatch'
        $shares = @(Get-ConnectionBudget $budget $(if ($broker) { $ClientInstances } else { 1 }))
        $slots = @($null) * $shares.Count
        $epochs = [int[]]::new($shares.Count)
        $random = [Random]::new($Seed -bxor $Case.Row)
        $used = [Collections.Generic.HashSet[long]]::new()
        $usedLimits = [Collections.Generic.HashSet[int]]::new()
        $receiptWake = $false
        do {
            Update-VmController
            $pending = $false
            # Mismatch-only fault rows have no replacement cohorts to schedule mid-row.
            $quiet = -not $Baseline -and -not $broker -and $epochs[0] -gt 0 -and
                $clock.ElapsedMilliseconds + 5000 -lt $deadline
            foreach ($w in $script:rowWorkers) {
                if ($w.Last.State -notin 'Exited', 'Failed' -and (-not $quiet -or $receiptWake -or
                    -not $w.HeartbeatClock.IsRunning -or $w.HeartbeatClock.ElapsedMilliseconds -ge $w.RenewalIntervalMs)) {
                    $null = Invoke-VmHeartbeat $w
                }
                if ($w.Last.State -eq 'Failed' -or $w.Last.Crash -or $w.Last.Reason) { throw "Peer failure: $($w.Last.Reason)" }
                if ($w.Last.State -notin 'Exited', 'Failed') { $pending = $true }
            }
            for ($slot = 0; $slot -lt $slots.Count -and $clock.ElapsedMilliseconds -lt $deadline; $slot++) {
                if ($slots[$slot] -and $slots[$slot].Last.State -notin 'Exited', 'Failed') { continue }
                if (-not $broker -and $epochs[$slot] -gt 0) { continue }
                if ($server.Last.State -in 'Exited', 'Failed') {
                    if (-not $Baseline) { throw 'Server exited before row deadline' }
                    continue
                }
                $epoch = if ($Baseline) { [pscustomobject]@{ DeadlineMs = 0 } }
                    else { Get-EpochLimit $clock.ElapsedMilliseconds $deadline $random $used -TerminalOnly:(-not $broker) }
                if (-not $epoch) { continue }
                $limit = if ($Baseline) { 0 } else { [int]($epoch.DeadlineMs - $clock.ElapsedMilliseconds) }
                if ($broker) {
                    while ($usedLimits.Contains($limit)) { $limit -= $statusMilliseconds }
                    if ($limit -lt 1000L * $MinLifetimeSeconds - $statusMilliseconds) { continue }
                }
                $workerHard = if ($Baseline) { $hard } else { $limit + 1000 * ($WatchdogSeconds + $DumpGraceSeconds + 10) }
                $slots[$slot] = Start-VmWorker $script:endpoints[1] $Lane $Case client $shares[$slot] $limit $Baseline $workerHard
                if ($broker) { $null = $usedLimits.Add($limit) }
                $epochs[$slot]++
                $pending = $true
            }
            if ($clock.ElapsedMilliseconds -gt $hard) { throw 'Row hard deadline exceeded' }
            if ($pending) {
                $waitMs = if ($clock.ElapsedMilliseconds -lt $deadline) {
                    [Math]::Min(5000, $deadline - $clock.ElapsedMilliseconds)
                } else { 5000 }
                $receiptWake = Wait-VmRowActivity $waitMs
            } elseif ($broker -and $clock.ElapsedMilliseconds -lt $deadline) {
                Start-Sleep -Milliseconds ([Math]::Max(1, [Math]::Min(5000, $deadline - $clock.ElapsedMilliseconds)))
            }
        } while ($pending -or ($broker -and $clock.ElapsedMilliseconds -lt $deadline))
        if (@($epochs | Where-Object { $_ -eq 0 }).Count) { throw 'Client cohort did not launch' }
        $result = Test-VmRowEvidence $Case $Baseline $baselineCount @($script:rowWorkers)
    } finally {
        $BaselineIterations = $baselineIterationsSaved
        if (-not (Stop-VmRow)) { throw 'UNKNOWN: guest cleanup was not confirmed; durable launch block required' }
        # On failures retain and collect reachable, settled evidence without hiding the original error.
        foreach ($w in $script:rowWorkers) {
            if (-not (Test-Path -LiteralPath (Join-Path $w.LocalDirectory 'result.json'))) {
                try { $null = Receive-VmWorker $w } catch { Write-Warning "Collection incomplete: $($w.Id)" }
            }
        }
    }
    return $result
}

function Invoke-VmLeaseRehearsal {
    param([string] $Lane)
    $script:rowWorkers = [Collections.Generic.List[hashtable]]::new()
    try {
        foreach ($e in $script:endpoints) {
            # Each guest runs a listener with no client. No heartbeat renewal follows
            # its Running receipt: the guest-local native lease must terminate it.
            $saved = $e.Lane.ServerAddress
            $e.Lane.ServerAddress = $e.Lane.Address
            try { $w = Start-VmWorker $e $Lane $matrix[4] server 0 0 $true 45000 -Rehearsal }
            finally { $e.Lane.ServerAddress = $saved }
            $wait = [Diagnostics.Stopwatch]::StartNew()
            do {
                foreach ($active in $script:rowWorkers) {
                    if ($active.Id -ne $w.Id) {
                        $other = Invoke-VmHeartbeat $active
                        if ($other.State -eq 'Failed' -or $other.Crash -or $other.Reason) { throw 'Rehearsal peer failed before heartbeat withdrawal' }
                    }
                }
                $s = Invoke-VmHeartbeat $w
                if ($s.State -eq 'Failed' -or $s.Crash -or $s.Reason) { throw 'Lease rehearsal failed before admission' }
                if ($s.State -eq 'Running' -and $s.ProcessIdentity -and $s.Ready) { break }
                Start-Sleep -Milliseconds 100
            } while ($wait.Elapsed.TotalSeconds -lt $StartupSeconds)
            if ($s.State -ne 'Running' -or -not $s.ProcessIdentity -or -not $s.Ready) { throw 'Lease rehearsal startup not confirmed' }
        }
        $watch = [Diagnostics.Stopwatch]::StartNew()
        do {
            foreach ($w in $script:rowWorkers) { if ($w.Last.State -notin 'Exited', 'Failed') { $null = Invoke-VmHeartbeat $w -Withhold } }
            if (-not @($script:rowWorkers | Where-Object { $_.Last.State -notin 'Exited', 'Failed' }).Count) { break }
            Start-Sleep -Milliseconds 100
        } while ($watch.Elapsed.TotalSeconds -lt 25)
        foreach ($w in $script:rowWorkers) {
            if ($w.Last.State -ne 'Failed' -or $w.Last.ExpiredReason -ne 2 -or $w.Last.Cleanup -ne 'CONFIRMED' -or
                $w.Last.Crash -or $w.Last.Dump -ne 'NOT_REQUIRED' -or $w.Last.Verifier -ne $w.Endpoint.Lane.Verifier) {
                throw 'Heartbeat-loss self-stop/cleanup rehearsal did not pass'
            }
            $null = Receive-VmWorker $w
        }
        Write-VmJson (Join-Path $request.RunRoot "$Lane-monitor-loss-rehearsal.json") @{
            RunId = $request.RunId; Flavor = $Lane; Method = 'Withheld host heartbeat; did not kill worker'
            Workers = @($script:rowWorkers | ForEach-Object { $_.Last }); Result = 'PASS'
        }
    } finally {
        if (-not (Stop-VmRow -Withhold)) { throw 'UNKNOWN: lease-rehearsal cleanup unconfirmed' }
    }
}

function Invoke-VmController {
    $script:controllerSequence = 0
    $script:controllerFlavor = '-'; $script:controllerPhase = 'Admission'
    $script:controllerRow = '-'; $script:controllerCompletedRows = 0
    $script:allWorkers = [Collections.Generic.List[hashtable]]::new()
    $script:rowWorkers = [Collections.Generic.List[hashtable]]::new()
    $script:endpoints = @()
    $result = [ordered]@{ Execution = 'BLOCKED'; SemanticCoverage = 'NOT_RUN'; Cleanup = 'CONFIRMED'
        Dump = 'NOT_REQUIRED'; RunId = $request.RunId; Reason = ''; Rows = @(); ExitCode = 2 }
    $credential = $null
    try {
        Update-VmController
        Import-VmLabHelpers $request.Options
        $credential = Get-CtsStoredCredential -Target $request.Definition.guest.credentialTarget
        $builds = Get-VmBuildInputs $request.Options
        $names = @("$($request.Definition.namePrefix)-A", "$($request.Definition.namePrefix)-B")
        $vmIds = @($request.Options.ServerVMId, $request.Options.ClientVMId)
        for ($i = 0; $i -lt 2; $i++) {
            $e = @{ Name = $names[$i]; VmId = [string]$vmIds[$i]; Session = $null; Boot = ''; Marker = ''; Stage = ''; Lane = $null }
            $script:endpoints += $e
            Assert-VmIdentity $e
            $e.Session = New-CtsGuestSession -VMName $e.Name -Channel Direct -Credential $credential
            Assert-VmIdentity $e
            $policy = Invoke-CtsGuestCommand -GuestSession $e.Session -Operation WorkerPrerequisites `
                -ArgumentList @($request.Definition.guest.rootPath, $request.Options.Debugger,
                    ${function:Assert-ProtectedPath}.ToString()) -ScriptBlock {
                param($root, $debugger, $checkPath)
                $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $effective = & $exe -NoProfile -NonInteractive -Command Get-ExecutionPolicy
                if ($LASTEXITCODE -ne 0 -or -not $effective) { throw 'Could not query the worker execution policy' }
                $operatorSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                $assertPath = [scriptblock]::Create($checkPath)
                & $assertPath (Join-Path $root 'runs') -SearchDirectory
                & $assertPath $debugger
                $effective
            }
            if ($policy -in 'Restricted', 'AllSigned') {
                throw "$($e.Name): Windows PowerShell execution policy '$policy' blocks the unsigned guest worker scripts"
            }
            Update-VmController
        }
        foreach ($lane in $request.Flavors) {
            $item = $builds[$(if ($lane -eq 'Debug') { 'Debug' } else { 'Release' })]
            foreach ($e in $script:endpoints) {
                $i = [int]($e.Name -eq $names[1])
                $image = if ($lane -eq 'ReleaseVerifier') { 'ctstraffic_verifier.exe' } else { 'ctsTraffic.exe' }
                $stage = Join-Path $request.Definition.guest.rootPath "runs\$($request.RunId)\$lane"
                $e.Lane = [pscustomobject]@{ RunId = $request.RunId; Image = $image; Verifier = ($lane -eq 'ReleaseVerifier')
                    VerifierFlags = $request.Options.ExpectedVerifierFlags; Address = "192.168.1.$($i + 1)"
                    ServerAddress = '192.168.1.1'; ClientAddress = '192.168.1.2'; Root = $stage
                    Exe = Join-Path $stage $image; Pdb = Join-Path $stage 'ctsTraffic.pdb'
                    ExeHash = $item.exe.sha256; PdbHash = $item.pdb.sha256
                    Debugger = $request.Options.Debugger; DebuggerHash = $request.Options.ExpectedDebuggerSha256
                    MinFreeGiB = $request.Options.MinFreeGiB }
                $observation = Get-VmGuestObservation $e.Session $e.Lane '' $e.Boot
                if (-not $e.Boot) { $e.Boot = $observation.Boot }
                Write-VmJson (Join-Path $request.RunRoot "$lane-$($e.Name)-admission.json") $observation
                Update-VmController
                if ($request.Options.Preflight) { continue }
                $e.Stage = $stage
                $e.Marker = Join-Path $stage 'run-marker.json'
                $null = Invoke-CtsGuestCommand -GuestSession $e.Session -Operation ReserveStage -ArgumentList @($stage, $request.RunId, $e.Boot) -ScriptBlock {
                    param($stage, $runId, $boot)
                    if (Test-Path -LiteralPath $stage) { throw 'Guest flavor directory already exists' }
                    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
                    try { $sid = $identity.User } finally { $identity.Dispose() }
                    $acl = [Security.AccessControl.DirectorySecurity]::new()
                    $acl.SetOwner($sid); $acl.SetAccessRuleProtection($true, $false)
                    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
                    $null = [IO.Directory]::CreateDirectory($stage, $acl)
                    [IO.File]::WriteAllText((Join-Path $stage 'run-marker.json'), (@{ RunId = $runId; Boot = $boot } | ConvertTo-Json))
                }
                foreach ($path in @($request.Harness, $request.PeerHelper, $request.Helper, $item.exe.path, $item.pdb.path)) {
                    Copy-CtsToGuest -GuestSession $e.Session -Path $path -Destination $stage
                    Update-VmController
                }
                $e.Pins = @()
                foreach ($path in @($request.Harness, $request.PeerHelper, $request.Helper, $item.exe.path, $item.pdb.path)) {
                    $remotePath = Join-Path $stage (Split-Path -Leaf $path)
                    $e.Pins += [pscustomobject]@{ Path = $remotePath; Hash = (Get-FileHash -LiteralPath $path).Hash }
                }
                $null = Invoke-CtsGuestCommand -GuestSession $e.Session -Operation PinStagedArtifacts -ArgumentList @($e.Pins, $e.Lane) -ScriptBlock {
                    param($pins, $lane)
                    foreach ($p in $pins) { if ((Get-FileHash -LiteralPath $p.Path).Hash -ne $p.Hash) { throw 'Staged pin mismatch' } }
                    $source = Join-Path $lane.Root 'ctsTraffic.exe'
                    if ($lane.Verifier) { Copy-Item -LiteralPath $source -Destination $lane.Exe -ErrorAction Stop }
                    if ((Get-FileHash -LiteralPath $lane.Exe).Hash -ne $lane.ExeHash -or
                        (Get-FileHash -LiteralPath $lane.Pdb).Hash -ne $lane.PdbHash) { throw 'Renamed image/symbol pin mismatch' }
                }
                $e.Pins += [pscustomobject]@{ Path = $e.Lane.Exe; Hash = $item.exe.sha256 }
                Update-VmController
            }
            if ($request.Options.Preflight) { continue }
            $script:controllerFlavor = $lane; $script:controllerPhase = 'Lease rehearsal'; $script:controllerRow = '-'
            Invoke-VmLeaseRehearsal $lane
            $script:controllerPhase = 'Smoke'
            $smoke = Invoke-VmRow $matrix[4] $lane $true -Smoke
            Write-VmJson (Join-Path $request.RunRoot "$lane-smoke.json") $smoke
            $passedControls = 0
            foreach ($phase in 'Baseline', 'Failure') {
                if ($Mode -eq 'Baseline' -and $phase -eq 'Failure') { continue }
                foreach ($case in @($matrix | Where-Object { [string]$_.Row -in $Row.Split(',') })) {
                    if ($phase -eq 'Failure' -and $passedControls -ne 6) { throw 'All six same-flavor controls are required' }
                    $script:controllerPhase = $phase; $script:controllerRow = $case.Row
                    $r = Invoke-VmRow $case $lane ($phase -eq 'Baseline')
                    if ($r.Execution -ne 'PASS' -or $r.Cleanup -ne 'CONFIRMED') { throw 'Row execution did not pass' }
                    if ($phase -eq 'Baseline') { $passedControls++ }
                    $r | Add-Member -NotePropertyName Flavor -NotePropertyValue $lane
                    $result.Rows += $r
                    Write-VmJson (Join-Path $request.RunRoot "$lane-$phase-$($case.Row).json") $r
                    $script:controllerCompletedRows++
                }
            }
        }
        $result.Execution = 'PASS'
        $result.SemanticCoverage = if ($request.Options.Preflight) { 'NOT_RUN' } else { 'UNVERIFIED' }
        $result.Reason = if ($request.Options.Preflight) { 'Read-only admission checks only; no staging, guest workers or traffic' }
            else { 'Workloads completed; not full Stage T; broker causation and timer overlap remain UNVERIFIED' }
    } catch {
        $result.Execution = if ($script:allWorkers.Count) { 'FAIL' } else { 'BLOCKED' }
        $result.Reason = $_.Exception.Message
        if (-not (Stop-VmRow)) { $result.Cleanup = 'UNKNOWN'; $result.Execution = 'UNKNOWN' }
        $dumpFailed = $false; $sawCrash = $false
        foreach ($w in $script:allWorkers) {
            $collected = $false
            if ($w.Last.State -in 'Exited', 'Failed' -and $w.Last.Cleanup -eq 'CONFIRMED') {
                try { $null = Receive-VmWorker $w; $collected = $true }
                catch { $result.Reason += " Collection incomplete: $($w.Id)." }
            }
            if ($w.Last.Crash) {
                $sawCrash = $true
                if (-not $collected -or $w.Last.Dump -ne 'COLLECTED') { $dumpFailed = $true }
            }
            if ($w.Last.PSObject.Properties['Dump'] -and $w.Last.Dump -eq 'COLLECTION_FAILED') { $dumpFailed = $true }
        }
        $result.Dump = if ($dumpFailed) { 'COLLECTION_FAILED' } elseif ($sawCrash) { 'COLLECTED' } else { 'NOT_REQUIRED' }
    } finally {
        foreach ($e in $script:endpoints) { if ($e.Session) { Remove-PSSession -Session $e.Session.Session -ErrorAction SilentlyContinue } }
        $credential = $null
        $result.ExitCode = Get-VmExitCode ([pscustomobject]$result)
        Write-VmJson (Join-Path $request.RunRoot 'controller-result.json') $result
    }
    return [pscustomobject]$result
}

function Invoke-VmGuest {
    $operator = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $script:operatorSid = $operator.User.Value } finally { $operator.Dispose() }
    $lane = $request.Lane
    $directory = $request.Directory
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $job = $null; $activity = $null; $pinHandles = @(); $reason = ''; $cleanup = 'UNKNOWN'; $dump = 'NOT_REQUIRED'
    $peer = @{ Role = $request.Role; Directory = $directory; Process = $null; Debuggee = $null; InitialId = 0
        DebuggeeId = 0; DebuggeeStart = ''; LiveCrash = $false; LimitMs = $request.LimitMs; StartedAtMs = 0L
        StartUpperMs = $null; CutoffLowerMs = $null; CutoffUpperMs = $null; LastNoCutoffMs = 0L; Forced = $false
        DebugTail = @{ Offset = 0L; Fragment = '' }; ErrorTail = @{ Offset = 0L; Fragment = '' }
        ProductTail = @{ Offset = 0L; Fragment = '' }; VmResumed = $false; VmVerifier = $false }
    $identity = $null; $lastSequence = 0L; $expired = 0
    $receipt = [ordered]@{ RunId = $request.RunId; WorkerId = $request.WorkerId; Flavor = $request.Flavor; Row = $request.Row
        VmId = $request.VmId; Boot = $request.Boot; Epoch = $request.WorkerId
        Operation = 'CdbPeer'; State = 'Failed'; ProcessIdentity = $null; Ready = $false; Verifier = $false
        ExitCode = $null; CdbExit = $null; Cleanup = 'UNKNOWN'; Dump = 'NOT_REQUIRED'; Crash = $false
        ExpiredReason = 0; Reason = ''; Artifacts = @(); EvidencePaths = @() }
    try {
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
        $marker = Read-VmJson $request.Marker
        if ($boot -ne $request.Boot -or $marker.Boot -ne $boot -or $marker.RunId -ne $request.RunId) { throw 'Worker boot/run marker mismatch' }
        foreach ($pin in $request.Pins) {
            Assert-ProtectedPath $pin.Path
            Assert-VmHash $pin.Path $pin.Hash
            $pinHandles += [IO.File]::Open($pin.Path, 'Open', 'Read', 'Read')
        }
        Assert-ProtectedPath $lane.Debugger
        Assert-VmHash $lane.Debugger $lane.DebuggerHash
        $pinHandles += [IO.File]::Open($lane.Debugger, 'Open', 'Read', 'Read')
        Assert-PeMachine $lane.Debugger 0x8664
        Assert-PeMachine $lane.Exe 0x8664
        $debugger = $lane.Debugger
        $debuggerBin = Split-Path -Parent $debugger
        # CDB reports the original PE image name even when IFEO requires a renamed executable.
        $symbolImage = 'ctsTraffic.exe'
        $module = [IO.Path]::GetFileNameWithoutExtension($symbolImage)
        $commands = @(Get-DebugCommands)
        $resumeAt = $commands.Count - 2
        $commands = @($commands[0..($resumeAt - 1)]) + @('.symopt-0x40', ".reload /f $symbolImage", "lmv m $module")
        $commandPath = Join-Path $directory 'debugger.txt'
        Set-Content -Encoding Ascii -LiteralPath $commandPath -Value $commands
        $args = @('-snul', '-sins', '-failinc', '-noshell', '-nosqm', '-netsyms:no', '-o', '-y', $lane.Root, '-cf', $commandPath, $lane.Exe) + @($request.Arguments)
        Write-VmJson (Join-Path $directory 'launch.json') @{ Request = $request.WorkerId; Arguments = $args; Boot = $boot }
        Initialize-DuplexJobApi
        if ([DateTime]::UtcNow -gt [DateTime]::Parse($request.LatestStartUtc).ToUniversalTime() -or
            [Diagnostics.Stopwatch]::GetTimestamp() -gt $request.LatestStartQpc) { throw 'Launch reservation expired; no CDB started' }
        $remainingHard = [int]($request.HardMs - $clock.ElapsedMilliseconds)
        if ($remainingHard -le 0 -or ($request.Rehearsal -and $remainingHard -le $request.HeartbeatMs)) {
            throw 'No safe worker lifetime remains'
        }
        $prefix = Join-Path $directory $request.Role
        $statusName = "$($request.Role)-status.csv"
        $connectionsName = "$($request.Role)-connections.log"
        $names = @('heartbeat.json', 'crash.dmp', "$($request.Role)-stdout.log", "$($request.Role)-stderr.log")
        if ($request.LimitMs -gt 0) { $names += $statusName }
        $activity = [CtsDuplex.FileActivity]::new($directory, [string[]]$names)
        $peer.StartedAtMs = $clock.ElapsedMilliseconds
        $peer.LastNoCutoffMs = $peer.StartedAtMs
        $job = [CtsDuplex.OwnedJob]::new($debugger, (ConvertTo-VmArguments $args), $directory,
            "$prefix-stdout.log", "$prefix-stderr.log", $remainingHard, [int]$request.HeartbeatMs, $true)
        $dump = 'COLLECTION_FAILED'
        $peer.Process = [Diagnostics.Process]::GetProcessById([int]$job.Pid)
        $null = $peer.Process.Handle
        if ($peer.Process.StartTime.ToUniversalTime() -ne $job.CreationUtc -or
            $peer.Process.MainModule.FileName -ne $debugger -or -not $job.Contains($peer.Process.Handle)) {
            throw 'CDB wrapper does not match the retained original process/job identity'
        }
        $receipt.CdbPid = $job.Pid
        $crashDeadline = [long]$request.HardMs
        $timeLimitDeadline = $peer.StartedAtMs + $request.LimitMs + 1000L * $WatchdogSeconds
        $watchCutoffAt = $peer.StartedAtMs + $request.LimitMs - 1000
        $lastStatus = ''
        while ($true) {
            $heartbeatPath = Join-Path $directory 'heartbeat.json'
            $heartbeat = Read-VmJson $heartbeatPath -Poll
            if ($heartbeat) {
                if ($heartbeat.RunId -ne $request.RunId -or $heartbeat.WorkerId -ne $request.WorkerId) { throw 'Heartbeat identity mismatch' }
                if ([long]$heartbeat.Sequence -gt $lastSequence) {
                    $lastSequence = [long]$heartbeat.Sequence
                    $job.RenewLease()
                    if ($heartbeat.Stop) { $reason = 'Host requested scoped stop'; $peer.Forced = $true; $job.Stop() }
                }
            }
            $empty = $job.Empty
            try { Update-StressPeer $peer $clock $lane.Exe }
            catch {
                if (-not $reason) { $reason = $_.Exception.Message }
                if (-not $empty -and -not $peer.LiveCrash) { $job.Stop(); $peer.Forced = $true }
            }
            if ($peer.Debuggee -and -not $identity) {
                if (-not $job.Contains($peer.Debuggee.Handle)) { throw 'Reported debuggee is not in this worker job' }
                $identity = [pscustomobject]@{ Pid = $peer.DebuggeeId; CreationUtc = $peer.DebuggeeStart
                    ImagePath = $lane.Exe; ImageSha256 = $lane.ExeHash }
                if (-not $empty -and -not $reason -and -not $peer.LiveCrash) { $job.ResumeDebuggee() }
            }
            if ($empty) { break }
            $now = $clock.ElapsedMilliseconds
            $wakeAt = $now + 5000
            if ($peer.LiveCrash) {
                if (-not $receipt.Crash) { $crashDeadline = [Math]::Min($crashDeadline, $now + 1000L * $DumpGraceSeconds) }
                $receipt.Crash = $true
                if ($now -ge $crashDeadline) { $job.Stop(); $peer.Forced = $true }
                else { $wakeAt = [Math]::Min($wakeAt, $crashDeadline) }
            } elseif (-not $request.Rehearsal -and $request.LimitMs -gt 0) {
                if ($now -ge $timeLimitDeadline) { $reason = 'Post-TimeLimit watchdog expired'; $job.Stop(); $peer.Forced = $true }
                else { $wakeAt = [Math]::Min($wakeAt, $timeLimitDeadline) }
            }
            if ($peer.VmResumed -and $peer.VmVerifier -ne $lane.Verifier) {
                $reason = 'Actual verifier presence/absence did not match flavor'
                $job.Stop(); $peer.Forced = $true
            }
            $status = [ordered]@{
                RunId = $request.RunId; WorkerId = $request.WorkerId; State = 'Running'; ProcessIdentity = $identity
                Crash = $peer.LiveCrash; CdbPid = $job.Pid; Cleanup = 'UNKNOWN'; Reason = $reason; Ready = $peer.VmResumed
                Verifier = $peer.VmVerifier; VmId = $request.VmId; Boot = $request.Boot; Flavor = $request.Flavor
                Row = $request.Row; Epoch = $request.WorkerId; Operation = 'CdbPeer'; ExitCode = $null; EvidencePaths = @()
            }
            $statusKey = $status | ConvertTo-Json -Depth 6 -Compress
            if ($statusKey -cne $lastStatus) {
                Write-VmJson (Join-Path $directory 'running.json') $status
                $lastStatus = $statusKey
            }
            if ($null -ne $peer.StartUpperMs) { $activity.Ignore($statusName) }
            if ($request.Role -eq 'client' -and $request.LimitMs -gt 0) {
                if ($null -ne $peer.CutoffUpperMs) { $activity.Ignore($connectionsName) }
                elseif ($now -ge $watchCutoffAt) { $activity.Watch($connectionsName) }
                else { $wakeAt = [Math]::Min($wakeAt, $watchCutoffAt) }
            }
            $target = if ($peer.Debuggee) { $peer.Debuggee.Handle } else { [IntPtr]::Zero }
            $activity.Wait($peer.Process.Handle, $target, [int][Math]::Max(1, $wakeAt - $clock.ElapsedMilliseconds))
        }
        $cleanup = 'CONFIRMED'
        $job.Complete()
        $expired = $job.ExpiredReason
        if ($expired) { $peer.Forced = $true; $reason = "Guest-local deadline/heartbeat expired ($expired)" }
        $receipt.CdbExit = [long]$job.ExitCode
        $debug = Read-DebuggerEvidence $peer
        $receipt.Crash = $receipt.Crash -or $debug.Crash
        $dump = if ($receipt.Crash) { if ($debug.Dump -eq 'Collected') { 'COLLECTED' } else { 'COLLECTION_FAILED' } } else { 'NOT_REQUIRED' }
        if ($dump -eq 'COLLECTED' -and -not (Test-VmFullDump (Join-Path $directory 'crash.dmp'))) { $dump = 'COLLECTION_FAILED' }
        $receipt.Ready = $peer.VmResumed; $receipt.Verifier = $debug.Verifier
        if ($debug.Verifier -ne $lane.Verifier) { $reason = 'Actual verifier presence/absence did not match flavor' }
        if (-not $identity -and -not $reason) { $reason = 'Creation-bound debuggee identity was never acquired' }
        if ($debug.Crash -and -not $reason) { $reason = 'Crash or debugger stop' }
        $receipt.ExitCode = $debug.TargetExit
        if (-not $reason -and -not $request.Rehearsal) {
            if ($debug.Diagnostic -or $debug.Initial -ne 1 -or $debug.Resume -ne 1 -or $debug.Exit -ne 1 -or
                $debug.InitialPid -ne $identity.Pid -or $debug.ExitPid -ne $identity.Pid -or
                ($receipt.CdbExit -ne 0 -and $receipt.CdbExit -ne $debug.TargetExit)) {
                $reason = 'Debugger/target exit evidence invalid'
            }
            foreach ($line in [IO.File]::ReadLines("$prefix-errors.log")) {
                if ((Get-ErrorKind $line ($matrix | Where-Object Row -eq $request.Row) $request.Baseline) -eq 'Unexpected' -or
                    ($request.Baseline -and $line.Trim())) { $reason = 'Unexpected product error log entry' }
            }
        }
        if (-not $reason -and -not $peer.Forced) { $receipt.State = 'Exited' }
    } catch { $reason = $_.Exception.Message }
    finally {
        if ($activity) { $activity.Dispose() }
        if ($job) {
            try {
                if (-not $job.Empty) { $job.Stop() }
                $wait = [Diagnostics.Stopwatch]::StartNew()
                while (-not $job.Empty -and $wait.ElapsedMilliseconds -lt 5000) { Start-Sleep -Milliseconds 50 }
                if ($job.Empty) { $cleanup = 'CONFIRMED' }
                $expired = $job.ExpiredReason
            } catch { $cleanup = 'UNKNOWN' }
            $job.Dispose()
        } elseif ($reason -notmatch 'CleanupUnknown:') { $cleanup = 'CONFIRMED' }
        if ($peer.Debuggee) { $peer.Debuggee.Dispose() }
        if ($peer.Process) { $peer.Process.Dispose() }
        foreach ($handle in $pinHandles) { $handle.Dispose() }
        $receipt.ProcessIdentity = $identity
        $receipt.Cleanup = $cleanup; $receipt.Dump = $dump; $receipt.ExpiredReason = $expired; $receipt.Reason = $reason
        $receipt.Artifacts = @(Get-ChildItem -LiteralPath $directory -File | Where-Object { $_.Name -notin 'result.json', 'heartbeat.json' -and $_.Extension -ne '.pending' } |
            ForEach-Object { [pscustomobject]@{ Name = $_.Name; Bytes = $_.Length; SHA256 = (Get-FileHash -LiteralPath $_.FullName).Hash } })
        $receipt.EvidencePaths = @($receipt.Artifacts | ForEach-Object { Join-Path $directory $_.Name })
        Write-VmJson (Join-Path $directory 'result.json') $receipt
    }
}

function Invoke-DuplexTwoVm {
    param($Options)
    $script:vmMayHaveWorkers = $false
    if ($Options.List -and $Options.Preflight) { throw 'Choose List or Preflight' }
    $flavors = @(if ($Options.Flavor -eq 'All') { 'Release', 'Debug', 'ReleaseVerifier' } else { $Options.Flavor })
    $selected = @($matrix | Where-Object { [string]$_.Row -in $Options.Row.Split(',') })
    if ($Options.List) {
        foreach ($lane in $flavors) {
            foreach ($phase in 'Baseline', 'Failure') {
                if ($Options.Mode -ne 'All' -and $Options.Mode -ne $phase) { continue }
                foreach ($case in $selected) {
                    [Console]::WriteLine(('{0} {1} row={2} fault={3} recvs={4} shutdown={5} pacing={6}; A=192.168.1.1:4444 B=192.168.1.2; total clients={7}' -f
                        $lane, $phase, $case.Row, $case.Fault, $case.Depth, $case.Shutdown, $case.Pacing, $Options.Connections))
                }
            }
        }
        return [pscustomobject]@{ Execution = 'PASS'; Cleanup = 'CONFIRMED'; Dump = 'NOT_REQUIRED'; SemanticCoverage = 'NOT_RUN'
            ExitCode = 0; Reason = 'List only; no files, credentials, lab contact or processes'; Flavors = $flavors }
    }
    if ($Options.Mode -eq 'Failure' -or ($Options.Mode -eq 'All' -and
        ($selected.Count -ne 6 -or $Options.Row.Split(',').Count -ne 6))) { throw 'Live faults require all six controls and rows exactly once' }
    if ($Options.Connections -lt $Options.ClientInstances -or $Options.MaxLifetimeSeconds -le $Options.MinLifetimeSeconds -or
        $Options.DurationSeconds -lt $Options.MaxLifetimeSeconds + 4) { throw 'Invalid cohort budget/lifetime settings' }
    foreach ($name in 'BuildManifest', 'LabDefinitionPath', 'LabHelpersRoot', 'EvidenceRoot', 'Debugger') {
        if ($Options[$name] -notmatch '^[A-Za-z]:\\' -or $Options[$name] -match '["\x00-\x1f]') { throw "Absolute local $name required" }
    }
    if ([guid]$Options.ServerVMId -eq [guid]::Empty -or [guid]$Options.ClientVMId -eq [guid]::Empty -or
        $Options.ServerVMId -eq $Options.ClientVMId) { throw 'Two distinct explicitly pinned VM IDs required' }
    $Options.ServerVMId = ([guid]$Options.ServerVMId).ToString('D')
    $Options.ClientVMId = ([guid]$Options.ClientVMId).ToString('D')
    if ('ReleaseVerifier' -in $flavors -and -not $Options.ExpectedVerifierFlags) { throw 'Explicit ReleaseVerifier IFEO flags required' }
    $operator = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $script:operatorSid = $operator.User.Value } finally { $operator.Dispose() }
    foreach ($path in $PSCommandPath, (Join-Path $PSScriptRoot 'ctsTraffic_DuplexStress.ps1'),
        (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'), $Options.BuildManifest, $Options.LabDefinitionPath, $Options.EvidenceRoot) {
        Assert-ProtectedPath $path
    }
    Assert-VmHash $Options.LabDefinitionPath $Options.ExpectedLabDefinitionSha256
    $definitionText = Read-VmJson $Options.LabDefinitionPath
    $local = Join-Path $definitionText.labRoot 'lab.local.json'
    Assert-ProtectedPath $local
    Assert-VmHash $local $Options.ExpectedLocalConfigSha256
    foreach ($name in 'Lab.ps1', 'Credential.ps1', 'Transport.ps1') {
        Assert-ProtectedPath (Join-Path $Options.LabHelpersRoot "src\$name")
    }
    . (Join-Path $Options.LabHelpersRoot 'src\Lab.ps1')
    $definition = Get-CtsLabDefinition -Path $Options.LabDefinitionPath -LocalPath $local
    if ($definition.vm.count -ne 2 -or $definition.test.ctsTrafficPort -ne 4444 -or $definition.namePrefix -ne 'ctsRel') {
        throw 'Backend supports only the declared ctsRel two-guest TCP 4444 topology'
    }
    $null = Get-VmBuildInputs $Options
    . (Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1')
    $runId = 'duplex-' + [guid]::NewGuid().ToString('N')
    $runRoot = Join-Path $Options.EvidenceRoot $runId
    Assert-ProtectedPath $definition.labRoot -SearchDirectory
    $admissionPath = Join-Path $definition.labRoot 'duplex-stress-admission.json'
    $admission = [IO.File]::Open($admissionPath, 'OpenOrCreate', 'ReadWrite', 'None')
    $job = $null; $request = $null; $admitted = $false
    $savedTemp = $env:TEMP; $savedTmp = $env:TMP
    $result = [ordered]@{ Execution = 'UNKNOWN'; Cleanup = 'UNKNOWN'; Dump = 'NOT_REQUIRED'
        SemanticCoverage = 'NOT_RUN'; ExitCode = 3; Reason = ''; RunId = $runId; EvidenceRoot = $runRoot }
    try {
        if ($admission.Length) {
            $reader = [IO.StreamReader]::new($admission, [Text.Encoding]::UTF8, $true, 1024, $true)
            try { $old = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
            if ($old.State -ne 'Completed' -or $old.Cleanup -ne 'CONFIRMED') { throw 'Durable lab admission is blocked; separate reconciliation required' }
        }
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $sid = $identity.User } finally { $identity.Dispose() }
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetOwner($sid); $acl.SetAccessRuleProtection($true, $false)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        $null = [IO.Directory]::CreateDirectory($runRoot, $acl)
        $env:TEMP = $runRoot; $env:TMP = $runRoot
        Initialize-DuplexJobApi
        $state = [Text.Encoding]::UTF8.GetBytes((@{ RunId = $runId; State = 'Admitted'; Cleanup = 'UNKNOWN' } | ConvertTo-Json))
        $admission.Position = 0; $admission.SetLength(0); $admission.Write($state, 0, $state.Length); $admission.Flush($true)
        $admitted = $true
        $harnessOptions = @{}
        foreach ($name in 'Row', 'Mode', 'Seed', 'Connections', 'BaselineConnections', 'BaselineIterations', 'ClientInstances',
            'DurationSeconds', 'MinLifetimeSeconds', 'MaxLifetimeSeconds', 'StartupSeconds', 'DrainSeconds',
            'WatchdogSeconds', 'BaselineTimeoutSeconds', 'DumpGraceSeconds', 'MinFreeGiB') { $harnessOptions[$name] = $Options[$name] }
        $request = [ordered]@{ RunId = $runId; RunRoot = $runRoot; Options = $Options; HarnessOptions = $harnessOptions
            Definition = $definition; Flavors = $flavors; Helper = Join-Path $PSScriptRoot 'ctsTraffic_DuplexVm.ps1'
            Harness = Join-Path $PSScriptRoot 'ctsTraffic_DuplexStress.ps1'; PeerHelper = Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'
            BlockFile = Join-Path $runRoot 'launch-block.json'; Pins = @() }
        foreach ($path in @($request.Helper, $request.Harness, $request.PeerHelper) +
            @('Lab.ps1', 'Credential.ps1', 'Transport.ps1' | ForEach-Object { Join-Path $Options.LabHelpersRoot "src\$_" })) {
            Assert-ProtectedPath $path
            $request.Pins += @{ Path = $path; Hash = (Get-FileHash -LiteralPath $path).Hash }
        }
        $requestPath = Join-Path $runRoot 'controller-request.json'
        Write-VmJson $requestPath $request
        $requestHash = (Get-FileHash -LiteralPath $requestPath).Hash
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $args = ConvertTo-VmArguments @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $request.Helper,
            '-Internal', 'Controller', '-RequestPath', $requestPath, '-RequestSha256', $requestHash)
        $hardMs = [int][Math]::Min([int]::MaxValue, 1000L * (600 + $flavors.Count *
            (180 + 7 * $Options.BaselineTimeoutSeconds + 6 * ($Options.DurationSeconds + $Options.StartupSeconds +
                $Options.DrainSeconds + $Options.WatchdogSeconds + $Options.DumpGraceSeconds + 30))))
        $script:vmMayHaveWorkers = $true
        $job = [CtsDuplex.OwnedJob]::new($ps, $args, $runRoot,
            (Join-Path $runRoot 'controller-stdout.log'), (Join-Path $runRoot 'controller-stderr.log'), $hardMs, 60000)
        $progress = [Diagnostics.Stopwatch]::StartNew(); $last = 0L; $latest = $null
        while (-not $job.Empty) {
            $beat = Join-Path $runRoot 'controller-heartbeat.json'
            $b = Read-VmJson $beat -Poll
            if ($b) {
                if ($b.RunId -ne $runId) { throw 'Controller heartbeat identity mismatch' }
                if ([long]$b.Sequence -gt $last) { $last = [long]$b.Sequence; $latest = $b; $job.RenewLease() }
            }
            if ($job.ExpiredReason) { throw 'Controller monitoring/deadline lost; guest leases must self-stop' }
            if ($latest -and $progress.Elapsed.TotalMinutes -ge 5) {
                Write-Host ("{0}: {1} {2}, row {3}; {4} rows completed. Evidence: {5}" -f
                    $runId, $latest.Flavor, $latest.Phase, $latest.Row, $latest.CompletedRows, $runRoot)
                $progress.Restart()
            }
            Start-Sleep -Seconds 5
        }
        $job.Complete()
        if ($job.ExpiredReason) { throw 'Controller lifetime/heartbeat expired before completion' }
        $result = Read-VmJson (Join-Path $runRoot 'controller-result.json')
        if ($result.RunId -ne $runId -or $job.ExitCode -ne $result.ExitCode -or
            $result.ExitCode -ne (Get-VmExitCode $result)) { throw 'Controller result/exit contract mismatch' }
    } catch {
        $unknown = $job -or -not $admitted -or $_.Exception.Message -match 'CleanupUnknown:'
        $result = [ordered]@{ Execution = $(if ($unknown) { 'UNKNOWN' } else { 'BLOCKED' })
            Cleanup = $(if ($unknown) { 'UNKNOWN' } else { 'CONFIRMED' })
            Dump = $(if ($job) { 'COLLECTION_FAILED' } else { 'NOT_REQUIRED' }); SemanticCoverage = 'NOT_RUN'
            ExitCode = $(if ($unknown) { 3 } else { 2 }); Reason = $_.Exception.Message; RunId = $runId; EvidenceRoot = $runRoot }
        if ($request) { Write-VmJson $request.BlockFile $result }
    } finally {
        if ($job) { $job.Dispose() }
        try {
            if ($admitted) {
                $state = [Text.Encoding]::UTF8.GetBytes((@{ RunId = $runId; State = $(if ($result.ExitCode -eq 0) { 'Completed' } else { 'Blocked' })
                    Cleanup = $result.Cleanup; EvidenceRoot = $runRoot; Reason = $result.Reason } | ConvertTo-Json))
                $admission.Position = 0; $admission.SetLength(0); $admission.Write($state, 0, $state.Length); $admission.Flush($true)
            }
        } finally { $admission.Dispose(); $env:TEMP = $savedTemp; $env:TMP = $savedTmp }
        if (Test-Path -LiteralPath $runRoot) { Write-VmJson (Join-Path $runRoot 'supervisor-result.json') $result }
    }
    return [pscustomobject]$result
}

if (-not $Library) {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    Assert-VmHash $RequestPath $RequestSha256
    $request = Read-VmJson $RequestPath
    foreach ($pin in $request.Pins) { Assert-VmHash $pin.Path $pin.Hash }
    $harnessOptions = @{}
    foreach ($p in $request.HarnessOptions.PSObject.Properties) { $harnessOptions[$p.Name] = $p.Value }
    $env:TEMP = if ($Internal -eq 'Guest') { $request.Directory } else { $request.RunRoot }
    $env:TMP = $env:TEMP
    . $request.Harness @harnessOptions -WorkerLibrary
    . $request.PeerHelper
    if ($Internal -eq 'Guest') { Invoke-VmGuest }
    elseif ($Internal -eq 'Controller') {
        $result = Invoke-VmController
        exit $result.ExitCode
    } else { throw 'Explicit internal role required' }
}
