# Deliberate bugcheck and MEMORY.DMP capture test (NotMyFault). Without -Apply everything here is read-only.
# Prepare and Crash are both crash-capable: each runs at most once per evidence folder, is never retried
# automatically, and leaves an unresolved attempt that blocks later runs until it is reviewed.

$script:CtsBugcheckExpectedCode = [uint64]0xD1
$script:CtsBugcheckDefenderLog = 'Microsoft-Windows-Windows Defender/Operational'
$script:CtsBugcheckDefenderFailIds = @(1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119)
$script:CtsBugcheckFinalPrepare = @('EulaVerified', 'EulaNotAccepted', 'AcceptanceTimedOut', 'ProbeTimedOut')
$script:CtsBugcheckFinalCrash = @('Passed', 'Failed')
# Expected PE machine and metadata.json peMachine spelling per architecture. The NotMyFault tool follows -Architecture
# (the guest); the debugger follows the host, which reads the dump (see Resolve-CtsBugcheckDebugger).
$script:CtsBugcheckPeMachine = @{ amd64 = 0x8664; arm64 = 0xAA64 }
$script:CtsBugcheckPeMachinePattern = @{ amd64 = '^((?i:0x8664)|AMD64)\z'; arm64 = '^((?i:0xAA64)|ARM64)\z' }
$script:CtsBugcheckPeMachineName = @{ amd64 = 'AMD64'; arm64 = 'ARM64' }
$script:CtsBugcheckDebuggerRoot = @{ amd64 = 'x64'; arm64 = 'arm64' }
# Principals that may own or write the debugger directory: SYSTEM, Administrators, TrustedInstaller.
$script:CtsBugcheckTrustedSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# FileSystemRights bits that let a principal change the file or its directory: WriteData/CreateFiles, AppendData,
# DeleteSubdirectoriesAndFiles, Delete, ChangePermissions, TakeOwnership, and the unmapped generic all/write bits.
$script:CtsBugcheckWriteRightsMask = 0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000

# Read-only guest state used by plan checks, baselines and post checks (Windows PowerShell 5.1 compatible).
# Only missing required exclusions are returned; other exclusions never leave the guest.
$script:CtsBugcheckGuestStateScript = {
    param($RequiredPaths, $RequiredProcesses, $ExePath, $AnchorRecordId, $TriggerUtc, $DefenderLog)
    $ErrorActionPreference = 'Stop'
    $state = [ordered]@{
        Guest = $env:COMPUTERNAME; NowUtc = [DateTime]::UtcNow.ToString('o'); TotalMemoryBytes = $null
        SystemStartOptions = $null; Defender = $null; DefenderError = $null; DefenderLogState = $null
        DefenderLogError = $null; NewDefenderRecords = $null; Threats = $null; ThreatsError = $null
        ClearedChannels = $null; ClearedError = $null; Sysinternals = @(); DriverState = $null
        ExeSha256 = $null; Trigger = $null; TriggerError = $null; ProcessorArchitecture = $null
    }
    $state.TotalMemoryBytes = [long](Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory
    # Win32_Processor.Architecture reports the machine, not the PowerShell process (9 = x64, 12 = ARM64).
    $cpu = @(Get-CimInstance Win32_Processor | Select-Object -First 1)
    $state.ProcessorArchitecture = if ($cpu.Count -eq 1) { switch ([int]$cpu[0].Architecture) { 9 { 'amd64' } 12 { 'arm64' } default { "other:$($cpu[0].Architecture)" } } } else { $null }
    $state.SystemStartOptions = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SystemStartOptions).SystemStartOptions
    try {
        $cs = Get-MpComputerStatus
        $mp = Get-MpPreference
        $paths = @($mp.ExclusionPath | Where-Object { $_ })
        $processes = @($mp.ExclusionProcess | Where-Object { $_ })
        if (@($paths + $processes | Where-Object { [string]$_ -match '^N/A:' }).Count -gt 0) { throw 'Defender exclusions are not readable.' }
        $norm = { param($v) ([string]$v).Trim().TrimEnd('\') }
        $missing = { param($required, $present)
            $have = @($present | ForEach-Object { & $norm $_ })
            @($required | Where-Object { $r = & $norm $_; -not ($have | Where-Object { $_ -ieq $r }) })
        }
        $state.Defender = [ordered]@{
            RealTimeProtection = [bool]$cs.RealTimeProtectionEnabled; TamperProtected = [bool]$cs.IsTamperProtected
            AntivirusEnabled = [bool]$cs.AntivirusEnabled; AMProductVersion = [string]$cs.AMProductVersion
            AMEngineVersion = [string]$cs.AMEngineVersion; SignatureVersion = [string]$cs.AntivirusSignatureVersion
            MissingPaths = @(& $missing $RequiredPaths $paths); MissingProcesses = @(& $missing $RequiredProcesses $processes)
        }
    }
    catch { $state.DefenderError = $_.Exception.Message }
    try {
        $log = Get-WinEvent -ListLog $DefenderLog
        $newest = @(Get-WinEvent -LogName $DefenderLog -MaxEvents 1)
        $oldest = @(Get-WinEvent -LogName $DefenderLog -MaxEvents 1 -Oldest)
        $anchor = $null
        if ($null -ne $AnchorRecordId) {
            $found = @(Get-WinEvent -LogName $DefenderLog -FilterXPath "*[System[EventRecordID=$AnchorRecordId]]" -MaxEvents 2 -ErrorAction SilentlyContinue)
            if ($found.Count -eq 1) {
                $anchor = [ordered]@{ RecordId = [long]$found[0].RecordId; TimeCreatedUtc = $found[0].TimeCreated.ToUniversalTime().ToString('o'); Id = [int]$found[0].Id }
            }
            $records = @()
            try {
                $records = @(Get-WinEvent -LogName $DefenderLog -FilterXPath "*[System[EventRecordID>$AnchorRecordId]]" -ErrorAction Stop)
            }
            catch { if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw } }
            $state.NewDefenderRecords = @($records | ForEach-Object {
                    [ordered]@{
                        RecordId = [long]$_.RecordId; Id = [int]$_.Id; TimeCreatedUtc = $_.TimeCreated.ToUniversalTime().ToString('o')
                        Message = if ($_.Id -in 5001, 5007) { [string]$_.Message } else { $null }; Xml = $_.ToXml()
                    }
                })
        }
        $state.DefenderLogState = [ordered]@{
            IsEnabled = [bool]$log.IsEnabled; RecordCount = $log.RecordCount; LogMode = [string]$log.LogMode
            MaximumSizeInBytes = [long]$log.MaximumSizeInBytes
            NewestRecordId = if ($newest.Count -eq 1) { [long]$newest[0].RecordId } else { $null }
            NewestTimeCreatedUtc = if ($newest.Count -eq 1) { $newest[0].TimeCreated.ToUniversalTime().ToString('o') } else { $null }
            NewestId = if ($newest.Count -eq 1) { [int]$newest[0].Id } else { $null }
            OldestRecordId = if ($oldest.Count -eq 1) { [long]$oldest[0].RecordId } else { $null }
            Anchor = $anchor
        }
    }
    catch { $state.DefenderLogError = $_.Exception.Message }
    try {
        $state.Threats = @(Get-MpThreatDetection | ForEach-Object {
                [ordered]@{
                    DetectionID = [string]$_.DetectionID; ThreatID = [string]$_.ThreatID
                    InitialDetectionTimeUtc = if ($_.InitialDetectionTime) { ([DateTime]$_.InitialDetectionTime).ToUniversalTime().ToString('o') } else { $null }
                    LastThreatStatusChangeTimeUtc = if ($_.LastThreatStatusChangeTime) { ([DateTime]$_.LastThreatStatusChangeTime).ToUniversalTime().ToString('o') } else { $null }
                    ActionSuccess = $_.ActionSuccess; Resources = @($_.Resources | ForEach-Object { [string]$_ })
                }
            })
    }
    catch { $state.ThreatsError = $_.Exception.Message }
    if ($TriggerUtc -and $TriggerUtc -ne 'read') {
        try {
            # Millisecond precision for the XPath comparison; truncating keeps the window inclusive.
            $since = ([DateTime]::Parse($TriggerUtc, $null, [Globalization.DateTimeStyles]::RoundtripKind)).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
            $cleared = @()
            try {
                $cleared = @(Get-WinEvent -LogName System -FilterXPath "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104 and TimeCreated[@SystemTime>='$since']]]" -ErrorAction Stop)
            }
            catch { if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { throw } }
            $state.ClearedChannels = @($cleared | ForEach-Object {
                    $x = [xml]$_.ToXml()
                    @($x.Event.UserData.ChildNodes | ForEach-Object { $_.Channel }) | Where-Object { $_ } | Select-Object -First 1
                })
        }
        catch { $state.ClearedError = $_.Exception.Message }
    }
    $state.Sysinternals = @(if (Test-Path -LiteralPath 'HKCU:\Software\Sysinternals') {
            foreach ($key in @(Get-Item -LiteralPath 'HKCU:\Software\Sysinternals') + @(Get-ChildItem -LiteralPath 'HKCU:\Software\Sysinternals' -Recurse)) {
                foreach ($name in $key.GetValueNames()) { [ordered]@{ Key = $key.Name; Name = $name; Value = [string]$key.GetValue($name) } }
                if ($key.GetValueNames().Count -eq 0) { [ordered]@{ Key = $key.Name; Name = $null; Value = $null } }
            }
        })
    $sc = (& sc.exe query myfault 2>&1 | Out-String)
    $scExit = $LASTEXITCODE
    $drivers = @(Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -eq 'myfault' -or ([string]$_.PathName) -match 'myfault' } | ForEach-Object {
            $file = ([string]$_.PathName) -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot
            [ordered]@{
                Name = $_.Name; State = $_.State; Started = $_.Started; PathName = $_.PathName
                Sha256 = if ($file -and (Test-Path -LiteralPath $file -PathType Leaf)) { (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash } else { $null }
            }
        })
    $state.DriverState = [ordered]@{ ScExitCode = $scExit; ScOutput = $sc.Trim(); Drivers = $drivers }
    if ($ExePath) {
        if (Test-Path -LiteralPath $ExePath -PathType Leaf) { $state.ExeSha256 = (Get-FileHash -LiteralPath $ExePath -Algorithm SHA256).Hash }
        $triggerPath = Join-Path (Split-Path -Parent $ExePath) 'trigger.json'
        if ($TriggerUtc -eq 'read') {
            try { $state.Trigger = Get-Content -LiteralPath $triggerPath -Raw | ConvertFrom-Json }
            catch { $state.TriggerError = $_.Exception.Message }
        }
    }
    [pscustomobject]$state
}

# Runs the staged tool once with stdin from an empty file and bounded wait; the process is stopped by Id on timeout.
$script:CtsBugcheckToolCallScript = {
    param($ExePath, [string[]]$Arguments, $Name, $TimeoutSeconds)
    $ErrorActionPreference = 'Stop'
    $dir = Split-Path -Parent $ExePath
    $stdin = Join-Path $dir 'stdin-empty.txt'
    if (-not (Test-Path -LiteralPath $stdin)) { [IO.File]::WriteAllBytes($stdin, [byte[]]@()) }
    $out = Join-Path $dir "$Name.stdout.txt"
    $err = Join-Path $dir "$Name.stderr.txt"
    $start = @{ FilePath = $ExePath; RedirectStandardInput = $stdin; RedirectStandardOutput = $out; RedirectStandardError = $err; NoNewWindow = $true; PassThru = $true }
    if ($Arguments.Count -gt 0) { $start.ArgumentList = $Arguments }
    $process = Start-Process @start
    $exited = $process.WaitForExit($TimeoutSeconds * 1000)
    $stopped = $null
    if (-not $exited) {
        # Kill through the Process object returned by Start-Process, not through a separate lookup by PID.
        try { $process.Kill() } catch { }
        $stopped = $process.WaitForExit(10000)
    }
    $read = { param($p) if (Test-Path -LiteralPath $p) { $t = [IO.File]::ReadAllText($p); if ($t.Length -gt 65536) { $t.Substring(0, 65536) } else { $t } } else { '' } }
    # A process whose stop was not confirmed still holds the redirected files open, so reading them would throw.
    $live = $false -eq $stopped
    [pscustomobject]@{
        Name = $Name; Pid = $process.Id; Exited = $exited; StoppedAfterTimeout = $stopped
        ExitCode = if ($exited) { $process.ExitCode } else { $null }
        StdOut = if ($live) { '' } else { & $read $out }; StdErr = if ($live) { '' } else { & $read $err }
        StdOutSha256 = if (-not $live -and (Test-Path -LiteralPath $out)) { (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash } else { $null }
    }
}

# Writes and flushes trigger.json (guest clock) before starting the crash; the host never waits on this for success.
$script:CtsBugcheckTriggerScript = {
    param($ExePath, $ExeSha256)
    $ErrorActionPreference = 'Stop'
    $dir = Split-Path -Parent $ExePath
    $triggerUtc = [DateTime]::UtcNow.ToString('o')
    $json = ConvertTo-Json -InputObject ([ordered]@{ triggerUtc = $triggerUtc; exePath = $ExePath; exeSha256 = $ExeSha256; arguments = 'crash 0x01' })
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
    $file = [IO.File]::Open((Join-Path $dir 'trigger.json'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
    $stdin = Join-Path $dir 'stdin-empty.txt'
    if (-not (Test-Path -LiteralPath $stdin)) { [IO.File]::WriteAllBytes($stdin, [byte[]]@()) }
    $process = Start-Process -FilePath $ExePath -ArgumentList 'crash', '0x01' -RedirectStandardInput $stdin `
        -RedirectStandardOutput (Join-Path $dir 'trigger.stdout.txt') -RedirectStandardError (Join-Path $dir 'trigger.stderr.txt') `
        -NoNewWindow -PassThru
    $exited = $process.WaitForExit(60000)
    [pscustomobject]@{ TriggerUtc = $triggerUtc; Pid = $process.Id; Exited = $exited; ExitCode = if ($exited) { $process.ExitCode } else { $null } }
}

# Bounded cleanup after no reboot: stops only processes running the staged exe; never unloads drivers or deletes files.
$script:CtsBugcheckCleanupScript = {
    param($ExePath, $StateScript)
    $ErrorActionPreference = 'Stop'
    $before = (& ([scriptblock]::Create($StateScript)) @() @() $null $null $null 'x').DriverState
    $stopped = @(Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -and $_.ExecutablePath -ieq $ExePath } | ForEach-Object {
            $id = [int]$_.ProcessId
            # Re-check the path on the Process object from Get-Process and kill through it; this narrows, but does not close, the PID-reuse window.
            $p = Get-Process -Id $id -ErrorAction SilentlyContinue
            if ($null -ne $p -and [string]$p.Path -ieq $ExePath) { try { $p.Kill() } catch { } }
            $gone = $false
            for ($i = 0; $i -lt 10 -and -not $gone; $i++) { Start-Sleep -Seconds 1; $gone = $null -eq (Get-Process -Id $id -ErrorAction SilentlyContinue) }
            [pscustomobject]@{ Pid = $id; Stopped = $gone }
        })
    $after = (& ([scriptblock]::Create($StateScript)) @() @() $null $null $null 'x').DriverState
    [pscustomobject]@{ Stopped = $stopped; DriverStateBefore = $before; DriverStateAfter = $after }
}

# Read-only probe after the recovery deadline: dump inventory, run-folder sizes twice 10 s apart, wsmprovhost processes.
$script:CtsBugcheckPostTimeoutScript = {
    param($RunDirectory)
    $ErrorActionPreference = 'Stop'
    $list = { @(Get-ChildItem -LiteralPath $RunDirectory -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ Path = $_.FullName; Bytes = $_.Length } }) }
    $dump = Get-Item -LiteralPath 'C:\Windows\MEMORY.DMP' -Force -ErrorAction SilentlyContinue
    $first = & $list
    Start-Sleep -Seconds 10
    $second = & $list
    [pscustomobject]@{
        ObservedUtc = [DateTime]::UtcNow.ToString('o')
        MemoryDmp = if ($dump) { [ordered]@{ Bytes = $dump.Length; ModifiedUtc = $dump.LastWriteTimeUtc.ToString('o') } } else { $null }
        RunFolderFirst = $first; RunFolderSecond = $second
        WsmProvHost = @(Get-Process -Name wsmprovhost -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ Pid = $_.Id; StartUtc = $_.StartTime.ToUniversalTime().ToString('o') } })
    }
}

function Write-CtsBugcheckFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$InputObject)
    $text = if ($InputObject -is [string]) { $InputObject } else { ConvertTo-Json -InputObject $InputObject -Depth 20 }
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($text)
    $file = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
}

function Add-CtsBugcheckPhase {
    param([Parameter(Mandatory)][string]$EvidenceDirectory, [Parameter(Mandatory)][string]$Phase)
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes("$Phase $([DateTime]::UtcNow.ToString('o'))`r`n")
    $file = [IO.File]::Open([IO.Path]::Combine($EvidenceDirectory, 'supervisor-phases.log'), [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try { $file.Write($bytes, 0, $bytes.Length); $file.Flush($true) } finally { $file.Dispose() }
}

function ConvertTo-CtsBugcheckUtc {
    # PowerShell 7 ConvertFrom-Json turns ISO-8601 strings into [DateTime]; 5.1 keeps the string. Normalize both to UTC.
    param($Value)
    if ($null -eq $Value -or ($Value -is [string] -and $Value -eq '')) { return $null }
    if ($Value -is [DateTimeOffset]) { return $Value.ToUniversalTime() }
    if ($Value -is [DateTime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return [DateTimeOffset]::new($Value.ToUniversalTime()) }
        return [DateTimeOffset]::new([DateTime]::SpecifyKind($Value, [DateTimeKind]::Utc))
    }
    [DateTimeOffset]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
}

function Get-CtsBugcheckPhases {
    param([Parameter(Mandatory)][string]$EvidenceDirectory)
    $path = [IO.Path]::Combine($EvidenceDirectory, 'supervisor-phases.log')
    $phases = [ordered]@{}
    if (Test-Path -LiteralPath $path) {
        foreach ($line in [IO.File]::ReadAllLines($path)) {
            if ($line -match '^(\S+) (\S+Z)$') { $phases[$Matches[1]] = $Matches[2] }
        }
    }
    $span = { param($a, $b)
        if ($phases.Contains($a) -and $phases.Contains($b)) {
            ([DateTimeOffset]::Parse($phases[$b]) - [DateTimeOffset]::Parse($phases[$a])).TotalSeconds
        }
        else { $null }
    }
    [pscustomobject]@{
        Phases = $phases
        TriggerToRebootConfirmedSeconds = & $span 'Trigger' 'WaitEnd'
        RecoverySeconds = & $span 'RecoveryStart' 'RecoveryEnd'
    }
}

function Get-CtsPeMachine {
    param([Parameter(Mandatory)][string]$Path)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        $reader = [IO.BinaryReader]::new($stream)
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D) { throw 'Not a PE file.' }
        $stream.Position = 0x3C
        $offset = $reader.ReadInt32()
        if ($offset -le 0 -or $offset + 6 -gt $stream.Length) { throw 'Invalid PE header offset.' }
        $stream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x00004550) { throw 'Missing PE signature.' }
        return [int]$reader.ReadUInt16()
    }
    finally { $stream.Dispose() }
}

function Get-CtsBugcheckSubjectField {
    # Values of one attribute (for example O) in an X.500 subject, split on commas outside quotes. Quoted values are unquoted.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Subject, [Parameter(Mandatory)][string]$Name)
    $parts = [Collections.Generic.List[string]]::new()
    $current = [Text.StringBuilder]::new()
    $quoted = $false
    foreach ($c in $Subject.ToCharArray()) {
        if ($c -eq '"') { $quoted = -not $quoted }
        if ($c -eq ',' -and -not $quoted) { $parts.Add($current.ToString()); $null = $current.Clear() }
        else { $null = $current.Append($c) }
    }
    $parts.Add($current.ToString())
    foreach ($part in $parts) {
        $text = $part.Trim()
        if ($text.StartsWith("$Name=", [StringComparison]::OrdinalIgnoreCase)) {
            $value = $text.Substring($Name.Length + 1).Trim()
            if ($value.Length -ge 2 -and $value.StartsWith('"') -and $value.EndsWith('"')) { $value = $value.Substring(1, $value.Length - 2).Replace('""', '"') }
            $value
        }
    }
}

function Test-CtsBugcheckSignedBinary {
    # Findings for an executable that must be Authenticode-valid, Microsoft-signed and one of the given architectures.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Label, [ValidateSet('amd64', 'arm64')][string[]]$Architecture = 'amd64')
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return "$Label is missing: $Path" }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid') { "$Label signature is $($signature.Status)" }
    elseif (@(Get-CtsBugcheckSubjectField -Subject ([string]$signature.SignerCertificate.Subject) -Name 'O' | Where-Object { $_ -ceq 'Microsoft Corporation' }).Count -eq 0) { "$Label is not signed by Microsoft" }
    try {
        $machine = Get-CtsPeMachine -Path $Path
        if (@($Architecture | Where-Object { $machine -eq $script:CtsBugcheckPeMachine[$_] }).Count -eq 0) {
            "$Label is not $((@($Architecture | ForEach-Object { $script:CtsBugcheckPeMachineName[$_] })) -join ' or ')"
        }
    }
    catch { "$Label PE header is unreadable: $($_.Exception.Message)" }
}

function Get-CtsBugcheckPathAcl {
    # Seam for the ACL read: owner SID plus the explicit and inherited access rules as plain data (SIDs, not names).
    param([Parameter(Mandatory)][string]$Path)
    $sidType = [Security.Principal.SecurityIdentifier]
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner($sidType)
    [pscustomobject]@{
        OwnerSid = if ($null -ne $owner) { [string]$owner.Value } else { $null }
        Rules    = @($acl.GetAccessRules($true, $true, $sidType) | ForEach-Object {
                [pscustomobject]@{
                    Sid = [string]$_.IdentityReference.Value; Allow = ([string]$_.AccessControlType -eq 'Allow')
                    Rights = [int]$_.FileSystemRights; InheritOnly = (([int]$_.PropagationFlags -band 2) -ne 0)
                }
            })
    }
}

function Test-CtsBugcheckTrustedPath {
    # Findings when the file or its containing directory could be changed by a non-administrator: an owner other than
    # SYSTEM, Administrators or TrustedInstaller, or an Allow rule granting write, append, create, delete, ACL or owner
    # rights to anyone else. A reparse point is refused. Inherit-only rules do not apply to the object itself.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Label)
    try { $full = [IO.Path]::GetFullPath($Path); $dir = Split-Path -Parent $full }
    catch { return "$Label path is invalid: $(Format-CtsMessageValue $Path)" }
    foreach ($target in @([pscustomobject]@{ Kind = 'directory'; Path = $dir }, [pscustomobject]@{ Kind = 'file'; Path = $full })) {
        $shown = "$Label $($target.Kind) '$(Format-CtsMessageValue $target.Path)'"
        try {
            if (([int][IO.File]::GetAttributes($target.Path) -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { "$shown is a reparse point"; continue }
            $acl = Get-CtsBugcheckPathAcl -Path $target.Path
        }
        catch { "$shown ACL is unreadable: $($_.Exception.Message)"; continue }
        if (-not $acl.OwnerSid -or $acl.OwnerSid -notin $script:CtsBugcheckTrustedSids) { "$shown is owned by non-administrator '$($acl.OwnerSid)'" }
        foreach ($rule in @($acl.Rules)) {
            if ($rule.Allow -and -not $rule.InheritOnly -and ($rule.Rights -band $script:CtsBugcheckWriteRightsMask) -ne 0 -and $rule.Sid -notin $script:CtsBugcheckTrustedSids) {
                "$shown is writable by non-administrator $($rule.Sid) (rights 0x$(([int]$rule.Rights).ToString('X8')))"
            }
        }
    }
}

function Get-CtsBugcheckDebuggerArchitecture {
    # Machines the host-side debugger may have: the host's own, plus AMD64 (runs emulated on an ARM64 host). Nothing when the host is unsupported.
    $hostArchitecture = try { Get-CtsHostArchitecture } catch { $null }
    if (-not $hostArchitecture) { return }
    @($hostArchitecture) + @('amd64' | Where-Object { $_ -ne $hostArchitecture })
}

function Test-CtsBugcheckDebuggerFile {
    # Findings for a debugger exe: Microsoft-signed, host-matched PE machine, directory and file not writable by
    # non-administrators (findings start 'Blocked: DebuggerUntrusted'), and, with -Expected (the plan-time record),
    # unchanged length and SHA-256.
    param([Parameter(Mandatory)][string]$Path, $Expected)
    $accepted = @(Get-CtsBugcheckDebuggerArchitecture)
    if ($accepted.Count -eq 0) { return 'Debugger host architecture is not supported' }
    $findings = [Collections.Generic.List[string]]::new()
    foreach ($f in @(Test-CtsBugcheckSignedBinary -Path $Path -Label 'Debugger' -Architecture $accepted)) { $findings.Add($f) }
    if ($findings.Count -gt 0) { return @($findings) }
    foreach ($f in @(Test-CtsBugcheckTrustedPath -Path $Path -Label 'Debugger')) { $findings.Add("Blocked: DebuggerUntrusted $f") }
    if ($null -ne $Expected) {
        $length = (Get-Item -LiteralPath $Path).Length
        $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        if ([long]$Expected.Length -ne $length -or [string]$Expected.Sha256 -ine $hash) { $findings.Add('Debugger changed since the plan (length or SHA-256 differs)') }
    }
    @($findings)
}

function Resolve-CtsBugcheckDebugger {
    # The debugger runs on the host, so it is qualified against the HOST architecture, never -Architecture (the guest).
    # An AMD64 debugger stays accepted on an ARM64 host (it runs emulated); the default cdb path is the host-selected root.
    # A candidate is accepted only when neither it nor its directory is writable by non-administrators; when no candidate
    # qualifies, the untrusted-path findings are added to -Findings.
    param([string]$DebuggerPath, [Collections.Generic.List[string]]$Findings)
    $accepted = @(Get-CtsBugcheckDebuggerArchitecture)
    if ($accepted.Count -eq 0) { return $null }
    $candidates = if ($DebuggerPath) { @($DebuggerPath) }
    else {
        @("C:\Program Files (x86)\Windows Kits\10\Debuggers\$($script:CtsBugcheckDebuggerRoot[$accepted[0]])\cdb.exe", 'C:\Debuggers\cdb.exe')
    }
    $untrusted = [Collections.Generic.List[string]]::new()
    foreach ($candidate in $candidates) {
        $problems = @(Test-CtsBugcheckDebuggerFile -Path $candidate)
        if ($problems.Count -eq 0) {
            return [pscustomobject]@{
                Path = $candidate; FileVersion = (Get-Item -LiteralPath $candidate).VersionInfo.FileVersion
                Length = (Get-Item -LiteralPath $candidate).Length; Sha256 = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash
            }
        }
        foreach ($p in $problems) { if ($p.StartsWith('Blocked: DebuggerUntrusted')) { $untrusted.Add($p) } }
    }
    if ($null -ne $Findings) { foreach ($u in $untrusted) { $Findings.Add($u) } }
    return $null
}

function Test-CtsBugcheckToolFile {
    # The host exe must match metadata.json written at acquisition (same folder or its parent) and the guest -Architecture.
    param([Parameter(Mandatory)][string]$Path, [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64')
    $findings = [Collections.Generic.List[string]]::new()
    foreach ($f in @(Test-CtsBugcheckSignedBinary -Path $Path -Label 'NotMyFault' -Architecture $Architecture)) { $findings.Add($f) }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return [pscustomobject]@{ Findings = @($findings); Sha256 = $null; Metadata = $null } }
    $dir = Split-Path -Parent $Path
    $metadataPath = @((Join-Path $dir 'metadata.json'), (Join-Path (Split-Path -Parent $dir) 'metadata.json')) |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    $metadata = $null
    if (-not $metadataPath) { $findings.Add('NotMyFault metadata.json is missing') }
    else {
        $metadata = Get-Content -LiteralPath $metadataPath -Raw | ConvertFrom-Json
        if ([string](Get-CtsProp $metadata 'exeSha256') -ine $hash) { $findings.Add('NotMyFault SHA-256 does not match metadata.json') }
        if ([string](Get-CtsProp $metadata 'exeName') -ine (Split-Path -Leaf $Path)) { $findings.Add('NotMyFault file name does not match metadata.json') }
        $machine = [string](Get-CtsProp $metadata 'peMachine')
        if ($machine -cnotmatch $script:CtsBugcheckPeMachinePattern[$Architecture]) { $findings.Add("NotMyFault metadata.json peMachine is not $($script:CtsBugcheckPeMachineName[$Architecture])") }
    }
    [pscustomobject]@{ Findings = @($findings); Sha256 = $hash; Metadata = $metadata }
}

function Get-CtsBugcheckSpaceAdmission {
    # Live per-volume admission: 3 x M on the volume holding the VM's current disk, M on the evidence volume, plus 10 GiB each.
    param([Parameter(Mandatory)][string]$VMName, [Parameter(Mandatory)][string]$EvidenceRoot, [Parameter(Mandatory)][long]$MemoryBytes)
    $margin = 10GB
    $volumes = [ordered]@{}
    $findings = [Collections.Generic.List[string]]::new()
    $add = { param($directory, $bytes, $what)
        try {
            $free = Get-CtsPilotCrashCaptureHostFreeBytes -OutputDirectory $directory
            $root = ([IO.Path]::GetPathRoot((Get-Item -LiteralPath $directory).FullName)).ToUpperInvariant()
            if (-not $volumes.Contains($root)) { $volumes[$root] = [ordered]@{ Volume = $root; FreeBytes = $free; RequiredBytes = [long]$margin; Uses = @() } }
            $volumes[$root].RequiredBytes += $bytes
            $volumes[$root].Uses += $what
        }
        catch { $findings.Add("Space admission for ${what}: $($_.Exception.Message)") }
    }
    # Lab VMs have exactly one virtual disk; any other layout is refused rather than guessed.
    $disk = @(Get-VMHardDiskDrive -VMName $VMName)
    if ($disk.Count -ne 1 -or -not $disk[0].Path) { $findings.Add("Space admission: the VM has $($disk.Count) virtual disks; exactly one with a path is required") }
    else { & $add (Split-Path -Parent $disk[0].Path) (3 * $MemoryBytes) 'VmDisk' }
    & $add $EvidenceRoot $MemoryBytes 'Evidence'
    foreach ($v in $volumes.Values) {
        if ($v.FreeBytes -lt $v.RequiredBytes) { $findings.Add("Space admission: $($v.Volume) has $($v.FreeBytes) free bytes; $($v.RequiredBytes) required") }
    }
    [pscustomobject]@{ Volumes = @($volumes.Values); DiskPath = if ($disk.Count -eq 1) { $disk[0].Path } else { $null }; Findings = @($findings) }
}

function Get-CtsBugcheckAttempt {
    # Evidence folders for this VM with their marker and final-outcome state, plus reviewed acknowledgements.
    param([Parameter(Mandatory)][string]$LabDirectory, [Parameter(Mandatory)][string]$VMName)
    if (-not (Test-Path -LiteralPath $LabDirectory)) { return @() }
    $folders = @(Get-ChildItem -LiteralPath $LabDirectory -Directory -Filter "bugcheck-*-$VMName" | Where-Object { $_.Name -match "^bugcheck-\d{8}T\d{6}Z-$([regex]::Escape($VMName))$" } | Sort-Object Name)
    $reviewed = @{}
    foreach ($folder in $folders) {
        $ack = Join-Path $folder.FullName 'previous-attempt-reviewed.json'
        if (Test-Path -LiteralPath $ack) {
            $value = Get-CtsProp (Get-Content -LiteralPath $ack -Raw | ConvertFrom-Json) 'reviewedFolder'
            if ($value) { $reviewed[([string]$value).TrimEnd('\')] = $true }
        }
    }
    $read = { param($folder, $name)
        $p = Join-Path $folder $name
        if (Test-Path -LiteralPath $p) { try { [string](Get-CtsProp (Get-Content -LiteralPath $p -Raw | ConvertFrom-Json) 'outcome') } catch { 'Unreadable' } } else { $null }
    }
    foreach ($folder in $folders) {
        $prepareMarker = Test-Path -LiteralPath (Join-Path $folder.FullName 'prepare.attempted')
        $triggerMarker = Test-Path -LiteralPath (Join-Path $folder.FullName 'trigger.attempted')
        $prepare = & $read $folder.FullName 'prepare-result.json'
        $crash = & $read $folder.FullName 'bugcheck-result.json'
        $final = ($prepareMarker -and $prepare -in $script:CtsBugcheckFinalPrepare) -or ($triggerMarker -and $crash -in $script:CtsBugcheckFinalCrash)
        [pscustomobject]@{
            Folder = $folder.FullName; PrepareMarker = $prepareMarker; TriggerMarker = $triggerMarker
            PrepareOutcome = $prepare; CrashOutcome = $crash
            Unresolved = ($prepareMarker -or $triggerMarker) -and -not $final -and -not $reviewed.ContainsKey($folder.FullName.TrimEnd('\'))
        }
    }
}

function ConvertFrom-CtsBugcheckNumber {
    # 0x-prefixed text is hex, otherwise decimal digits only; returns $null when the value is invalid or overflows.
    param([string]$Text, [switch]$Hex)
    $value = [uint64]0
    $t = ([string]$Text).Trim()
    if ($t -match '^0[xX]([0-9A-Fa-f]{1,16})$') { return [Convert]::ToUInt64($Matches[1], 16) }
    if ($Hex -and $t -match '^[0-9A-Fa-f]{1,16}$') { return [Convert]::ToUInt64($t, 16) }
    if (-not $Hex -and $t -match '^[0-9]{1,20}$' -and [uint64]::TryParse($t, [ref]$value)) { return $value }
    return $null
}

function ConvertFrom-CtsBugcheckEvent {
    # Parses a System 1001 (WER-SystemErrorReporting) or 41 (Kernel-Power) event; values become UInt64 by representation.
    param([Parameter(Mandatory)][string]$Xml)
    if ($Xml.Length -gt 65536) { throw 'Bugcheck event exceeds the size limit.' }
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
    if ($null -eq $system) { throw 'Invalid bugcheck event metadata.' }
    $provider = $system.SelectSingleNode("*[local-name()='Provider']")
    $id = $system.SelectSingleNode("*[local-name()='EventID']")
    $time = $system.SelectSingleNode("*[local-name()='TimeCreated']")
    $record = $system.SelectSingleNode("*[local-name()='EventRecordID']")
    $data = @($document.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']"))
    $result = [ordered]@{
        Id = if ($id) { [int]$id.InnerText } else { $null }
        Provider = if ($provider) { $provider.GetAttribute('Name') } else { $null }
        TimeCreatedUtc = if ($time) { $time.GetAttribute('SystemTime') } else { $null }
        RecordId = if ($record) { [long]$record.InnerText } else { $null }
        Parseable = $false; Code = $null; Parameters = $null; Error = $null
    }
    $named = { param($n) $node = @($data | Where-Object { $_.GetAttribute('Name') -ceq $n }); if ($node.Count -eq 1) { $node[0].InnerText } else { $null } }
    if ($result.Id -eq 1001 -and $result.Provider -ceq 'Microsoft-Windows-WER-SystemErrorReporting') {
        $text = & $named 'param1'
        if ($null -eq $text -and $data.Count -gt 0) { $text = $data[0].InnerText }
        if ([string]$text -match '^\s*(0x[0-9A-Fa-f]+)\s*\(\s*(0x[0-9A-Fa-f]+)\s*,\s*(0x[0-9A-Fa-f]+)\s*,\s*(0x[0-9A-Fa-f]+)\s*,\s*(0x[0-9A-Fa-f]+)\s*\)\s*$') {
            $values = @(1..5 | ForEach-Object { ConvertFrom-CtsBugcheckNumber -Text $Matches[$_] })
            if (@($values | Where-Object { $null -eq $_ }).Count -eq 0) {
                $result.Code = $values[0]; $result.Parameters = @($values[1..4]); $result.Parseable = $true
            }
            else { $result.Error = 'Event 1001 bugcheck value overflows.' }
        }
        else { $result.Error = 'Event 1001 bugcheck text is not recognized.' }
    }
    elseif ($result.Id -eq 41 -and $result.Provider -ceq 'Microsoft-Windows-Kernel-Power') {
        $codeText = [string](& $named 'BugcheckCode')
        $code = if ($codeText -match '^[0-9]{1,20}$') { ConvertFrom-CtsBugcheckNumber -Text $codeText } else { $null }
        $parameters = @(1..4 | ForEach-Object { ConvertFrom-CtsBugcheckNumber -Text ([string](& $named "BugcheckParameter$_")) })
        if ($null -ne $code -and @($parameters | Where-Object { $null -eq $_ }).Count -eq 0) {
            $result.Code = $code; $result.Parameters = $parameters; $result.Parseable = $true
        }
        else { $result.Error = 'Event 41 bugcheck values are not recognized.' }
    }
    else { $result.Error = 'Not a bugcheck event.' }
    [pscustomobject]$result
}

function ConvertFrom-CtsBugcheckDebuggerOutput {
    # Parses cdb output from ".bugcheck; .dumpdebug" in the format of cdb 10.0.26100.6584 (first lab crash). Fails closed:
    # output that is not recognized is reported as such, and only a dump of the full address space is Complete.
    param([AllowEmptyString()][string]$Text)
    $result = [ordered]@{ Kind = $null; Coverage = $null; Analysis = $null; Complete = $false; Code = $null; Parameters = $null
        HeaderCode = $null; HeaderParameters = $null; DumpOptions = $null; BitmapHeaderSize = $null; BitmapPages = $null; Findings = @() }
    $warnings = [Collections.Generic.List[string]]::new()
    $hex = { param($t) ConvertFrom-CtsBugcheckNumber -Text (([string]$t) -replace '`', '') -Hex }
    $headerParameters = @($null, $null, $null, $null)
    $section = $null
    $seen = @{}
    $fields = @{}
    # The lab output prints each block, each field within a block and each .bugcheck line once; any repeat is not a
    # format we have seen, so it fails as unrecognized rather than letting the first or last reading win.
    $repeated = $false
    $banners = 0
    $analyses = 0
    $codeLines = 0
    $argumentLines = 0
    foreach ($line in @(([string]$Text) -split "`r?`n")) {
        if ($line -match '^\s*$') { $section = $null; continue }
        # Exact cdb wording for these warnings is not confirmed for 10.0.26100.6584, so only the key phrases are matched.
        if ($line -match '(?i)dump file has been truncated|partially corrupt') { $warnings.Add('Failed: cdb reports a truncated or corrupt dump') }
        # The lab gallery banner lists only the local LocalInstalled and UserExtensions repositories; any other may fetch remote extensions.
        if ($line -match '^\s*-+>\s*Repository\s*:\s*([^,\s]+)' -and $Matches[1] -cnotin @('LocalInstalled', 'UserExtensions')) {
            $warnings.Add("Failed: debugger extension repository $($Matches[1]) is not local")
        }
        if ($line -match '^(DUMP_HEADER64|BITMAP_DUMP):\s*$') {
            if ($seen.ContainsKey($Matches[1])) { $repeated = $true }
            $section = $Matches[1]
            $seen[$Matches[1]] = $true
            $fields = @{}
            continue
        }
        if ($section -cin @('DUMP_HEADER64', 'BITMAP_DUMP') -and $line -match '^\s*(\w+)(?:\s|$)') {
            if ($fields.ContainsKey($Matches[1])) { $repeated = $true }
            $fields[$Matches[1]] = $true
        }
        if ($line -match '^\s*Bugcheck code\b' -and ++$codeLines -gt 1) { $repeated = $true }
        if ($line -match '^\s*Arguments\b' -and ++$argumentLines -gt 1) { $repeated = $true }
        if ($line -match '^\s*(?:Kernel (\w+)|(Mini) Kernel) Dump File:\s*(.+?)\s*$') {
            $banners++
            if ($null -eq $result.Kind) {
                $result.Kind = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
                $result.Coverage = $Matches[3]
            }
        }
        if ($line -match '^-+\s*64 bit Kernel (\w+) Dump Analysis(?:\s+-\s+(.+?))?\s*$') {
            $analyses++
            if ($null -eq $result.Analysis) { $result.Analysis = [pscustomobject]@{ Kind = $Matches[1]; Coverage = $Matches[2] } }
        }
        if ($null -eq $result.Code -and $line -match '^\s*Bugcheck code\s+([0-9A-Fa-f]{1,16})\s*$') { $result.Code = [Convert]::ToUInt64($Matches[1], 16) }
        if ($null -eq $result.Parameters -and $line -match '^\s*Arguments\s+(.+?)\s*$') {
            $parts = @(($Matches[1] -replace '`', '') -split '\s+' | Where-Object { $_ })
            if ($parts.Count -eq 4) {
                $values = @($parts | ForEach-Object { ConvertFrom-CtsBugcheckNumber -Text $_ -Hex })
                if (@($values | Where-Object { $null -eq $_ }).Count -eq 0) { $result.Parameters = $values }
            }
        }
        if ($section -ceq 'DUMP_HEADER64') {
            if ($line -match '^\s*BugCheckCode\s+(\S+)\s*$') { $result.HeaderCode = & $hex $Matches[1] }
            if ($line -match '^\s*BugCheckParameter([1-4])\s+(\S+)\s*$') { $headerParameters[[int]$Matches[1] - 1] = & $hex $Matches[2] }
        }
        elseif ($section -ceq 'BITMAP_DUMP') {
            if ($line -match '^\s*DumpOptions\s+(\S+)\s*$') { $result.DumpOptions = & $hex $Matches[1] }
            if ($line -match '^\s*HeaderSize\s+(\S+)\s*$') { $result.BitmapHeaderSize = & $hex $Matches[1] }
            if ($line -match '^\s*Pages\s+(\S+)\s*$') { $result.BitmapPages = & $hex $Matches[1] }
        }
    }
    if (@($headerParameters | Where-Object { $null -eq $_ }).Count -eq 0) { $result.HeaderParameters = $headerParameters }
    $hasBugcheck = $null -ne $result.Code -and $null -ne $result.Parameters
    $hasHeader = $null -ne $result.HeaderCode -and $null -ne $result.HeaderParameters
    # The header stands in for .bugcheck only when neither line was printed; a printed line that did not parse is unrecognized.
    $badBugcheck = ($codeLines + $argumentLines) -gt 0 -and -not $hasBugcheck
    if ($null -eq $result.Kind -or -not ($hasBugcheck -or $hasHeader) -or $repeated -or $badBugcheck) {
        $result.Findings = @(@('Failed: DumpReaderOutputUnrecognized') + @($warnings))
        return [pscustomobject]$result
    }
    $findings = [Collections.Generic.List[string]]::new()
    foreach ($w in $warnings) { $findings.Add($w) }
    if (-not $hasBugcheck) { $result.Code = $result.HeaderCode; $result.Parameters = $result.HeaderParameters }
    elseif ($hasHeader) {
        $same = $result.Code -eq $result.HeaderCode
        for ($i = 0; $i -lt 4; $i++) { if ($result.Parameters[$i] -ne $result.HeaderParameters[$i]) { $same = $false } }
        if (-not $same) { $findings.Add('Failed: .bugcheck and DUMP_HEADER64 disagree') }
    }
    $full = 'Full address space is available'
    if ($banners -gt 1 -or $analyses -gt 1) {
        # The lab output prints one dump banner and one analysis line; more than one cannot be read as a single dump kind.
        $findings.Add('Failed: dump kind inconsistent')
    }
    elseif ($result.Kind -cnotin @('Complete', 'Bitmap') -or $result.Coverage -cne $full) {
        # Kernel, automatic, active and summary dumps state only kernel coverage; Mini is a triage dump.
        $findings.Add("Failed: not a complete memory dump ($($result.Kind) dump: $($result.Coverage))")
    }
    elseif (-not $hasHeader) { $findings.Add('Failed: DumpReaderOutputUnrecognized') }
    elseif ($result.Kind -ceq 'Bitmap') {
        # The first lab crash produced this exact shape; DumpOptions 0 and a page count are required until other values are seen.
        $analysis = $result.Analysis
        if ($null -eq $analysis -or $analysis.Kind -cne 'Bitmap' -or [string]$analysis.Coverage -ne $full -or
            -not $seen.ContainsKey('BITMAP_DUMP') -or $null -eq $result.DumpOptions -or $null -eq $result.BitmapPages -or
            $null -eq $result.BitmapHeaderSize) {
            $findings.Add('Failed: DumpReaderOutputUnrecognized')
        }
        elseif ($result.DumpOptions -ne 0) { $findings.Add(('Failed: bitmap dump options 0x{0:X} are not a proven complete dump' -f $result.DumpOptions)) }
        elseif ($result.BitmapPages -eq 0) { $findings.Add('Failed: bitmap page count 0x0 is not a proven complete dump') }
    }
    elseif ($seen.ContainsKey('BITMAP_DUMP') -or ($null -ne $result.Analysis -and
            ($result.Analysis.Kind -cne 'Full' -or ($result.Analysis.Coverage -and [string]$result.Analysis.Coverage -ne $full)))) {
        # A legacy Complete dump (public cdb output: "64 bit Kernel Full Dump Analysis") must not carry other kinds or bitmap detail.
        $findings.Add('Failed: dump kind inconsistent')
    }
    elseif ($null -eq $result.Analysis) { $findings.Add('Failed: DumpReaderOutputUnrecognized') }
    $result.Findings = @($findings)
    $result.Complete = $findings.Count -eq 0
    [pscustomobject]$result
}

function Test-CtsBugcheckEvidencePath {
    # True only when Path resolves strictly inside EvidenceDirectory.
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$EvidenceDirectory)
    try {
        $root = [IO.Path]::GetFullPath($EvidenceDirectory).TrimEnd('\') + '\'
        [IO.Path]::GetFullPath($Path).StartsWith($root, [StringComparison]::OrdinalIgnoreCase)
    }
    catch { $false }
}

function ConvertTo-CtsBugcheckCommandLine {
    # Quotes each argument that needs it by the CommandLineToArgvW rules (Start-Process joins an array unquoted).
    param([Parameter(Mandatory)][string[]]$Arguments)
    (@($Arguments | ForEach-Object {
                if ([string]$_ -ne '' -and [string]$_ -notmatch '[\s"]') { return [string]$_ }
                $escaped = [regex]::Replace([string]$_, '(\\*)"', { param($m) $m.Groups[1].Value * 2 + '\"' })
                '"' + [regex]::Replace($escaped, '(\\+)$', { param($m) $m.Groups[1].Value * 2 }) + '"'
            })) -join ' '
}

function Invoke-CtsBugcheckDebugger {
    # Re-validates the debugger (signature, PE machine, ACLs, and with -Expected the plan-time length and SHA-256) while
    # holding a no-write/no-delete handle on the exe, then starts it; the handle is held until the process ends so the
    # file cannot be replaced in between. A rejected debugger is returned as Rejected with Findings and is never started.
    # On timeout the process is killed and awaited for up to 10 s, and the result is TimedOut=$true, Parsed=$null,
    # OutputPath and KillUnconfirmed. KillUnconfirmed=$true means the exit was not seen: the debugger may still be
    # running, and the handle is released on return anyway.
    param([Parameter(Mandatory)][string]$DebuggerPath, [Parameter(Mandatory)][string]$DumpPath, [Parameter(Mandatory)][string]$EvidenceDirectory,
        [ValidateRange(1, 3600)][int]$TimeoutSeconds = 600, $Expected)
    $symbols = [IO.Path]::Combine($EvidenceDirectory, 'empty-symbols')
    $null = New-Item -ItemType Directory -Path $symbols -Force
    $output = [IO.Path]::Combine($EvidenceDirectory, 'cdb-output.txt')
    $reject = { param($findings) [pscustomobject]@{ TimedOut = $false; Parsed = $null; OutputPath = $output; Rejected = $true; Findings = @($findings) } }
    $lock = $null
    try {
        try { $lock = [IO.File]::Open($DebuggerPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read) }
        catch { return & $reject @("Debugger cannot be opened for validation: $($_.Exception.Message)") }
        $problems = @(Test-CtsBugcheckDebuggerFile -Path $DebuggerPath -Expected $Expected)
        if ($problems.Count -gt 0) { return & $reject $problems }
        $process = Start-Process -FilePath $DebuggerPath -ArgumentList (ConvertTo-CtsBugcheckCommandLine @('-z', $DumpPath, '-y', $symbols, '-c', '.bugcheck; .dumpdebug; q')) `
            -RedirectStandardOutput $output -RedirectStandardError ([IO.Path]::Combine($EvidenceDirectory, 'cdb-error.txt')) -NoNewWindow -PassThru
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            try { $process.Kill() } catch { }
            $exited = $process.WaitForExit(10000)
            return [pscustomobject]@{ TimedOut = $true; Parsed = $null; OutputPath = $output; KillUnconfirmed = -not $exited }
        }
        [pscustomobject]@{ TimedOut = $false; Parsed = ConvertFrom-CtsBugcheckDebuggerOutput -Text ([IO.File]::ReadAllText($output)); OutputPath = $output }
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}

function Compare-CtsBugcheckEvidence {
    # Debugger result required; at least one parseable event newer than the trigger; every parseable event must match.
    param($Debugger, [object[]]$EventXml, [Parameter(Mandatory)][string]$TriggerUtc)
    $findings = [Collections.Generic.List[string]]::new()
    $trigger = [DateTimeOffset]::Parse($TriggerUtc)
    $events = @(foreach ($xml in @($EventXml | Where-Object { $_ })) {
            try { ConvertFrom-CtsBugcheckEvent -Xml $xml } catch { [pscustomobject]@{ Id = $null; Parseable = $false; TimeCreatedUtc = $null; Error = $_.Exception.Message } }
        })
    $relevant = @($events | Where-Object { $_.Id -in 41, 1001 -and $_.TimeCreatedUtc -and [DateTimeOffset]::Parse($_.TimeCreatedUtc) -gt $trigger })
    $parseable = @($relevant | Where-Object { $_.Parseable })
    if ($null -eq $Debugger -or $null -eq $Debugger.Code) { $findings.Add('Failed: debugger result missing') }
    else {
        if ($Debugger.Code -ne $script:CtsBugcheckExpectedCode) { $findings.Add(('Failed: bugcheck code 0x{0:X}' -f $Debugger.Code)) }
        if ($parseable.Count -eq 0) { $findings.Add('Failed: no bugcheck event') }
        foreach ($e in $parseable) {
            $same = $e.Code -eq $Debugger.Code
            for ($i = 0; $i -lt 4; $i++) { if ($e.Parameters[$i] -ne $Debugger.Parameters[$i]) { $same = $false } }
            if (-not $same) { $findings.Add("Failed: dump/event mismatch (event $($e.Id))") }
        }
    }
    [pscustomobject]@{ Events = $relevant; Findings = @($findings) }
}

function Compare-CtsBugcheckDefender {
    # Detections by identity and the Operational log after its record anchor; all times are guest clock.
    param([Parameter(Mandatory)]$Baseline, [Parameter(Mandatory)]$After, [Parameter(Mandatory)][string]$TriggerUtc, [string[]]$RequiredExclusions = @())
    $failed = [Collections.Generic.List[string]]::new()
    $unknown = [Collections.Generic.List[string]]::new()
    $trigger = [DateTimeOffset]::Parse($TriggerUtc)
    $baseLog = Get-CtsProp $Baseline 'DefenderLogState'
    $afterLog = Get-CtsProp $After 'DefenderLogState'
    if ($null -eq $afterLog -or (Get-CtsProp $After 'DefenderLogError')) { $unknown.Add('Unknown: DefenderQueryFailed') }
    else {
        $anchor = Get-CtsProp $afterLog 'Anchor'
        if ($null -eq $anchor -or (Get-CtsProp $anchor 'RecordId') -ne (Get-CtsProp $baseLog 'NewestRecordId') -or
            (Get-CtsProp $anchor 'TimeCreatedUtc') -cne (Get-CtsProp $baseLog 'NewestTimeCreatedUtc') -or
            (Get-CtsProp $anchor 'Id') -ne (Get-CtsProp $baseLog 'NewestId') -or
            $null -eq (Get-CtsProp $afterLog 'OldestRecordId') -or (Get-CtsProp $afterLog 'OldestRecordId') -gt (Get-CtsProp $baseLog 'NewestRecordId')) {
            $unknown.Add('Unknown: DefenderLogContinuityLost')
        }
        foreach ($record in @(Get-CtsProp $After 'NewDefenderRecords')) {
            if ($null -eq $record) { continue }
            $id = [int](Get-CtsProp $record 'Id')
            if ($id -in $script:CtsBugcheckDefenderFailIds) { $failed.Add("Failed: Defender event $id (record $(Get-CtsProp $record 'RecordId'))") }
            if ($id -eq 5007 -and [string](Get-CtsProp $record 'Message') -match '(?s)Old value:\s*(.*?)\s*New value:\s*(.*)$') {
                $old = $Matches[1]; $new = $Matches[2]
                foreach ($e in $RequiredExclusions) {
                    if ($old.IndexOf($e, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $new.IndexOf($e, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
                        $failed.Add("Failed: Defender event 5007 removed exclusion $e")
                    }
                }
            }
        }
    }
    if ((Get-CtsProp $After 'ClearedError')) { $unknown.Add('Unknown: DefenderQueryFailed') }
    elseif (@(Get-CtsProp $After 'ClearedChannels' | Where-Object { $_ -ieq $script:CtsBugcheckDefenderLog -or $_ -ieq 'System' }).Count -gt 0) {
        $unknown.Add('Unknown: DefenderLogContinuityLost')
    }
    if ((Get-CtsProp $After 'ThreatsError')) { $unknown.Add('Unknown: DefenderQueryFailed') }
    else {
        # A detection's identity is the plan's tuple; any change to a known detection counts as a change.
        $identity = {
            param($t)
            (@('DetectionID', 'ThreatID', 'InitialDetectionTimeUtc', 'LastThreatStatusChangeTimeUtc', 'ActionSuccess') | ForEach-Object { [string](Get-CtsProp $t $_) }) +
            @((@(Get-CtsProp $t 'Resources' | ForEach-Object { [string]$_ }) | Sort-Object) -join '|') -join "`n"
        }
        $known = @{}
        foreach ($t in @(Get-CtsProp $Baseline 'Threats')) { if ($t) { $known[[string](Get-CtsProp $t 'DetectionID')] = & $identity $t } }
        foreach ($t in @(Get-CtsProp $After 'Threats')) {
            if ($null -eq $t) { continue }
            $detection = [string](Get-CtsProp $t 'DetectionID')
            if (-not $known.ContainsKey($detection)) { $failed.Add("Failed: new Defender detection $detection"); continue }
            $changed = Get-CtsProp $t 'LastThreatStatusChangeTimeUtc'
            if ((& $identity $t) -cne $known[$detection] -or ($changed -and [DateTimeOffset]::Parse($changed) -gt $trigger)) {
                $failed.Add("Failed: Defender detection $detection changed after the trigger")
            }
        }
    }
    $defender = Get-CtsProp $After 'Defender'
    if ($null -eq $defender) { $unknown.Add('Unknown: DefenderQueryFailed') }
    elseif (-not (Get-CtsProp $defender 'RealTimeProtection') -or @(Get-CtsProp $defender 'MissingPaths').Count -gt 0 -or @(Get-CtsProp $defender 'MissingProcesses').Count -gt 0) {
        $failed.Add('Failed: Defender real-time protection off or exclusions missing after the reboot')
    }
    [pscustomobject]@{ Failed = @($failed | Select-Object -Unique); Unknown = @($unknown | Select-Object -Unique) }
}

function Get-CtsBugcheckGuestState {
    param([Parameter(Mandatory)]$GuestSession, [Parameter(Mandatory)]$Required, [string]$ExePath, $AnchorRecordId, [string]$TriggerUtc,
        [ValidateRange(1, 600)][int]$TimeoutSeconds = 120)
    $job = $null
    try {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsBugcheckGuestStateScript -AsJob -ErrorAction Stop `
            -ArgumentList @(@($Required.Paths), @($Required.Processes), $ExePath, $AnchorRecordId, $TriggerUtc, $script:CtsBugcheckDefenderLog)
        if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds)) { throw 'Guest state query timed out.' }
        if ($job.State -ne 'Completed') { throw "Guest state query ended in state '$($job.State)'." }
        $values = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($values.Count -ne 1) { throw 'Guest state query did not return exactly one result.' }
        return $values[0]
    }
    finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
}

function Invoke-CtsBugcheckGuestJob {
    # Bounded guest call; returns @{ Completed; Value; Error }. A broken session is reported, not thrown.
    param([Parameter(Mandatory)]$GuestSession, [Parameter(Mandatory)][scriptblock]$ScriptBlock, [object[]]$ArgumentList = @(), [Parameter(Mandatory)][int]$TimeoutSeconds)
    $job = $null
    try {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -AsJob -ErrorAction Stop
        if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds)) { return [pscustomobject]@{ Completed = $false; Value = $null; Error = 'Guest call timed out.' } }
        if ($job.State -ne 'Completed') { return [pscustomobject]@{ Completed = $false; Value = $null; Error = "Guest call ended in state '$($job.State)'." } }
        [pscustomobject]@{ Completed = $true; Value = @(Receive-Job -Job $job -ErrorAction Stop) | Select-Object -First 1; Error = $null }
    }
    catch { [pscustomobject]@{ Completed = $false; Value = $null; Error = $_.Exception.Message } }
    finally { if ($null -ne $job) { Stop-Job -Job $job -ErrorAction SilentlyContinue; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
}

function ConvertTo-CtsBugcheckRegistryText {
    # Order-independent text form of HKCU Sysinternals entries (remoting does not keep dictionary order).
    param($Entries)
    (@($Entries | Where-Object { $null -ne $_ } | ForEach-Object {
                '{0}|{1}|{2}' -f (Get-CtsProp $_ 'Key'), (Get-CtsProp $_ 'Name'), (Get-CtsProp $_ 'Value')
            }) | Sort-Object) -join "`n"
}

function ConvertTo-CtsBugcheckDriverText {
    # Order-independent text form of myfault driver entries.
    param($Drivers)
    (@($Drivers | Where-Object { $null -ne $_ } | ForEach-Object {
                '{0}|{1}|{2}|{3}|{4}' -f (Get-CtsProp $_ 'Name'), (Get-CtsProp $_ 'State'), (Get-CtsProp $_ 'Started'), (Get-CtsProp $_ 'PathName'), (Get-CtsProp $_ 'Sha256')
            }) | Sort-Object) -join "`n"
}

function Get-CtsBugcheckPreparedRun {
    # Newest Prepare folder for the VM whose result is EulaVerified (Crash stage input).
    param([Parameter(Mandatory)][string]$LabDirectory, [Parameter(Mandatory)][string]$VMName)
    foreach ($a in @(Get-CtsBugcheckAttempt -LabDirectory $LabDirectory -VMName $VMName | Sort-Object Folder -Descending)) {
        if ($a.PrepareOutcome -ceq 'EulaVerified') {
            $result = Get-Content -LiteralPath (Join-Path $a.Folder 'prepare-result.json') -Raw | ConvertFrom-Json
            $receipt = Get-Content -LiteralPath (Join-Path $a.Folder 'eula-receipt.json') -Raw | ConvertFrom-Json
            return [pscustomobject]@{ Folder = $a.Folder; Result = $result; Receipt = $receipt }
        }
    }
    return $null
}

function Test-CtsBugcheckCleanCheckpoint {
    # Both stages can crash the guest, so they need its clean checkpoint to restore: recorded in the ownership
    # journal and still present with the recorded Id. Returns a finding, or nothing when the checkpoint is in place.
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)][string]$VMName)
    $name = "$VMName/$($script:CtsCleanCheckpointName)"
    try {
        $records = @(@((Get-CtsOwnershipJournal -Definition $Definition).resources) | Where-Object { $null -ne $_ -and $_.kind -eq 'Checkpoint' -and $_.name -eq $name })
        if ($records.Count -ne 1) { return "Blocked: CleanCheckpointNotRecorded $name" }
        $live = @(Get-VMSnapshot -VMName $VMName -ErrorAction Stop | Where-Object { $_.Name -eq $script:CtsCleanCheckpointName })
        if ($live.Count -ne 1 -or [string]$live[0].Id -ine [string]$records[0].id) { return "Blocked: CleanCheckpointMissing $name (recorded Id $($records[0].id))" }
    }
    catch { return "Blocked: CleanCheckpointUnreadable $($_.Exception.Message)" }
}

function Test-CtsBugcheckPlan {
    # Read-only checks for both stages; returns Ready/Blocked, findings and the gathered context.
    param(
        [Parameter(Mandatory)]$Definition, [Parameter(Mandatory)][pscredential]$Credential, [Parameter(Mandatory)][string]$VMName,
        [Parameter(Mandatory)][string]$NotMyFaultPath, [Parameter(Mandatory)][ValidateSet('Prepare', 'Crash')][string]$Stage,
        [string]$DebuggerPath, [string]$PreviousAttemptReviewed, [int]$TimeoutSeconds = 120, [ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64'
    )
    $findings = [Collections.Generic.List[string]]::new()
    $labDirectory = Join-Path $Definition.labRoot 'lab'
    try { $root = ConvertTo-CtsGuestRootPath $Definition.guest.rootPath }
    catch { return [pscustomobject]@{ Status = 'Blocked'; Findings = @("Blocked: $($_.Exception.Message)"); Context = $null } }
    $tools = Join-Path $root 'tools'
    $required = [pscustomobject]@{ Paths = @($tools, (Join-Path $root 'dumps'), (Join-Path $root 'runs')); Processes = @(Join-Path $tools 'ctsTraffic.exe') }
    $context = [ordered]@{
        Stage = $Stage; VMName = $VMName; VMId = $null; LabDirectory = $labDirectory; Required = $required; Tool = $null; Debugger = $null
        GuestState = $null; CrashCapture = $null; Space = $null; Attempts = @(); Prepared = $null; MemoryBytes = $null
    }
    if (-not (Test-CtsElevated)) { $findings.Add('Host session is not elevated') }
    # Hyper-V guests match the host architecture, so -Architecture must equal it.
    $hostArchitecture = try { Get-CtsHostArchitecture } catch { $null }
    if (-not $hostArchitecture) { $findings.Add('Host architecture is not supported') }
    elseif ($hostArchitecture -ne $Architecture) { $findings.Add("-Architecture $Architecture does not match the host architecture $hostArchitecture (Hyper-V guests match the host)") }
    $topology = Get-CtsLabTopology -Definition $Definition
    if (@($topology.Vms | Where-Object { $_.Name -eq $VMName }).Count -ne 1) { $findings.Add("VM '$VMName' is not in the lab topology") }
    $vm = Get-VM -Name $VMName -ErrorAction SilentlyContinue
    if ($null -eq $vm) { $findings.Add("VM '$VMName' does not exist") }
    else {
        $context.VMId = $vm.Id
        if ([string]$vm.State -ne 'Running') { $findings.Add("VM '$VMName' is not Running") }
        elseif ([string]$vm.Heartbeat -notlike 'Ok*') { $findings.Add("VM '$VMName' heartbeat is not OK") }
        foreach ($f in @(Test-CtsBugcheckCleanCheckpoint -Definition $Definition -VMName $VMName)) { $findings.Add($f) }
    }
    $context.Tool = Test-CtsBugcheckToolFile -Path $NotMyFaultPath -Architecture $Architecture
    foreach ($f in $context.Tool.Findings) { $findings.Add($f) }
    $context.Debugger = Resolve-CtsBugcheckDebugger -DebuggerPath $DebuggerPath -Findings $findings
    if ($null -eq $context.Debugger) { $findings.Add('Blocked: DebuggerUnavailable') }
    $context.Attempts = @(Get-CtsBugcheckAttempt -LabDirectory $labDirectory -VMName $VMName)
    foreach ($a in @($context.Attempts | Where-Object { $_.Unresolved })) {
        if (-not $PreviousAttemptReviewed -or $PreviousAttemptReviewed.TrimEnd('\') -ine $a.Folder) { $findings.Add("Blocked: UnresolvedAttempt $($a.Folder)") }
    }

    if ($null -ne $vm -and [string]$vm.State -eq 'Running') {
        $session = $null
        try {
            $session = New-CtsGuestSession -VMName $VMName -Channel Direct -Credential $Credential
            $sample = Get-CtsPilotCrashCaptureSample -GuestSession $session -TimeoutSeconds $TimeoutSeconds
            $context.CrashCapture = $sample
            foreach ($f in @(Test-CtsPilotCrashCaptureSample -Sample $sample -GuestSample ([pscustomobject]@{ Guest = $sample.Guest; BootUtc = $sample.BootBeforeUtc }))) { $findings.Add($f) }
            $prepared = $null
            $exe = $null
            if ($Stage -eq 'Crash') {
                $prepared = Get-CtsBugcheckPreparedRun -LabDirectory $labDirectory -VMName $VMName
                $context.Prepared = $prepared
                if ($null -ne $prepared) { $exe = [string](Get-CtsProp $prepared.Result 'guestExePath') }
            }
            $state = Get-CtsBugcheckGuestState -GuestSession $session -Required $required -ExePath $exe -TimeoutSeconds $TimeoutSeconds
            $context.GuestState = $state
            $context.MemoryBytes = [long]$state.TotalMemoryBytes
            # Guest architecture is checked on its own, independent of the host that selects the debugger.
            $guestArchitecture = [string](Get-CtsProp $state 'ProcessorArchitecture')
            if (-not $guestArchitecture) { $findings.Add('Guest architecture was not reported') }
            elseif ($guestArchitecture -cne $Architecture.ToLowerInvariant()) {
                $findings.Add("Guest architecture '$(Format-CtsMessageValue $guestArchitecture)' does not match -Architecture $Architecture")
            }
            $tokens = @(([string]$state.SystemStartOptions).Trim() -split '\s+' | Where-Object { $_ })
            if (@($tokens | Where-Object { $_ -match '^/?DEBUG(=|$)' }).Count -gt 0) { $findings.Add('Kernel debugging is enabled in the guest (SystemStartOptions DEBUG)') }
            if ($null -eq $state.Defender) { $findings.Add("Defender state is unreadable: $($state.DefenderError)") }
            else {
                if (-not $state.Defender.RealTimeProtection) { $findings.Add('Defender real-time protection is off') }
                if (@($state.Defender.MissingPaths).Count + @($state.Defender.MissingProcesses).Count -gt 0) {
                    $findings.Add("Defender exclusions missing: $((@($state.Defender.MissingPaths) + @($state.Defender.MissingProcesses)) -join ', ')")
                }
            }
            if ($null -eq $state.DefenderLogState -or -not $state.DefenderLogState.IsEnabled -or $null -eq $state.DefenderLogState.NewestRecordId) {
                $findings.Add("Blocked: DefenderLogUnavailable $($state.DefenderLogError)")
            }
            if ($null -ne $state.ThreatsError) { $findings.Add("Defender detections are unreadable: $($state.ThreatsError)") }
            if ($Stage -eq 'Crash') {
                $receipt = if ($prepared) { $prepared.Receipt } else { $null }
                if ($null -eq $receipt -or (Get-CtsProp $receipt 'outcome') -cne 'EulaVerified') { $findings.Add('Blocked: EulaNotVerified') }
                elseif ([string](Get-CtsProp $receipt 'exeSha256') -ine $context.Tool.Sha256 -or [string]$state.ExeSha256 -ine $context.Tool.Sha256) {
                    $findings.Add('Blocked: EulaNotVerified (receipt, staged exe and host exe hashes differ)')
                }
                elseif ([string](Get-CtsProp $receipt 'account') -ine $Credential.UserName) { $findings.Add('Blocked: EulaNotVerified (receipt account differs from the credential)') }
                elseif ((ConvertTo-CtsBugcheckRegistryText (Get-CtsProp $receipt 'sysinternalsAfter')) -cne (ConvertTo-CtsBugcheckRegistryText $state.Sysinternals)) {
                    $findings.Add('Blocked: EulaNotVerified (HKCU Sysinternals state changed since the receipt)')
                }
            }
        }
        catch { $findings.Add("Guest checks failed: $($_.Exception.Message)") }
        finally { if ($null -ne $session) { Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue } }
    }
    if ($null -ne $context.MemoryBytes -and $context.MemoryBytes -gt 0) {
        $context.Space = Get-CtsBugcheckSpaceAdmission -VMName $VMName -EvidenceRoot $labDirectory -MemoryBytes $context.MemoryBytes
        foreach ($f in $context.Space.Findings) { $findings.Add($f) }
    }
    else { $findings.Add('Space admission: guest memory size is unknown') }
    [pscustomobject]@{ Status = if ($findings.Count -eq 0) { 'Ready' } else { 'Blocked' }; Findings = @($findings); Context = [pscustomobject]$context }
}

function New-CtsBugcheckEvidenceDirectory {
    param([Parameter(Mandatory)][string]$LabDirectory, [Parameter(Mandatory)][string]$VMName, [string]$PreviousAttemptReviewed)
    $path = [IO.Path]::Combine($LabDirectory, "bugcheck-$([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))-$VMName")
    Assert-CtsPilotGuardianDirectory -Directory $path
    if (Test-Path -LiteralPath $path) { throw "Evidence directory already exists: $path" }
    $null = New-Item -ItemType Directory -Path $path -ErrorAction Stop
    if ($PreviousAttemptReviewed) {
        Write-CtsBugcheckFile -Path ([IO.Path]::Combine($path, 'previous-attempt-reviewed.json')) -InputObject ([ordered]@{
                reviewedFolder = $PreviousAttemptReviewed.TrimEnd('\'); acknowledgedUtc = [DateTime]::UtcNow.ToString('o'); acknowledgedBy = "$env:USERDOMAIN\$env:USERNAME"
            })
    }
    return $path
}

function New-CtsBugcheckBaseline {
    param([Parameter(Mandatory)]$GuestSession, [Parameter(Mandatory)][string]$VMName, [Parameter(Mandatory)][guid]$VMId, [Parameter(Mandatory)]$GuestName,
        [Parameter(Mandatory)][int]$TimeoutSeconds)
    $sample = Get-CtsPilotRebootSample -GuestSession $GuestSession -TimeoutSeconds $TimeoutSeconds
    $reboot = New-CtsPilotRebootBaseline -Target $VMName -ExpectedGuest $GuestName -Sample $sample -VMId $VMId
    $dumps = Get-CtsPilotSystemDumpInventory -GuestSession $GuestSession -Paths @('C:\Windows\MEMORY.DMP') -TimeoutSeconds $TimeoutSeconds
    [pscustomobject]@{ Reboot = $reboot; DumpInventory = $dumps }
}

function Start-CtsBugcheckSupervisor {
    # Child process (killable by Id) that waits for the reboot and runs the existing recovery helpers.
    param([Parameter(Mandatory)][string]$EvidenceDirectory, [Parameter(Mandatory)]$SupervisorInput)
    $inputPath = [IO.Path]::Combine($EvidenceDirectory, 'supervisor-input.clixml')
    Export-Clixml -LiteralPath $inputPath -InputObject $SupervisorInput -Depth 10
    $entry = Join-Path (Split-Path -Parent $PSScriptRoot) 'Invoke-CtsBugcheckCaptureTest.ps1'
    $exe = (Get-Process -Id $PID).Path
    Start-Process -FilePath $exe -PassThru -NoNewWindow `
        -ArgumentList (ConvertTo-CtsBugcheckCommandLine @('-NoProfile', '-NonInteractive', '-File', $entry, '-SupervisedRecovery', '-EvidenceDirectory', $EvidenceDirectory)) `
        -RedirectStandardOutput ([IO.Path]::Combine($EvidenceDirectory, 'supervisor-stdout.txt')) `
        -RedirectStandardError ([IO.Path]::Combine($EvidenceDirectory, 'supervisor-stderr.txt'))
}

function Wait-CtsBugcheckSupervisor {
    # Returns Completed, Killed or KillUnconfirmed; on the deadline the child is stopped by process Id.
    param([Parameter(Mandatory)]$Process, [Parameter(Mandatory)][int]$DeadlineSeconds)
    if ($Process.WaitForExit([int][Math]::Min([long]$DeadlineSeconds * 1000, [int]::MaxValue))) { return 'Completed' }
    try { $Process.Kill() } catch { }
    if ($Process.WaitForExit(30000)) { return 'Killed' }
    return 'KillUnconfirmed'
}

function Invoke-CtsBugcheckSupervisedRecovery {
    # Child-process body. Reads supervisor-input.clixml, waits for the reboot in <=600 s chunks, then recovers.
    param([Parameter(Mandatory)][string]$EvidenceDirectory)
    $data = Import-Clixml -LiteralPath ([IO.Path]::Combine($EvidenceDirectory, 'supervisor-input.clixml'))
    $credential = Get-CtsStoredCredential -Target $data.CredentialTarget
    $result = [ordered]@{ WaitOutcome = $null; WaitError = $null; Recovery = $null; ManifestPath = $null; Error = $null }
    $guest = $null
    try {
        Add-CtsBugcheckPhase -EvidenceDirectory $EvidenceDirectory -Phase 'WaitStart'
        $clock = [Diagnostics.Stopwatch]::StartNew()
        do {
            $chunk = [int][Math]::Max(1, [Math]::Min(600, $data.WaitSeconds - [int]$clock.Elapsed.TotalSeconds))
            $wait = Wait-CtsPilotRebootRecoverySession -Baseline $data.Baseline -Credential $credential -WaitSeconds $chunk -ProbeTimeoutSeconds 30
        } while ($wait.Outcome -cne 'RebootConfirmed' -and $clock.Elapsed.TotalSeconds -lt $data.WaitSeconds)
        Add-CtsBugcheckPhase -EvidenceDirectory $EvidenceDirectory -Phase 'WaitEnd'
        $result.WaitOutcome = $wait.Outcome
        $result.WaitError = $wait.Error
        if ($wait.Outcome -ceq 'RebootConfirmed') {
            $guest = $wait.GuestSession
            Add-CtsBugcheckPhase -EvidenceDirectory $EvidenceDirectory -Phase 'RecoveryStart'
            $recovery = Invoke-CtsPilotRebootRecovery -Coordinator $data.Coordinator -Role Server -GuestSession $guest `
                -RebootBaseline $data.Baseline -HostRunDirectory $EvidenceDirectory -TimeoutSeconds $data.StepTimeoutSeconds
            Add-CtsBugcheckPhase -EvidenceDirectory $EvidenceDirectory -Phase 'RecoveryEnd'
            $result.Recovery = [ordered]@{ Outcome = $recovery.Outcome; DumpVerified = $recovery.DumpVerified; Error = $recovery.Error; EventError = $recovery.EventError }
            $result.ManifestPath = $recovery.ManifestPath
        }
    }
    catch { $result.Error = $_.Exception.Message }
    finally { if ($null -ne $guest) { Remove-PSSession -Session $guest.Session -ErrorAction SilentlyContinue } }
    Write-CtsBugcheckFile -Path ([IO.Path]::Combine($EvidenceDirectory, 'supervisor-result.json')) -InputObject $result
}

function Invoke-CtsBugcheckSupervision {
    # Parent side: start the child, enforce the overall deadline, and probe the guest if the child had to be stopped.
    param([Parameter(Mandatory)][string]$EvidenceDirectory, [Parameter(Mandatory)]$SupervisorInput, [Parameter(Mandatory)][int]$RecoveryDeadlineSeconds,
        [Parameter(Mandatory)][pscredential]$Credential, [Parameter(Mandatory)][string]$VMName, [Parameter(Mandatory)][string]$GuestRunDirectory)
    $child = Start-CtsBugcheckSupervisor -EvidenceDirectory $EvidenceDirectory -SupervisorInput $SupervisorInput
    $supervision = [ordered]@{ ChildPid = $child.Id; ChildStartUtc = [DateTime]::UtcNow.ToString('o'); Exit = $null; ExitCode = $null; Result = $null; PostTimeoutProbe = $null; ProbeError = $null }
    $supervision.Exit = Wait-CtsBugcheckSupervisor -Process $child -DeadlineSeconds ($SupervisorInput.WaitSeconds + $RecoveryDeadlineSeconds)
    if ($supervision.Exit -eq 'Completed') {
        $supervision.ExitCode = $child.ExitCode
        $resultPath = [IO.Path]::Combine($EvidenceDirectory, 'supervisor-result.json')
        if (Test-Path -LiteralPath $resultPath) { $supervision.Result = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json }
    }
    else {
        # Session setup runs inside the job too, so the whole probe is bounded by one Wait-Job timeout.
        $job = $null
        try {
            $job = Invoke-Command -VMName $VMName -Credential $Credential -ScriptBlock $script:CtsBugcheckPostTimeoutScript -ArgumentList @($GuestRunDirectory) -AsJob -ErrorAction Stop
            if ($null -eq (Wait-Job -Job $job -Timeout 180)) { $supervision.ProbeError = 'Post-timeout probe timed out.' }
            elseif ($job.State -ne 'Completed') { $supervision.ProbeError = "Post-timeout probe ended in state '$($job.State)'." }
            else { $supervision.PostTimeoutProbe = @(Receive-Job -Job $job -ErrorAction Stop) | Select-Object -First 1 }
        }
        catch { $supervision.ProbeError = $_.Exception.Message }
        finally { if ($null -ne $job) { Stop-Job -Job $job -ErrorAction SilentlyContinue; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
    }
    [pscustomobject]$supervision
}

function Get-CtsBugcheckPartialFile {
    # Host files left by an interrupted transfer: listed with size only, never hashed or deleted.
    param([Parameter(Mandatory)][string]$EvidenceDirectory)
    @(Get-ChildItem -LiteralPath $EvidenceDirectory -Recurse -File -Filter 'MEMORY.DMP' -ErrorAction SilentlyContinue | ForEach-Object {
            [ordered]@{ Path = $_.FullName; Bytes = $_.Length; State = 'partial' }
        })
}

function Invoke-CtsBugcheckPrepare {
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)][pscredential]$Credential, [Parameter(Mandatory)]$Plan,
        [Parameter(Mandatory)][string]$NotMyFaultPath, [string]$PreviousAttemptReviewed, [int]$WaitSeconds, [int]$StepTimeoutSeconds, [int]$RecoveryDeadlineSeconds)
    $ctx = $Plan.Context
    $evidence = New-CtsBugcheckEvidenceDirectory -LabDirectory $ctx.LabDirectory -VMName $ctx.VMName -PreviousAttemptReviewed $PreviousAttemptReviewed
    Write-CtsBugcheckFile -Path ([IO.Path]::Combine($evidence, 'prepare.attempted')) -InputObject "$([DateTime]::UtcNow.ToString('o'))"
    $result = [ordered]@{ outcome = $null; reason = $null; evidenceDirectory = $evidence; guestRunDirectory = $null; guestExePath = $null; exeSha256 = $ctx.Tool.Sha256; driverChanged = $false; supervision = $null }
    $session = New-CtsGuestSession -VMName $ctx.VMName -Channel Direct -Credential $Credential
    try {
        $baseline = New-CtsBugcheckBaseline -GuestSession $session -VMName $ctx.VMName -VMId $ctx.VMId -GuestName $ctx.CrashCapture.Guest -TimeoutSeconds $StepTimeoutSeconds
        Export-Clixml -LiteralPath ([IO.Path]::Combine($evidence, 'baseline.clixml')) -InputObject $baseline -Depth 10
        $runRoot = Join-Path (ConvertTo-CtsGuestRootPath $Definition.guest.rootPath) 'runs'
        $token = [guid]::NewGuid().ToString('N')
        $runDirectory = @(New-CtsPilotRunDirectory -GuestSession $session -RootPath $runRoot -Token $token)[0]
        $result.guestRunDirectory = $runDirectory
        Copy-CtsToGuest -GuestSession $session -Path $NotMyFaultPath -Destination $runDirectory
        $exe = Join-Path $runDirectory (Split-Path -Leaf $NotMyFaultPath)
        $result.guestExePath = $exe
        $samples = [Collections.Generic.List[object]]::new()
        $state = { (Get-CtsBugcheckGuestState -GuestSession $session -Required $ctx.Required -ExePath $exe -TimeoutSeconds $StepTimeoutSeconds) }
        $before = & $state
        if ([string]$before.ExeSha256 -ine $ctx.Tool.Sha256) { throw 'Staged NotMyFault hash does not match the host exe.' }
        $samples.Add($before.DriverState)
        $rebooted = {
            try {
                $s = Get-CtsPilotRebootSample -GuestSession $session -AnchorRecordId $baseline.Reboot.RecordId -TimeoutSeconds 30
                (Test-CtsPilotRebootSample -Baseline $baseline.Reboot -Target $ctx.VMName -Sample $s).Outcome -cne 'NotObserved'
            }
            catch { $true }
        }
        $calls = [ordered]@{}
        $outcome = $null
        $calls.acceptance = Invoke-CtsBugcheckGuestJob -GuestSession $session -ScriptBlock $script:CtsBugcheckToolCallScript `
            -ArgumentList @($exe, @('-accepteula'), 'acceptance', 30) -TimeoutSeconds 90
        if (& $rebooted) { $outcome = 'UnexpectedReboot' }
        elseif (-not $calls.acceptance.Completed -or -not $calls.acceptance.Value.Exited) { $outcome = 'AcceptanceTimedOut' }
        $afterAcceptance = $null
        if (-not $outcome) {
            $afterAcceptance = & $state
            $samples.Add($afterAcceptance.DriverState)
            $calls.probe = Invoke-CtsBugcheckGuestJob -GuestSession $session -ScriptBlock $script:CtsBugcheckToolCallScript `
                -ArgumentList @($exe, @(), 'probe', 30) -TimeoutSeconds 90
            if (& $rebooted) { $outcome = 'UnexpectedReboot' }
            elseif (-not $calls.probe.Completed -or -not $calls.probe.Value.Exited) { $outcome = 'ProbeTimedOut' }
            else {
                $samples.Add((& $state).DriverState)
                $text = "$($calls.probe.Value.StdOut)`n$($calls.probe.Value.StdErr)"
                $usage = $text -match '(?i)\bcrash\b' -and $text -match '(?i)\bhang\b'
                # The usage text may name the -accepteula option; only prompt wording outside it counts.
                $prompt = ($text -replace '(?i)[-/]accepteula\b', '') -match '(?i)\bEULA\b|License Agreement|\bmust accept\b|\bDo you accept\b'
                $outcome = if ($usage -and -not $prompt) { 'EulaVerified' } else { 'EulaNotAccepted' }
            }
        }
        # An explicit StoppedAfterTimeout=$false means the tool may still be running in the guest, so the timeout is not
        # final: Unknown leaves the attempt unresolved until it is reviewed.
        $call = if ($outcome -ceq 'AcceptanceTimedOut') { 'acceptance' } elseif ($outcome -ceq 'ProbeTimedOut') { 'probe' }
        if ($call -and $calls[$call].Completed) {
            $stopped = Get-CtsProp $calls[$call].Value 'StoppedAfterTimeout'
            if ($stopped -is [bool] -and -not $stopped) {
                $outcome = $result.outcome = 'Unknown'
                $result.reason = "The $call call did not exit and its stop was not confirmed; the tool may still be running in the guest."
            }
        }
        $firstDrivers = ConvertTo-CtsBugcheckDriverText (Get-CtsProp $samples[0] 'Drivers')
        $result.driverChanged = @($samples | Where-Object { (ConvertTo-CtsBugcheckDriverText (Get-CtsProp $_ 'Drivers')) -cne $firstDrivers }).Count -gt 0
        if ($outcome -eq 'UnexpectedReboot') {
            $result.reason = 'Unknown'
            Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue
            $session = $null
            $result.supervision = Invoke-CtsBugcheckSupervision -EvidenceDirectory $evidence -RecoveryDeadlineSeconds $RecoveryDeadlineSeconds `
                -Credential $Credential -VMName $ctx.VMName -GuestRunDirectory $runDirectory -SupervisorInput ([pscustomobject]@{
                    Baseline = $baseline.Reboot; Coordinator = [pscustomobject]@{ RunToken = $token; ServerVMName = $ctx.VMName; ServerDirectory = $runDirectory }
                    WaitSeconds = $WaitSeconds; StepTimeoutSeconds = $StepTimeoutSeconds; CredentialTarget = $Definition.guest.credentialTarget
                })
        }
        else {
            $receipt = [ordered]@{
                outcome = $outcome; exeSha256 = $ctx.Tool.Sha256; account = $Credential.UserName; createdUtc = [DateTime]::UtcNow.ToString('o')
                sysinternalsBefore = @($before.Sysinternals); sysinternalsAfter = @((& $state).Sysinternals)
                driverState = @($samples); calls = $calls
            }
            Write-CtsBugcheckFile -Path ([IO.Path]::Combine($evidence, 'eula-receipt.json')) -InputObject $receipt
            $json = ConvertTo-Json -InputObject $receipt -Depth 20
            Invoke-CtsGuestCommand -GuestSession $session -Operation 'Bugcheck:EulaReceipt' -ArgumentList @((Join-Path $runDirectory 'eula-receipt.json'), $json) -ScriptBlock {
                param($p, $t) [IO.File]::WriteAllText($p, $t, [Text.UTF8Encoding]::new($false))
            }
        }
        $result.outcome = $outcome
    }
    catch {
        if (-not $result.outcome) { $result.outcome = 'Unknown'; $result.reason = $_.Exception.Message }
    }
    finally { if ($null -ne $session) { Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue } }
    Write-CtsBugcheckFile -Path ([IO.Path]::Combine($evidence, 'prepare-result.json')) -InputObject $result
    [pscustomobject]$result
}

function Invoke-CtsBugcheckCrash {
    param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)][pscredential]$Credential, [Parameter(Mandatory)]$Plan,
        [string]$PreviousAttemptReviewed, [int]$WaitSeconds, [int]$StepTimeoutSeconds, [int]$RecoveryDeadlineSeconds)
    $ctx = $Plan.Context
    $exe = [string](Get-CtsProp $ctx.Prepared.Result 'guestExePath')
    $runDirectory = [string](Get-CtsProp $ctx.Prepared.Result 'guestRunDirectory')
    $evidence = New-CtsBugcheckEvidenceDirectory -LabDirectory $ctx.LabDirectory -VMName $ctx.VMName -PreviousAttemptReviewed $PreviousAttemptReviewed
    $result = [ordered]@{
        outcome = $null; failed = @(); unknown = @(); evidenceDirectory = $evidence; preparedFolder = $ctx.Prepared.Folder
        triggerUtc = $null; trigger = $null; supervision = $null; cleanup = $null; partialFiles = @(); dump = $null; debugger = $null
        events = $null; defender = $null; timings = $null; clockOffsetSeconds = $null; memoryBytes = $ctx.MemoryBytes
    }
    $failed = [Collections.Generic.List[string]]::new()
    $unknown = [Collections.Generic.List[string]]::new()
    $session = New-CtsGuestSession -VMName $ctx.VMName -Channel Direct -Credential $Credential
    $triggerJob = $null
    try {
        $baseline = New-CtsBugcheckBaseline -GuestSession $session -VMName $ctx.VMName -VMId $ctx.VMId -GuestName $ctx.CrashCapture.Guest -TimeoutSeconds $StepTimeoutSeconds
        $defenderBaseline = Get-CtsBugcheckGuestState -GuestSession $session -Required $ctx.Required -ExePath $exe -TimeoutSeconds $StepTimeoutSeconds
        if ($null -eq $defenderBaseline.DefenderLogState -or $null -ne $defenderBaseline.ThreatsError) { throw 'Defender baseline is unavailable.' }
        $result.clockOffsetSeconds = ([DateTimeOffset]::Parse($defenderBaseline.NowUtc) - [DateTimeOffset]::UtcNow).TotalSeconds
        $saved = [pscustomobject]@{ Reboot = $baseline.Reboot; DumpInventory = $baseline.DumpInventory; Defender = $defenderBaseline; MemoryBytes = $defenderBaseline.TotalMemoryBytes }
        Export-Clixml -LiteralPath ([IO.Path]::Combine($evidence, 'baseline.clixml')) -InputObject $saved -Depth 10
        Write-CtsBugcheckFile -Path ([IO.Path]::Combine($evidence, 'baseline.json')) -InputObject $saved

        $space = Get-CtsBugcheckSpaceAdmission -VMName $ctx.VMName -EvidenceRoot $ctx.LabDirectory -MemoryBytes $defenderBaseline.TotalMemoryBytes
        $gate = @($space.Findings)
        # The EULA receipt and the staged exe are rechecked right before the trigger, not only at plan time.
        $receipt = Get-CtsProp (Get-CtsProp $ctx 'Prepared') 'Receipt'
        if ((ConvertTo-CtsBugcheckRegistryText (Get-CtsProp $receipt 'sysinternalsAfter')) -cne (ConvertTo-CtsBugcheckRegistryText (Get-CtsProp $defenderBaseline 'Sysinternals'))) {
            $gate += 'Blocked: EulaNotVerified (HKCU Sysinternals state changed since the receipt)'
        }
        if ([string](Get-CtsProp $defenderBaseline 'ExeSha256') -ine $ctx.Tool.Sha256) { $gate += 'Blocked: EulaNotVerified (staged exe hash differs from the host exe)' }
        if ($gate.Count -gt 0) {
            $result.outcome = 'Blocked'; $result.failed = $gate
            Write-CtsBugcheckFile -Path ([IO.Path]::Combine($evidence, 'bugcheck-result.json')) -InputObject $result
            return [pscustomobject]$result
        }

        Write-CtsBugcheckFile -Path ([IO.Path]::Combine($evidence, 'trigger.attempted')) -InputObject "$([DateTime]::UtcNow.ToString('o'))"
        Add-CtsBugcheckPhase -EvidenceDirectory $evidence -Phase 'Trigger'
        $triggerJob = Invoke-Command -Session $session.Session -ScriptBlock $script:CtsBugcheckTriggerScript -ArgumentList @($exe, $ctx.Tool.Sha256) -AsJob -ErrorAction Stop
        $result.supervision = Invoke-CtsBugcheckSupervision -EvidenceDirectory $evidence -RecoveryDeadlineSeconds $RecoveryDeadlineSeconds `
            -Credential $Credential -VMName $ctx.VMName -GuestRunDirectory $runDirectory -SupervisorInput ([pscustomobject]@{
                Baseline = $baseline.Reboot; Coordinator = [pscustomobject]@{ RunToken = [guid]::NewGuid().ToString('N'); ServerVMName = $ctx.VMName; ServerDirectory = $runDirectory }
                WaitSeconds = $WaitSeconds; StepTimeoutSeconds = $StepTimeoutSeconds; CredentialTarget = $Definition.guest.credentialTarget
            })
        $result.timings = Get-CtsBugcheckPhases -EvidenceDirectory $evidence
        $sup = $result.supervision
        if ($sup.Exit -ne 'Completed') {
            $result.outcome = 'Unknown'
            $unknown.Add('RecoveryDeadlineExceeded')
            if ($sup.Exit -eq 'KillUnconfirmed') { $unknown.Add('KillUnconfirmed') }
            if ($null -ne $sup.ProbeError) { $unknown.Add('CleanupUnreachable') }
            $result.partialFiles = @(Get-CtsBugcheckPartialFile -EvidenceDirectory $evidence)
        }
        elseif ($null -eq $sup.Result) { $result.outcome = 'Unknown'; $unknown.Add("Supervisor exited ($($sup.ExitCode)) without a result") }
        elseif ($sup.Result.WaitOutcome -cne 'RebootConfirmed') {
            $triggerState = if ($triggerJob.State -in 'Completed', 'Failed') { $triggerJob.State } else { $null }
            $triggerErrors = @()
            $result.trigger = [ordered]@{ JobState = [string]$triggerJob.State; Output = @(Receive-Job -Job $triggerJob -ErrorAction SilentlyContinue -ErrorVariable triggerErrors); Errors = @($triggerErrors | ForEach-Object { [string]$_ }) }
            $cleanup = $null
            $cleanupSession = $null
            try {
                Stop-Job -Job $triggerJob -ErrorAction SilentlyContinue
                $cleanupSession = New-CtsGuestSession -VMName $ctx.VMName -Channel Direct -Credential $Credential
                $cleanup = Invoke-CtsBugcheckGuestJob -GuestSession $cleanupSession -ScriptBlock $script:CtsBugcheckCleanupScript `
                    -ArgumentList @($exe, $script:CtsBugcheckGuestStateScript.ToString()) -TimeoutSeconds 120
            }
            catch { $cleanup = [pscustomobject]@{ Completed = $false; Value = $null; Error = $_.Exception.Message } }
            finally { if ($null -ne $cleanupSession) { Remove-PSSession -Session $cleanupSession.Session -ErrorAction SilentlyContinue } }
            $result.cleanup = $cleanup
            if (-not $cleanup.Completed) { $unknown.Add('CleanupUnreachable') }
            if ($triggerState -and @($result.trigger.Output | Where-Object { $_ -and $_.Exited }).Count -gt 0) { $result.outcome = 'TriggerFailed' }
            else { $result.outcome = 'Unknown'; $unknown.Add('NoRebootObserved') }
        }
        elseif (-not (Test-CtsBugcheckEvidencePath -Path ([string]$sup.Result.ManifestPath) -EvidenceDirectory $evidence)) {
            $result.outcome = 'Failed'; $failed.Add('Failed: recovery manifest is outside the evidence folder')
        }
        else {
            $manifest = Get-Content -LiteralPath $sup.Result.ManifestPath -Raw | ConvertFrom-Json
            $post = $null
            $postSession = New-CtsGuestSession -VMName $ctx.VMName -Channel Direct -Credential $Credential
            try {
                $post = Get-CtsBugcheckGuestState -GuestSession $postSession -Required $ctx.Required -ExePath $exe -TriggerUtc 'read' -TimeoutSeconds $StepTimeoutSeconds
                $triggerUtc = if ($post.Trigger) { ConvertTo-CtsBugcheckUtc (Get-CtsProp $post.Trigger 'triggerUtc') } else { $null }
                if ($triggerUtc) { $triggerUtc = $triggerUtc.UtcDateTime.ToString('o') }
                if (-not $triggerUtc) { $unknown.Add('TriggerTimeUnknown') }
                else {
                    $result.triggerUtc = $triggerUtc
                    $post = Get-CtsBugcheckGuestState -GuestSession $postSession -Required $ctx.Required -ExePath $exe `
                        -AnchorRecordId $defenderBaseline.DefenderLogState.NewestRecordId -TriggerUtc $triggerUtc -TimeoutSeconds $StepTimeoutSeconds
                }
            }
            finally { Remove-PSSession -Session $postSession.Session -ErrorAction SilentlyContinue }
            if (-not $manifest.DumpVerified -or $manifest.Outcome -cne 'EvidencePreserved' -or $manifest.EventError) {
                $failed.Add("Failed: recovery manifest $($manifest.Outcome) $($manifest.Error) $($manifest.EventError)".Trim())
            }
            if ($result.triggerUtc) {
                $trigger = ConvertTo-CtsBugcheckUtc $result.triggerUtc
                $dump = @($manifest.DumpInventory.Files | Where-Object { $_.Path -ieq 'C:\Windows\MEMORY.DMP' }) | Select-Object -First 1
                $old = @($baseline.DumpInventory.Files) | Select-Object -First 1
                $result.dump = $dump
                if ($null -eq $dump -or -not $dump.Exists) { $failed.Add('Failed: MEMORY.DMP missing') }
                else {
                    $dumpModified = ConvertTo-CtsBugcheckUtc $dump.ModifiedUtc
                    if ($dumpModified -le $trigger -or
                        ($old.Exists -and $old.Bytes -eq $dump.Bytes -and (ConvertTo-CtsBugcheckUtc $old.ModifiedUtc) -eq $dumpModified -and
                            (ConvertTo-CtsBugcheckUtc $old.CreatedUtc) -eq (ConvertTo-CtsBugcheckUtc $dump.CreatedUtc))) {
                        $failed.Add('Failed: stale dump')
                    }
                    $result.timings | Add-Member -NotePropertyName GuestTriggerToDumpModifiedSeconds -NotePropertyValue ($dumpModified - $trigger).TotalSeconds
                }
                $debugger = $null
                $hostDump = if ($manifest.HostCopy) { [string]$manifest.HostCopy.HostPath } else { $null }
                if (-not $hostDump) { $failed.Add('Failed: no host dump copy for the debugger') }
                elseif (-not (Test-CtsBugcheckEvidencePath -Path $hostDump -EvidenceDirectory $evidence)) { $failed.Add('Failed: host dump copy is outside the evidence folder') }
                else {
                    $run = Invoke-CtsBugcheckDebugger -DebuggerPath $ctx.Debugger.Path -DumpPath $hostDump -EvidenceDirectory $evidence -Expected $ctx.Debugger
                    $result.debugger = $run
                    if (Get-CtsProp $run 'Rejected') { foreach ($f in @($run.Findings)) { $failed.Add("Failed: debugger rejected: $f") } }
                    elseif ($run.TimedOut) {
                        $unknown.Add('DumpReaderTimedOut')
                        if (Get-CtsProp $run 'KillUnconfirmed') { $unknown.Add('DumpReaderKillUnconfirmed') }
                    }
                    else {
                        $debugger = $run.Parsed
                        foreach ($f in $debugger.Findings) { $failed.Add($f) }
                        # A legacy Complete dump must hold all of memory. A full-address-space Bitmap dump holds the pages its
                        # bitmap marks after HeaderSize bytes of DUMP_HEADER64 and bitmap (first lab dump: 0x1FFA7B pages, 68
                        # pages under guest memory; HeaderSize 0x44000 is 272 KiB, and the file had another 437 KiB after the
                        # page data), so its file size is checked against HeaderSize plus its own page count instead.
                        if ($null -ne $dump -and $dump.Exists) {
                            $pages = Get-CtsProp $debugger 'BitmapPages'
                            $headerSize = Get-CtsProp $debugger 'BitmapHeaderSize'
                            if ($debugger.Kind -ceq 'Complete' -and [long]$dump.Bytes -lt [long]$defenderBaseline.TotalMemoryBytes) {
                                $failed.Add('Failed: MEMORY.DMP smaller than guest memory')
                            }
                            elseif ($debugger.Kind -ceq 'Bitmap' -and $null -ne $pages -and $null -eq $headerSize) {
                                $failed.Add('Failed: bitmap header size unknown, dump size not proven')
                            }
                            elseif ($debugger.Kind -ceq 'Bitmap' -and $null -ne $pages -and
                                [decimal]$dump.Bytes -lt [decimal]$headerSize + [decimal]$pages * 4096) {
                                $failed.Add('Failed: MEMORY.DMP smaller than its bitmap page count')
                            }
                        }
                        # The bitmap must also mark nearly all of guest memory. The first lab dump was 68 pages (0.003%) short
                        # of guest memory and 1,413 pages (0.067%) short of 8 GiB, which firmware and reserved ranges explain;
                        # a 1% allowance leaves wide room for those while failing a dump that leaves out a real share of memory.
                        $pages = Get-CtsProp $debugger 'BitmapPages'
                        $memory = Get-CtsProp $defenderBaseline 'TotalMemoryBytes'
                        if ($debugger.Kind -ceq 'Bitmap' -and $null -ne $pages) {
                            if ($null -eq $memory -or [decimal]$memory -le 0) { $failed.Add('Failed: guest memory size unknown, bitmap coverage not proven') }
                            elseif ([decimal]$pages * 4096 * 100 -lt [decimal]$memory * 99) {
                                $failed.Add(('Failed: bitmap page count 0x{0:X} covers less than 99% of guest memory' -f [uint64]$pages))
                            }
                        }
                    }
                }
                $eventXml = @()
                if ($manifest.EventPath) {
                    if (-not (Test-CtsBugcheckEvidencePath -Path $manifest.EventPath -EvidenceDirectory $evidence)) { $failed.Add('Failed: event file is outside the evidence folder') }
                    elseif (Test-Path -LiteralPath $manifest.EventPath) { $eventXml = @((Get-Content -LiteralPath $manifest.EventPath -Raw | ConvertFrom-Json).Events) }
                }
                if ($null -ne $debugger -and @($debugger.Findings | Where-Object { $_ -match 'Unrecognized' }).Count -eq 0) {
                    $result.events = Compare-CtsBugcheckEvidence -Debugger $debugger -EventXml $eventXml -TriggerUtc $result.triggerUtc
                    foreach ($f in $result.events.Findings) { $failed.Add($f) }
                }
                $result.defender = Compare-CtsBugcheckDefender -Baseline $defenderBaseline -After $post -TriggerUtc $result.triggerUtc `
                    -RequiredExclusions (@($ctx.Required.Paths) + @($ctx.Required.Processes))
                foreach ($f in $result.defender.Failed) { $failed.Add($f) }
                foreach ($u in $result.defender.Unknown) { $unknown.Add($u) }
            }
            $result.outcome = if ($unknown.Count -gt 0) { 'Unknown' } elseif ($failed.Count -gt 0) { 'Failed' } else { 'Passed' }
        }
    }
    catch {
        $unknown.Add("Unknown: $($_.Exception.Message)")
        if (-not $result.outcome) { $result.outcome = 'Unknown' }
    }
    finally {
        if ($null -ne $triggerJob) { Remove-Job -Job $triggerJob -Force -ErrorAction SilentlyContinue }
        if ($null -ne $session) { Remove-PSSession -Session $session.Session -ErrorAction SilentlyContinue }
    }
    $result.failed = @($failed)
    $result.unknown = @($unknown)
    if (-not (Test-Path -LiteralPath ([IO.Path]::Combine($evidence, 'bugcheck-result.json')))) {
        Write-CtsBugcheckFile -Path ([IO.Path]::Combine($evidence, 'bugcheck-result.json')) -InputObject $result
    }
    [pscustomobject]$result
}

function Invoke-CtsBugcheckCaptureTest {
    <#
    .SYNOPSIS
    Deliberate bugcheck and MEMORY.DMP capture test with NotMyFault (crash 0x01). Read-only unless -Apply.
    .DESCRIPTION
    Stage Prepare stages the exe in a guest run folder and verifies the EULA by observation (eula-receipt.json).
    Stage Crash triggers the bugcheck once, supervises reboot recovery in a child process with an overall
    deadline, reads the dump with cdb and cross-checks bugcheck events and Defender state. Both stages are
    crash-capable: each needs separate user approval and is never retried automatically. Both plans block unless
    the VM's ctsReliability-clean checkpoint is recorded in the ownership journal and the live checkpoint still
    has the recorded Id, so it can be restored. -SupervisedRecovery is the internal child-process mode.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Run')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Run')]$Definition,
        [Parameter(Mandatory, ParameterSetName = 'Run')][pscredential]$Credential,
        [Parameter(Mandatory, ParameterSetName = 'Run')][string]$VMName,
        [Parameter(Mandatory, ParameterSetName = 'Run')][string]$NotMyFaultPath,
        [Parameter(Mandatory, ParameterSetName = 'Run')][ValidateSet('Prepare', 'Crash')][string]$Stage,
        [Parameter(ParameterSetName = 'Run')][switch]$Apply,
        [Parameter(ParameterSetName = 'Run')][ValidateRange(60, 1800)][int]$WaitSeconds = 600,
        [Parameter(ParameterSetName = 'Run')][ValidateRange(1, 600)][int]$StepTimeoutSeconds = 600,
        [Parameter(ParameterSetName = 'Run')][ValidateRange(300, 14400)][int]$RecoveryDeadlineSeconds = 3600,
        [Parameter(ParameterSetName = 'Run')][string]$DebuggerPath,
        [Parameter(ParameterSetName = 'Run')][ValidateSet('amd64', 'arm64')][string]$Architecture = 'amd64',
        [Parameter(ParameterSetName = 'Run')][string]$PreviousAttemptReviewed,
        [Parameter(Mandatory, ParameterSetName = 'Supervisor')][switch]$SupervisedRecovery,
        [Parameter(Mandatory, ParameterSetName = 'Supervisor')][string]$EvidenceDirectory
    )
    if ($SupervisedRecovery) { return Invoke-CtsBugcheckSupervisedRecovery -EvidenceDirectory $EvidenceDirectory }
    $plan = Test-CtsBugcheckPlan -Definition $Definition -Credential $Credential -VMName $VMName -NotMyFaultPath $NotMyFaultPath `
        -Stage $Stage -DebuggerPath $DebuggerPath -PreviousAttemptReviewed $PreviousAttemptReviewed -Architecture $Architecture
    if (-not $Apply -or $plan.Status -ne 'Ready') {
        return [pscustomobject]@{ Stage = $Stage; Status = $plan.Status; Findings = $plan.Findings; Applied = $false; Result = $null }
    }
    $common = @{
        Definition = $Definition; Credential = $Credential; Plan = $plan; PreviousAttemptReviewed = $PreviousAttemptReviewed
        WaitSeconds = $WaitSeconds; StepTimeoutSeconds = $StepTimeoutSeconds; RecoveryDeadlineSeconds = $RecoveryDeadlineSeconds
    }
    $result = if ($Stage -eq 'Prepare') { Invoke-CtsBugcheckPrepare @common -NotMyFaultPath $NotMyFaultPath } else { Invoke-CtsBugcheckCrash @common }
    [pscustomobject]@{ Stage = $Stage; Status = $plan.Status; Findings = $plan.Findings; Applied = $true; Result = $result }
}
