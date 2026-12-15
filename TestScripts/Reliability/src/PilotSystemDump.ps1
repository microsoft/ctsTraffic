# Inventories and collects configured system-dump paths without deleting originals.

$script:CtsPilotSystemDumpInventoryScript = {
    param($Paths)

    $ErrorActionPreference = 'Stop'
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    if ($null -eq $os.LastBootUpTime) { throw 'Guest boot time is unavailable.' }
    $records = [Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($path in $Paths) {
        if ($path -isnot [string] -or $path -notmatch '^[A-Za-z]:\\' -or
            $path -match '[*?"<>|\x00-\x1f]' -or $path.Substring(2) -match ':' -or
            @($path.Substring(3).Split('\') | Where-Object { $_ -eq '.' -or $_ -eq '..' }).Count -gt 0) {
            throw 'System-dump paths must be absolute local paths without wildcards or dot segments.'
        }
        $fullPath = [IO.Path]::GetFullPath($path)
        if ($seen.ContainsKey($fullPath)) { throw 'System-dump paths must be unique.' }
        $seen[$fullPath] = $true
        if ([IO.Directory]::Exists($fullPath)) { throw 'A configured system-dump path is a directory.' }
        if (-not [IO.File]::Exists($fullPath)) {
            $records.Add([pscustomobject]@{ Path = $fullPath; Exists = $false; Bytes = 0L; CreatedUtc = $null; ModifiedUtc = $null })
            continue
        }
        $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'System-dump inventory contains a non-regular file.'
        }
        $records.Add([pscustomobject]@{
            Path = $fullPath; Exists = $true; Bytes = [long]$item.Length
            CreatedUtc = $item.CreationTimeUtc.ToString('o')
            ModifiedUtc = $item.LastWriteTimeUtc.ToString('o')
        })
    }
    [pscustomobject]@{
        Guest = $env:COMPUTERNAME
        BootUtc = ([DateTime]$os.LastBootUpTime).ToUniversalTime().ToString('o')
        ObservedUtc = [DateTime]::UtcNow.ToString('o')
        FileCount = $records.Count
        Files = @($records)
    }
}

$script:CtsPilotSystemDumpCopyScript = {
    param($SourcePath, $DestinationPath, $Expected)

    $ErrorActionPreference = 'Stop'
    if (-not [IO.File]::Exists($SourcePath)) { throw 'System dump is no longer available.' }
    $item = Get-Item -LiteralPath $SourcePath -Force -ErrorAction Stop
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
        $item.Length -le 0 -or $item.Length -ne $Expected.Bytes -or
        $item.CreationTimeUtc.ToString('o') -cne $Expected.CreatedUtc -or
        $item.LastWriteTimeUtc.ToString('o') -cne $Expected.ModifiedUtc) {
        throw 'System dump changed or is not ready to copy.'
    }

    $source = [IO.File]::Open($SourcePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $destination = $null
    $sourceHash = [Security.Cryptography.SHA256]::Create()
    $destinationHash = [Security.Cryptography.SHA256]::Create()
    try {
        $opened = Get-Item -LiteralPath $SourcePath -Force -ErrorAction Stop
        if (($opened.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
            $opened.Length -ne $Expected.Bytes -or
            $opened.CreationTimeUtc.ToString('o') -cne $Expected.CreatedUtc -or
            $opened.LastWriteTimeUtc.ToString('o') -cne $Expected.ModifiedUtc) {
            throw 'System dump changed while opening.'
        }
        $destination = [IO.File]::Open($DestinationPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $sourceDigest = [BitConverter]::ToString($sourceHash.ComputeHash($source)).Replace('-', '')
        $source.Position = 0
        $source.CopyTo($destination)
        $destination.Flush($true)
        if ($destination.Length -ne $source.Length) { throw 'Copied system dump length does not match.' }
        $destination.Position = 0
        $destinationDigest = [BitConverter]::ToString($destinationHash.ComputeHash($destination)).Replace('-', '')
        if ($sourceDigest -cne $destinationDigest) { throw 'Copied system dump hash does not match.' }
        $after = Get-Item -LiteralPath $SourcePath -Force -ErrorAction Stop
        if ($after.Length -ne $Expected.Bytes -or
            $after.CreationTimeUtc.ToString('o') -cne $Expected.CreatedUtc -or
            $after.LastWriteTimeUtc.ToString('o') -cne $Expected.ModifiedUtc) {
            throw 'System dump changed while copying.'
        }
        [pscustomobject]@{
            SourcePath = $SourcePath; DestinationPath = $DestinationPath
            Bytes = [long]$destination.Length; Sha256 = $destinationDigest
            CreatedUtc = $Expected.CreatedUtc; ModifiedUtc = $Expected.ModifiedUtc
        }
    }
    finally {
        $destinationHash.Dispose()
        $sourceHash.Dispose()
        if ($null -ne $destination) { $destination.Dispose() }
        $source.Dispose()
    }
}

function Assert-CtsPilotSystemDumpInventory {
    param([Parameter(Mandatory)]$Inventory)

    foreach ($field in 'Guest', 'Target') {
        $value = Get-CtsProp $Inventory $field
        if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) { throw "Invalid system-dump inventory $field." }
    }
    foreach ($field in 'BootUtc', 'ObservedUtc') {
        $value = Get-CtsProp $Inventory $field
        $parsed = [DateTimeOffset]::MinValue
        if ($value -isnot [string] -or $value -notmatch 'Z$' -or -not [DateTimeOffset]::TryParse($value, [ref]$parsed)) {
            throw "Invalid system-dump inventory $field."
        }
    }
    $count = Get-CtsProp $Inventory 'FileCount'
    if ($count -isnot [int] -or $count -lt 1 -or -not (Test-CtsHasProp $Inventory 'Files')) {
        throw 'System-dump inventory must include at least one configured path.'
    }
    $files = @(Get-CtsProp $Inventory 'Files')
    $configuredPaths = @(Get-CtsProp $Inventory 'Paths')
    if ($files.Count -ne $count -or $configuredPaths.Count -ne $count) {
        throw 'System-dump inventory count does not match.'
    }
    $paths = @{}
    for ($index = 0; $index -lt $files.Count; $index++) {
        $file = $files[$index]
        $path = Get-CtsProp $file 'Path'
        $exists = Get-CtsProp $file 'Exists'
        $bytes = Get-CtsProp $file 'Bytes'
        if ($path -isnot [string] -or $path -notmatch '^[A-Za-z]:\\' -or
            $path -match '[*?"<>|\x00-\x1f]' -or $path.Substring(2) -match ':' -or
            @($path.Substring(3).Split('\') | Where-Object { $_ -eq '.' -or $_ -eq '..' }).Count -gt 0 -or
            $paths.ContainsKey($path) -or
            $path -ine $configuredPaths[$index] -or
            $exists -isnot [bool] -or ($bytes -isnot [int] -and $bytes -isnot [long]) -or $bytes -lt 0) {
            throw 'Invalid or duplicate system-dump record.'
        }
        $paths[$path] = $true
        if ($exists) {
            if ($bytes -le 0) { throw 'Existing system-dump record must have a positive size.' }
            foreach ($field in 'CreatedUtc', 'ModifiedUtc') {
                $value = Get-CtsProp $file $field
                $parsed = [DateTimeOffset]::MinValue
                if ($value -isnot [string] -or $value -notmatch 'Z$' -or -not [DateTimeOffset]::TryParse($value, [ref]$parsed)) {
                    throw 'Invalid system-dump file timestamp.'
                }
            }
        }
        elseif ($bytes -ne 0 -or $null -ne (Get-CtsProp $file 'CreatedUtc') -or $null -ne (Get-CtsProp $file 'ModifiedUtc')) {
            throw 'Missing system-dump record has file metadata.'
        }
    }
}

function Get-CtsPilotSystemDumpInventory {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string[]]$Paths,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    $target = Get-CtsProp $GuestSession 'Target'
    if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or $Paths.Count -eq 0) {
        throw 'System-dump inventory requires a guest target and configured paths.'
    }
    try {
        $values = @(
            Invoke-CtsLogged -Operation 'PilotSystemDump:Inventory' -Channel $GuestSession.Channel -Target $target `
                -LogPath $GuestSession.LogPath -Action {
                $job = $null
                try {
                    $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotSystemDumpInventoryScript `
                        -ArgumentList (, $Paths) -AsJob -ErrorAction Stop
                    if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'System-dump inventory wait timed out.' }
                    if ($job.State -ne 'Completed') { throw "System-dump inventory job ended in state '$($job.State)'." }
                    Receive-Job -Job $job -ErrorAction Stop
                }
                finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
            }
        )
        if ($values.Count -ne 1) { throw 'Invalid system-dump inventory response.' }
        $inventory = $values[0]
        $inventory | Add-Member -NotePropertyName Target -NotePropertyValue $target -ErrorAction Stop
        $inventory | Add-Member -NotePropertyName Paths -NotePropertyValue @($Paths) -ErrorAction Stop
        Assert-CtsPilotSystemDumpInventory -Inventory $inventory
        return $inventory
    }
    catch { throw "System-dump inventory is unknown: $($_.Exception.Message)" }
}

function Compare-CtsPilotSystemDumpInventory {
    param([Parameter(Mandatory)]$Before, [Parameter(Mandatory)]$After)

    Assert-CtsPilotSystemDumpInventory -Inventory $Before
    Assert-CtsPilotSystemDumpInventory -Inventory $After
    foreach ($field in 'Guest', 'Target') {
        if ((Get-CtsProp $Before $field) -ine (Get-CtsProp $After $field)) {
            throw "System-dump inventory $field changed; attribution is unknown."
        }
    }
    if ([DateTimeOffset]::Parse($After.ObservedUtc) -lt [DateTimeOffset]::Parse($Before.ObservedUtc)) {
        throw 'System-dump inventory observation time moved backwards.'
    }
    $beforeByPath = @{}
    $afterByPath = @{}
    foreach ($file in $Before.Files) { $beforeByPath[$file.Path] = $file }
    foreach ($file in $After.Files) { $afterByPath[$file.Path] = $file }
    if ($beforeByPath.Count -ne $afterByPath.Count) { throw 'Configured system-dump paths changed.' }

    $candidates = [Collections.Generic.List[object]]::new()
    $ambiguous = [Collections.Generic.List[object]]::new()
    foreach ($beforeFile in $Before.Files) {
        $path = $beforeFile.Path
        if (-not $afterByPath.ContainsKey($path)) { throw 'Configured system-dump paths changed.' }
        $afterFile = $afterByPath[$path]
        if (-not $beforeFile.Exists -and $afterFile.Exists) {
            $candidates.Add([pscustomobject]@{ Path = $path; Kind = 'NewName'; File = $afterFile })
        }
        elseif ($beforeFile.Exists -and -not $afterFile.Exists) {
            $ambiguous.Add([pscustomobject]@{ Path = $path; Reason = 'MissingAfter' })
        }
        elseif ($beforeFile.Exists -and
            ($beforeFile.Bytes -ne $afterFile.Bytes -or $beforeFile.CreatedUtc -cne $afterFile.CreatedUtc -or
                $beforeFile.ModifiedUtc -cne $afterFile.ModifiedUtc)) {
            $candidates.Add([pscustomobject]@{ Path = $path; Kind = 'ChangedExisting'; File = $afterFile })
        }
    }
    [pscustomobject]@{
        BootChanged = $Before.BootUtc -cne $After.BootUtc
        Candidates = @($candidates); Ambiguous = @($ambiguous)
    }
}

function Copy-CtsPilotSystemDumpCandidate {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)]$Before,
        [Parameter(Mandatory)]$After,
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$RunDirectory,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    Assert-CtsPilotGuardianDirectory -Directory $RunDirectory
    $comparison = Compare-CtsPilotSystemDumpInventory -Before $Before -After $After
    if ((Get-CtsProp $GuestSession 'Target') -ine $After.Target) { throw 'System-dump inventory does not match the guest session.' }
    $candidates = @($comparison.Candidates | Where-Object { $_.Path -ieq $SourcePath })
    if ($candidates.Count -ne 1) { throw 'System dump is not a unique new or changed candidate.' }
    $file = $candidates[0].File
    $index = [array]::IndexOf(@($After.Files | ForEach-Object Path), $file.Path)
    if ($index -lt 0) { throw 'System-dump candidate path is not in the inventory.' }
    $name = [IO.Path]::GetFileName($file.Path)
    if ([string]::IsNullOrWhiteSpace($name)) { throw 'System-dump candidate has no file name.' }
    if ($name.Length -gt 100) { $name = $name.Substring($name.Length - 100) }
    $destinationPath = [IO.Path]::Combine($RunDirectory, ('system-{0:D3}-{1}' -f $index, $name))
    try {
        $values = @(
            Invoke-CtsLogged -Operation 'PilotSystemDump:Copy' -Channel $GuestSession.Channel -Target $GuestSession.Target `
                -LogPath $GuestSession.LogPath -Action {
                $job = $null
                try {
                    $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotSystemDumpCopyScript `
                        -ArgumentList @($file.Path, $destinationPath, $file) -AsJob -ErrorAction Stop
                    if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'System-dump copy wait timed out.' }
                    if ($job.State -ne 'Completed') { throw "System-dump copy job ended in state '$($job.State)'." }
                    Receive-Job -Job $job -ErrorAction Stop
                }
                finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
            }
        )
        if ($values.Count -ne 1 -or (Get-CtsProp $values[0] 'SourcePath') -ine $file.Path -or
            (Get-CtsProp $values[0] 'DestinationPath') -ine $destinationPath -or
            (Get-CtsProp $values[0] 'Bytes') -ne $file.Bytes -or
            (Get-CtsProp $values[0] 'Sha256') -isnot [string] -or
            (Get-CtsProp $values[0] 'Sha256') -cnotmatch '^[0-9A-F]{64}$') {
            throw 'Invalid system-dump copy receipt.'
        }
        [pscustomobject]@{
            Target = $GuestSession.Target; Guest = $After.Guest; SourcePath = $file.Path
            DestinationPath = $destinationPath; Bytes = $file.Bytes; Sha256 = $values[0].Sha256
            CandidateKind = $candidates[0].Kind; BootChanged = $comparison.BootChanged
        }
    }
    catch { throw "System-dump copy outcome is unknown; do not retry into the same path: $($_.Exception.Message)" }
}

function Copy-CtsPilotSystemDumpToHost {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)]$Receipt,
        [Parameter(Mandatory)][string]$GuestRunDirectory,
        [Parameter(Mandatory)][string]$HostRunDirectory,
        [Parameter(Mandatory)][string]$TransferToken
    )
    Assert-CtsPilotGuardianDirectory -Directory $GuestRunDirectory
    Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
    if ($TransferToken -cnotmatch '^[0-9a-f]{32}$') { throw 'Invalid system-dump transfer token.' }
    $target = Get-CtsProp $GuestSession 'Target'
    $guest = Get-CtsProp $Receipt 'Guest'
    $path = Get-CtsProp $Receipt 'DestinationPath'
    $sourcePath = Get-CtsProp $Receipt 'SourcePath'
    $bytes = Get-CtsProp $Receipt 'Bytes'
    $hash = Get-CtsProp $Receipt 'Sha256'
    $kind = Get-CtsProp $Receipt 'CandidateKind'
    $bootChanged = Get-CtsProp $Receipt 'BootChanged'
    if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
        (Get-CtsProp $Receipt 'Target') -ine $target -or $guest -isnot [string] -or [string]::IsNullOrWhiteSpace($guest) -or
        $sourcePath -isnot [string] -or $sourcePath -notmatch '^[A-Za-z]:\\' -or
        $path -isnot [string] -or ($bytes -isnot [int] -and $bytes -isnot [long]) -or $bytes -le 0 -or
        $hash -isnot [string] -or $hash -cnotmatch '^[0-9A-F]{64}$' -or
        $kind -cnotin @('NewName', 'ChangedExisting') -or $bootChanged -isnot [bool]) {
        throw 'Invalid guest system-dump copy receipt.'
    }
    $name = [IO.Path]::GetFileName($path)
    if ($name -notmatch '^system-\d{3}-[^\\/:*?"<>|\x00-\x1f]+$' -or
        $path -ine [IO.Path]::Combine($GuestRunDirectory, $name)) {
        throw 'System-dump copy receipt does not match the guest run directory.'
    }
    $hostDirectory = New-CtsPilotHostRunDirectory -RootPath $HostRunDirectory -Token $TransferToken
    $hostPath = [IO.Path]::Combine($hostDirectory, $name)
    try {
        Copy-CtsPilotGuestFile -GuestSession $GuestSession -SourcePath $path -DestinationDirectory $hostDirectory
        $item = Get-Item -LiteralPath $hostPath -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Transferred system dump is not a regular file.'
        }
        $file = [IO.File]::Open($hostPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            if ($file.Length -ne $bytes) { throw 'Transferred system-dump length does not match.' }
            $actual = [BitConverter]::ToString($sha.ComputeHash($file)).Replace('-', '')
            if ($actual -cne $hash) { throw 'Transferred system-dump hash does not match.' }
        }
        finally { $sha.Dispose(); $file.Dispose() }
        [pscustomobject]@{
            Target = $target; Guest = $guest; SourcePath = $sourcePath; GuestPath = $path
            HostPath = $hostPath; Bytes = $bytes; Sha256 = $hash
            CandidateKind = $kind; BootChanged = $bootChanged
        }
    }
    catch { throw "System-dump transfer outcome is unknown; preserve '$hostDirectory' and do not retry with the same token: $($_.Exception.Message)" }
}

function Invoke-CtsPilotSystemDumpCleanup {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)]$Before,
        [Parameter(Mandatory)][string]$GuestRunDirectory,
        [Parameter(Mandatory)][string]$HostRunDirectory,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    Assert-CtsPilotGuardianDirectory -Directory $GuestRunDirectory
    Assert-CtsPilotHostDirectory -Directory $HostRunDirectory
    Assert-CtsPilotSystemDumpInventory -Inventory $Before
    if ((Get-CtsProp $GuestSession 'Target') -ine $Before.Target) { throw 'System-dump baseline does not match the guest session.' }
    $guestRunPath = [IO.Path]::GetFullPath($GuestRunDirectory).TrimEnd('\')
    foreach ($path in $Before.Paths) {
        if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($path)).TrimEnd('\') -ieq $guestRunPath) {
            throw 'System-dump source and guest run directory must be distinct.'
        }
    }
    $result = [pscustomobject]@{
        Outcome = 'Incomplete'; Before = $Before; After = $null; Comparison = $null
        Copies = [Collections.Generic.List[object]]::new(); Error = $null
    }
    try {
        $result.After = Get-CtsPilotSystemDumpInventory -GuestSession $GuestSession -Paths $Before.Paths -TimeoutSeconds $TimeoutSeconds
        $result.Comparison = Compare-CtsPilotSystemDumpInventory -Before $Before -After $result.After
    }
    catch {
        $result.Error = "System-dump final inventory or comparison is unknown: $($_.Exception.Message)"
        return $result
    }
    foreach ($candidate in $result.Comparison.Candidates) {
        $transferToken = [guid]::NewGuid().ToString('N')
        $copy = [pscustomobject]@{
            SourcePath = $candidate.Path; Kind = $candidate.Kind
            GuestPath = $null; HostDirectory = [IO.Path]::Combine($HostRunDirectory, "pilot-$transferToken")
            TransferToken = $transferToken; Outcome = 'NotAttempted'
            GuestReceipt = $null; HostReceipt = $null; Error = $null
        }
        $result.Copies.Add($copy)
        try {
            $copy.GuestReceipt = Copy-CtsPilotSystemDumpCandidate -GuestSession $GuestSession -Before $Before `
                -After $result.After -SourcePath $candidate.Path -RunDirectory $GuestRunDirectory -TimeoutSeconds $TimeoutSeconds
            $copy.GuestPath = $copy.GuestReceipt.DestinationPath
            $copy.Outcome = 'GuestCopied'
        }
        catch { $copy.Outcome = 'GuestCopyUnknown'; $copy.Error = $_.Exception.Message; continue }
        try {
            $copy.HostReceipt = Copy-CtsPilotSystemDumpToHost -GuestSession $GuestSession -Receipt $copy.GuestReceipt `
                -GuestRunDirectory $GuestRunDirectory -HostRunDirectory $HostRunDirectory -TransferToken $transferToken
            $copy.Outcome = 'Transferred'
        }
        catch { $copy.Outcome = 'HostTransferUnknown'; $copy.Error = $_.Exception.Message }
    }
    if (-not $result.Comparison.BootChanged -and @($result.Comparison.Ambiguous).Count -eq 0 -and
        @($result.Copies | Where-Object Outcome -ne 'Transferred').Count -eq 0) {
        $result.Outcome = 'Completed'
    }
    return $result
}
