# Checks captured and live binary evidence; neither check authorizes a workload.

function Assert-CtsPilotBinaryIdentity {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256
    )
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path -match '[\s"<>|?*\x00-\x1f]' -or
        $Path.Substring(2) -match ':' -or
        @($Path.Substring(3).Split('\') | Where-Object { $_ -eq '.' -or $_ -eq '..' }).Count -gt 0 -or
        [IO.Path]::GetExtension($Path) -ine '.exe') {
        throw 'Pilot executable must be an absolute local executable path without whitespace or dot segments.'
    }
    if ($ExpectedSha256 -notmatch '^[0-9a-fA-F]{64}$') { throw 'Expected SHA-256 must contain 64 hexadecimal characters.' }
}

function Test-CtsPilotBinarySnapshot {
    param(
        [Parameter(Mandatory)]$Device,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256
    )
    Assert-CtsPilotBinaryIdentity -Path $Path -ExpectedSha256 $ExpectedSha256
    $inventory = Get-CtsProp $Device 'inventory'
    $sections = Get-CtsProp $inventory 'sections'
    $tools = Get-CtsProp $sections 'tools'
    if ((Get-CtsProp $Device 'role') -ine 'guest' -or (Get-CtsProp $Device 'status') -ne 'complete' -or
        (Get-CtsProp $tools 'status') -ne 'ok') {
        'Guest tool inventory is unavailable or incomplete'
        return
    }
    $entries = @(@(Get-CtsProp $tools 'data') | Where-Object { (Get-CtsProp $_ 'path') -ieq $Path })
    if ($entries.Count -ne 1) {
        'Expected executable was not recorded exactly once'
        return
    }
    $entry = $entries[0]
    $size = Get-CtsProp $entry 'bytes'
    $hash = Get-CtsProp $entry 'sha256'
    if ((Get-CtsProp $entry 'present') -isnot [bool] -or -not (Get-CtsProp $entry 'present') -or
        ($size -isnot [int] -and $size -isnot [long]) -or $size -le 0 -or
        $hash -isnot [string] -or $hash -notmatch '^[0-9a-fA-F]{64}$') {
        'Executable inventory is missing or invalid'
    }
    elseif ($hash -ine $ExpectedSha256) {
        'Executable SHA-256 does not match'
    }
}

$script:CtsPilotLiveBinaryScript = {
    param([string]$Path)
    $ErrorActionPreference = 'Stop'
    $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $length = $stream.Length
        $hash = (Get-FileHash -InputStream $stream -Algorithm SHA256 -ErrorAction Stop).Hash
        [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME
            Path = $Path
            Bytes = $length
            Sha256 = $hash
        }
    }
    finally {
        $stream.Dispose()
    }
}

function Get-CtsPilotLiveBinary {
    <#
    .SYNOPSIS
    Verifies a guest's live executable identity without starting it.
    .DESCRIPTION
    Reads the file over an existing PowerShell Direct session and checks the guest
    computer name and caller-approved hash. This observation does not authorize a run.
    The wait timeout does not bound remote submission or job cleanup.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$ExpectedComputerName,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][ValidateRange(1, 2147483647)][int]$TimeoutSeconds
    )
    Assert-CtsPilotBinaryIdentity -Path $Path -ExpectedSha256 $ExpectedSha256
    $target = Get-CtsProp $GuestSession 'Target'
    $vmName = Get-CtsProp $GuestSession 'VMName'
    $session = Get-CtsProp $GuestSession 'Session'
    if ((Get-CtsProp $GuestSession 'Channel') -cne 'Direct' -or
        $target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
        $vmName -isnot [string] -or $target -ine $vmName -or $null -eq $session -or
        [string]::IsNullOrWhiteSpace($ExpectedComputerName)) {
        throw 'A named PowerShell Direct guest session and expected computer name are required.'
    }

    $started = [DateTime]::UtcNow
    $job = $null
    try {
        $job = Invoke-Command -Session $session -ScriptBlock $script:CtsPilotLiveBinaryScript -ArgumentList $Path -AsJob -ErrorAction Stop
        if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) {
            throw "Guest executable probe timed out after $TimeoutSeconds seconds."
        }
        if ($job.State -ne 'Completed') { throw "Guest executable probe ended in state '$($job.State)'." }
        $samples = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($samples.Count -ne 1) { throw 'Guest executable probe did not return exactly one sample.' }
        $sample = $samples[0]
        $bytes = Get-CtsProp $sample 'Bytes'
        if ((Get-CtsProp $sample 'ComputerName') -ine $ExpectedComputerName -or
            (Get-CtsProp $sample 'Path') -ine $Path -or
            ($bytes -isnot [int] -and $bytes -isnot [long]) -or $bytes -le 0 -or
            (Get-CtsProp $sample 'Sha256') -ine $ExpectedSha256) {
            throw 'Guest executable identity, size, path, or SHA-256 does not match the approved values.'
        }
        [pscustomobject]@{
            VMName = $vmName
            ComputerName = Get-CtsProp $sample 'ComputerName'
            Path = $Path
            Bytes = $bytes
            Sha256 = Get-CtsProp $sample 'Sha256'
            StartUtc = $started.ToString('o')
            EndUtc = [DateTime]::UtcNow.ToString('o')
            WorkloadAuthorized = $false
        }
    }
    finally {
        if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    }
}

$script:CtsPilotBinaryPinScript = {
    param($Action, $Token, $Path, $ExpectedSha256)
    $ErrorActionPreference = 'Stop'
    if ($Token -cnotmatch '^[0-9a-f]{32}$') { throw 'Invalid binary pin token.' }
    $pins = Get-Variable -Name CtsPilotPinnedBinaries -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    if ($null -eq $pins) {
        $pins = @{}
        Set-Variable -Name CtsPilotPinnedBinaries -Scope Global -Value $pins
    }
    if ($pins -isnot [hashtable]) { throw 'Invalid binary pin registry.' }
    if ($Action -ceq 'Release') {
        if (-not $pins.ContainsKey($Token)) { throw 'Binary pin is not held in this session.' }
        $pins[$Token].Dispose()
        $pins.Remove($Token)
        return
    }
    if ($Action -cne 'Pin' -or $pins.ContainsKey($Token)) { throw 'Invalid or duplicate binary pin request.' }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $kept = $false
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
        finally { $sha.Dispose() }
        if ($stream.Length -le 0 -or $hash -cne $ExpectedSha256) { throw 'Binary pin hash or size does not match.' }
        $pins[$Token] = $stream
        $kept = $true
        [pscustomobject]@{ Guest = $env:COMPUTERNAME; Path = $Path; Token = $Token; Bytes = $stream.Length; Sha256 = $hash }
    }
    finally { if (-not $kept) { $stream.Dispose() } }
}

function Invoke-CtsPilotBinaryPin {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][ValidateSet('Pin', 'Release')][string]$Action,
        [Parameter(Mandatory)][string]$Token,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [Parameter(Mandatory)][string]$ExpectedGuest,
        [Parameter(Mandatory)][ValidateRange(1, 600)][int]$TimeoutSeconds
    )
    Assert-CtsPilotBinaryIdentity -Path $Path -ExpectedSha256 $ExpectedSha256
    $target = Get-CtsProp $GuestSession 'Target'
    if ($Token -cnotmatch '^[0-9a-f]{32}$' -or [string]::IsNullOrWhiteSpace($ExpectedGuest) -or
        (Get-CtsProp $GuestSession 'Channel') -cne 'Direct' -or
        $target -isnot [string] -or [string]::IsNullOrWhiteSpace($target) -or
        (Get-CtsProp $GuestSession 'VMName') -ine $target -or
        $null -eq (Get-CtsProp $GuestSession 'Session')) {
        throw 'Binary pin requires a token and named PowerShell Direct session.'
    }
    $job = $null
    try {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotBinaryPinScript `
            -ArgumentList @($Action, $Token, $Path, $ExpectedSha256.ToUpperInvariant()) -AsJob -ErrorAction Stop
        if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) { throw 'Binary pin operation timed out.' }
        if ($job.State -ne 'Completed') { throw "Binary pin operation ended in state '$($job.State)'." }
        $results = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($Action -ceq 'Pin') {
            $bytes = if ($results.Count -eq 1) { Get-CtsProp $results[0] 'Bytes' } else { $null }
            if ($results.Count -ne 1 -or (Get-CtsProp $results[0] 'Guest') -ine $ExpectedGuest -or
                (Get-CtsProp $results[0] 'Path') -ine $Path -or (Get-CtsProp $results[0] 'Token') -cne $Token -or
                (Get-CtsProp $results[0] 'Sha256') -cne $ExpectedSha256.ToUpperInvariant() -or
                ($bytes -isnot [int] -and $bytes -isnot [long]) -or $bytes -le 0) {
                throw 'Binary pin receipt did not match the approved guest, path, token, and hash.'
            }
            return $results[0]
        }
        if ($results.Count -ne 0) { throw 'Binary pin release returned an unexpected receipt.' }
    }
    finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
}
