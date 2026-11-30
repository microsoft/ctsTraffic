# Read-only crash-capture readiness; this does not authorize or start a workload.

$script:CtsPilotCrashCaptureScript = {
    $ErrorActionPreference = 'Stop'
    $bootBefore = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
    $crash = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -ErrorAction Stop
    $computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $disk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction Stop
    $settings = @(Get-CimInstance Win32_PageFileSetting -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; InitialMB = [long]$_.InitialSize; MaximumMB = [long]$_.MaximumSize }
    })
    $active = @(Get-CimInstance Win32_PageFileUsage -ErrorAction Stop | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; AllocatedMB = [long]$_.AllocatedBaseSize }
    })
    $bootAfter = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime.ToUniversalTime().ToString('o')
    [pscustomobject]@{
        Guest = $env:COMPUTERNAME; BootBeforeUtc = $bootBefore; BootAfterUtc = $bootAfter
        CrashDumpEnabled = $crash.CrashDumpEnabled; DumpFile = $crash.DumpFile
        AutoReboot = $crash.AutoReboot; NMICrashDump = $crash.NMICrashDump
        TotalMemoryBytes = [long]$computer.TotalPhysicalMemory; FreeDiskBytes = [long]$disk.FreeSpace
        AutomaticManagedPagefile = $computer.AutomaticManagedPagefile
        PageFileSettings = $settings; ActivePageFiles = $active
    }
}

function Get-CtsPilotCrashCaptureSample {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][ValidateRange(1, 2147483647)][int]$TimeoutSeconds
    )
    $job = $null
    try {
        $job = Invoke-Command -Session $GuestSession.Session -ScriptBlock $script:CtsPilotCrashCaptureScript -AsJob -ErrorAction Stop
        if ($null -eq (Wait-Job -Job $job -Timeout $TimeoutSeconds -ErrorAction Stop)) {
            throw 'Crash-capture probe timed out.'
        }
        if ($job.State -ne 'Completed') { throw "Crash-capture probe ended in state '$($job.State)'." }
        $samples = @(Receive-Job -Job $job -ErrorAction Stop)
        if ($samples.Count -ne 1) { throw 'Crash-capture probe did not return exactly one sample.' }
        return $samples[0]
    }
    finally { if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue } }
}

function Test-CtsPilotCrashCaptureSample {
    param([Parameter(Mandatory)]$Sample, [Parameter(Mandatory)]$GuestSample)
    if ((Get-CtsProp $Sample 'Guest') -isnot [string] -or
        (Get-CtsProp $Sample 'Guest') -ine (Get-CtsProp $GuestSample 'Guest')) {
        'Crash-capture guest identity does not match the live guest'
    }
    $expectedBoot = [DateTimeOffset]::MinValue
    $before = [DateTimeOffset]::MinValue
    $after = [DateTimeOffset]::MinValue
    $expectedText = Get-CtsProp $GuestSample 'BootUtc'
    $beforeText = Get-CtsProp $Sample 'BootBeforeUtc'
    $afterText = Get-CtsProp $Sample 'BootAfterUtc'
    if ($expectedText -isnot [string] -or $expectedText -notmatch 'Z$' -or
        $beforeText -isnot [string] -or $beforeText -notmatch 'Z$' -or
        $afterText -isnot [string] -or $afterText -notmatch 'Z$' -or
        -not [DateTimeOffset]::TryParse($expectedText, [ref]$expectedBoot) -or
        -not [DateTimeOffset]::TryParse($beforeText, [ref]$before) -or
        -not [DateTimeOffset]::TryParse($afterText, [ref]$after) -or
        $before -ne $expectedBoot -or $after -ne $expectedBoot) {
        'Crash-capture boot identity is missing or changed'
    }
    foreach ($field in 'CrashDumpEnabled', 'AutoReboot', 'NMICrashDump') {
        $value = Get-CtsProp $Sample $field
        if (($value -isnot [int] -and $value -isnot [long]) -or $value -ne 1) {
            "Crash-capture $field must be enabled"
        }
    }
    if ((Get-CtsProp $Sample 'DumpFile') -isnot [string] -or
        (Get-CtsProp $Sample 'DumpFile') -ine 'C:\Windows\MEMORY.DMP') {
        'Crash-capture dump path must be C:\Windows\MEMORY.DMP'
    }
    $memory = Get-CtsProp $Sample 'TotalMemoryBytes'
    $free = Get-CtsProp $Sample 'FreeDiskBytes'
    if (($memory -isnot [int] -and $memory -isnot [long]) -or $memory -le 0 -or
        $memory -gt ([long]::MaxValue - 1GB) / 2) {
        'Crash-capture total memory is missing or invalid'
        return
    }
    if (($free -isnot [int] -and $free -isnot [long]) -or $free -lt (2 * $memory + 1GB)) {
        'Crash-capture guest disk lacks space for a dump, guest copy, and 1 GiB margin'
    }
    $configured = @((Get-CtsProp $Sample 'PageFileSettings') | Where-Object { (Get-CtsProp $_ 'Name') -ieq 'C:\pagefile.sys' })
    $active = @((Get-CtsProp $Sample 'ActivePageFiles') | Where-Object { (Get-CtsProp $_ 'Name') -ieq 'C:\pagefile.sys' })
    $required = $memory + 1GB
    $configuredSize = if ($configured.Count -eq 1) { Get-CtsProp $configured[0] 'InitialMB' } else { $null }
    $maximumSize = if ($configured.Count -eq 1) { Get-CtsProp $configured[0] 'MaximumMB' } else { $null }
    $activeSize = if ($active.Count -eq 1) { Get-CtsProp $active[0] 'AllocatedMB' } else { $null }
    if ((Get-CtsProp $Sample 'AutomaticManagedPagefile') -isnot [bool] -or
        (Get-CtsProp $Sample 'AutomaticManagedPagefile') -or
        ($configuredSize -isnot [int] -and $configuredSize -isnot [long]) -or
        ($maximumSize -isnot [int] -and $maximumSize -isnot [long]) -or
        ($activeSize -isnot [int] -and $activeSize -isnot [long]) -or
        $configuredSize -lt 0 -or $maximumSize -lt $configuredSize -or $activeSize -lt 0 -or
        $configuredSize -lt ($required / 1MB) -or $activeSize -lt ($required / 1MB)) {
        'Crash-capture configured and active C:\pagefile.sys must each cover memory plus 1 GiB'
    }
}

function Get-CtsPilotCrashCaptureHostFreeBytes {
    param([Parameter(Mandatory)][string]$OutputDirectory)
    $item = Get-Item -LiteralPath $OutputDirectory -ErrorAction Stop
    if (-not $item.PSIsContainer) { throw 'Host evidence path is not a directory.' }
    $root = [IO.Path]::GetPathRoot($item.FullName)
    if ($root -notmatch '^[A-Za-z]:\\$') { throw 'Host evidence directory must be on a local drive.' }
    for ($directory = $item; $null -ne $directory; $directory = $directory.Parent) {
        if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Host evidence directory cannot traverse a reparse point.'
        }
    }
    $drive = [IO.DriveInfo]::new($root)
    if ($drive.DriveType -notin @([IO.DriveType]::Fixed, [IO.DriveType]::Removable)) {
        throw 'Host evidence directory must be on a local drive.'
    }
    return [long]$drive.AvailableFreeSpace
}
