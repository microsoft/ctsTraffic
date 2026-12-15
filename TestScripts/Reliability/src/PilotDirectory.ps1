# Reserve an empty run directory without adopting an existing path.

function Assert-CtsPilotHostDirectorySyntax {
    param([Parameter(Mandatory)][string]$Directory)
    if ($Directory -notmatch '\A[A-Z]:\\[A-Z0-9_.-]+(?:\\[A-Z0-9_.-]+)*\z' -or
        $Directory.Substring(3) -match '(?:\.(?:\\|$)|(?:^|\\)(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|\\|$))') {
        throw 'Pilot host directory must be an unambiguous absolute drive-letter directory.'
    }
}

function Get-CtsPilotHostDosTarget {
    param([Parameter(Mandatory)][string]$Drive)

    if (-not ('CtsReliability.PilotHostDriveNative' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;
namespace CtsReliability {
    public static class PilotHostDriveNative {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern uint QueryDosDevice(string name, StringBuilder target, uint capacity);
    }
}
'@
    }
    $target = [Text.StringBuilder]::new(4096)
    if ([CtsReliability.PilotHostDriveNative]::QueryDosDevice($Drive, $target, $target.Capacity) -eq 0) {
        throw "Cannot inspect pilot host drive mapping for '$Drive'."
    }
    return ($target.ToString().Split([char]0))[0]
}

function Assert-CtsPilotHostDirectory {
    param([Parameter(Mandatory)][string]$Directory)
    Assert-CtsPilotHostDirectorySyntax -Directory $Directory
    $resolved = Resolve-CtsClockValidationLocalPath -Path $Directory
    if ($resolved -ine $Directory -or [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Directory)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Pilot host directory must be on the specified local fixed drive.'
    }
    if ((Get-CtsPilotHostDosTarget -Drive $Directory.Substring(0, 2)) -notmatch '\A\\Device\\HarddiskVolume[0-9]+\z') {
        throw 'Pilot host directory cannot use a substituted or otherwise unsupported drive mapping.'
    }
    if (-not [IO.Directory]::Exists($Directory)) { throw "Pilot host directory does not exist: '$Directory'." }
    $root = [IO.Path]::GetPathRoot($Directory)
    $volume = Get-CtsClockValidationPathIdentity -Path $root -Directory
    $identity = Get-CtsClockValidationPathIdentity -Path $Directory -Directory
    if ($volume -notmatch '\A\\\\\?\\Volume\{[0-9a-f-]{36}\}\z' -or
        $identity -ine "$volume\$($Directory.Substring(3))") {
        throw 'Pilot host directory cannot use a substituted drive or an aliased path.'
    }
}

$script:CtsPilotDirectoryScript = {
    param($RootPath, $Token)

    $ErrorActionPreference = 'Stop'
    if ($Token -notmatch '^[0-9a-f]{32}$') { throw 'Invalid pilot directory token.' }
    if ($RootPath -notmatch '^[A-Za-z]:\\' -or $RootPath -match '[\s"<>|?*\x00-\x1f]' -or
        $RootPath.Substring(2) -match ':' -or
        @($RootPath.Substring(3).Split('\') | Where-Object { $_ -eq '.' -or $_ -eq '..' }).Count -gt 0) {
        throw 'Pilot root must be an absolute local path without whitespace, quotes, wildcards, or dot segments.'
    }

    if (-not ('CtsReliability.PilotDirectoryNative' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace CtsReliability {
    public static class PilotDirectoryNative {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool CreateDirectoryW(string path, IntPtr securityAttributes);
    }
}
'@
    }
    for ($parent = Get-Item -LiteralPath $RootPath -Force -ErrorAction Stop; $null -ne $parent; $parent = $parent.Parent) {
        if ($parent -isnot [IO.DirectoryInfo] -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Pilot directory parent must be an existing directory without reparse points.'
        }
    }
    $path = [IO.Path]::Combine($RootPath, "pilot-$Token")
    if (-not [CtsReliability.PilotDirectoryNative]::CreateDirectoryW($path, [IntPtr]::Zero)) {
        $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($code -eq 183) { throw "Pilot directory already exists: $path" }
        throw [System.ComponentModel.Win32Exception]::new($code, "Could not create pilot directory: $path")
    }
    return $path
}

function New-CtsPilotRunDirectory {
    param(
        [Parameter(Mandatory)]$GuestSession,
        [Parameter(Mandatory)][string]$RootPath,
        [Parameter(Mandatory)][string]$Token
    )
    Invoke-CtsGuestCommand -GuestSession $GuestSession -ScriptBlock $script:CtsPilotDirectoryScript `
        -ArgumentList @($RootPath, $Token) -Operation 'PilotDirectory:Create'
}
