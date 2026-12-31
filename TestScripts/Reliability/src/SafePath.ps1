#Requires -Version 5.1
<#
Purpose:
    Dot-sourced helper library for safe names, contained paths and pinned file handles in the ctsTraffic
    reliability lab. Ids, run ids, instance ids and every path segment derived from them are checked with
    Get-CtsPathSegmentProblem / Assert-CtsSafePathSegment; Resolve-CtsContainedPath builds a canonical path under
    a lab root; Open-CtsPinnedFile opens a file ONCE with a share mode that blocks writers and deleters, reads
    and hashes the bytes through that same handle, and exposes Length and Sha256 so the bytes that are parsed
    are the bytes that were approved. Assert-CtsPinnedFile re-checks the handle at use and Close-CtsPinnedFile
    releases it. Nothing re-opens a pinned file by name. Functions: Get-CtsPathSegmentProblem,
    Assert-CtsSafePathSegment, Resolve-CtsContainedPath, Open-CtsPinnedFile, Assert-CtsPinnedFile,
    Close-CtsPinnedFile.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows; compatible with Set-StrictMode -Version Latest.
    - Open-CtsPinnedFile and Assert-CtsPinnedFile compile a small C# type (CtsReliability.PinnedFileNative)
      with Add-Type on first use, which needs FullLanguage mode. The C# stays within C# 5 for Windows PowerShell 5.1.
    - Paths are local, drive-letter, canonical, long-name paths (no 8.3 aliases, no UNC, no \\?\ or device prefix).
    - Loaded as part of CtsReliability.psm1; uses Format-CtsMessageValue (Lab.ps1) and Get-CtsBytesSha256
      (CanonicalJson.ps1) at call time. The source is ASCII only.

Post-conditions:
    - Dot-sourcing defines functions and constants only. Get-CtsPathSegmentProblem, Assert-CtsSafePathSegment
      and Resolve-CtsContainedPath create, change and lock nothing; they only read file attributes.
    - Open-CtsPinnedFile leaves one read handle open (FileShare.Read: no other writer, no delete or rename of the
      file or an ancestor directory entry while it is open) until Close-CtsPinnedFile; on any failure it closes the
      handle before throwing. The pinned file is never modified.
    - Hard links are not detected: a file with several names is pinned like any other file (its identity is the file
      ID). The share mode blocks writers through every name, but nothing reports that other names exist.
    - Invalid names and paths throw System.ArgumentException; a reparse point, a changed identity or a hash
      mismatch throws System.InvalidOperationException; a file that is locked for writing throws System.IO.IOException.
#>

# Windows reserved device names (with or without an extension): CON, PRN, AUX, NUL, CONIN$, CONOUT$, COM1-9, LPT1-9
# and the superscript digits (U+00B9, U+00B2, U+00B3) that current Windows also reserves.
$script:CtsReservedDeviceNamePattern = '^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9\u00b9\u00b2\u00b3])$'
$script:CtsPinnedFileMaxBytesDefault = 64MB
# Invisible Unicode characters refused in a path segment, as fixed lists so both editions behave alike (the runtime
# category tables differ between pwsh 7 and Windows PowerShell 5.1): C1 controls U+0080-U+009F, the format characters
# (category Cf, Unicode 15), and the line and paragraph separators U+2028 and U+2029 (Zl, Zp).
$script:CtsInvisibleBmpPattern = '[\u0080-\u009f\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]'
$script:CtsInvisibleAstralRanges = @(
    @(0x110BD, 0x110BD), @(0x110CD, 0x110CD), @(0x13430, 0x1343F), @(0x1BCA0, 0x1BCA3), @(0x1D173, 0x1D17A), @(0xE0001, 0xE0001), @(0xE0020, 0xE007F)
)

function Get-CtsPathSegmentProblem {
    # Returns $null when Name is a safe single path segment, otherwise the reason. Rejected: empty, '.' and '..',
    # separators, ':' (drive and alternate data streams), wildcards and the characters " < > | ?, control characters
    # (U+0000..U+001F and DEL U+007F), C1 controls, Unicode format characters and the line and paragraph separators
    # (fixed lists, see above), '~' (8.3 short-name forms), a leading space, a trailing dot or space, reserved device
    # names with or without an extension, and a name longer than 255 UTF-16 characters (the NTFS component limit).
    # Ordinary letters, digits, punctuation and a no-break space inside a name are accepted.
    param([AllowNull()][AllowEmptyString()][string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return 'it is empty' }
    if ($Name.Length -gt 255) { return 'it is longer than 255 characters' }
    if ($Name -eq '.' -or $Name -eq '..') { return 'it is a relative path segment' }
    if ($Name -match '[\x00-\x1f\x7f]') { return 'it contains a control character' }
    if ($Name -match $script:CtsInvisibleBmpPattern) { return 'it contains an invisible control, format or line-separator character' }
    for ($i = 0; $i -lt $Name.Length - 1; $i++) {
        if ([char]::IsHighSurrogate($Name[$i]) -and [char]::IsLowSurrogate($Name[$i + 1])) {
            $codePoint = [char]::ConvertToUtf32($Name[$i], $Name[$i + 1])
            foreach ($range in $script:CtsInvisibleAstralRanges) {
                if ($codePoint -ge $range[0] -and $codePoint -le $range[1]) { return 'it contains an invisible control, format or line-separator character' }
            }
            $i++
        }
    }
    if ($Name -match '[\\/:*?"<>|]') { return 'it contains a path separator, drive, stream or wildcard character' }
    if ($Name.Contains('~')) { return "it contains '~' (8.3 short-name form)" }
    if ($Name -match '[. ]$') { return 'it ends with a dot or a space' }
    if ($Name[0] -eq ' ') { return 'it starts with a space' }
    $device = $Name.Split('.')[0].TrimEnd(' ')
    if ($device -match $script:CtsReservedDeviceNamePattern) { return 'it is a reserved device name' }
    return $null
}

function Assert-CtsSafePathSegment {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Name, [string]$Label = 'path segment')
    $problem = Get-CtsPathSegmentProblem -Name $Name
    if ($problem) { throw [System.ArgumentException]::new("The $Label '$(Format-CtsMessageValue $Name)' is not a safe path segment: $problem.") }
}

function Assert-CtsCanonicalLocalPath {
    # The path must be a drive-letter path, exactly as GetFullPath would write it, with only safe segments.
    param([string]$Path, [string]$Label)
    if ($Path -notmatch '^[A-Za-z]:\\[^\\]') { throw [System.ArgumentException]::new("The $Label '$(Format-CtsMessageValue $Path)' must be an absolute local drive path.") }
    foreach ($segment in $Path.Substring(3).TrimEnd('\').Split('\')) { Assert-CtsSafePathSegment -Name $segment -Label "$Label segment" }
    if ([System.IO.Path]::GetFullPath($Path).TrimEnd('\') -cne $Path.TrimEnd('\')) {
        throw [System.ArgumentException]::new("The $Label '$(Format-CtsMessageValue $Path)' is not in canonical form.")
    }
}

function Assert-CtsNoReparsePoint {
    # Fails closed on a reparse point at ANY ancestor of Root (every directory from the first level under the drive
    # root, which is excluded), at Root, and at every existing directory or file below Root down to Path; a missing
    # tail below Root is allowed, but Root and its ancestors must exist.
    param([string]$Root, [string]$Path)
    $ancestor = ''
    $parts = $Root.Substring(3).Split('\')
    for ($i = 0; $i -lt $parts.Count - 1; $i++) {
        $ancestor = if ($i -eq 0) { $Root.Substring(0, 3) + $parts[0] } else { $ancestor + '\' + $parts[$i] }
        if (([System.IO.File]::GetAttributes($ancestor) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw [System.InvalidOperationException]::new("The path '$(Format-CtsMessageValue $Path)' is not trusted: its ancestor directory '$(Format-CtsMessageValue $ancestor)' is a reparse point (junction or symbolic link), and a reparse point at any ancestor of the root is refused.")
        }
    }
    $current = $Root
    $remaining = @(if ($Path.Length -gt $Root.Length) { $Path.Substring($Root.Length + 1).Split('\') })
    for ($i = -1; $i -lt $remaining.Count; $i++) {
        if ($i -ge 0) { $current = $current + '\' + $remaining[$i] }
        try { $attributes = [System.IO.File]::GetAttributes($current) }
        catch [System.IO.FileNotFoundException] { if ($i -lt 0) { throw }; return }
        catch [System.IO.DirectoryNotFoundException] { if ($i -lt 0) { throw }; return }
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw [System.InvalidOperationException]::new("The path '$(Format-CtsMessageValue $current)' is a reparse point (junction or symbolic link).")
        }
    }
}

function Resolve-CtsContainedPath {
    <#
    .SYNOPSIS
    Returns the canonical path of RelativePath under Root, or throws.
    .DESCRIPTION
    Root must be an existing canonical local directory with safe segments and no reparse point. RelativePath is a
    backslash-separated list of safe segments (empty returns Root); '..', '.', separators inside a segment, drive
    and stream colons, 8.3 aliases and device names are rejected. Root itself, every ancestor of Root (up to but
    excluding the drive root) and every existing directory below it must not be a reparse point; the failure is
    System.InvalidOperationException naming the offending directory. The result is a string only: it is a pre-check,
    and a file's final identity is established by Open-CtsPinnedFile on the handle.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [AllowEmptyString()][string]$RelativePath = ''
    )
    Assert-CtsCanonicalLocalPath -Path $Root -Label 'root'
    $rootPath = $Root.TrimEnd('\')
    $full = $rootPath
    if ($RelativePath.Length -gt 0) {
        foreach ($segment in $RelativePath.Split('\')) {
            Assert-CtsSafePathSegment -Name $segment -Label 'relative path segment'
            $full = $full + '\' + $segment
        }
    }
    Assert-CtsNoReparsePoint -Root $rootPath -Path $full
    if (([System.IO.File]::GetAttributes($rootPath) -band [System.IO.FileAttributes]::Directory) -eq 0) {
        throw [System.ArgumentException]::new("The root '$(Format-CtsMessageValue $Root)' is not a directory.")
    }
    return $full
}

function Initialize-CtsPinnedFileNative {
    if ('CtsReliability.PinnedFileNative' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability {
    public sealed class PinnedFileState {
        public string FinalPath;
        public string Identity;
        public uint Attributes;
        public long Size;
    }

    public static class PinnedFileNative {
        [StructLayout(LayoutKind.Sequential)]
        private struct ByHandleFileInformation {
            public uint FileAttributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
            public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleFileInformation information);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int informationClass, byte[] buffer, uint size);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);

        public static PinnedFileState Inspect(SafeFileHandle handle) {
            ByHandleFileInformation info;
            if (!GetFileInformationByHandle(handle, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var state = new PinnedFileState();
            state.Attributes = info.FileAttributes;
            state.Size = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;

            // FileIdInfo (18): 64-bit volume serial plus 128-bit file id; older id (volume serial, file index) as fallback.
            var id = new byte[24];
            if (GetFileInformationByHandleEx(handle, 18, id, (uint)id.Length)) state.Identity = BitConverter.ToString(id);
            else state.Identity = info.VolumeSerialNumber.ToString("x8") + "-" + info.FileIndexHigh.ToString("x8") + info.FileIndexLow.ToString("x8");

            // Normalized DOS-form final path (flags 0): resolves links, 8.3 aliases and case to the on-disk name.
            var name = new StringBuilder(512);
            uint length = GetFinalPathNameByHandleW(handle, name, (uint)name.Capacity, 0);
            if (length == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (length >= name.Capacity) {
                name = new StringBuilder((int)length + 1);
                length = GetFinalPathNameByHandleW(handle, name, (uint)name.Capacity, 0);
                if (length == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            string text = name.ToString();
            if (text.StartsWith("\\\\?\\UNC\\", StringComparison.Ordinal)) text = "\\\\" + text.Substring(8);
            else if (text.StartsWith("\\\\?\\", StringComparison.Ordinal)) text = text.Substring(4);
            state.FinalPath = text;
            return state;
        }
    }
}
'@
}

function Read-CtsPinnedStream {
    # Reads the whole stream from its start through the handle that is already open.
    param([System.IO.FileStream]$Stream, [long]$Length)
    $null = $Stream.Seek(0, [System.IO.SeekOrigin]::Begin)
    $bytes = [byte[]]::new([int]$Length)
    $offset = 0
    while ($offset -lt $bytes.Length) {
        $read = $Stream.Read($bytes, $offset, $bytes.Length - $offset)
        if ($read -le 0) { throw [System.InvalidOperationException]::new('The pinned file ended before its recorded length.') }
        $offset += $read
    }
    if ($Stream.Read([byte[]]::new(1), 0, 1) -ne 0) { throw [System.InvalidOperationException]::new('The pinned file is longer than its recorded length.') }
    return , $bytes
}

function Open-CtsPinnedFile {
    <#
    .SYNOPSIS
    Opens a file once, pinned against writers and deleters, and returns its bytes, length and SHA-256 from that handle.
    .DESCRIPTION
    ByPath: -Path is an absolute canonical local path; no ancestor directory (below the drive root) and no component
    may be a reparse point. Contained: -Root and -RelativePath go through
    Resolve-CtsContainedPath. The file is opened read-only with FileShare.Read (no FILE_SHARE_WRITE or
    FILE_SHARE_DELETE), then the handle's normalized final path must equal the requested path (case-insensitively),
    which rejects a reparse point at the leaf or on any ancestor and any 8.3 alias; a directory cannot be opened.
    The whole file is read and hashed through the same handle (limit -MaxBytes, default 64 MiB). -ExpectedSha256
    makes a mismatch throw and close the handle. The result has PSTypeName CtsReliability.PinnedFile and members
    Path, FinalPath, Length, Sha256 (lower-case hex), Bytes, Identity and Stream; pass it to Assert-CtsPinnedFile at
    each use and to Close-CtsPinnedFile when done. Do not open the same path again to "re-read" it.
    #>
    [CmdletBinding(DefaultParameterSetName = 'ByPath')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByPath')][string]$Path,
        [Parameter(Mandatory, ParameterSetName = 'Contained')][string]$Root,
        [Parameter(Mandatory, ParameterSetName = 'Contained')][string]$RelativePath,
        [string]$ExpectedSha256,
        [ValidateRange(1, 2147483647)][long]$MaxBytes = $script:CtsPinnedFileMaxBytesDefault
    )
    if ($PSCmdlet.ParameterSetName -eq 'Contained') { $full = Resolve-CtsContainedPath -Root $Root -RelativePath $RelativePath }
    else {
        Assert-CtsCanonicalLocalPath -Path $Path -Label 'path'
        $full = $Path.TrimEnd('\')
        Assert-CtsNoReparsePoint -Root $full -Path $full
    }
    if ($PSBoundParameters.ContainsKey('ExpectedSha256') -and $ExpectedSha256 -notmatch '^[0-9A-Fa-f]{64}$') {
        throw [System.ArgumentException]::new('ExpectedSha256 must be 64 hexadecimal characters.')
    }
    Initialize-CtsPinnedFileNative
    $stream = [System.IO.FileStream]::new($full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read, 4096, [System.IO.FileOptions]::SequentialScan)
    try {
        $state = [CtsReliability.PinnedFileNative]::Inspect($stream.SafeFileHandle)
        if (-not $state.FinalPath.Equals($full, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw [System.InvalidOperationException]::new("The opened file resolves to '$(Format-CtsMessageValue $state.FinalPath)', not the requested '$(Format-CtsMessageValue $full)' (reparse point or alias).")
        }
        if (($state.Attributes -band [uint32][System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw [System.InvalidOperationException]::new("The path '$(Format-CtsMessageValue $full)' is a reparse point.")
        }
        if ($state.Size -gt $MaxBytes) { throw [System.InvalidOperationException]::new("The file '$(Format-CtsMessageValue $full)' is larger than $MaxBytes bytes.") }
        $bytes = Read-CtsPinnedStream -Stream $stream -Length $state.Size
        $sha256 = Get-CtsBytesSha256 -Bytes $bytes
        if ($ExpectedSha256 -and $sha256 -ne $ExpectedSha256.ToLowerInvariant()) {
            throw [System.InvalidOperationException]::new("The SHA-256 of '$(Format-CtsMessageValue $full)' is $sha256, not the approved $($ExpectedSha256.ToLowerInvariant()).")
        }
        return [pscustomobject]@{
            PSTypeName = 'CtsReliability.PinnedFile'
            Path       = $full
            FinalPath  = $state.FinalPath
            Length     = [long]$bytes.Length
            Sha256     = $sha256
            Bytes      = $bytes
            Identity   = $state.Identity
            Stream     = $stream
        }
    }
    catch {
        $stream.Dispose()
        throw
    }
}

function Assert-CtsPinnedFile {
    <#
    .SYNOPSIS
    Re-checks, through the pinned handle only, that the file is still the one that was approved; throws if not.
    .DESCRIPTION
    Fails closed when the handle is closed, its file identity or length changed, its normalized final path no longer
    equals the path it was opened at (the file or an ancestor was renamed or swapped), or it became a reparse point.
    -Rehash also re-reads the file through the same handle and compares the SHA-256 and the exposed Bytes.
    The Bytes array is a plain mutable array owned by the caller: treat it as read-only. Only -Rehash detects a
    change to Bytes (it hashes them again); without -Rehash a modified Bytes array is not noticed, so a caller that
    cannot guarantee that must pass -Rehash or copy the array before use.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$File, [switch]$Rehash)
    if ($File.PSObject.TypeNames -notcontains 'CtsReliability.PinnedFile') { throw [System.ArgumentException]::new('File must come from Open-CtsPinnedFile.') }
    Initialize-CtsPinnedFileNative
    try {
        $state = [CtsReliability.PinnedFileNative]::Inspect($File.Stream.SafeFileHandle)
        $changed = $state.Identity -ne $File.Identity -or $state.Size -ne $File.Length -or
            -not $state.FinalPath.Equals($File.Path, [System.StringComparison]::OrdinalIgnoreCase) -or
            ($state.Attributes -band [uint32][System.IO.FileAttributes]::ReparsePoint) -ne 0
        if (-not $changed -and $Rehash) {
            $again = Read-CtsPinnedStream -Stream $File.Stream -Length $File.Length
            $changed = (Get-CtsBytesSha256 -Bytes $again) -ne $File.Sha256 -or (Get-CtsBytesSha256 -Bytes $File.Bytes) -ne $File.Sha256
        }
    }
    catch { throw [System.InvalidOperationException]::new("The pinned file '$(Format-CtsMessageValue $File.Path)' can no longer be verified: $($_.Exception.Message)", $_.Exception) }
    if ($changed) { throw [System.InvalidOperationException]::new("The pinned file '$(Format-CtsMessageValue $File.Path)' changed identity, length, location or content after it was pinned.") }
}

function Close-CtsPinnedFile {
    # Releases the pinned handle; safe to call more than once.
    [CmdletBinding()]
    param([Parameter(Mandatory)]$File)
    if ($File.PSObject.TypeNames -notcontains 'CtsReliability.PinnedFile') { throw [System.ArgumentException]::new('File must come from Open-CtsPinnedFile.') }
    $File.Stream.Dispose()
}
