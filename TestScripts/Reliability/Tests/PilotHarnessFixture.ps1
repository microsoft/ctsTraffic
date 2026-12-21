function Assert-PilotHarnessCustody {
    if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier fixture custody is unconfirmed; no fixture started.' }
}

function Set-PilotHarnessCustodyBlock([string]$Evidence) {
    $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK = $Evidence
    if ($env:CTS_PILOT_HARNESS_CUSTODY_MARKER) {
        try { [IO.File]::AppendAllText($env:CTS_PILOT_HARNESS_CUSTODY_MARKER, $Evidence + [Environment]::NewLine) }
        catch {
            [Console]::Error.WriteLine("Cannot publish fixture custody marker; preserve $Evidence")
            exit 4
        }
    }
    throw "Fixture custody unconfirmed; preserve $Evidence"
}

function Test-PilotHarnessScratchOptIn {
    if (-not [string]::IsNullOrWhiteSpace($env:CTS_PILOT_HARNESS_SCRATCH)) { return $true }
    if (-not [string]::IsNullOrWhiteSpace($env:TEMP)) {
        try {
            if ([IO.Path]::GetFullPath($env:TEMP) -match '\AD:\\cts-pilot-scratch(?:\\|\z)') { return $true }
        }
        catch { }
    }
    return $false
}

function Initialize-PilotHarnessVolumeInterop {
    if ('CtsReliability.PilotHarnessVolume' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace CtsReliability
{
    public static class PilotHarnessVolume
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string drive, [Out] char[] target, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveType(string root);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPoint(string root, StringBuilder name, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumePathNamesForVolumeName(
            string lpszVolumeName, [Out] char[] lpszVolumePathNames,
            uint cchBufferLength, out uint lpcchReturnLength);

        public static string AssertDirectFixedDrive(string root)
        {
            if (string.IsNullOrEmpty(root) || root.Length != 3 || root[1] != ':' || root[2] != '\\')
            {
                throw new InvalidOperationException("Invalid drive root.");
            }
            if (GetDriveType(root) != 3)
            {
                throw new InvalidOperationException("Not a fixed drive.");
            }
            char[] buffer = new char[32768];
            uint chars = QueryDosDevice(root.Substring(0, 2), buffer, (uint)buffer.Length);
            if (chars == 0)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            string[] targets = new string(buffer, 0, (int)chars).Split(
                new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
            if (targets.Length != 1 ||
                !Regex.IsMatch(targets[0], @"\A\\Device\\HarddiskVolume[0-9]+\z", RegexOptions.IgnoreCase))
            {
                throw new InvalidOperationException("Drive is not a direct fixed volume.");
            }
            var volume = new StringBuilder(1024);
            if (!GetVolumeNameForVolumeMountPoint(root, volume, (uint)volume.Capacity) || volume.Length == 0)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            string volumeName = volume.ToString();
            char[] pathBuf = new char[32768];
            uint returned;
            if (!GetVolumePathNamesForVolumeName(volumeName, pathBuf, (uint)pathBuf.Length, out returned))
            {
                int err = Marshal.GetLastWin32Error();
                if (err == 234 && returned > 0 && returned <= 1048576)
                {
                    pathBuf = new char[returned];
                    if (!GetVolumePathNamesForVolumeName(volumeName, pathBuf, (uint)pathBuf.Length, out returned))
                    {
                        throw new InvalidOperationException("Drive is not a Mount Manager fixed volume.");
                    }
                }
                else
                {
                    throw new InvalidOperationException("Drive is not a Mount Manager fixed volume.");
                }
            }
            if (returned == 0 || returned > (uint)pathBuf.Length)
            {
                throw new InvalidOperationException("Drive is not a Mount Manager fixed volume.");
            }
            string[] mountPaths = new string(pathBuf, 0, (int)returned).Split(
                new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
            bool matched = false;
            foreach (string mountPath in mountPaths)
            {
                if (string.Equals(mountPath, root, StringComparison.OrdinalIgnoreCase))
                {
                    matched = true;
                    break;
                }
            }
            if (!matched)
            {
                throw new InvalidOperationException("Drive is not a Mount Manager assigned fixed volume.");
            }
            return volumeName;
        }
    }
}
'@
}

function Assert-PilotHarnessScratchBase([string]$Base) {
    if ([string]::IsNullOrWhiteSpace($Base)) {
        throw 'Protected harness scratch path is required.'
    }
    $base = [IO.Path]::GetFullPath($Base).TrimEnd('\')
    if ($Base -cne $base -and $Base -cne "$base\") {
        throw "Protected harness scratch path must be canonical: $Base"
    }
    if ($base.Length -gt 190 -or
        $base -cnotmatch '\A[A-Za-z]:\\(?:[A-Za-z0-9_-][A-Za-z0-9_.-]{0,62}\\)*[A-Za-z0-9_-][A-Za-z0-9_.-]{0,62}\z') {
        throw "Protected harness scratch path does not satisfy the required path grammar: $base"
    }
    foreach ($segment in $base.Substring(3).Split('\')) {
        if ($segment -eq '.' -or $segment -eq '..' -or $segment.EndsWith('.', [StringComparison]::Ordinal)) {
            throw "Protected harness scratch path contains an invalid segment: $base"
        }
    }
    $driveRoot = [IO.Path]::GetPathRoot($base)
    Initialize-PilotHarnessVolumeInterop
    try {
        $null = [CtsReliability.PilotHarnessVolume]::AssertDirectFixedDrive($driveRoot)
    }
    catch {
        throw "Protected harness scratch must reside on a direct fixed drive: $base ($($_.Exception.Message))"
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $sid = $identity.User }
    finally { $identity.Dispose() }

    $trustedSids = @(
        $sid.Value
        'S-1-5-18'
        'S-1-5-32-544'
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    )
    $baseForbidden = [int](
        [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [Security.AccessControl.FileSystemRights]::Delete -bor
        [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [Security.AccessControl.FileSystemRights]::TakeOwnership -bor
        [Security.AccessControl.FileSystemRights]::WriteData -bor
        [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
        [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes
    ) -bor 0x50000000
    $nonRootForbidden = $baseForbidden -bor [int][Security.AccessControl.FileSystemRights]::AppendData

    $baseInfo = [IO.DirectoryInfo]::new($base)
    $ancestors = [System.Collections.Generic.List[IO.DirectoryInfo]]::new()
    for ($anc = $baseInfo.Parent; $null -ne $anc; $anc = $anc.Parent) {
        $ancestors.Add($anc)
    }
    $ancestors.Reverse()
    foreach ($anc in $ancestors) {
        if (-not $anc.Exists) {
            throw "Protected harness scratch ancestor does not exist: $($anc.FullName)"
        }
        if ($anc.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Protected harness scratch ancestor is redirected: $($anc.FullName)"
        }
        $ancAcl = Get-Acl -LiteralPath $anc.FullName -ErrorAction Stop
        $ancRawSd = [Security.AccessControl.RawSecurityDescriptor]::new($ancAcl.GetSecurityDescriptorBinaryForm(), 0)
        if ($null -eq $ancRawSd.DiscretionaryAcl) {
            throw "Protected harness scratch ancestor must have an explicit non-null DACL: $($anc.FullName)"
        }
        $ancOwner = $ancAcl.GetOwner([Security.Principal.SecurityIdentifier])
        if ($null -eq $ancOwner -or $ancOwner.Value -notin $trustedSids) {
            throw "Protected harness scratch ancestor has untrusted owner ($ancOwner): $($anc.FullName)"
        }
        $forbidden = if ($null -ne $anc.Parent) { $nonRootForbidden } else { $baseForbidden }
        foreach ($rule in @($ancAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
            if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }
            if ($rule.IdentityReference.Value -in $trustedSids) { continue }
            if (([int]$rule.FileSystemRights -band $forbidden) -ne 0) {
                throw "Protected harness scratch ancestor grants untrusted write/delete rights to $($rule.IdentityReference): $($anc.FullName)"
            }
        }
    }

    if (-not [IO.Directory]::Exists($base)) {
        throw "Protected harness scratch directory does not exist: $base"
    }
    $baseInfo.Refresh()
    if ($baseInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Protected harness scratch directory is redirected: $base"
    }
    $acl = Get-Acl -LiteralPath $base -ErrorAction Stop
    $rawSd = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $rawSd.DiscretionaryAcl) {
        throw "Protected harness scratch must have an explicit non-null DACL: $base"
    }
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier])
    if ($null -eq $ownerSid -or $ownerSid -ne $sid) {
        throw "Protected harness scratch must be owned by the current user: $base"
    }
    if (-not $acl.AreAccessRulesProtected) {
        throw "Protected harness scratch must disable DACL inheritance: $base"
    }
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    $hasOwnerAllow = $false
    foreach ($rule in $rules) {
        if ($rule.IdentityReference -ne $sid) {
            throw "Protected harness scratch DACL references another principal ($($rule.IdentityReference)): $base"
        }
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) {
            throw "Protected harness scratch DACL must not contain Deny rules: $base"
        }
        if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
            ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0) {
            $hasOwnerAllow = $true
        }
    }
    if (-not $hasOwnerAllow) {
        throw "Protected harness scratch DACL must grant access to the current user: $base"
    }
    return $base
}

function Get-PilotHarnessScratchBase {
    if (-not [string]::IsNullOrWhiteSpace($env:CTS_PILOT_HARNESS_SCRATCH)) {
        return Assert-PilotHarnessScratchBase $env:CTS_PILOT_HARNESS_SCRATCH
    }
    if (-not [string]::IsNullOrWhiteSpace($env:TEMP) -and
        [IO.Path]::GetFullPath($env:TEMP) -match '\AD:\\cts-pilot-scratch(?:\\|\z)') {
        return Assert-PilotHarnessScratchBase $env:TEMP
    }
    throw 'Protected harness scratch opt-in is required (set CTS_PILOT_HARNESS_SCRATCH to a dedicated owned fixed-drive directory).'
}

function New-PilotHarnessCaseDirectory {
    Assert-PilotHarnessCustody
    $base = Get-PilotHarnessScratchBase
    $case = Join-Path $base ('pilot-' + [guid]::NewGuid().ToString('N'))
    Assert-PilotHarnessScratch $base $case $base
    $null = New-Item -ItemType Directory -Path $case -ErrorAction Stop
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $sid = $identity.User }
    finally { $identity.Dispose() }
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    Set-Acl -LiteralPath $case -AclObject $acl -ErrorAction Stop
    return $case
}

function Assert-PilotHarnessScratch([string]$Root, [string]$Path, [string]$Base = '') {
    $base = if ([string]::IsNullOrWhiteSpace($Base)) { Get-PilotHarnessScratchBase } else { Assert-PilotHarnessScratchBase $Base }
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    $full = [IO.Path]::GetFullPath($Path)
    if (($rootPath -ine $base -and -not $rootPath.StartsWith("$base\", [StringComparison]::OrdinalIgnoreCase)) -or
        $Root -cne $rootPath -or $Path -cne $full -or
        -not $full.StartsWith("$rootPath\", [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Expected an exact fixture path in owned protected scratch.'
    }
    for ($directory = [IO.DirectoryInfo]::new($rootPath); $directory; $directory = $directory.Parent) {
        if (-not $directory.Exists -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Fixture scratch directory is missing or redirected.'
        }
    }
    for ($item = $full; $item -ine $rootPath; $item = [IO.Path]::GetDirectoryName($item)) {
        $entry = Get-Item -LiteralPath $item -Force -ErrorAction SilentlyContinue
        if ($entry -and ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Fixture scratch path is redirected.'
        }
    }
}

function Copy-PilotHarnessWritableFile([string]$Source, [string]$Destination, [string]$Root, [string]$Base = '') {
    Assert-PilotHarnessCustody
    Assert-PilotHarnessScratch $Root $Destination $Base
    $inputFile = Get-Item -LiteralPath $Source -Force -ErrorAction Stop
    if ($inputFile.PSIsContainer -or ($inputFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Fixture copy requires an ordinary source file.'
    }

    $bytes = [IO.File]::ReadAllBytes($inputFile.FullName)
    $stream = [IO.File]::Open($Destination, 'CreateNew', 'Write', 'None')
    try { $stream.Write($bytes, 0, $bytes.Length) }
    finally { $stream.Dispose() }
    if ((Get-FileHash -LiteralPath $Destination).Hash -cne (Get-FileHash -LiteralPath $Source).Hash) {
        throw 'Scratch fixture copy differs from source.'
    }
}

function Remove-PilotHarnessScratchTree([string]$Root, [string]$Base) {
    Assert-PilotHarnessCustody
    Assert-PilotHarnessScratch $Base $Root $Base
    foreach ($entry in Get-ChildItem -LiteralPath $Root -Force -ErrorAction Stop) {
        Assert-PilotHarnessScratch $Root $entry.FullName $Base
        if ($entry.PSIsContainer) { Remove-PilotHarnessScratchTree $entry.FullName $Base }
        else { [IO.File]::Delete($entry.FullName) }
    }
    [IO.Directory]::Delete($Root)
}

function Convert-PilotHarnessGuestDrive([string]$Source, [string]$DirectoryVariable, [string]$Root) {
    # Substitute only the leading drive predicate, leaving every other check in the real guard intact.
    $anchor = '$' + $DirectoryVariable + ' -notmatch ''^[Cc]:\\[^\\]'''
    $start = $Source.IndexOf($anchor, [StringComparison]::Ordinal)
    if ($start -lt 0 -or $Source.IndexOf($anchor, $start + $anchor.Length, [StringComparison]::Ordinal) -ge 0) {
        throw 'Fixture drive predicate changed.'
    }
    Assert-PilotHarnessScratch $Root (Join-Path $Root 'guard-preflight')
    $pattern = '\A' + [regex]::Escape($Root) + '\z'
    return $Source.Remove($start, $anchor.Length).Insert($start,
        ('$' + $DirectoryVariable + " -cnotmatch '$($pattern.Replace("'", "''"))'"))
}

function Initialize-PilotHarnessProcessInterop {
    if ('CtsPilotHarnessProcess' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

public static class CtsPilotHarnessProcess
{
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(SafeHandle source, IntPtr handle, IntPtr target,
        out SafeWaitHandle duplicate, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeHandle process, out long created, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeHandle process, uint timeout);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeHandle process, uint exit);

    public static SafeWaitHandle Observe(SafeHandle source, long handle, bool canTerminate = false)
    {
        SafeWaitHandle duplicate;
        if (!DuplicateHandle(source, new IntPtr(handle), GetCurrentProcess(), out duplicate,
            canTerminate ? 0x101001u : 0x101000u, false, 0))
            throw new Win32Exception();
        return duplicate;
    }

    public static SafeWaitHandle Retain(SafeHandle process)
    {
        using (var self = new SafeWaitHandle(GetCurrentProcess(), false))
            return Observe(self, process.DangerousGetHandle().ToInt64(), true);
    }

    public static long Created(SafeHandle process)
    {
        long created, exit, kernel, user;
        if (!GetProcessTimes(process, out created, out exit, out kernel, out user)) throw new Win32Exception();
        return created;
    }

    public static bool Wait(SafeHandle process, uint milliseconds)
    {
        uint result = WaitForSingleObject(process, milliseconds);
        if (result == 0) return true;
        if (result == 258) return false;
        throw new Win32Exception();
    }

    public static void Terminate(SafeHandle process)
    {
        if (!TerminateProcess(process, 1) && !Wait(process, 0)) throw new Win32Exception();
    }

    public static Task<string> ReadControl() { return Task.Factory.StartNew(() => Console.ReadLine()); }
}
'@
}

function Complete-PilotHarnessProcess($Process, $Handle, [string]$Evidence, [uint32]$Timeout = 10000) {
    $owned = $null
    try {
        if ($null -eq $Handle) { throw 'Original launch handle unavailable.' }
        $owned = [CtsPilotHarnessProcess]::Retain($Handle)
        if (-not [CtsPilotHarnessProcess]::Wait($owned, 0)) { [CtsPilotHarnessProcess]::Terminate($owned) }
        if (-not [CtsPilotHarnessProcess]::Wait($owned, $Timeout)) { throw 'Original launch handle did not signal.' }
    }
    catch { Set-PilotHarnessCustodyBlock $Evidence }
    finally {
        if ($owned) { $owned.Dispose() }
        $Process.Dispose()
    }
}
