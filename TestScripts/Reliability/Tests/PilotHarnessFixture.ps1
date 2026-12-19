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

function New-PilotHarnessCaseDirectory {
    Assert-PilotHarnessCustody
    $base = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
    $case = Join-Path $base ('pilot-' + [guid]::NewGuid().ToString('N'))
    Assert-PilotHarnessScratch $base $case
    $null = New-Item -ItemType Directory -Path $case -ErrorAction Stop
    return $case
}

function Assert-PilotHarnessScratch([string]$Root, [string]$Path, [string]$Base = $env:TEMP) {
    $base = [IO.Path]::GetFullPath($Base).TrimEnd('\')
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    $full = [IO.Path]::GetFullPath($Path)
    if ($base -notmatch '\AD:\\cts-pilot-scratch\\' -or
        ($rootPath -ine $base -and -not $rootPath.StartsWith("$base\", [StringComparison]::OrdinalIgnoreCase)) -or
        $Root -cne $rootPath -or $Path -cne $full -or
        -not $full.StartsWith("$rootPath\", [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Expected an exact fixture path in owned D: scratch.'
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

function Copy-PilotHarnessWritableFile([string]$Source, [string]$Destination, [string]$Root, [string]$Base = $env:TEMP) {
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
