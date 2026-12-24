<#
.SYNOPSIS
    Shared dot-sourced helper library for CDB-hosted peers, ACL protection, and native job supervision.

.DESCRIPTION
    Purpose:
      Dot-sourced library (not a standalone runner) shared by ctsTraffic_AcceptanceOvernight.ps1,
      ctsTraffic_DuplexStress.ps1, ctsTraffic_DuplexVm.ps1, and ctsTraffic_AclCompatibilityTest.ps1.
      Provides:
      - Binary & loopback utilities: Assert-PeMachine (PE DOS/NT machine validation),
        Get-FreePort (127.0.0.1 ephemeral TCP port), Get-ServerListenerOwner (CIM-verified
        loopback listener ownership under a CDB parent).
      - Cross-version ACL utilities: Get-FileSystemAccessControl, New-ProtectedDirectory
        (FileSystemAclExtensions on PowerShell 7+ with .NET Framework fallback on 5.1),
        and New-PrivateRunDirectory (ancestor-chain validation + private %LOCALAPPDATA%
        run folder creation).
      - CDB peer lifecycle helpers: Start-Peer, Close-Peer, Get-BoundedStressListener,
        and Close-StressListenerHelper (bounded child powershell.exe CIM query so stalled
        providers cannot hang stress rows).
      - Native supervision types via Initialize-DuplexJobApi (Add-Type): CtsDuplex.FileActivity
        (FileSystemWatcher + process-exit wait handles) and CtsDuplex.OwnedJob (Win32
        kill-on-close Job Object with hard lifetime and renewable heartbeat lease timers
        plus optional interactive CDB stdin pipe).

    Preconditions:
      - Must be dot-sourced by a caller script; performs no top-level execution on load.
      - Compatible with Windows PowerShell 5.1 and PowerShell 7+ for PE, port, ACL, and
        directory helpers; Get-BoundedStressListener invokes Windows PowerShell
        (%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe) and expects
        Update-StressPeer in caller scope.
      - Callers of Start-Peer must provide script-scoped $Debugger, $debuggerBin, and
        $debugCommands (default when -DebugCommandFile is omitted), plus $clock when using
        -StressPeer.
      - Initialize-DuplexJobApi requires Windows kernel32.dll and Add-Type C# compilation.
      - New-PrivateRunDirectory requires %LOCALAPPDATA% on a fixed local drive with an
        existing, non-reparse directory chain owned by and writable only by the current
        user, SYSTEM, Administrators, or TrustedInstaller.

    Post-conditions:
      - Dot-sourcing only defines functions in the caller's scope (no disk, network, or
        process side effects).
      - When invoked by callers: New-PrivateRunDirectory leaves a persistent private run
        directory on disk; Start-Peer spawns CDB and writes <role>-command.txt,
        <role>-stdout.log, and <role>-stderr.log (terminated/drained/disposed by
        Close-Peer); Get-BoundedStressListener terminates and disposes its helper process
        in finally (recording $Peer.ListenerHelper if termination fails);
        Initialize-DuplexJobApi loads CtsDuplex.* into the current AppDomain; disposing an
        OwnedJob closes the kill-on-close job handle and terminates all assigned descendants.
#>


function Assert-PeMachine {
    param([string] $Path, [int] $Machine)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing required binary: $Path" }
    $reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead($Path))
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) { throw "Not a PE binary: $Path" }
        $reader.BaseStream.Position = 0x3c
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $Machine) {
            throw ('Expected PE machine {0:x4}: {1}' -f $Machine, $Path)
        }
    }
    finally { $reader.Dispose() }
}

function Get-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    try {
        $listener.Start()
        return $listener.LocalEndpoint.Port
    }
    finally { $listener.Stop() }
}

function Get-ServerListenerOwner {
    param([System.Diagnostics.Process] $DebuggerProcess, [int] $Port, [string] $Exe)
    if ($DebuggerProcess.HasExited) { return }
    $filter = "LocalAddress = '127.0.0.1' AND LocalPort = $Port AND State = 2"
    # A provider query returns no rows (rather than a cmdlet error) for an unbound port.
    $listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter $filter)
    if ($listeners.Count -eq 0) { return }
    if ($listeners.Count -ne 1 -or $listeners[0].OwningProcess -le 0) {
        throw 'Startup: loopback listener identity is ambiguous'
    }

    $owner = [uint32]$listeners[0].OwningProcess
    $processFilter = "ProcessId = $owner AND ParentProcessId = $($DebuggerProcess.Id)"
    $child = @(Get-CimInstance -ClassName Win32_Process -Filter $processFilter)
    if ($child.Count -ne 1 -or $child[0].ExecutablePath -ne $Exe -or
        -not $child[0].CreationDate -or $child[0].CreationDate -lt $DebuggerProcess.StartTime) {
        throw 'Startup: loopback listener is not the launched server debuggee'
    }
    $listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter $filter)
    $confirmed = @(Get-CimInstance -ClassName Win32_Process -Filter $processFilter)
    if ($DebuggerProcess.HasExited -or $listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $owner -or
        $confirmed.Count -ne 1 -or $confirmed[0].ExecutablePath -ne $Exe -or
        $confirmed[0].CreationDate -ne $child[0].CreationDate) {
        throw 'Startup: loopback listener identity changed during validation'
    }
    return $owner
}

function Get-FileSystemAccessControl {
    param(
        [Parameter(Mandatory)] [System.IO.FileSystemInfo] $Item,
        [Parameter(Mandatory)] [System.Security.AccessControl.AccessControlSections] $Sections
    )
    $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($aclExt) {
        return $aclExt::GetAccessControl($Item, $Sections)
    }
    return $Item.GetAccessControl($Sections)
}

function New-ProtectedDirectory {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [System.Security.AccessControl.DirectorySecurity] $DirectorySecurity
    )
    $aclExt = 'System.IO.FileSystemAclExtensions' -as [type]
    if ($aclExt -and $aclExt.GetMethod('CreateDirectory', [type[]]@([System.Security.AccessControl.DirectorySecurity], [string]))) {
        [void]$aclExt::CreateDirectory($DirectorySecurity, $Path)
    } elseif ($aclExt -and $aclExt.GetMethod('Create', [type[]]@([System.IO.DirectoryInfo], [System.Security.AccessControl.DirectorySecurity]))) {
        $aclExt::Create([System.IO.DirectoryInfo]::new($Path), $DirectorySecurity)
    } else {
        [void][System.IO.Directory]::CreateDirectory($Path, $DirectorySecurity)
    }
}

function New-PrivateRunDirectory {
    $base = [Environment]::GetFolderPath('LocalApplicationData')
    if ($base -notmatch '^[a-zA-Z]:\\' -or
        [System.IO.DriveInfo]::new([System.IO.Path]::GetPathRoot($base)).DriveType -ne 'Fixed') {
        throw 'LocalApplicationData must be on a fixed local drive.'
    }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try { $user = $identity.User } finally { $identity.Dispose() }
    $trusted = @($user.Value, 'S-1-5-18', 'S-1-5-32-544', # System and Administrators
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') # TrustedInstaller
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $aclSections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    $replacementRights = [System.Security.AccessControl.FileSystemRights]'CreateFiles, Delete, DeleteSubdirectoriesAndFiles, WriteAttributes, ChangePermissions, TakeOwnership'
    $replacementRights = [int]$replacementRights -bor 0x50000000 # GENERIC_WRITE | GENERIC_ALL
    for ($dir = [System.IO.DirectoryInfo]::new($base); $dir; $dir = $dir.Parent) {
        if (-not $dir.Exists -or ($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw 'LocalApplicationData must have an existing, non-reparse directory chain.'
        }
        # A private child DACL cannot protect against replacement through an unsafe ancestor.
        $acl = Get-FileSystemAccessControl -Item $dir -Sections $aclSections
        if ($acl.GetOwner($sidType).Value -notin $trusted -or @($acl.GetAccessRules($true, $true, $sidType) |
                Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted -and
                    -not ($_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -and
                    ($_.FileSystemRights -band $replacementRights) }).Count) {
            throw "LocalApplicationData ancestry is not protected from replacement: $($dir.FullName)"
        }
    }
    $run = Join-Path $base ('ctsTraffic-overnight-{0}-{1}' -f [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'), [guid]::NewGuid().ToString('N'))
    $privateAcl = [System.Security.AccessControl.DirectorySecurity]::new()
    $privateAcl.SetOwner($user)
    $privateAcl.SetAccessRuleProtection($true, $false)
    $privateAcl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $user, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    # Apply the private DACL during creation, before writing commands or staging images.
    New-ProtectedDirectory -Path $run -DirectorySecurity $privateAcl
    $createdAcl = Get-FileSystemAccessControl -Item ([System.IO.DirectoryInfo]::new($run)) -Sections $aclSections
    $rules = @($createdAcl.GetAccessRules($true, $true, $sidType))
    if (-not $createdAcl.AreAccessRulesProtected -or $createdAcl.GetOwner($sidType) -ne $user -or
        $rules.Count -ne 1 -or $rules[0].IdentityReference -ne $user -or $rules[0].FileSystemRights -ne 'FullControl' -or
        $rules[0].AccessControlType -ne 'Allow' -or $rules[0].InheritanceFlags -ne 'ContainerInherit, ObjectInherit' -or
        $rules[0].PropagationFlags -ne 'None' -or
        ((Get-Item -LiteralPath $run).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'Fresh run directory did not receive the private owner and DACL.'
    }
    return $run
}

function Start-Peer {
    param([string] $Role, [string] $Directory, [string] $Exe, [string[]] $Arguments, [hashtable] $StressPeer,
        [scriptblock] $BeforeStressLaunch, [string] $DebugCommandFile = $debugCommands)
    $symbolPath = Split-Path -Parent $Exe
    $debuggerArgs = @('-snul', '-sins', '-failinc', '-noshell', '-nosqm', '-netsyms:no', '-o', '-y', $symbolPath, '-cf', $DebugCommandFile, $Exe)
    $psi = [System.Diagnostics.ProcessStartInfo]::new($Debugger)
    # Only paths and harness-generated options are passed; none ends in a backslash.
    $psi.Arguments = (($debuggerArgs + $Arguments) | ForEach-Object {
        if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }) -join ' '
    $psi.WorkingDirectory = $Directory
    if ($StressPeer) {
        $system = [Environment]::GetFolderPath('System')
        $windows = [Environment]::GetFolderPath('Windows')
        $psi.EnvironmentVariables.Clear()
        $psi.EnvironmentVariables['SystemRoot'] = $windows
        $psi.EnvironmentVariables['windir'] = $windows
        $psi.EnvironmentVariables['PATH'] = "$symbolPath;$debuggerBin;$system"
        $psi.EnvironmentVariables['TEMP'] = $Directory
        $psi.EnvironmentVariables['TMP'] = $Directory
    } else {
        $psi.EnvironmentVariables['PATH'] = "$symbolPath;$debuggerBin;$env:PATH"
    }
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    Set-Content -LiteralPath (Join-Path $Directory "$Role-command.txt") -Value ('"{0}" {1}' -f $Debugger, $psi.Arguments)

    if ($BeforeStressLaunch -and -not (& $BeforeStressLaunch)) { return }
    if ($StressPeer -and ($clock.ElapsedMilliseconds -ge $StressPeer.LaunchByMs -or
        ($StressPeer.LimitMs -and $clock.ElapsedMilliseconds -gt $StressPeer.StartedAtMs + 250))) {
        if ($StressPeer.PlannedCutoffMs) { return }
        throw "Setup exceeded the launch reservation for $Directory; no process started"
    }
    $peer = if ($StressPeer) { $StressPeer } else {
        @{ Role = $Role; Process = $null; Directory = $Directory; Streams = @(); Pumps = @(); DebuggeeId = 0 }
    }
    $process = [System.Diagnostics.Process]::Start($psi)
    $peer.Process = $process
    try {
        if ($StressPeer) { $peer.CdbId = $process.Id }
        foreach ($capture in 'stdout', 'stderr') {
            $capturePath = Join-Path $Directory "$Role-$capture.log"
            $stream = if ($StressPeer) {
                [IO.File]::Open($capturePath, 'CreateNew', 'Write', 'Read')
            } else { [IO.File]::Create($capturePath) }
            $peer.Streams += $stream
            $source = if ($capture -eq 'stdout') { $process.StandardOutput } else { $process.StandardError }
            $peer.Pumps += $source.BaseStream.CopyToAsync($stream)
        }
        # Keep stdin open but send no input. Debugger stops cannot resume interactively.
        return $peer
    }
    catch {
        if (-not $StressPeer) { Close-Peer $peer }
        throw
    }
}

function Get-BoundedStressListener {
    param($Peer, [int] $Port, [string] $Exe, [Diagnostics.Stopwatch] $Clock, [long] $DeadlineMs)
    $helperPath = Join-Path $PSScriptRoot 'ctsTraffic_AcceptancePeer.ps1'
    $escapedHelper = $helperPath.Replace("'", "''")
    $escapedExe = $Exe.Replace("'", "''")
    $body = @"
`$ErrorActionPreference = 'Stop'
`$ProgressPreference = 'SilentlyContinue'
`$env:PSModulePath = [IO.Path]::Combine([Environment]::GetFolderPath('System'), 'WindowsPowerShell\v1.0\Modules')
try {
    . '$escapedHelper'
    `$cdb = [Diagnostics.Process]::GetProcessById($($Peer.CdbId))
    if (`$cdb.StartTime.Ticks -ne $($Peer.Process.StartTime.Ticks)) { throw 'Debugger identity changed' }
    while (-not `$cdb.HasExited) {
        `$owner = Get-ServerListenerOwner `$cdb $Port '$escapedExe'
        if (`$owner) { [Console]::WriteLine(`$owner); exit 0 }
        Start-Sleep -Milliseconds 50
    }
    throw 'Debugger exited before ownership confirmation'
} catch { [Console]::Error.WriteLine(`$_.Exception.Message); exit 1 }
"@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($body))
    $psi = [Diagnostics.ProcessStartInfo]::new((Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'))
    $psi.Arguments = "-NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $Peer.Directory
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['PATH'] = [Environment]::GetFolderPath('System')
    if ($Clock.ElapsedMilliseconds -ge $DeadlineMs - 1000) { throw 'Startup: no time for listener ownership query' }
    $helper = [Diagnostics.Process]::Start($psi)
    $ownershipHelper = @{ Process = $helper; Pid = $helper.Id; Path = $psi.FileName; CreationUtc = 'Unavailable' }
    $stopAt = $DeadlineMs - 1000
    try {
        try { $ownershipHelper.CreationUtc = $helper.StartTime.ToUniversalTime().ToString('o') }
        catch [InvalidOperationException] { if (-not $helper.HasExited) { throw } }
        $stdout = $helper.StandardOutput.ReadToEndAsync()
        $stderr = $helper.StandardError.ReadToEndAsync()
        while ($Clock.ElapsedMilliseconds -lt $stopAt -and -not $helper.HasExited) {
            # Do not keep waiting on a stalled provider after a debugger stop.
            Update-StressPeer $Peer $Clock $Exe
            Start-Sleep -Milliseconds 25
        }
        if (-not $helper.HasExited) { throw "Startup: listener ownership query exceeded its deadline (helper PID $($helper.Id))" }
        $remaining = [int][Math]::Max(0, $DeadlineMs - $Clock.ElapsedMilliseconds)
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), $remaining) -or
            $Clock.ElapsedMilliseconds -ge $DeadlineMs) { throw 'Startup: ownership query output did not drain before deadline' }
        if ($helper.ExitCode -ne 0 -or $stdout.Result.Trim() -notmatch '^[1-9]\d*$' -or $stderr.Result.Trim()) {
            throw "Startup: listener ownership not confirmed: $($stderr.Result.Trim())"
        }
        return [uint32]$stdout.Result.Trim()
    }
    finally {
        Close-StressListenerHelper $Peer $ownershipHelper $Clock $DeadlineMs
    }
}

function Close-StressListenerHelper {
    param($Peer, $OwnershipHelper, [Diagnostics.Stopwatch] $Clock, [long] $DeadlineMs)
    $helper = $OwnershipHelper.Process
    try {
        if (-not $helper.HasExited) {
            try { $helper.Kill() } catch [InvalidOperationException] { if (-not $helper.HasExited) { throw } }
            if (-not $helper.WaitForExit([int][Math]::Max(0, $DeadlineMs - $Clock.ElapsedMilliseconds))) {
                throw 'Listener ownership helper did not terminate'
            }
        }
    }
    catch {
        $Peer.ListenerHelper = $OwnershipHelper
        throw "Startup: unresolved listener ownership helper PID $($OwnershipHelper.Pid), image $($OwnershipHelper.Path), creation $($OwnershipHelper.CreationUtc): $($_.Exception.Message)"
    }
    $helper.Dispose()
}

function Close-Peer {
    param($Peer)
    try {
        if (-not $Peer.Process.HasExited) {
            # CDB owns the debuggee (and its children via -o); debug kill-on-exit is not disabled.
            try { $Peer.Process.Kill() } catch [System.InvalidOperationException] {
                if (-not $Peer.Process.HasExited) { throw }
            }
            if (-not $Peer.Process.WaitForExit(5000)) { throw "Debugger $($Peer.Process.Id) did not terminate" }
        }
        if (-not [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$Peer.Pumps, 5000)) {
            throw "$($Peer.Role) output did not drain"
        }
    }
    finally {
        foreach ($stream in $Peer.Streams) { $stream.Dispose() }
        $Peer.Process.Dispose()
    }
}

function Initialize-DuplexJobApi {
    if ('CtsDuplex.OwnedJob' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
namespace CtsDuplex {
    public sealed class FileActivity : IDisposable {
        readonly AutoResetEvent changed = new AutoResetEvent(false);
        readonly FileSystemWatcher watcher;
        readonly System.Collections.Generic.HashSet<string> files;
        readonly object gate = new object();
        bool wrapperExited, targetExited;
        bool disposed;
        public FileActivity(string directory, string[] names) {
            files = new System.Collections.Generic.HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
            watcher = new FileSystemWatcher(directory);
            watcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size;
            watcher.Changed += OnChange;
            watcher.Created += OnChange;
            watcher.Renamed += OnChange;
            watcher.Error += delegate { lock (gate) { if (!disposed) changed.Set(); } };
            watcher.EnableRaisingEvents = true;
        }
        void OnChange(object sender, FileSystemEventArgs e) {
            lock (gate) { if (!disposed && files.Contains(e.Name)) changed.Set(); }
        }
        public void Watch(string name) { lock (gate) { files.Add(name); } }
        public void Ignore(string name) { lock (gate) { files.Remove(name); } }
        public void Wait(IntPtr wrapper, IntPtr target, int milliseconds) {
            using (var first = wrapperExited || wrapper == IntPtr.Zero ? null : new ProcessWaitHandle(wrapper))
            using (var second = targetExited || target == IntPtr.Zero ? null : new ProcessWaitHandle(target)) {
                if (first != null && second != null) {
                    int signal = WaitHandle.WaitAny(new WaitHandle[] { changed, first, second }, milliseconds);
                    if (signal == 1) wrapperExited = true;
                    if (signal == 2) targetExited = true;
                } else if (first != null || second != null) {
                    if (WaitHandle.WaitAny(new WaitHandle[] { changed, first ?? second }, milliseconds) == 1) {
                        if (first != null) wrapperExited = true;
                        else targetExited = true;
                    }
                }
                else changed.WaitOne(milliseconds);
            }
        }
        sealed class ProcessWaitHandle : WaitHandle {
            public ProcessWaitHandle(IntPtr process) { SafeWaitHandle = new SafeWaitHandle(process, false); }
        }
        public void Dispose() {
            lock (gate) { disposed = true; }
            watcher.Dispose();
            changed.Dispose();
        }
    }

    // The noninheritable job belongs to its supervisor. Its last handle closing
    // kills every descendant, including a launch that is still suspended.
    public sealed class OwnedJob : IDisposable {
        [StructLayout(LayoutKind.Sequential)] struct BasicLimits {
            public long ProcessTime, JobTime; public uint Flags;
            public UIntPtr MinWorkingSet, MaxWorkingSet; public uint ActiveLimit;
            public UIntPtr Affinity; public uint Priority, Scheduling;
        }
        [StructLayout(LayoutKind.Sequential)] struct IoCounters { public ulong A, B, C, D, E, F; }
        [StructLayout(LayoutKind.Sequential)] struct Limits {
            public BasicLimits Basic; public IoCounters Io;
            public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
        }
        [StructLayout(LayoutKind.Sequential)] struct Accounting {
            public long A, B, C, D; public uint Faults, Total, Active, Terminated;
        }
        [StructLayout(LayoutKind.Sequential)] struct Security {
            public int Length; public IntPtr Descriptor; public int Inherit;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct Startup {
            public int Size; public string Reserved, Desktop, Title;
            public int X, Y, XSize, YSize, XChars, YChars, Fill, Flags;
            public short Show, ReservedSize; public IntPtr ReservedBytes, Input, Output, Error;
        }
        [StructLayout(LayoutKind.Sequential)] struct ProcessInfo {
            public IntPtr Process, Thread; public uint Id, ThreadId;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr CreateJobObject(IntPtr attributes, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetInformationJobObject(IntPtr job, int kind, ref Limits info, int size);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool QueryInformationJobObject(IntPtr job, int kind, out Accounting info, int size, IntPtr length);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool TerminateJobObject(IntPtr job, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool TerminateProcess(IntPtr process, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetExitCodeProcess(IntPtr process, out uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool CreatePipe(out IntPtr read, out IntPtr write, ref Security security, uint size);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool SetHandleInformation(IntPtr handle, uint mask, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr CreateFile(string path, uint access, uint share, ref Security security,
            uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateProcess(string app, StringBuilder command, IntPtr pa, IntPtr ta,
            bool inherit, uint flags, IntPtr environment, string directory, ref Startup startup, out ProcessInfo info);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        IntPtr job, process;
        readonly object gate = new object();
        readonly Stopwatch clock = Stopwatch.StartNew();
        Timer watchdog;
        StreamWriter debuggerInput;
        readonly int hardMilliseconds, heartbeatMilliseconds;
        long leaseDeadline;
        int expired;
        bool completed;
        public uint Pid { get; private set; }
        public DateTime CreationUtc { get; private set; }
        public int ExpiredReason { get { return System.Threading.Interlocked.CompareExchange(ref expired, 0, 0); } }
        public void RenewLease() {
            lock (gate) {
                if (completed || expired != 0) return;
                var now = clock.ElapsedMilliseconds;
                if (now >= hardMilliseconds || now >= leaseDeadline) { CheckDeadline(null); return; }
                leaseDeadline = heartbeatMilliseconds > 0 ? now + heartbeatMilliseconds : long.MaxValue;
                ArmWatchdog(now);
            }
        }
        void ArmWatchdog(long now) {
            watchdog.Change((int)Math.Max(0, Math.Min(hardMilliseconds, leaseDeadline) - now), Timeout.Infinite);
        }
        void CheckDeadline(object ignored) {
            lock (gate) {
                if (completed || job == IntPtr.Zero || expired != 0) return;
                var now = clock.ElapsedMilliseconds;
                int reason = now >= hardMilliseconds ? 1 : now >= leaseDeadline ? 2 : 0;
                if (reason == 0) { ArmWatchdog(now); return; }
                Interlocked.Exchange(ref expired, reason);
                TerminateJobObject(job, 3);
            }
        }
        static void Check(bool success) { if (!success) throw new Win32Exception(Marshal.GetLastWin32Error()); }
        public OwnedJob(string exe, string arguments, string directory, string stdout, string stderr,
            int hardMilliseconds, int heartbeatMilliseconds)
            : this(exe, arguments, directory, stdout, stderr, hardMilliseconds, heartbeatMilliseconds, false) {}
        public OwnedJob(string exe, string arguments, string directory, string stdout, string stderr,
            int hardMilliseconds, int heartbeatMilliseconds, bool interactiveInput) {
            this.hardMilliseconds = hardMilliseconds;
            this.heartbeatMilliseconds = heartbeatMilliseconds;
            IntPtr input = IntPtr.Zero, inputWrite = IntPtr.Zero, output = IntPtr.Zero, error = IntPtr.Zero;
            ProcessInfo pi = new ProcessInfo();
            try {
                job = CreateJobObject(IntPtr.Zero, null); Check(job != IntPtr.Zero);
                Limits limits = new Limits(); limits.Basic.Flags = 0x2000;
                Check(SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(Limits))));
                Security sa = new Security { Length = Marshal.SizeOf(typeof(Security)), Inherit = 1 };
                if (interactiveInput) {
                    Check(CreatePipe(out input, out inputWrite, ref sa, 0));
                    Check(SetHandleInformation(inputWrite, 1, 0));
                    var writeHandle = new SafeFileHandle(inputWrite, true);
                    inputWrite = IntPtr.Zero;
                    try { debuggerInput = new StreamWriter(new FileStream(writeHandle, FileAccess.Write), Encoding.ASCII); }
                    catch { writeHandle.Dispose(); throw; }
                } else input = CreateFile("NUL", 0x80000000, 3, ref sa, 3, 0x80, IntPtr.Zero);
                output = CreateFile(stdout, 0x40000000, 1, ref sa, 1, 0x80, IntPtr.Zero);
                error = CreateFile(stderr, 0x40000000, 1, ref sa, 1, 0x80, IntPtr.Zero);
                Check(input != new IntPtr(-1) && output != new IntPtr(-1) && error != new IntPtr(-1));
                Startup si = new Startup { Size = Marshal.SizeOf(typeof(Startup)), Flags = 0x100,
                    Input = input, Output = output, Error = error };
                Check(CreateProcess(exe, new StringBuilder("\"" + exe + "\" " + arguments),
                    IntPtr.Zero, IntPtr.Zero, true, 0x08000004, IntPtr.Zero, directory, ref si, out pi));
                process = pi.Process; Pid = pi.Id;
                Check(AssignProcessToJobObject(job, process));
                long created, exited, kernel, user;
                Check(GetProcessTimes(process, out created, out exited, out kernel, out user));
                CreationUtc = DateTime.FromFileTimeUtc(created);
                lock (gate) {
                    var now = clock.ElapsedMilliseconds;
                    leaseDeadline = heartbeatMilliseconds > 0 ? now + heartbeatMilliseconds : long.MaxValue;
                    watchdog = new Timer(CheckDeadline, null, Timeout.Infinite, Timeout.Infinite);
                    ArmWatchdog(now);
                }
                Check(ResumeThread(pi.Thread) != 0xffffffff);
            } catch (Exception original) {
                bool confirmed = true;
                if (pi.Process != IntPtr.Zero) {
                    TerminateProcess(pi.Process, 3);
                    confirmed = WaitForSingleObject(pi.Process, 5000) == 0;
                }
                Dispose();
                if (!confirmed) throw new InvalidOperationException("CleanupUnknown: suspended launch exit unconfirmed", original);
                throw;
            } finally {
                if (pi.Thread != IntPtr.Zero) CloseHandle(pi.Thread);
                foreach (IntPtr h in new IntPtr[] { input, inputWrite, output, error })
                    if (h != IntPtr.Zero && h != new IntPtr(-1)) CloseHandle(h);
            }
        }
        public bool Empty {
            get {
                Accounting a;
                Check(QueryInformationJobObject(job, 1, out a, Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero));
                return a.Active == 0;
            }
        }
        public uint ExitCode { get { uint code; Check(GetExitCodeProcess(process, out code)); return code; } }
        public bool Contains(IntPtr candidate) {
            bool member; Check(IsProcessInJob(candidate, job, out member)); return member;
        }
        public void ResumeDebuggee() {
            lock (gate) {
                if (debuggerInput == null || completed || expired != 0)
                    throw new InvalidOperationException("Debugger input is not available");
                debuggerInput.WriteLine(".echo CTS_DUPLEX_INITIAL_BREAK_RESUME; g");
                debuggerInput.Flush();
            }
        }
        public void Complete() {
            lock (gate) {
                if (!Empty) throw new InvalidOperationException("Cannot complete a nonempty job");
                completed = true;
                if (watchdog != null) watchdog.Change(System.Threading.Timeout.Infinite, System.Threading.Timeout.Infinite);
            }
        }
        public void Stop() { lock (gate) { Check(TerminateJobObject(job, 3)); } }
        public void Dispose() {
            lock (gate) {
                completed = true;
                if (watchdog != null) { watchdog.Dispose(); watchdog = null; }
                if (job != IntPtr.Zero) { CloseHandle(job); job = IntPtr.Zero; }
                if (process != IntPtr.Zero) { CloseHandle(process); process = IntPtr.Zero; }
                if (debuggerInput != null) {
                    try { debuggerInput.Dispose(); } catch (IOException) {}
                    debuggerInput = null;
                }
            }
        }
    }
}
'@
}
