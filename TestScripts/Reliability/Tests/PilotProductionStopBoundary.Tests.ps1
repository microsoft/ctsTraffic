#Requires -Version 7.5
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }
<#
Purpose:
    Independent Pester regression tests of the internal production-stop
    boundary's caller-supplied offline contract. Not a standalone runner.
    Reuses one module context and its exact finite/guest class identities.
    Covers admission, sticky loss, original-handle observation, evidence, and
    owned-object cleanup. Fresh listener witnesses cannot authorize a client
    after original-server exit. Reflection observes already-published expiry
    without triggering lazy expiry. Local children are inert event waiters.
Preconditions:
    Windows PowerShell 5.1 or PowerShell 7 on Windows, Pester exactly 6.2.0,
    and the production custody, host admission, guest guard, original-handle,
    and stop-boundary sources. Run only after the coordinator releases runtime
    validation. Requires an unelevated account able to protect its own short
    C:\cts-step2-stop-<guid> directories. No VM, network, or service is used.
Post-conditions:
    Pester owns results; this file does not return a standalone exit code.
    Each case closes its boundary before borrowed executable custody, cleans
    children using retained original handles, and removes only owned roots.
    Cleanup errors fail the case and prevent subsequent fixtures. No process
    is located by PID, and no product file or live authorization is changed.
    Managed transition inputs are offline model claims, not authenticated exit
    evidence. Only wrapper child tests establish actual original-handle exit.
#>

Describe 'Production stop boundary offline contract' -Tag 'PilotProductionStopBoundary' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            throw 'Fixture prerequisite: Windows native handles are required.'
        }
        if ((Get-Module Pester).Version -ne [version]'6.2.0') {
            throw 'Fixture prerequisite: Pester exactly 6.2.0 is required.'
        }
        $sourceRoot = Join-Path $PSScriptRoot '..\src'
        $sourcePath = Join-Path $sourceRoot 'PilotProductionStopBoundary.ps1'
        if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
            throw 'Frozen E API is absent; no runtime baseline or fixture success is claimed.'
        }
        # -Force, because an earlier file in this process may have dot-sourced src and left the
        # loaded module's classes bound to its scope.
        $product = Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force -PassThru
        $tokens = $null; $parseErrors = $null
        $testAst = [Management.Automation.Language.Parser]::ParseFile(
            $PSCommandPath, [ref]$tokens, [ref]$parseErrors)
        $commandNames = @($testAst.FindAll({
            param($node)
            $node -is [Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -match '^[A-Za-z]+-CtsPilot'
        }, $true) | ForEach-Object { $_.GetCommandName() } | Sort-Object -Unique)
        foreach ($name in $commandNames) {
            $command = & $product {
                param($Name)
                Get-Command $Name -CommandType Function -ErrorAction Stop
            } $name
            Set-Item -Path ("Function:\{0}" -f $name) -Value $command.ScriptBlock
        }
        $startedType = (& $product { Get-Command New-CtsPilotGuestReservationGuard }).Parameters['OriginalServer'].ParameterType
        $bindingType = $startedType.GetProperty('Binding').PropertyType
        $apiNames = @(
            'Initialize-CtsPilotProductionStopBoundaryType',
            'New-CtsPilotProductionStopBoundary',
            'Set-CtsPilotProductionListenerObservation',
            'Update-CtsPilotProductionLease',
            'Invoke-CtsPilotProductionHostDispatch',
            'New-CtsPilotProductionCreateIntent',
            'Set-CtsPilotProductionOriginalChild',
            'Publish-CtsPilotProductionLoss',
            'Request-CtsPilotProductionStop',
            'Get-CtsPilotProductionOriginalObservation',
            'Sync-CtsPilotProductionAdmissionEvidence',
            'Get-CtsPilotProductionStopBoundaryResult',
            'Close-CtsPilotProductionStopBoundary'
        )
        foreach ($name in $apiNames) {
            $null = Get-Command -Name $name -CommandType Function -ErrorAction Stop
        }
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $suite = @{
            Blocked = $false; CompilerRoot = $null
            RetainedChildren = [Collections.Generic.List[hashtable]]::new()
        }
        $case = $null

        function New-StopRoot {
            if ($suite.Blocked) { throw 'Earlier fixture cleanup failed; refusing more custody.' }
            $root = 'C:\cts-step2-stop-' + [guid]::NewGuid().ToString('N')
            if ([IO.Directory]::Exists($root) -or [IO.File]::Exists($root)) {
                throw 'Fixture requires an unused owned path.'
            }
            $null = [IO.Directory]::CreateDirectory($root)
            if ($null -ne $case) { $case.Roots.Add($root) }
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($principal in @($sid,
                [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
                [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
            }
            Set-Acl -LiteralPath $root -AclObject $acl
            (Get-Acl -LiteralPath $root).AreAccessRulesProtected | Should -BeTrue
            return $root
        }

        $suite.CompilerRoot = New-StopRoot
        $oldTemp, $oldTmp = $env:TEMP, $env:TMP
        try {
            $env:TEMP = $env:TMP = $suite.CompilerRoot
            Initialize-CtsPilotCustodyNative
            Initialize-CtsPilotHostAdmissionEngine
            Initialize-CtsPilotGuestReservationType
            Initialize-CtsPilotOriginalProcessHandleType
            Initialize-CtsPilotProductionStopBoundaryType
        # C# 5 syntax: worker threads never execute a PowerShell script block.
        if (-not ('CtsStopBoundaryTest.Native' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace CtsStopBoundaryTest {
public sealed class Identity {
    public string VolumeGuid, FileId;
}
public static class Native {
    [StructLayout(LayoutKind.Sequential)]
    struct IdInfo { public ulong Volume, Low, High; }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeHandle h, int kind, out IdInfo id, uint size);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern uint GetFinalPathNameByHandleW(SafeHandle h, StringBuilder name, uint size, uint flags);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DuplicateHandle(IntPtr sourceProcess, SafeHandle source,
        IntPtr targetProcess, out SafeFileHandle target, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetProcessTimes(SafeHandle h, out long created, out long exited,
        out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern uint WaitForSingleObject(SafeHandle h, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool TerminateProcess(SafeHandle h, uint exitCode);

    public static Identity ReadIdentity(string path, bool directory) {
        using (SafeFileHandle h = CreateFileW(path, 0, 7, IntPtr.Zero, 3,
            0x00200000U | (directory ? 0x02000000U : 0U), IntPtr.Zero)) {
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            IdInfo id;
            if (!GetFileInformationByHandleEx(h, 18, out id, 24))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            StringBuilder name = new StringBuilder(32768);
            uint size = GetFinalPathNameByHandleW(h, name, (uint)name.Capacity, 1);
            if (size == 0 || size >= name.Capacity)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            string final = name.ToString();
            int end = final.IndexOf("}\\", StringComparison.Ordinal);
            if (end < 0) throw new InvalidOperationException("Missing native volume root.");
            return new Identity {
                VolumeGuid = @"\\?\Volume{" + new Guid(final.Substring(11, end-11)).ToString("D") + @"}\",
                FileId = BitConverter.ToString(BitConverter.GetBytes(id.Low)).Replace("-", "") +
                    BitConverter.ToString(BitConverter.GetBytes(id.High)).Replace("-", "")
            };
        }
    }
    public static SafeFileHandle Duplicate(SafeHandle source) {
        SafeFileHandle copy;
        if (!DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(),
            out copy, 0, false, 2)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return copy;
    }
    public static long Created(SafeHandle h) {
        long created, exited, kernel, user;
        if (!GetProcessTimes(h, out created, out exited, out kernel, out user))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return created;
    }
    public static bool Wait(SafeHandle h, uint milliseconds) {
        uint result = WaitForSingleObject(h, milliseconds);
        if (result == 0) return true;
        if (result == 258) return false;
        throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    public static void Cleanup(SafeHandle h) {
        if (!Wait(h, 0) && !TerminateProcess(h, 240)) {
            int error = Marshal.GetLastWin32Error();
            if (!Wait(h, 10000)) throw new Win32Exception(error);
        }
        if (!Wait(h, 10000)) throw new TimeoutException("Owned child did not exit.");
    }
}
public static class Workers {
    static object[] Unwrap(object[] arguments) {
        object[] values = new object[arguments.Length];
        for (int i = 0; i < arguments.Length; i++) {
            object value = arguments[i];
            while (value != null &&
                value.GetType().FullName == "System.Management.Automation.PSObject") {
                value = value.GetType().GetProperty("BaseObject").GetValue(value, null);
            }
            values[i] = value;
        }
        return values;
    }
    public static object[] Race(object target, string first, object[] firstArguments,
        string second, object[] secondArguments) {
        object[] results = new object[2];
        using (Barrier gate = new Barrier(3)) {
            Thread a = new Thread(delegate() {
                InvokeAtGate(target, first, firstArguments, gate, results, 0);
            });
            Thread b = new Thread(delegate() {
                InvokeAtGate(target, second, secondArguments, gate, results, 1);
            });
            a.IsBackground = true; b.IsBackground = true;
            a.Start(); b.Start();
            if (!gate.SignalAndWait(10000)) throw new TimeoutException("Race start timed out.");
            bool aDone = a.Join(10000), bDone = b.Join(10000);
            if (!aDone || !bDone) throw new TimeoutException("Managed transition did not finish.");
        }
        return results;
    }
    static void InvokeAtGate(object target, string method, object[] arguments,
        Barrier gate, object[] results, int slot) {
        try {
            if (!gate.SignalAndWait(10000)) throw new TimeoutException("Worker start timed out.");
            results[slot] = target.GetType().GetMethod(method).Invoke(target, Unwrap(arguments));
        } catch (Exception error) { results[slot] = error; }
    }
    public static object CallBounded(object target, string method, object[] arguments) {
        object result = null;
        Thread worker = new Thread(delegate() {
            try { result = target.GetType().GetMethod(method).Invoke(target, Unwrap(arguments)); }
            catch (Exception error) { result = error; }
        });
        worker.IsBackground = true; worker.Start();
        if (!worker.Join(2000)) throw new TimeoutException("Busy owner blocked a managed transition.");
        Exception failure = result as Exception;
        if (failure != null) throw failure;
        return result;
    }
}
}
'@
        }
        } finally { $env:TEMP, $env:TMP = $oldTemp, $oldTmp }

        function Get-StopReceipt([string]$Path) {
            $parent = [CtsStopBoundaryTest.Native]::ReadIdentity([IO.Path]::GetDirectoryName($Path), $true)
            $leaf = [CtsStopBoundaryTest.Native]::ReadIdentity($Path, $false)
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $digest = [BitConverter]::ToString(
                    $sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '')
            } finally { $sha.Dispose() }
            return @{
                VolumeGuid = $leaf.VolumeGuid; DirectoryFileId = $parent.FileId; FileId = $leaf.FileId
                ByteLength = [long][IO.FileInfo]::new($Path).Length; Sha256 = $digest
            }
        }

        function Assert-StopLabels($Result) {
            $Result.AuthorityModel | Should -BeExactly 'CallerSuppliedOfflineContract'
            $Result.AntiRollbackBoundary | Should -BeExactly 'LocalCrashAndJournalTruncationOnly'
        }

        function Assert-StopDenied([scriptblock]$Operation) {
            $values = [Collections.Generic.List[object]]::new()
            $failure = $null
            try { & $Operation | ForEach-Object { $values.Add($_) } }
            catch { $failure = $_ }
            $values.Count | Should -Be 0
            $failure | Should -Not -BeNullOrEmpty
            return $failure
        }

        function Get-StopSnapshot {
            $result = Get-CtsPilotProductionStopBoundaryResult -Boundary $case.Boundary
            Assert-StopLabels $result
            $result.Disposition | Should -BeIn @('Pending', 'CleanCompletion', 'Blocked', 'Closed')
            Assert-StopLabels $result.Snapshot
            return $result.Snapshot
        }

        function Assert-StopBlocked([scriptblock]$Operation) {
            $result = & $Operation
            Assert-StopLabels $result
            $result.Outcome | Should -BeExactly 'Blocked'
            $result.Intent | Should -BeNullOrEmpty
            return $result
        }

        function New-StopFiniteBinding([hashtable]$Binding) {
            $value = [Activator]::CreateInstance($bindingType)
            foreach ($name in 'Run', 'Attempt', 'Epoch', 'Role', 'Vm', 'Boot',
                'SpecHash', 'ExecutableHash', 'GuardianPin', 'Reservation') {
                $value.$name = $Binding[$name]
            }
            $value.Key() | Should -Not -BeNullOrEmpty
            return $value
        }

        function New-StopStartedBinding($Finite, [guid]$Start, [long]$Created) {
            $started = [Activator]::CreateInstance($startedType)
            $started.Binding = $Finite
            $started.Start = $Start
            $started.ChildPin = [guid]::NewGuid()
            $started.Created = $Created
            $started.Key() | Should -Not -BeNullOrEmpty
            return $started
        }

        function Start-StopChild([uint32]$ExitCode = 0) {
            $token = [guid]::NewGuid().ToString('N')
            $readyName = 'Local\cts-stop-ready-' + $token
            $releaseName = 'Local\cts-stop-release-' + $token
            $child = @{
                Ready = $null; Release = $null; Process = $null
                Original = $null; Cleanup = $null; Binding = $null
            }
            $case.Children.Add($child)
            $child.Ready = [Threading.EventWaitHandle]::new(
                $false, [Threading.EventResetMode]::ManualReset, $readyName)
            $child.Release = [Threading.EventWaitHandle]::new(
                $false, [Threading.EventResetMode]::ManualReset, $releaseName)
            $payload = @"
<#
Purpose: Inert event-waiting child owned exclusively by the stop-boundary tests.
Preconditions: Parent-created events and Windows PowerShell with Add-Type.
Post-conditions: Exits after release or a bounded wait; creates no child or file.
#>
`$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class StopChildExit { [DllImport("kernel32.dll")] public static extern void ExitProcess(uint code); }'
`$ready = [Threading.EventWaitHandle]::OpenExisting('$readyName')
`$release = [Threading.EventWaitHandle]::OpenExisting('$releaseName')
try {
    [void]`$ready.Set()
    if (-not `$release.WaitOne(45000)) { [StopChildExit]::ExitProcess(241) }
    [StopChildExit]::ExitProcess([uint32]::Parse('$ExitCode', [Globalization.CultureInfo]::InvariantCulture))
} finally { `$release.Dispose(); `$ready.Dispose() }
"@
            $child.Process = [Diagnostics.Process]::new()
            $child.Process.StartInfo.FileName = (Get-Command powershell.exe -ErrorAction Stop).Source
            $child.Process.StartInfo.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' +
                [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($payload))
            $child.Process.StartInfo.UseShellExecute = $false
            $child.Process.StartInfo.CreateNoWindow = $true
            $child.Process.StartInfo.EnvironmentVariables['TEMP'] = $suite.CompilerRoot
            $child.Process.StartInfo.EnvironmentVariables['TMP'] = $suite.CompilerRoot
            if (-not $child.Process.Start()) { throw 'Fixture prerequisite: inert child did not start.' }
            $child.Cleanup = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new($child.Process.Handle, $false)
            if (-not $child.Ready.WaitOne(30000)) { throw 'Fixture prerequisite: child readiness timed out.' }
            [CtsStopBoundaryTest.Native]::Wait($child.Cleanup, 0) | Should -BeFalse
            $child.Original = [CtsStopBoundaryTest.Native]::Duplicate($child.Cleanup)
            return $child
        }

        function Drain-StopEvidence {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            do {
                $null = Sync-CtsPilotProductionAdmissionEvidence -Boundary $case.Boundary -MaxRecords 1
                $snapshot = Get-StopSnapshot
                if ($snapshot.PendingEvidenceCount -eq 0) { return $snapshot }
            } while ($watch.ElapsedMilliseconds -lt 10000)
            throw 'Bounded single-record evidence drain did not settle.'
        }

        function New-StopCore([int]$Count = 1, [long]$Lease = 30000) {
            Initialize-CtsPilotProductionStopBoundaryType
            $keys = [string[]]@(1..$Count | ForEach-Object { 'role-' + $_ })
            $core = [Cts.Pilot.ProductionStop.Boundary]::new(
                $keys, $Lease, [long]60000, [long]30000, 10)
            $case.Managed.Add($core)
            return $core
        }

        function Get-StopLossReason($Core) {
            $method = $Core.GetType().GetMethod('PublishLoss')
            $method | Should -Not -BeNullOrEmpty
            $enumType = $method.GetParameters()[0].ParameterType
            $enumType.IsEnum | Should -BeTrue
            $values = @([Enum]::GetValues($enumType) | Where-Object { [int]$_ -ne 0 })
            $values.Count | Should -BeGreaterThan 0
            return $values[0]
        }

        function Get-StopPublishedDecision($Core) {
            $flags = [Reflection.BindingFlags]'Instance, NonPublic'
            $field = $Core.GetType().GetField('state', $flags)
            if ($null -eq $field) { throw 'Fixture requires the existing immutable decision field.' }
            [Threading.Thread]::MemoryBarrier()
            $decision = $field.GetValue($Core)
            [Threading.Thread]::MemoryBarrier()
            $values = @{}
            foreach ($name in 'Loss', 'Busy', 'Closed') {
                $member = $decision.GetType().GetField($name, $flags)
                if ($null -eq $member) { throw "Fixture requires the existing decision field $name." }
                $values[$name] = $member.GetValue($decision)
            }
            return [pscustomobject]$values
        }

        function Wait-StopPublishedExpiry($Core) {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            do {
                # Only field reads: no Boundary method can publish expiry here.
                $published = Get-StopPublishedDecision $Core
                if ([int]$published.Loss -ne 0) { return $published }
                [Threading.Thread]::Sleep(10)
            } while ($watch.ElapsedMilliseconds -lt 5000)
            throw 'Supervisor did not publish lease expiry within the bounded wait.'
        }

        function New-StopFixture([int]$Count = 1) {
            $childExecutable = (Get-Command powershell.exe -ErrorAction Stop).Source
            $case.Image = Join-Path (New-StopRoot) 'owned-image.exe'
            # Same bytes as the inert child, without adopting a system hard link.
            Copy-Item -LiteralPath $childExecutable -Destination $case.Image
            $acl = [Security.AccessControl.FileSecurity]::new()
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($principal in @($sid,
                [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
                [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $principal, 'FullControl', 'Allow'))
            }
            Set-Acl -LiteralPath $case.Image -AclObject $acl
            $receipt = Get-StopReceipt $case.Image
            $executable = Open-CtsPilotVerifiedExecutable -TrustedRoot ([IO.Path]::GetDirectoryName($case.Image)) `
                -FilePath $case.Image -Receipt $receipt
            $case.Borrowed.Add($executable)
            $case.HostRoot = New-StopRoot
            $case.Host = [guid]::NewGuid()
            $enrolled = New-CtsPilotHostAdmissionStoreOffline -TrustedRootPath $case.HostRoot `
                -HostInstallation $case.Host -SupervisorPin ([guid]::NewGuid()) -RequireAdminOwner:$false
            $enrolled.Disposition | Should -BeExactly 'EnrolledOffline'
            $case.Enrollment = $enrolled.Enrollment
            $case.Run = [guid]::NewGuid()
            $case.Attempt = [guid]::NewGuid()
            $case.Epoch = [long]1
            $roles = @()
            foreach ($slot in 0..($Count - 1)) {
                $binding = @{
                    HostInstallation = $case.Host; GuestInstallation = [guid]::NewGuid()
                    Run = $case.Run; Attempt = $case.Attempt; Epoch = $case.Epoch
                    Role = $(if ($slot -eq 0) { 'Server' } else { 'Client' })
                    Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); SpecHash = 'A' * 64
                    ExecutableHash = $receipt.Sha256; GuardianPin = [guid]::NewGuid()
                    Reservation = [guid]::NewGuid()
                }
                $guestRoot = New-StopRoot
                $ticket = New-CtsPilotGuestReservationOffline -TrustedRootPath $guestRoot `
                    -Binding $binding -OfflineContract -RequireAdminOwner:$false
                $roles += @{
                    Binding = $binding; GuestEnrollment = $ticket; ExecutableCustody = $executable
                }
            }
            $case.Roles = [hashtable[]]$roles
        }

        function Open-StopBoundary([hashtable]$Extra = @{}, [switch]$WithoutOfflineContract) {
            $arguments = @{
                Enrollment = $case.Enrollment; Run = $case.Run; Attempt = $case.Attempt; Epoch = $case.Epoch
                Roles = $case.Roles; LeaseMilliseconds = [long]30000; MaxLeaseMilliseconds = [long]60000
                MaxListenerAgeMilliseconds = [long]10000; SupervisorPollMilliseconds = 10
                RequireAdminOwner = $false
            }
            if (-not $WithoutOfflineContract) { $arguments.OfflineContract = $true }
            foreach ($name in $Extra.Keys) { $arguments[$name] = $Extra[$name] }
            $case.Boundary = New-CtsPilotProductionStopBoundary @arguments
            $case.Boundary | Should -Not -BeNullOrEmpty
        }

        function Invoke-StopDispatch([int]$Slot = 0, [guid]$Start = [guid]::NewGuid()) {
            $case.Start = $Start
            return Invoke-CtsPilotProductionHostDispatch -Boundary $case.Boundary `
                -Binding (New-StopFiniteBinding $case.Roles[$Slot].Binding) -Start $Start
        }

        function New-StopCreate([int]$Slot = 0, [guid]$Start = $case.Start) {
            return New-CtsPilotProductionCreateIntent -Boundary $case.Boundary `
                -Binding (New-StopFiniteBinding $case.Roles[$Slot].Binding) -Start $Start
        }

        function Bind-StopChild([int]$Slot = 0, [uint32]$ExitCode = 0) {
            (Invoke-StopDispatch $Slot).Outcome | Should -BeExactly 'DispatchIntent'
            (New-StopCreate $Slot).Outcome | Should -BeExactly 'CreateIntent'
            $child = Start-StopChild $ExitCode
            $child.Binding = New-StopStartedBinding `
                (New-StopFiniteBinding $case.Roles[$Slot].Binding) $case.Start `
                ([CtsStopBoundaryTest.Native]::Created($child.Cleanup))
            $bound = Set-CtsPilotProductionOriginalChild -Boundary $case.Boundary `
                -Binding $child.Binding -OriginalHandle $child.Original
            $bound.Outcome | Should -BeExactly 'Bound'
            return $child
        }

        function Get-StopDurablePreview {
            return Get-CtsPilotHostAdmissionReconciliation -Enrollment $case.Enrollment -RequireAdminOwner:$false
        }

        function New-StopReconcileAuthorization($Preview) {
            return @{
                Purpose = 'ReconcileHostAdmission'; AuthorizationId = [guid]::NewGuid()
                StoreId = $Preview.StoreId; HostInstallation = $Preview.HostInstallation
                SupervisorPin = $Preview.SupervisorPin; Run = $Preview.Run; Attempt = $Preview.Attempt
                Epoch = $Preview.Epoch; FrozenSequence = $Preview.FrozenSequence
                FrozenTailHash = $Preview.FrozenTailHash; EvidenceDigest = $Preview.EvidenceDigest
            }
        }

        function Bind-StopCore($Core, [int]$Slot = 0) {
            $key = $Core.Read().Roles[$Slot].BindingKey
            $start = [guid]::NewGuid()
            $startedKey = "$key|$($start.ToString('D'))|$([guid]::NewGuid())|1"
            $Core.RecordDispatch($Slot, $key, $start, $null, $null) | Should -BeTrue
            $Core.BeginGuestConsume($Slot, $key, $start) | Should -BeTrue
            $Core.RecordCreateIntent($Slot, $key, $start) | Should -BeTrue
            $Core.RecordBound($Slot, $key, $startedKey) | Should -BeTrue
            return $startedKey
        }

        function Acknowledge-StopCore($Core) {
            foreach ($event in $Core.ReadEvidence(257)) {
                # Offline model acknowledgment only; wrapper tests use real journals.
                $Core.AcknowledgeEvidence($event.LocalSequence, $event.LocalSequence, ('A' * 64)) |
                    Should -BeTrue
            }
        }

        function Observe-StopChildExit($Child) {
            [void]$Child.Release.Set()
            [CtsStopBoundaryTest.Native]::Wait($Child.Cleanup, 10000) | Should -BeTrue
            return Get-CtsPilotProductionOriginalObservation -Boundary $case.Boundary -Binding $Child.Binding
        }

        function Observe-StopListener($Server, [string]$Site) {
            $result = Set-CtsPilotProductionListenerObservation -Boundary $case.Boundary `
                -Binding (New-StopFiniteBinding $case.Roles[1].Binding) `
                -Site $Site -ListenerBinding $Server.Binding
            $result.Outcome | Should -BeExactly 'ListenerObserved'
        }

        function Bind-StopClient($Server) {
            Observe-StopListener $Server HostDispatch
            (Invoke-StopDispatch 1).Outcome | Should -BeExactly 'DispatchIntent'
            Observe-StopListener $Server GuestStart
            (New-StopCreate 1).Outcome | Should -BeExactly 'CreateIntent'
            $client = Start-StopChild
            $client.Binding = New-StopStartedBinding (New-StopFiniteBinding $case.Roles[1].Binding) `
                $case.Start ([CtsStopBoundaryTest.Native]::Created($client.Cleanup))
            $bound = Set-CtsPilotProductionOriginalChild -Boundary $case.Boundary `
                -Binding $client.Binding -OriginalHandle $client.Original
            $bound.Outcome | Should -BeExactly 'Bound'
            return $client
        }
    }

    BeforeEach {
        $case = @{
            Roots = [Collections.Generic.List[string]]::new()
            Children = [Collections.Generic.List[hashtable]]::new()
            Borrowed = [Collections.Generic.List[IDisposable]]::new()
            Managed = [Collections.Generic.List[IDisposable]]::new()
            Boundary = $null; Enrollment = $null; Roles = @()
        }
    }

    AfterEach {
        $errors = [Collections.Generic.List[object]]::new()
        if ($null -ne $case.Boundary) {
            try { $null = Close-CtsPilotProductionStopBoundary -Boundary $case.Boundary }
            catch { $errors.Add($_) }
        }
        foreach ($managed in $case.Managed) {
            try { $managed.Dispose() } catch { $errors.Add($_) }
        }
        foreach ($child in $case.Children) {
            $confirmed = $false
            try {
                if ($null -ne $child.Cleanup) { [CtsStopBoundaryTest.Native]::Cleanup($child.Cleanup) }
                $confirmed = $true
            } catch { $errors.Add($_) }
            if ($confirmed) {
                foreach ($owned in $child.Original, $child.Cleanup, $child.Process, $child.Release, $child.Ready) {
                    if ($null -ne $owned) {
                        try { $owned.Dispose() } catch { $errors.Add($_) }
                    }
                }
            } else { $suite.RetainedChildren.Add($child) }

        }
        foreach ($borrowed in $case.Borrowed) {
            try { $borrowed.Dispose() } catch { $errors.Add($_) }
        }
        if ($errors.Count -eq 0) {
            foreach ($root in $case.Roots) {
                try { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop }
                catch { $errors.Add($_) }
            }
        }
        if ($errors.Count -gt 0) {
            $suite.Blocked = $true
            throw ('Fixture cleanup failed; roots retained: ' + ($errors -join '; '))
        }
    }

    AfterAll {
        if ($null -ne $suite -and $null -ne $suite.CompilerRoot) {
            if ($suite.Blocked) { throw 'Cleanup uncertain: owned compiler root and original child handles retained.' }
            Remove-Item -LiteralPath $suite.CompilerRoot -Recurse -Force -ErrorAction Stop
        }
    }

    It 'keeps every stop-boundary operation private rather than adding a live export' {
        $tokens = $null; $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot '..\CtsReliability.psm1'), [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
        $commands = $ast.FindAll({
            param($node)
            $node -is [Management.Automation.Language.CommandAst] -and
                $node.GetCommandName() -eq 'Export-ModuleMember'
        }, $true)
        @($commands).Count | Should -BeGreaterThan 0
        $exports = @($commands | ForEach-Object {
            $_.FindAll({ param($node)
                $node -is [Management.Automation.Language.StringConstantExpressionAst]
            }, $true) | ForEach-Object { $_.Value }
        })
        $exports | Should -Not -Contain '*'
        foreach ($name in $apiNames) { $exports | Should -Not -Contain $name }
    }

    It 'preserves the exact existing live host refusal' {
        $failure = Assert-StopDenied { Request-CtsPilotFiniteHostOperation -Operation CreateWorker }
        $failure.Exception | Should -BeOfType ([NotSupportedException])
        $failure.FullyQualifiedErrorId | Should -Match '^PilotSupervisorUnavailable(?:,|$)'
        $failure.Exception.Message | Should -BeExactly (
            'Finite pilot CreateWorker requires the protected host supervisor and enrolled admission store. Do not retry.')
    }

    It 'preserves the exact existing live guest refusal' {
        $failure = Assert-StopDenied { Request-CtsPilotFiniteGuestOperation -Operation LaunchGuardian }
        $failure.Exception | Should -BeOfType ([NotSupportedException])
        $failure.FullyQualifiedErrorId | Should -Match '^PilotGuestReservationUnavailable(?:,|$)'
        $failure.Exception.Message | Should -BeExactly (
            'The finite-pilot guardian has no protected guest reservation or launch channel. Do not retry.')
    }

    It 'never completes a managed boundary with no original children bound' {
        $core = New-StopCore 2
        $snapshot = $core.Read()
        $snapshot.ExpectedCount | Should -Be 2
        $snapshot.BoundCount | Should -Be 0
        $snapshot.PositiveExitCount | Should -Be 0
        $snapshot.LossLatched | Should -BeFalse
        $snapshot.StopReserved | Should -BeFalse
        [string]$snapshot.Disposition | Should -BeExactly 'Pending'
    }

    It 'rejects a managed boundary with duplicate expected role keys' {
        Initialize-CtsPilotProductionStopBoundaryType
        $null = Assert-StopDenied {
            $core = [Cts.Pilot.ProductionStop.Boundary]::new(
                [string[]]@('same', 'same'), [long]1000, [long]2000, [long]1000, 10)
            $case.Managed.Add($core)
        }
    }

    It 'rejects an empty managed expected-role inventory' {
        Initialize-CtsPilotProductionStopBoundaryType
        $null = Assert-StopDenied {
            $core = [Cts.Pilot.ProductionStop.Boundary]::new(
                [string[]]@(), [long]1000, [long]2000, [long]1000, 10)
            $case.Managed.Add($core)
        }
    }

    It 'rejects an initial managed lease longer than its maximum' {
        Initialize-CtsPilotProductionStopBoundaryType
        $null = Assert-StopDenied {
            $core = [Cts.Pilot.ProductionStop.Boundary]::new(
                [string[]]@('role-1'), [long]2001, [long]2000, [long]1000, 10)
            $case.Managed.Add($core)
        }
    }

    It 'latches expiry on the managed supervisor without any owner operation' {
        $core = New-StopCore -Lease 1000
        $initial = Get-StopPublishedDecision $core
        [string]$initial.Loss | Should -BeExactly 'None'
        $initial.Busy | Should -BeFalse
        $initial.Closed | Should -BeFalse
        $published = Wait-StopPublishedExpiry $core
        [string]$published.Loss | Should -BeExactly 'LeaseExpired'
        $published.Busy | Should -BeFalse
        $published.Closed | Should -BeFalse
        # Read is allowed only after the independent publication assertion.
        $snapshot = $core.Read()
        $snapshot.LossLatched | Should -BeTrue
        [string]$snapshot.Disposition | Should -BeExactly 'Blocked'
        $snapshot.PositiveExitCount | Should -Be 0
    }

    It 'publishes loss from a managed worker while the actual owner gate is held' {
        $core = New-StopCore
        $core.TryEnterOwner() | Should -BeTrue
        try {
            $reason = Get-StopLossReason $core
            $null = [CtsStopBoundaryTest.Workers]::CallBounded(
                $core, 'PublishLoss', [object[]]@($reason))
            $snapshot = [CtsStopBoundaryTest.Workers]::CallBounded(
                $core, 'Read', [object[]]@())
            $snapshot.LossLatched | Should -BeTrue
            [string]$snapshot.Disposition | Should -BeExactly 'Blocked'
        } finally { $core.ExitOwner() }
    }

    It 'expires independently while the actual production owner gate remains held' {
        $core = New-StopCore -Lease 1000
        $core.TryEnterOwner() | Should -BeTrue
        try {
            $initial = Get-StopPublishedDecision $core
            [string]$initial.Loss | Should -BeExactly 'None'
            $initial.Busy | Should -BeTrue
            $initial.Closed | Should -BeFalse
            $published = Wait-StopPublishedExpiry $core
            [string]$published.Loss | Should -BeExactly 'LeaseExpired'
            $published.Busy | Should -BeTrue
            $published.Closed | Should -BeFalse
            $snapshot = [CtsStopBoundaryTest.Workers]::CallBounded(
                $core, 'Read', [object[]]@())
            $snapshot.LossLatched | Should -BeTrue
            [string]$snapshot.Disposition | Should -BeExactly 'Blocked'
            $snapshot.PositiveExitCount | Should -Be 0
        } finally { $core.ExitOwner() }
    }

    It 'does not let a second owner enter until the first exits' {
        $core = New-StopCore
        $core.TryEnterOwner() | Should -BeTrue
        try { $core.TryEnterOwner() | Should -BeFalse }
        finally { $core.ExitOwner() }
        $core.TryEnterOwner() | Should -BeTrue
        $core.ExitOwner()
        $core.Read().LossLatched | Should -BeFalse
    }

    It 'does not manufacture an original exit when its lease expires' {
        $core = New-StopCore -Count 2 -Lease 80
        [Threading.Thread]::Sleep(400)
        $snapshot = $core.Read()
        $snapshot.LossLatched | Should -BeTrue
        $snapshot.ExpectedCount | Should -Be 2
        $snapshot.PositiveExitCount | Should -Be 0
        $snapshot.BoundCount | Should -Be 0
    }

    It 'retains a loss latch across repeated snapshots and duplicate notifications' {
        $core = New-StopCore
        $reason = Get-StopLossReason $core
        $null = $core.PublishLoss($reason)
        $null = $core.PublishLoss($reason)
        foreach ($index in 1..3) {
            $snapshot = $core.Read()
            $snapshot.LossLatched | Should -BeTrue
            [string]$snapshot.Disposition | Should -BeExactly 'Blocked'
        }
    }

    It 'starts and reserves the full host inventory without consuming a guest ticket' {
        New-StopFixture -Count 2
        $before = @($case.Roles | ForEach-Object {
            [Convert]::ToBase64String([IO.File]::ReadAllBytes(
                (Join-Path $_.GuestEnrollment.TrustedRootPath 'reservation.pilot-lock')))
        })
        Open-StopBoundary
        $snapshot = Get-StopSnapshot
        $snapshot.ExpectedCount | Should -Be 2
        $snapshot.BoundCount | Should -Be 0
        for ($slot = 0; $slot -lt 2; $slot++) {
            [Convert]::ToBase64String([IO.File]::ReadAllBytes(
                (Join-Path $case.Roles[$slot].GuestEnrollment.TrustedRootPath 'reservation.pilot-lock'))) |
                Should -BeExactly $before[$slot]
        }
        $hostState = Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false
        @($hostState.Launches).Count | Should -Be 2
        foreach ($launch in $hostState.Launches) { [guid]$launch.Start | Should -Be ([guid]::Empty) }
        $intent = Invoke-StopDispatch
        $intent.Outcome | Should -BeExactly 'DispatchIntent'
        $intent.Intent.Kind | Should -BeExactly 'DispatchIntent'
        $intent.Intent.Start | Should -Be $case.Start
        (Get-StopSnapshot).BoundCount | Should -Be 0
    }

    It 'requires explicit offline authority even with otherwise valid custody' {
        New-StopFixture
        $null = Assert-StopDenied { Open-StopBoundary -WithoutOfflineContract }
        $opened = Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false
        $opened.Disposition | Should -BeExactly 'Idle'
    }

    It 'rejects an extra role-entry key before reserving host admission' {
        New-StopFixture
        $case.Roles[0].Unexpected = $true
        $null = Assert-StopDenied { Open-StopBoundary }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'rejects a missing role-entry key before reserving host admission' {
        New-StopFixture
        $case.Roles[0].Remove('GuestEnrollment')
        $null = Assert-StopDenied { Open-StopBoundary }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'rejects duplicate expected roles rather than silently dropping one' {
        New-StopFixture
        $case.Roles = [hashtable[]]@($case.Roles[0], $case.Roles[0])
        $null = Assert-StopDenied { Open-StopBoundary }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'rejects a malformed twelve-field host-role tuple with <Fault> before reserving host admission' -TestCases @(
        @{ Fault = 'missing field' }
        @{ Fault = 'extra field' }
    ) {
        param($Fault)
        New-StopFixture
        if ($Fault -eq 'missing field') { $case.Roles[0].Binding.Remove('HostInstallation') }
        else { $case.Roles[0].Binding.Unexpected = [guid]::NewGuid() }
        $null = Assert-StopDenied { Open-StopBoundary }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'rejects nonintegral epoch data instead of coercing an enrolled role' {
        New-StopFixture
        $case.Roles[0].Binding.Epoch = [double]1
        $null = Assert-StopDenied { Open-StopBoundary }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'rejects a property-bag imitation of verified executable custody' {
        New-StopFixture
        $case.Roles[0].ExecutableCustody = [pscustomobject]@{
            IsExecutable = $true; IsDisposed = $false; IsFaulted = $false
            ContentReceipt = @{ Sha256 = $case.Roles[0].Binding.ExecutableHash }
        }
        $null = Assert-StopDenied { Open-StopBoundary }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'rejects a serialized-looking imitation of the opaque guest enrollment' {
        New-StopFixture
        $ticket = $case.Roles[0].GuestEnrollment
        $case.Roles[0].GuestEnrollment = @{
            Version = $ticket.Version; TrustedRootPath = $ticket.TrustedRootPath
            Binding = $ticket.Binding; RootReceipt = $ticket.RootReceipt; FileReceipt = $ticket.FileReceipt
            RequireAdminOwner = $false; StrictVolumeRootAcl = $false
            AuthorityModel = $ticket.AuthorityModel; AntiRollbackBoundary = $ticket.AntiRollbackBoundary
        }
        $null = Assert-StopDenied { Open-StopBoundary }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'rejects a mismatched executable receipt hash in an otherwise enrolled role' {
        New-StopFixture
        $case.Roles[0].Binding.ExecutableHash = 'F' * 64
        $case.Roles[0].GuestEnrollment = New-CtsPilotGuestReservationOffline `
            -TrustedRootPath (New-StopRoot) -Binding $case.Roles[0].Binding `
            -OfflineContract -RequireAdminOwner:$false
        $null = Assert-StopDenied { Open-StopBoundary }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'durably consumes host Use before a spent guest ticket can fail construction' {
        New-StopFixture
        $ticket = $case.Roles[0].GuestEnrollment
        $null = Assert-StopDenied {
            New-CtsPilotGuestReservationGuard -Enrollment $ticket -HostUseReceipt @{} `
                -LeaseDeadlineTimestamp ([long][Diagnostics.Stopwatch]::GetTimestamp()) `
                -MaximumLeaseTicks ([long][Diagnostics.Stopwatch]::Frequency) `
                -MaximumListenerAgeTicks ([long][Diagnostics.Stopwatch]::Frequency) -OfflineContract
        }
        Open-StopBoundary
        $null = Assert-StopDenied { Invoke-StopDispatch }
        $hostState = Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false
        @($hostState.Launches).Count | Should -Be 1
        [guid]$hostState.Launches[0].Start | Should -Be $case.Start
        [guid]$hostState.Launches[0].ChildPin | Should -Be ([guid]::Empty)
        $preview = Get-StopDurablePreview
        $preview.EligibleForReconciliation | Should -BeFalse
        $null = Assert-StopDenied {
            Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $case.Enrollment `
                -Authorization (New-StopReconcileAuthorization $preview) -RequireAdminOwner:$false
        }
    }

    It 'permits only one host dispatch intent for the reserved role' {
        New-StopFixture
        Open-StopBoundary
        $first = Invoke-StopDispatch
        $first.Outcome | Should -BeExactly 'DispatchIntent'
        $first.Intent.Kind | Should -BeExactly 'DispatchIntent'
        $null = Assert-StopBlocked { Invoke-StopDispatch }
        $opened = Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false
        @($opened.Launches).Count | Should -Be 1
        (Get-StopSnapshot).BoundCount | Should -Be 0
    }

    It 'refuses a create intent before host dispatch instead of claiming the ticket' {
        New-StopFixture
        Open-StopBoundary
        $null = Assert-StopBlocked { New-StopCreate -Start ([guid]::NewGuid()) }
        $opened = Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false
        [guid]$opened.Launches[0].Start | Should -Be ([guid]::Empty)
        (Get-StopSnapshot).BoundCount | Should -Be 0
    }

    It 'permits only one native-create intent and leaves the role unbound' {
        New-StopFixture
        Open-StopBoundary
        (Invoke-StopDispatch).Outcome | Should -BeExactly 'DispatchIntent'
        $intent = New-StopCreate
        $intent.Outcome | Should -BeExactly 'CreateIntent'
        $intent.Intent.Kind | Should -BeExactly 'CreateIntent'
        (Get-StopSnapshot).BoundCount | Should -Be 0
        $renewal = Update-CtsPilotProductionLease -Boundary $case.Boundary `
            -Binding (New-StopFiniteBinding $case.Roles[0].Binding) -Site GuestStart -LeaseMilliseconds 60000
        $renewal.Outcome | Should -BeExactly 'Renewed'
        $null = Assert-StopBlocked { New-StopCreate }
    }

    It 'does not revive a lost admission with a later lease renewal' {
        New-StopFixture
        Open-StopBoundary
        $null = Publish-CtsPilotProductionLoss -Boundary $case.Boundary -Reason Explicit
        $null = Assert-StopBlocked {
            Update-CtsPilotProductionLease -Boundary $case.Boundary `
                -Binding (New-StopFiniteBinding $case.Roles[0].Binding) -Site HostDispatch `
                -LeaseMilliseconds 60000
        }
        (Get-StopSnapshot).LossLatched | Should -BeTrue
        $null = Assert-StopBlocked { Invoke-StopDispatch }
    }

    It 'requires the fixed maximum for a GuestStart two-step lease renewal' {
        New-StopFixture
        Open-StopBoundary
        (Invoke-StopDispatch).Outcome | Should -BeExactly 'DispatchIntent'
        $null = Assert-StopDenied {
            Update-CtsPilotProductionLease -Boundary $case.Boundary `
                -Binding (New-StopFiniteBinding $case.Roles[0].Binding) -Site GuestStart `
                -LeaseMilliseconds 59999
        }
    }

    It 'renews a live GuestStart lease through the real guard challenge and acceptance' {
        New-StopFixture
        Open-StopBoundary
        (Invoke-StopDispatch).Outcome | Should -BeExactly 'DispatchIntent'
        $null = Update-CtsPilotProductionLease -Boundary $case.Boundary `
            -Binding (New-StopFiniteBinding $case.Roles[0].Binding) -Site GuestStart -LeaseMilliseconds 60000
        (Get-StopSnapshot).LossLatched | Should -BeFalse
        $intent = New-StopCreate
        $intent.Outcome | Should -BeExactly 'CreateIntent'
    }

    It 'rechecks actual borrowed image custody at create intent, not just at admission' {
        New-StopFixture
        Open-StopBoundary
        (Invoke-StopDispatch).Outcome | Should -BeExactly 'DispatchIntent'
        $case.Roles[0].ExecutableCustody.Dispose()
        $null = Assert-StopBlocked { New-StopCreate }
        $snapshot = Get-StopSnapshot
        $snapshot.LossLatched | Should -BeTrue
        $snapshot.BoundCount | Should -Be 0
        (Get-StopDurablePreview).EligibleForReconciliation | Should -BeFalse
    }

    It 'rejects a genuinely stale original-server observation at <Site>' -TestCases @(
        @{ Site = 'HostDispatch' }
        @{ Site = 'GuestStart' }
    ) {
        param($Site)
        New-StopFixture -Count 2
        Open-StopBoundary @{ MaxListenerAgeMilliseconds = [long]2000 }
        $server = Bind-StopChild
        Observe-StopListener $server HostDispatch
        if ($Site -eq 'GuestStart') {
            (Invoke-StopDispatch 1).Outcome | Should -BeExactly 'DispatchIntent'
            Observe-StopListener $server GuestStart
        }
        [Threading.Thread]::Sleep(2500)
        $null = Assert-StopBlocked {
            if ($Site -eq 'HostDispatch') { Invoke-StopDispatch 1 } else { New-StopCreate 1 }
        }
        (Get-StopSnapshot).LossLatched | Should -BeTrue
        (Get-StopSnapshot).BoundCount | Should -Be 1
        [CtsStopBoundaryTest.Native]::Wait($server.Cleanup, 0) | Should -BeFalse
    }

    It 'rejects client <Site> after original-server exit despite a fresh earlier listener witness' -TestCases @(
        @{ Site = 'HostDispatch' }
        @{ Site = 'GuestStart' }
    ) {
        param($Site)
        New-StopFixture -Count 2
        Open-StopBoundary @{
            LeaseMilliseconds = [long]60000; MaxLeaseMilliseconds = [long]120000
            MaxListenerAgeMilliseconds = [long]60000
        }
        $server = Bind-StopChild
        Observe-StopListener $server HostDispatch
        if ($Site -eq 'GuestStart') {
            (Invoke-StopDispatch 1).Outcome | Should -BeExactly 'DispatchIntent'
            Observe-StopListener $server GuestStart
        }
        $role = $case.Boundary.Roles[1]
        $witness = if ($Site -eq 'HostDispatch') { $role.HostWitness } else { $role.GuestWitness }
        $witness.Site | Should -BeExactly $Site
        $witness.ServerStartedKey | Should -BeExactly $server.Binding.Key()
        $case.Boundary.Core.ValidateWitness($witness, $server.Binding.Key(), $Site) | Should -BeTrue
        $running = Get-CtsPilotProductionOriginalObservation -Boundary $case.Boundary -Binding $server.Binding
        $running.Outcome | Should -BeExactly 'ObservedRunning'
        $running.NativeResult.OriginalExitObserved | Should -BeFalse
        (Get-StopSnapshot).LossLatched | Should -BeFalse

        $observed = Observe-StopChildExit $server
        $observed.Outcome | Should -BeExactly 'ObservedExited'
        $observed.StartedKey | Should -BeExactly $server.Binding.Key()
        $observed.NativeResult.OriginalExitObserved | Should -BeTrue
        $observed.NativeResult.ExitCode | Should -Be 0
        $before = Get-StopSnapshot
        $before.PositiveExitCount | Should -Be 1
        $before.BoundCount | Should -Be 1
        $before.LossLatched | Should -BeFalse
        $before.StopReserved | Should -BeFalse
        $before.Roles[1].DispatchSpent | Should -Be ($Site -eq 'GuestStart')
        $before.Roles[1].GuestConsumeAttempted | Should -BeFalse
        $before.Roles[1].CreateIntentSpent | Should -BeFalse
        foreach ($entry in $case.Boundary.Roles) {
            $entry.ExecutableCustody.IsDisposed | Should -BeFalse
            $entry.ExecutableCustody.IsFaulted | Should -BeFalse
            if ($null -ne $entry.Guard) {
                $live = $entry.Guard.Tick()
                [string]$live.Outcome | Should -BeExactly 'LeaseValid'
                $live.LeaseDeadlineTimestamp | Should -BeGreaterThan ([Diagnostics.Stopwatch]::GetTimestamp())
            }
        }
        $now = [Diagnostics.Stopwatch]::GetTimestamp()
        foreach ($entry in $before.Roles) { $entry.LeaseExpiresTicks | Should -BeGreaterThan $now }
        $now | Should -BeGreaterOrEqual $witness.ObservedTicks
        ($now - $witness.ObservedTicks) | Should -BeLessThan $case.Boundary.Core.MaximumListenerAgeTicks
        $case.Boundary.Core.ValidateWitness($witness, $server.Binding.Key(), $Site) | Should -BeTrue

        $result = if ($Site -eq 'HostDispatch') { Invoke-StopDispatch 1 } else { New-StopCreate 1 }
        $after = Get-StopSnapshot
        $now = [Diagnostics.Stopwatch]::GetTimestamp()
        foreach ($entry in $after.Roles) { $entry.LeaseExpiresTicks | Should -BeGreaterThan $now }
        ($now - $witness.ObservedTicks) | Should -BeLessThan $case.Boundary.Core.MaximumListenerAgeTicks
        Assert-StopLabels $result
        $result.Outcome | Should -BeExactly 'Blocked'
        $result.Intent | Should -BeNullOrEmpty
        $after.Roles[1].CreateIntentSpent | Should -BeFalse
        $after.PositiveExitCount | Should -Be 1
    }

    It 'rejects a different original-server incarnation at <Site>' -TestCases @(
        @{ Site = 'HostDispatch' }
        @{ Site = 'GuestStart' }
    ) {
        param($Site)
        New-StopFixture -Count 2
        Open-StopBoundary
        $server = Bind-StopChild
        if ($Site -eq 'GuestStart') {
            Observe-StopListener $server HostDispatch
            (Invoke-StopDispatch 1).Outcome | Should -BeExactly 'DispatchIntent'
        }
        $wrong = New-StopStartedBinding $server.Binding.Binding $server.Binding.Start $server.Binding.Created
        $wrong.ChildPin | Should -Not -Be $server.Binding.ChildPin
        $null = Assert-StopDenied {
            Set-CtsPilotProductionListenerObservation -Boundary $case.Boundary `
                -Binding (New-StopFiniteBinding $case.Roles[1].Binding) -Site $Site -ListenerBinding $wrong
        }
        (Get-StopSnapshot).LossLatched | Should -BeTrue
        (Get-StopSnapshot).BoundCount | Should -Be 1
    }

    It 'observes natural original-handle exit DWORD <Code> and completes only after durable drain' -TestCases @(
        @{ Code = [uint32]0 }
        @{ Code = [uint32]17 }
        @{ Code = [uint32]259 }
        @{ Code = [uint32]::MaxValue }
    ) {
        param($Code)
        New-StopFixture
        Open-StopBoundary
        $child = Bind-StopChild -ExitCode $Code
        $child.Original.Dispose()
        $running = Get-CtsPilotProductionOriginalObservation -Boundary $case.Boundary -Binding $child.Binding
        $running.Outcome | Should -BeExactly 'ObservedRunning'
        $running.NativeResult.OriginalExitObserved | Should -BeFalse
        $observed = Observe-StopChildExit $child
        $observed.Outcome | Should -BeExactly 'ObservedExited'
        $observed.NativeResult.OriginalExitObserved | Should -BeTrue
        $observed.NativeResult.ExitCode | Should -Be $Code
        $pending = Get-StopSnapshot
        $pending.PositiveExitCount | Should -Be 1
        $pending.PendingEvidenceCount | Should -BeGreaterThan 0
        $pending.Disposition | Should -BeExactly 'Pending'
        $settled = Drain-StopEvidence
        $settled.Disposition | Should -BeExactly 'CleanCompletion'
        $settled.LossLatched | Should -BeFalse
        $settled.StopReserved | Should -BeFalse
        $settled.Roles[0].ExitCode | Should -Be $Code
        $durable = @($settled.Evidence | Where-Object Kind -eq PositiveExit)
        $durable.Count | Should -Be 1
        $durable[0].Durable | Should -BeTrue
        $durable[0].DurableSequence | Should -BeGreaterThan 0
        $durable[0].NativeExitCode | Should -Be $Code
    }

    It 'requires client exit as well as server exit when both are expected' {
        New-StopFixture -Count 2
        Open-StopBoundary
        $server = Bind-StopChild
        $client = Bind-StopClient $server
        $null = Observe-StopChildExit $server
        $oneExited = Drain-StopEvidence
        $oneExited.ExpectedCount | Should -Be 2
        $oneExited.BoundCount | Should -Be 2
        $oneExited.PositiveExitCount | Should -Be 1
        $oneExited.Disposition | Should -BeExactly 'Pending'
        $null = Observe-StopChildExit $client
        (Drain-StopEvidence).Disposition | Should -BeExactly 'CleanCompletion'
    }

    It 'makes concurrently published loss defeat the final managed exit without a stress loop' {
        $core = New-StopCore
        $startedKey = Bind-StopCore $core
        $reason = Get-StopLossReason $core
        $results = [CtsStopBoundaryTest.Workers]::Race(
            $core, 'PublishLoss', [object[]]@($reason),
            'RecordExit', [object[]]@([int]0, $startedKey, [uint32]0))
        foreach ($result in $results) { ($result -is [Exception]) | Should -BeFalse }
        Acknowledge-StopCore $core
        $snapshot = $core.Read()
        $snapshot.LossLatched | Should -BeTrue
        $snapshot.PositiveExitCount | Should -Be 1
        $snapshot.Disposition | Should -BeExactly 'Blocked'
    }

    It 'invalidates a previously clean completion when loss arrives later' {
        New-StopFixture
        Open-StopBoundary
        $child = Bind-StopChild
        $null = Observe-StopChildExit $child
        (Drain-StopEvidence).Disposition | Should -BeExactly 'CleanCompletion'
        $null = Publish-CtsPilotProductionLoss -Boundary $case.Boundary -Reason Explicit
        $snapshot = Get-StopSnapshot
        $snapshot.Disposition | Should -BeExactly 'Blocked'
        $snapshot.LossLatched | Should -BeTrue
        $snapshot.PositiveExitCount | Should -Be 1
    }

    It 'reserves one stop after loss, persists its intent, and never treats delivery as original exit' {
        New-StopFixture
        Open-StopBoundary
        $child = Bind-StopChild
        $null = Publish-CtsPilotProductionLoss -Boundary $case.Boundary -Reason Explicit
        $stop = Request-CtsPilotProductionStop -Boundary $case.Boundary -Binding $child.Binding -ExitCode 91
        $stop.Outcome | Should -BeIn @('StopDelivered', 'StopUnknown')
        $snapshot = Get-StopSnapshot
        $snapshot.StopReserved | Should -BeTrue
        $snapshot.PositiveExitCount | Should -Be 0
        $snapshot.Disposition | Should -BeExactly 'Blocked'
        $intent = @($snapshot.Evidence | Where-Object Kind -eq StopIntentObserved)
        $intent.Count | Should -Be 1
        $intent[0].Durable | Should -BeTrue
        $second = Request-CtsPilotProductionStop -Boundary $case.Boundary -Binding $child.Binding -ExitCode 92
        $second.Outcome | Should -BeExactly 'AlreadyReserved'
        @((Get-StopSnapshot).Evidence | Where-Object Kind -eq StopIntentObserved).Count | Should -Be 1
        [CtsStopBoundaryTest.Native]::Wait($child.Cleanup, 10000) | Should -BeTrue
        $observed = Get-CtsPilotProductionOriginalObservation -Boundary $case.Boundary -Binding $child.Binding
        $observed.NativeResult.ExitCode | Should -Be 91
        (Drain-StopEvidence).Disposition | Should -BeExactly 'Blocked'
    }

    It 'does not send or retry a stop when durable stop-intent custody is unavailable' {
        New-StopFixture
        Open-StopBoundary
        $child = Bind-StopChild
        $held = [IO.File]::Open((Join-Path $case.HostRoot 'admission.journal'),
            [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        try {
            $null = Assert-StopDenied {
                Request-CtsPilotProductionStop -Boundary $case.Boundary -Binding $child.Binding
            }
            $snapshot = Get-StopSnapshot
            $snapshot.StopReserved | Should -BeTrue
            $snapshot.Roles[0].StopAttempted | Should -BeFalse
            $snapshot.PositiveExitCount | Should -Be 0
            $native = Get-CtsPilotOriginalProcessObservation `
                -Handle $case.Boundary.Roles[0].Owner -Binding $child.Binding
            $native.StopAttempted | Should -BeFalse
            $native.StopReserved | Should -BeFalse
            [CtsStopBoundaryTest.Native]::Wait($child.Cleanup, 0) | Should -BeFalse
        } finally { $held.Dispose() }
        $retry = Request-CtsPilotProductionStop -Boundary $case.Boundary -Binding $child.Binding
        $retry.Outcome | Should -BeExactly 'AlreadyReserved'
        [CtsStopBoundaryTest.Native]::Wait($child.Cleanup, 0) | Should -BeFalse
    }

    It 'acknowledges evidence in causal order and cannot complete with a pending predecessor' {
        $core = New-StopCore
        $startedKey = Bind-StopCore $core
        $core.RecordExit(0, $startedKey, [uint32]0) | Should -BeTrue
        $records = $core.ReadEvidence(257)
        $records.Count | Should -Be 2
        $core.AcknowledgeEvidence($records[1].LocalSequence, [long]2, ('B' * 64)) | Should -BeFalse
        $core.Read().Disposition | Should -BeExactly 'Pending'
        @($core.ReadEvidence(1)).Count | Should -Be 1
        $core.AcknowledgeEvidence($records[0].LocalSequence, [long]1, ('A' * 64)) | Should -BeTrue
        $core.Read().Disposition | Should -BeExactly 'Pending'
        $core.AcknowledgeEvidence($records[1].LocalSequence, [long]2, ('B' * 64)) | Should -BeTrue
        $core.Read().Disposition | Should -BeExactly 'CleanCompletion'
    }

    It 'keeps reconciliation separate from clean original exit and requires exact authorization' {
        New-StopFixture
        Open-StopBoundary
        $child = Bind-StopChild
        $null = Observe-StopChildExit $child
        $null = Drain-StopEvidence
        $preview = Get-StopDurablePreview
        $preview.EligibleForReconciliation | Should -BeTrue
        $bad = New-StopReconcileAuthorization $preview
        $bad.FrozenTailHash = 'F' * 64
        $null = Assert-StopDenied {
            Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $case.Enrollment `
                -Authorization $bad -RequireAdminOwner:$false
        }
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Occupied'
        $resolved = Resolve-CtsPilotHostAdmissionReconciliation -Enrollment $case.Enrollment `
            -Authorization (New-StopReconcileAuthorization $preview) -RequireAdminOwner:$false
        $resolved.Disposition | Should -BeExactly 'Recorded'
        (Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false).Disposition |
            Should -BeExactly 'Idle'
    }

    It 'keeps consumed unbound launches occupied until every actual original child is bound and observed exited' {
        New-StopFixture -Count 2
        Open-StopBoundary
        $server = Bind-StopChild
        Observe-StopListener $server HostDispatch
        (Invoke-StopDispatch 1).Outcome | Should -BeExactly 'DispatchIntent'
        Observe-StopListener $server GuestStart
        (New-StopCreate 1).Outcome | Should -BeExactly 'CreateIntent'
        $null = Publish-CtsPilotProductionLoss -Boundary $case.Boundary -Reason Explicit
        (Get-StopDurablePreview).EligibleForReconciliation | Should -BeFalse
        $child = Start-StopChild
        $child.Binding = New-StopStartedBinding (New-StopFiniteBinding $case.Roles[1].Binding) `
            $case.Start ([CtsStopBoundaryTest.Native]::Created($child.Cleanup))
        $bound = Set-CtsPilotProductionOriginalChild -Boundary $case.Boundary `
            -Binding $child.Binding -OriginalHandle $child.Original
        $bound.Outcome | Should -BeExactly 'Bound'
        (Get-StopDurablePreview).EligibleForReconciliation | Should -BeFalse
        $null = Observe-StopChildExit $child
        (Drain-StopEvidence).Disposition | Should -BeExactly 'Blocked'
        (Get-StopDurablePreview).EligibleForReconciliation | Should -BeFalse
        $null = Observe-StopChildExit $server
        $settled = Drain-StopEvidence
        $settled.PositiveExitCount | Should -Be 2
        $settled.Disposition | Should -BeExactly 'Blocked'
        (Get-StopDurablePreview).EligibleForReconciliation | Should -BeTrue
        $hostState = Open-CtsPilotHostAdmissionStore -Enrollment $case.Enrollment -RequireAdminOwner:$false
        $hostState.Disposition | Should -BeExactly 'Blocked'
        $hostState.Reason | Should -BeExactly 'StickyLoss'
        ([guid]$hostState.Attempt.Attempt) | Should -Be $case.Attempt
        @($hostState.Launches).Count | Should -Be 2
    }

    It 'closes every constructed guard and original owner but leaves borrowed image custody open' {
        New-StopFixture -Count 2
        Open-StopBoundary
        $server = Bind-StopChild
        $client = Bind-StopClient $server
        $guards = @($case.Boundary.OwnedGuards)
        $owners = @($case.Boundary.OwnedHandles)
        $guards.Count | Should -Be 2
        $owners.Count | Should -Be 2
        $null = Close-CtsPilotProductionStopBoundary -Boundary $case.Boundary
        foreach ($guard in $guards) { [string]$guard.Tick().Outcome | Should -BeExactly 'Disposed' }
        foreach ($slot in 0..1) {
            $binding = if ($slot -eq 0) { $server.Binding } else { $client.Binding }
            $closedOwner = Get-CtsPilotOriginalProcessObservation -Handle $owners[$slot] -Binding $binding
            [string]$closedOwner.Outcome | Should -BeExactly 'Disposed'
            $released = [IO.File]::Open(
                (Join-Path $case.Roles[$slot].GuestEnrollment.TrustedRootPath 'reservation.pilot-lock'),
                [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            $released.Dispose()
        }
        $case.Roles[0].ExecutableCustody.IsDisposed | Should -BeFalse
        [CtsStopBoundaryTest.Native]::Wait($server.Cleanup, 0) | Should -BeFalse
        $again = Close-CtsPilotProductionStopBoundary -Boundary $case.Boundary
        $again.Outcome | Should -BeExactly 'Closed'
    }
}
