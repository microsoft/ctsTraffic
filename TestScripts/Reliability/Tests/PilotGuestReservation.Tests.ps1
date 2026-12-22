#Requires -Version 5.1
<#
Purpose:
    Pester 6.2.0 independent regression tests of the internal offline guest
    reservation, bounded lease, and local host-dispatch fence contracts.
    This is a Pester test file, not a standalone runner. Images are inert bytes;
    no test requests native process creation or infers exit from a model result.
Preconditions:
    Windows PowerShell 5.1 or PowerShell 7+ on Windows, with Pester imported from
    C:\Users\khorton\OneDrive - Microsoft\Documents\PowerShell\Modules\Pester\6.2.0\Pester.psd1.
    The sibling module must contain the frozen guest, admission, and native
    custody APIs. The current account must be able to create and protect a fresh
    C:\cts-step2-guest-<guid> tree. Ordinary cases use RequireAdminOwner false.
    No elevation, VM, remote session, network, or traffic executable is needed.
    Runtime execution requires a separate source-ready authorization.
Post-conditions:
    Pester owns result reporting. Tracked custody objects are disposed before
    removing only the test-owned tree, including on assertion failure. Cleanup
    failure blocks later fixtures and is not suppressed. No process, durable
    machine enrollment, job, live provider, or global configuration is created.
    Exact clock-boundary equality is an explicit skipped coverage gap.
#>

Describe 'Offline guest reservation frozen contracts' -Tag 'PilotGuestReservation' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        $pesterManifest = 'C:\Users\khorton\OneDrive - Microsoft\Documents\PowerShell\Modules\Pester\6.2.0\Pester.psd1'
        $pester = Get-Module Pester
        if ($null -eq $pester -or $pester.Version -ne [version]'6.2.0' -or
            -not [string]::Equals($pester.ModuleBase, (Split-Path $pesterManifest),
                [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Fixture prerequisite: import the pinned absolute Pester 6.2.0 manifest in a fresh runspace.'
        }
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            throw 'Fixture prerequisite: Windows native custody is required.'
        }
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
            throw 'Earlier custody is uncertain; no guest fixture may start.'
        }
        # Reuse the module, not a second set of dot-sourced PowerShell classes.
        $product = Get-Module CtsReliability
        if ($null -eq $product) {
            $product = Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -PassThru
        }
        $required = @('New-CtsPilotGuestReservationOffline', 'New-CtsPilotGuestReservationGuard',
            'Use-CtsPilotGuestReservationHostDispatchFence', 'New-CtsPilotHostAdmissionStoreOffline',
            'Start-CtsPilotHostAdmissionAttempt', 'New-CtsPilotHostLaunchReservation',
            'Use-CtsPilotHostLaunchReservation', 'Open-CtsPilotHostAdmissionStore',
            'Get-CtsPilotHostAdmissionReconciliation',
            'Open-CtsPilotVerifiedExecutable', 'New-CtsPilotProtectedMutableFile')
        foreach ($name in $required) {
            $command = & $product { param($Name) Get-Command $Name -CommandType Function -ErrorAction SilentlyContinue } $name
            if ($null -eq $command) {
                throw "Frozen API absent: $name. Source readiness is not a behavioral test pass."
            }
        }
        $guardCommand = & $product { Get-Command New-CtsPilotGuestReservationGuard }
        $dispatchCommand = & $product { Get-Command Use-CtsPilotGuestReservationHostDispatchFence }
        $startedType = $guardCommand.Parameters['OriginalServer'].ParameterType
        $bindingType = $startedType.GetProperty('Binding').PropertyType
        $fenceType = $dispatchCommand.Parameters['Fence'].ParameterType
        $clockFrequency = [Diagnostics.Stopwatch]::Frequency
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $suite = @{ Blocked = $false }

        if (-not ('CtsGuestReservationTest.Native' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace CtsGuestReservationTest {
    public sealed class Identity { public string VolumeGuid, FileId; }
    public static class Native {
        [StructLayout(LayoutKind.Sequential)]
        private struct Id { public ulong Volume, Low, High; }
        public static Identity Read(string path, bool directory) {
            using (SafeFileHandle h = CreateFileW(path, 0, 7, IntPtr.Zero, 3,
                0x00200000U | (directory ? 0x02000000U : 0U), IntPtr.Zero)) {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                Id id;
                if (!GetFileInformationByHandleEx(h, 18, out id, 24))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                StringBuilder name = new StringBuilder(32768);
                uint size = GetFinalPathNameByHandleW(h, name, (uint)name.Capacity, 1);
                if (size == 0 || size >= name.Capacity) throw new Win32Exception();
                string final = name.ToString();
                int end = final.IndexOf("}\\", StringComparison.Ordinal);
                if (end < 0) throw new InvalidOperationException("No native volume GUID root.");
                return new Identity {
                    VolumeGuid = @"\\?\Volume{" + new Guid(final.Substring(11, end - 11)).ToString("D") + @"}\",
                    FileId = BitConverter.ToString(BitConverter.GetBytes(id.Low)).Replace("-", "") +
                        BitConverter.ToString(BitConverter.GetBytes(id.High)).Replace("-", "")
                };
            }
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int kind, out Id id, uint size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder name, uint size, uint flags);
    }
}
'@
        }

        function Invoke-GuestApi([string]$Name, [hashtable]$Arguments) {
            & $product { param($Name, $Arguments) & $Name @Arguments } $Name $Arguments
        }

        function Protect-GuestPath([string]$Path, [switch]$File) {
            $acl = if ($File) { [Security.AccessControl.FileSecurity]::new() }
                else { [Security.AccessControl.DirectorySecurity]::new() }
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($principal in @($sid,
                [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
                [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
                $inherit = if ($File) { 'None' } else { 'ContainerInherit, ObjectInherit' }
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $principal, 'FullControl', $inherit, 'None', 'Allow'))
            }
            Set-Acl -LiteralPath $Path -AclObject $acl
        }

        function Get-GuestImageReceipt([string]$Path) {
            $parent = [CtsGuestReservationTest.Native]::Read([IO.Path]::GetDirectoryName($Path), $true)
            $leaf = [CtsGuestReservationTest.Native]::Read($Path, $false)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $hash = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '') }
            finally { $sha.Dispose() }
            @{
                VolumeGuid = $leaf.VolumeGuid; DirectoryFileId = $parent.FileId; FileId = $leaf.FileId
                ByteLength = [long][IO.FileInfo]::new($Path).Length; Sha256 = $hash
            }
        }

        function New-GuestFixture([string]$Role = 'Server') {
            foreach ($leaf in 'guest', 'host', 'images') {
                $path = Join-Path $case.Root $leaf
                $null = [IO.Directory]::CreateDirectory($path)
                Protect-GuestPath $path
                $case[$leaf] = $path
            }
            $case.Image = Join-Path $case.images 'inert-image.bin'
            [IO.File]::WriteAllBytes($case.Image, [byte[]](17, 31, 47, 63, 79, 95))
            Protect-GuestPath $case.Image -File
            $case.ImageReceipt = Get-GuestImageReceipt $case.Image
            $case.Executable = Invoke-GuestApi 'Open-CtsPilotVerifiedExecutable' @{
                TrustedRoot = $case.images; FilePath = $case.Image; Receipt = $case.ImageReceipt
                RequireAdminOwner = $false
            }
            $case.Handles.Add($case.Executable)
            $case.Binding = @{
                HostInstallation = [guid]::NewGuid(); GuestInstallation = [guid]::NewGuid()
                Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = [long]1; Role = $Role
                Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid(); SpecHash = 'A' * 64
                ExecutableHash = $case.ImageReceipt.Sha256
                GuardianPin = [guid]::NewGuid(); Reservation = [guid]::NewGuid()
            }
            $case.Start = [guid]::NewGuid()
            $hostCreated = Invoke-GuestApi 'New-CtsPilotHostAdmissionStoreOffline' @{
                TrustedRootPath = $case.host; HostInstallation = $case.Binding.HostInstallation
                SupervisorPin = [guid]::NewGuid(); RequireAdminOwner = $false
            }
            $case.HostEnrollment = $hostCreated.Enrollment
            $roleBinding = $case.Binding.Clone()
            foreach ($field in 'HostInstallation', 'Run', 'Attempt', 'Epoch', 'Reservation') { $roleBinding.Remove($field) }
            $started = Invoke-GuestApi 'Start-CtsPilotHostAdmissionAttempt' @{
                Enrollment = $case.HostEnrollment; Run = $case.Binding.Run; Attempt = $case.Binding.Attempt
                Epoch = $case.Binding.Epoch; ExpectedRoles = [hashtable[]]@($roleBinding); RequireAdminOwner = $false
            }
            $case.Session = $started.AttemptSession
            $null = Invoke-GuestApi 'New-CtsPilotHostLaunchReservation' @{
                Enrollment = $case.HostEnrollment; AttemptSession = $case.Session
                Binding = $case.Binding; RequireAdminOwner = $false
            }
            $case.HostUse = Invoke-GuestApi 'Use-CtsPilotHostLaunchReservation' @{
                Enrollment = $case.HostEnrollment; AttemptSession = $case.Session
                Binding = $case.Binding; Start = $case.Start; RequireAdminOwner = $false
            }
            $case.HostUse.Disposition | Should -BeExactly 'Recorded'
            $case.HostUse.Kind | Should -BeExactly 'Use'
            $case.Enrollment = Invoke-GuestApi 'New-CtsPilotGuestReservationOffline' @{
                TrustedRootPath = $case.guest; Binding = $case.Binding
                RequireAdminOwner = $false; OfflineContract = $true
            }
        }

        function New-GuestStarted([hashtable]$Binding = $case.Binding, [guid]$Start = $case.Start) {
            $finite = [Activator]::CreateInstance($bindingType)
            foreach ($name in 'Run', 'Attempt', 'Epoch', 'Vm', 'Boot', 'SpecHash',
                'ExecutableHash', 'GuardianPin', 'Reservation') { $finite.$name = $Binding[$name] }
            $finite.Role = [Enum]::Parse($bindingType.GetProperty('Role').PropertyType, $Binding.Role, $false)
            $started = [Activator]::CreateInstance($startedType)
            $started.Binding = $finite; $started.Start = $Start
            $started.ChildPin = [guid]::NewGuid(); $started.Created = [long]1
            $started
        }

        function New-GuestServer {
            $binding = $case.Binding.Clone()
            $binding.Role = 'Server'; $binding.Vm = [guid]::NewGuid()
            $binding.Reservation = [guid]::NewGuid(); $binding.GuardianPin = [guid]::NewGuid()
            New-GuestStarted $binding ([guid]::NewGuid())
        }

        function New-GuestGuard([hashtable]$Extra = @{}) {
            $arguments = @{
                Enrollment = $case.Enrollment; HostUseReceipt = $case.HostUse
                LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
                MaximumLeaseTicks = [long](60 * $clockFrequency)
                MaximumListenerAgeTicks = [long](10 * $clockFrequency); OfflineContract = $true
            }
            foreach ($key in $Extra.Keys) { $arguments[$key] = $Extra[$key] }
            $guard = Invoke-GuestApi 'New-CtsPilotGuestReservationGuard' $arguments
            $case.Handles.Add($guard); $case.Guard = $guard
            $case.MaximumLeaseTicks = $arguments.MaximumLeaseTicks
            $guard
        }

        function Assert-GuestResult($Result, [string]$State, [string]$Outcome) {
            @($Result).Count | Should -Be 1
            [string]$Result.State | Should -BeExactly $State
            [string]$Result.Outcome | Should -BeExactly $Outcome
            $Result.Reason | Should -BeOfType ([string])
            $Result.Reason | Should -BeIn @('', 'LeaseExpired', 'ClockUncertain', 'ClockRegressed',
                'IdentityMismatch', 'HostReceiptMismatch', 'ListenerMismatch', 'ListenerStale',
                'CustodyLost', 'AlreadySpent', 'AlreadyBound', 'RenewalPending', 'RenewalRejected',
                'CallerLost', 'Disposed', 'UncertainWrite')
            $Result.AuthorityModel | Should -BeExactly 'CallerSuppliedOfflineContract'
            $Result.AntiRollbackBoundary | Should -BeExactly 'LocalCrashAndJournalTruncationOnly'
            foreach ($name in 'Binding', 'Start', 'LeaseDeadlineTimestamp', 'ClockFrequency',
                'Challenge', 'ChallengeDeadlineTimestamp', 'OriginalServerKey', 'OriginalChildKey') {
                $Result.Keys | Should -Contain $name
            }
            $Result.ClockFrequency | Should -Be $clockFrequency
        }

        function Assert-GuestBlocked([scriptblock]$Operation) {
            $failure = $null
            $values = @()
            try { $values = @(& $Operation) } catch { $failure = $_ }
            $values.Count | Should -Be 0
            $failure | Should -Not -BeNullOrEmpty
            $failure.FullyQualifiedErrorId | Should -Match 'PilotGuestReservation'
            $failure
        }

        function Get-GuestReservationPath {
            $files = @([IO.Directory]::GetFiles($case.guest))
            $files.Count | Should -Be 1
            $files[0]
        }

        function Read-GuestSlot([byte[]]$Bytes, [int]$Index) {
            $offset = $Index * 2048
            $length = [BitConverter]::ToInt32($Bytes, $offset)
            $length | Should -BeGreaterThan 0
            $length | Should -BeLessOrEqual 2012
            $body = [byte[]]::new($length)
            [Array]::Copy($Bytes, $offset + 4, $body, 0, $length)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $digest = $sha.ComputeHash($body) } finally { $sha.Dispose() }
            [Convert]::ToBase64String($Bytes, $offset + 4 + $length, 32) |
                Should -BeExactly ([Convert]::ToBase64String($digest))
            for ($i = $offset + 36 + $length; $i -lt $offset + 2048; ++$i) {
                if ($Bytes[$i] -ne 0) { throw 'Durable slot contains dirty padding.' }
            }
            $memory = [IO.MemoryStream]::new($body, $false)
            $reader = [IO.BinaryReader]::new($memory, [Text.UTF8Encoding]::new($false, $true))
            try {
                $reader.ReadString() | Should -BeExactly 'CtsPilotGuestReservation/V1'
                $reader.ReadInt32() | Should -Be $Index
                $count = $reader.ReadInt32()
                $count | Should -BeGreaterThan 0
                $count | Should -BeLessOrEqual 32
                $fields = for ($i = 0; $i -lt $count; ++$i) { $reader.ReadString() }
                $memory.Position | Should -Be $length
                return ,@($fields)
            } finally { $reader.Dispose(); $memory.Dispose() }
        }

        function Assert-GuestDurable([string]$Expected) {
            $path = Get-GuestReservationPath
            $bytes = [IO.File]::ReadAllBytes($path)
            $bytes.Length | Should -Be 8192
            # Inspect the persisted public artifact, never the guard's private fields.
            (Read-GuestSlot $bytes 0).Count | Should -Be 20
            $claimed = Read-GuestSlot $bytes 1
            $claimed.Count | Should -Be 19
            ([guid]$claimed[0]) | Should -Not -Be ([guid]::Empty)
            $fields = 'HostInstallation', 'GuestInstallation', 'Run', 'Attempt', 'Epoch', 'Role',
                'Vm', 'Boot', 'SpecHash', 'ExecutableHash', 'GuardianPin', 'Reservation'
            for ($i = 0; $i -lt $fields.Count; ++$i) {
                $claimed[$i + 1] | Should -BeExactly ([string]$case.Binding[$fields[$i]])
            }
            ([guid]$claimed[13]) | Should -Be $case.Start
            $claimed[14] | Should -BeExactly $case.HostUse.StoreId
            $claimed[15] | Should -BeExactly $case.HostUse.SupervisorPin
            $claimed[16] | Should -BeExactly ([string]$case.HostUse.Sequence)
            $claimed[17] | Should -BeExactly $case.HostUse.TailHash
            if ($Expected -eq 'Spent') {
                $intent = Read-GuestSlot $bytes 2
                ($intent -join '|') | Should -BeExactly ($claimed -join '|')
            }
            if ($Expected -eq 'Lost') {
                $lost = Read-GuestSlot $bytes 3
                $lost.Count | Should -Be 20
                ($lost[0..18] -join '|') | Should -BeExactly ($claimed -join '|')
                $lost[19] | Should -BeExactly 'LeaseExpired'
                @($bytes[4096..6143] | Where-Object { $_ -ne 0 }).Count | Should -Be 0
            }
        }

        function Wait-GuestDeadline([long]$Deadline) {
            $timeout = [Diagnostics.Stopwatch]::StartNew()
            while ([Diagnostics.Stopwatch]::GetTimestamp() -le $Deadline) {
                if ($timeout.ElapsedMilliseconds -gt 5000) { throw 'Fixture clock did not reach its bounded deadline.' }
                [Threading.Thread]::Sleep(2)
            }
        }

        function Invoke-GuestIntent($Executable = $case.Executable, $Listener = $null,
            $Observed = [long]0, $Binding = $case.Binding, $Receipt = $case.HostUse) {
            $case.Guard.ReserveNativeCreateIntent($Binding, $Receipt, $Executable, $Listener, $Observed)
        }

        function Copy-GuestHostUse {
            $copy = $case.HostUse.Clone()
            $copy.Binding = $case.HostUse.Binding.Clone()
            $copy.Binding.Binding = $case.HostUse.Binding.Binding.Clone()
            $copy
        }

        function Set-GuestMismatch([hashtable]$Binding, [string]$Field) {
            $Binding[$Field] = switch ($Field) {
                'Epoch' { [long]2; break }
                'Role' { 'Client'; break }
                { $_ -in 'SpecHash', 'ExecutableHash' } { 'F' * 64; break }
                default { [guid]::NewGuid() }
            }
        }
    }

    BeforeEach {
        if ($suite.Blocked) { throw 'Fixture blocked: earlier custody cleanup was not confirmed.' }
        $case = @{
            Root = 'C:\cts-step2-guest-' + [guid]::NewGuid().ToString('N')
            Handles = [Collections.Generic.List[IDisposable]]::new()
            Guard = $null; Session = $null
        }
        if ([IO.Directory]::Exists($case.Root) -or [IO.File]::Exists($case.Root)) {
            throw 'Fixture requires an unused owned path.'
        }
        $null = [IO.Directory]::CreateDirectory($case.Root)
        Protect-GuestPath $case.Root
    }

    AfterEach {
        try {
            try {
                for ($i = $case.Handles.Count - 1; $i -ge 0; --$i) { $case.Handles[$i].Dispose() }
            } finally {
                if ($case.Session -is [IDisposable]) { $case.Session.Dispose() }
            }
            if ([IO.Directory]::Exists($case.Root)) { [IO.Directory]::Delete($case.Root, $true) }
            [IO.Directory]::Exists($case.Root) | Should -BeFalse
        } catch { $suite.Blocked = $true; throw }
    }

    It 'returns opaque enrollment and a claimed guard with copied exact binding and offline labels' {
        New-GuestFixture
        $case.Enrollment.GetType().FullName | Should -BeExactly 'CtsReliability.PilotGuestReservation.PilotGuestReservationEnrollment'
        $guard = New-GuestGuard
        $guard.GetType().FullName | Should -BeExactly 'PilotGuestReservationGuard'
        $guard | Should -BeOfType ([IDisposable])
        $result = $guard.Tick()
        Assert-GuestResult $result 'Claimed' 'LeaseValid'
        ([guid]$result.Start) | Should -Be $case.Start
        $result.Binding.Count | Should -Be 12
        $result.Binding.Run = [guid]::NewGuid()
        ([guid]$guard.Tick().Binding.Run) | Should -Be $case.Binding.Run
    }

    It 'holds an exclusive claimed file immediately and leaves CLAIMED durable after release' {
        New-GuestFixture
        $guard = New-GuestGuard
        $path = Get-GuestReservationPath
        {
            try { $handle = [IO.File]::Open($path, 'Open', 'ReadWrite', 'ReadWrite') }
            catch { throw $_.Exception.GetBaseException() }
            try { throw 'Exclusive reservation file was unexpectedly accessible.' } finally { $handle.Dispose() }
        } | Should -Throw -ExceptionType ([IO.IOException])
        $guard.Dispose()
        Assert-GuestDurable 'Claimed'
    }

    It 'does not retry the same enrollment ticket after a failed constructor attempt' {
        New-GuestFixture
        $bad = Copy-GuestHostUse
        $bad.Kind = 'Reserve'
        $null = Assert-GuestBlocked { New-GuestGuard @{ HostUseReceipt = $bad } }
        $null = Assert-GuestBlocked { New-GuestGuard }
    }

    It 'does not readopt a successful ticket or reprovision the claimed directory after disposal' {
        New-GuestFixture
        $guard = New-GuestGuard
        $guard.Dispose()
        $null = Assert-GuestBlocked { New-GuestGuard }
        $null = Assert-GuestBlocked {
            Invoke-GuestApi 'New-CtsPilotGuestReservationOffline' @{
                TrustedRootPath = $case.guest; Binding = $case.Binding
                RequireAdminOwner = $false; OfflineContract = $true
            }
        }
        Assert-GuestDurable 'Claimed'
    }

    It 'claims then durably loses an actual Int64 minimum expired deadline before throwing Blocked' {
        New-GuestFixture
        $failure = Assert-GuestBlocked { New-GuestGuard @{ LeaseDeadlineTimestamp = [long]::MinValue } }
        $failure.FullyQualifiedErrorId | Should -Match 'PilotGuestReservationBlocked'
        Assert-GuestDurable 'Lost'
    }

    It 'claims then durably loses another negative Int64 deadline rather than rejecting input' {
        New-GuestFixture
        $failure = Assert-GuestBlocked { New-GuestGuard @{ LeaseDeadlineTimestamp = [long]-1 } }
        $failure.FullyQualifiedErrorId | Should -Match 'PilotGuestReservationBlocked'
        Assert-GuestDurable 'Lost'
    }

    It 'refuses a numeric-looking deadline that is not an actual Int64' {
        New-GuestFixture
        $null = Assert-GuestBlocked { New-GuestGuard @{ LeaseDeadlineTimestamp = [decimal][long]::MaxValue } }
    }

    It 'requires exactly the canonical twelve binding fields and uppercase hashes before provisioning' {
        New-GuestFixture
        $root = Join-Path $case.Root 'binding-validation'
        $null = [IO.Directory]::CreateDirectory($root)
        Protect-GuestPath $root
        foreach ($fault in 'missing', 'extra', 'case', 'hash', 'role', 'epoch') {
            $bad = $case.Binding.Clone()
            switch ($fault) {
                'missing' { $bad.Remove('Boot') }
                'extra' { $bad['Unexpected'] = [guid]::NewGuid() }
                'case' { $bad.Remove('Boot'); $bad['boot'] = $case.Binding.Boot }
                'hash' { $bad.SpecHash = $bad.SpecHash.ToLowerInvariant() }
                'role' { $bad.Role = 'server' }
                'epoch' { $bad.Epoch = [long]0 }
            }
            $null = Assert-GuestBlocked {
                Invoke-GuestApi 'New-CtsPilotGuestReservationOffline' @{
                    TrustedRootPath = $root; Binding = $bad; RequireAdminOwner = $false; OfflineContract = $true
                }
            }
            [IO.Directory]::GetFileSystemEntries($root).Count | Should -Be 0
        }
        $valid = Invoke-GuestApi 'New-CtsPilotGuestReservationOffline' @{
            TrustedRootPath = $root; Binding = $case.Binding; RequireAdminOwner = $false; OfflineContract = $true
        }
        $valid.GetType() | Should -Be $case.Enrollment.GetType()
    }

    It 'persists loss on the first expired Tick and cannot be revived by challenge or heartbeat reply' {
        New-GuestFixture
        $deadline = [long]([Diagnostics.Stopwatch]::GetTimestamp() + $clockFrequency)
        $guard = New-GuestGuard @{ LeaseDeadlineTimestamp = $deadline }
        $issued = $guard.IssueRenewalChallenge()
        Wait-GuestDeadline $deadline
        Assert-GuestResult ($guard.Tick()) 'Lost' 'Lost'
        $guard.AcceptRenewal($case.Binding, $issued.Challenge).State | Should -BeExactly 'Lost'
        $guard.IssueRenewalChallenge().State | Should -BeExactly 'Lost'
        $guard.Dispose()
        Assert-GuestDurable 'Lost'
    }

    It 'rechecks expiry at native-create intent without requiring a prior Tick' {
        New-GuestFixture
        $deadline = [long]([Diagnostics.Stopwatch]::GetTimestamp() + $clockFrequency)
        $guard = New-GuestGuard @{ LeaseDeadlineTimestamp = $deadline }
        Wait-GuestDeadline $deadline
        (Invoke-GuestIntent).State | Should -BeExactly 'Lost'
        $guard.Dispose()
        Assert-GuestDurable 'Lost'
    }

    It 'issues a bounded candidate before the reply without extending the active lease' {
        New-GuestFixture
        $guard = New-GuestGuard
        $old = $guard.Tick().LeaseDeadlineTimestamp
        $before = [Diagnostics.Stopwatch]::GetTimestamp()
        $issued = $guard.IssueRenewalChallenge()
        $after = [Diagnostics.Stopwatch]::GetTimestamp()
        Assert-GuestResult $issued 'Claimed' 'RenewalChallengeIssued'
        $issued.Challenge | Should -Not -Be ([guid]::Empty)
        $issued.LeaseDeadlineTimestamp | Should -Be $old
        $issued.ChallengeDeadlineTimestamp | Should -BeGreaterThan $before
        $issued.ChallengeDeadlineTimestamp | Should -BeLessOrEqual ($after + $case.MaximumLeaseTicks)
        $guard.IssueRenewalChallenge().Outcome | Should -BeExactly 'Denied'
        { $guard.Lose('unrecognized control text') } | Should -Throw
        $guard.Tick().State | Should -BeExactly 'Claimed'
        $lost = $guard.Lose('CallerLost')
        Assert-GuestResult $lost 'Lost' 'Lost'
        $lost.Reason | Should -BeExactly 'CallerLost'
        $guard.AcceptRenewal($case.Binding, $issued.Challenge).State | Should -BeExactly 'Lost'
    }

    It 'accepts only the already issued candidate and not a reply-arrival-based extension or replay' {
        New-GuestFixture
        $guard = New-GuestGuard
        $issued = $guard.IssueRenewalChallenge()
        [Threading.Thread]::Sleep(20)
        $accepted = $guard.AcceptRenewal($case.Binding, $issued.Challenge)
        Assert-GuestResult $accepted 'Claimed' 'Renewed'
        $accepted.LeaseDeadlineTimestamp | Should -Be $issued.ChallengeDeadlineTimestamp
        $replay = $guard.AcceptRenewal($case.Binding, $issued.Challenge)
        $replay.Outcome | Should -Not -BeExactly 'Renewed'
        $replay.LeaseDeadlineTimestamp | Should -BeLessOrEqual $accepted.LeaseDeadlineTimestamp
    }

    It 'refuses renewal with only <Field> changed and cannot repair it with the original reply' -TestCases @(
        'HostInstallation', 'GuestInstallation', 'Run', 'Attempt', 'Epoch', 'Role',
        'Vm', 'Boot', 'SpecHash', 'ExecutableHash', 'GuardianPin', 'Reservation' |
            ForEach-Object { @{ Field = $_ } }
    ) {
        param($Field)
        New-GuestFixture
        $guard = New-GuestGuard
        $issued = $guard.IssueRenewalChallenge()
        $bad = $case.Binding.Clone()
        Set-GuestMismatch $bad $Field
        $guard.AcceptRenewal($bad, $issued.Challenge).Outcome | Should -Not -BeExactly 'Renewed'
        $guard.AcceptRenewal($case.Binding, $issued.Challenge).Outcome | Should -Not -BeExactly 'Renewed'
    }

    It 'records one intent durably and never spends again or launches an image' {
        New-GuestFixture
        $guard = New-GuestGuard
        $result = Invoke-GuestIntent
        Assert-GuestResult $result 'Spent' 'NativeCreateIntentRecorded'
        $result.OriginalChildKey | Should -BeNullOrEmpty
        (Invoke-GuestIntent).Outcome | Should -Not -BeExactly 'NativeCreateIntentRecorded'
        $guard.Dispose()
        Assert-GuestDurable 'Spent'
    }

    It 'requires the exact actual host Use receipt at intent: <Fault>' -TestCases @(
        @{ Fault = 'record' }, @{ Fault = 'binding' }, @{ Fault = 'labels' }, @{ Fault = 'extra' },
        @{ Fault = 'store' }, @{ Fault = 'supervisor' }, @{ Fault = 'sequence' }, @{ Fault = 'tail' }
    ) {
        param($Fault)
        New-GuestFixture
        $guard = New-GuestGuard
        $bad = Copy-GuestHostUse
        switch ($Fault) {
            'record' { $bad.RecordId = [guid]::NewGuid().ToString('D') }
            'binding' { $bad.Binding.Binding.Boot = [guid]::NewGuid().ToString('D') }
            'labels' { $bad.AuthorityModel = 'OtherAuthority' }
            'extra' { $bad['Unexpected'] = 'control text' }
            'store' { $bad.StoreId = [guid]::NewGuid().ToString('D') }
            'supervisor' { $bad.SupervisorPin = [guid]::NewGuid().ToString('D') }
            'sequence' { $bad.Sequence = [long]($bad.Sequence + 1) }
            'tail' { $bad.TailHash = 'F' * 64 }
        }
        (Invoke-GuestIntent -Receipt $bad).Outcome | Should -Not -BeExactly 'NativeCreateIntentRecorded'
        (Invoke-GuestIntent).Outcome | Should -Not -BeExactly 'NativeCreateIntentRecorded'
    }

    It 'does not accept duck-typed executable custody or invoke its alleged recheck' {
        New-GuestFixture
        $null = New-GuestGuard
        $fake = [pscustomobject]@{ ContentReceipt = $case.ImageReceipt; IsExecutable = $true; Calls = 0 }
        $fake | Add-Member ScriptMethod RecheckBeforeNativeCreate { ++$this.Calls; throw 'Fake custody callback executed.' }
        (Invoke-GuestIntent -Executable $fake).Outcome | Should -Not -BeExactly 'NativeCreateIntentRecorded'
        $fake.Calls | Should -Be 0
    }

    It 'requires executable custody with a full provision receipt rather than real mutable-file custody' {
        New-GuestFixture
        $null = New-GuestGuard
        $mutable = Invoke-GuestApi 'New-CtsPilotProtectedMutableFile' @{
            TrustedRoot = $case.images; FilePath = (Join-Path $case.images 'mutable.bin')
            RequireAdminOwner = $false
        }
        $case.Handles.Add($mutable)
        (Invoke-GuestIntent -Executable $mutable).Outcome | Should -Not -BeExactly 'NativeCreateIntentRecorded'
    }

    It 'denies an actual executable whose provisioned image hash differs from the binding' {
        New-GuestFixture
        $null = New-GuestGuard
        $other = Join-Path $case.images 'other-inert.bin'
        [IO.File]::WriteAllBytes($other, [byte[]](5, 6, 7))
        Protect-GuestPath $other -File
        $receipt = Get-GuestImageReceipt $other
        $different = Invoke-GuestApi 'Open-CtsPilotVerifiedExecutable' @{
            TrustedRoot = $case.images; FilePath = $other; Receipt = $receipt; RequireAdminOwner = $false
        }
        $case.Handles.Add($different)
        (Invoke-GuestIntent -Executable $different).Outcome | Should -Not -BeExactly 'NativeCreateIntentRecorded'
    }

    It 'rechecks actual executable custody immediately before recording intent' {
        New-GuestFixture
        $null = New-GuestGuard
        $case.Executable.Dispose()
        (Invoke-GuestIntent).Outcome | Should -Not -BeExactly 'NativeCreateIntentRecorded'
    }

    It 'cannot acquire executable custody from incomplete or mismatched independent provenance' {
        New-GuestFixture
        foreach ($field in 'VolumeGuid', 'DirectoryFileId', 'FileId', 'ByteLength', 'Sha256') {
            $missing = $case.ImageReceipt.Clone()
            $missing.Remove($field)
            {
                Invoke-GuestApi 'Open-CtsPilotVerifiedExecutable' @{
                    TrustedRoot = $case.images; FilePath = $case.Image
                    Receipt = $missing; RequireAdminOwner = $false
                }
            } | Should -Throw
        }
        $other = Join-Path $case.images 'same-bytes-other-identity.bin'
        [IO.File]::WriteAllBytes($other, [byte[]](17, 31, 47, 63, 79, 95))
        Protect-GuestPath $other -File
        {
            Invoke-GuestApi 'Open-CtsPilotVerifiedExecutable' @{
                TrustedRoot = $case.images; FilePath = $other
                Receipt = $case.ImageReceipt; RequireAdminOwner = $false
            }
        } | Should -Throw
    }

    It 'accepts only the matching original child once after spending the intent' {
        New-GuestFixture
        $guard = New-GuestGuard
        (Invoke-GuestIntent).Outcome | Should -BeExactly 'NativeCreateIntentRecorded'
        $child = New-GuestStarted
        $bound = $guard.BindOriginalChild($child)
        Assert-GuestResult $bound 'Spent' 'OriginalChildBound'
        $bound.OriginalChildKey | Should -BeExactly $child.Key()
        $guard.BindOriginalChild($child).Outcome | Should -Not -BeExactly 'OriginalChildBound'
    }

    It 'refuses a child with a different Start even after the exact binding spent intent' {
        New-GuestFixture
        $guard = New-GuestGuard
        (Invoke-GuestIntent).Outcome | Should -BeExactly 'NativeCreateIntentRecorded'
        $child = New-GuestStarted -Start ([guid]::NewGuid())
        $guard.BindOriginalChild($child).Outcome | Should -Not -BeExactly 'OriginalChildBound'
        $guard.BindOriginalChild((New-GuestStarted)).Outcome | Should -Not -BeExactly 'OriginalChildBound'
        $guard.Tick().OriginalChildKey | Should -BeNullOrEmpty
    }

    It 'releases file custody on Dispose but never restores a pristine reservation' {
        New-GuestFixture
        $guard = New-GuestGuard
        $guard.Dispose()
        $guard.Dispose()
        $guard.Tick().State | Should -BeExactly 'Disposed'
        $path = Get-GuestReservationPath
        $handle = [IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
        try { $handle.Length | Should -Be 8192 } finally { $handle.Dispose() }
        $null = Assert-GuestBlocked { New-GuestGuard }
    }

    It 'blocks a missing, dirty, or replaced enrolled file without adopting or recreating it' {
        foreach ($fault in 'missing', 'dirty', 'replaced') {
            New-GuestFixture
            $path = Get-GuestReservationPath
            switch ($fault) {
                'missing' { [IO.File]::Delete($path) }
                'dirty' {
                    $stream = [IO.File]::Open($path, 'Open', 'Write', 'None')
                    try { $stream.Position = 7000; $stream.WriteByte(1); $stream.Flush($true) }
                    finally { $stream.Dispose() }
                }
                'replaced' {
                    $bytes = [IO.File]::ReadAllBytes($path)
                    [IO.File]::Move($path, $path + '.original')
                    [IO.File]::WriteAllBytes($path, $bytes)
                    Protect-GuestPath $path -File
                }
            }
            $null = Assert-GuestBlocked { New-GuestGuard }
            if ($fault -eq 'missing') { [IO.File]::Exists($path) | Should -BeFalse }
            foreach ($handle in $case.Handles) { $handle.Dispose() }
            $case.Handles.Clear()
            if ($case.Session -is [IDisposable]) { $case.Session.Dispose(); $case.Session = $null }
            foreach ($leaf in 'guest', 'host', 'images') { [IO.Directory]::Delete($case[$leaf], $true) }
        }
    }

    It 'leaves host use consumed and unbound when guest construction fails' {
        New-GuestFixture
        $null = Assert-GuestBlocked { New-GuestGuard @{ LeaseDeadlineTimestamp = [long]::MinValue } }
        {
            Invoke-GuestApi 'Use-CtsPilotHostLaunchReservation' @{
                Enrollment = $case.HostEnrollment; AttemptSession = $case.Session; Binding = $case.Binding
                Start = $case.Start; RequireAdminOwner = $false
            }
        } | Should -Throw
        $hostState = Invoke-GuestApi 'Open-CtsPilotHostAdmissionStore' @{
            Enrollment = $case.HostEnrollment; RequireAdminOwner = $false
        }
        $hostState.Disposition | Should -BeIn @('Occupied', 'Blocked')
        $preview = Invoke-GuestApi 'Get-CtsPilotHostAdmissionReconciliation' @{
            Enrollment = $case.HostEnrollment; RequireAdminOwner = $false
        }
        $preview.OutstandingLaunches.Count | Should -Be 1
        ([guid]$preview.OutstandingLaunches[0].ChildPin) | Should -Be ([guid]::Empty)
    }

    It 'uses the exact original server and a local fresh observation at both client sites' {
        New-GuestFixture 'Client'
        $server = New-GuestServer
        $guard = New-GuestGuard @{ OriginalServer = $server }
        $result = Invoke-GuestIntent -Listener $server -Observed ([Diagnostics.Stopwatch]::GetTimestamp())
        Assert-GuestResult $result 'Spent' 'NativeCreateIntentRecorded'
        $result.OriginalServerKey | Should -BeExactly $server.Key()
        $now = [Diagnostics.Stopwatch]::GetTimestamp()
        $siteType = $fenceType.GetConstructors()[0].GetParameters()[0].ParameterType
        $fence = [Activator]::CreateInstance($fenceType, [object[]]@(
            [Enum]::Parse($siteType, 'HostDispatch'), (New-GuestStarted).Binding, $server, $now,
            [long]($now + 30 * $clockFrequency), [long](60 * $clockFrequency), [long](10 * $clockFrequency)))
        $dispatch = Invoke-GuestApi 'Use-CtsPilotGuestReservationHostDispatchFence' @{
            Fence = $fence; Binding = $case.Binding; OriginalServer = $server; Listener = $server
            ListenerObservedTimestamp = [Diagnostics.Stopwatch]::GetTimestamp(); OfflineContract = $true
        }
        Assert-GuestResult $dispatch 'Spent' 'LeaseValid'
        $dispatch.Start | Should -Be ([guid]::Empty)
        $dispatch.OriginalChildKey | Should -BeNullOrEmpty
        $fence.IsSpent() | Should -BeTrue
    }

    It 'denies <Fault> listener evidence stickily at <Site> using the real local clock' -TestCases @(
        foreach ($site in 'Guest', 'Host') {
            foreach ($fault in 'wrong', 'stale', 'future', 'missing') { @{ Site = $site; Fault = $fault } }
        }
    ) {
        param($Site, $Fault)
        New-GuestFixture 'Client'
        $server = New-GuestServer
        $listener = $server; $observed = [Diagnostics.Stopwatch]::GetTimestamp()
        switch ($Fault) {
            'wrong' {
                $listener = [Activator]::CreateInstance($startedType)
                $listener.Binding = $server.Binding; $listener.Start = $server.Start
                $listener.ChildPin = [guid]::NewGuid(); $listener.Created = $server.Created
            }
            'stale' { $observed = [long]($observed - 60 * $clockFrequency) }
            'future' { $observed = [long]::MaxValue }
            'missing' { $listener = $null }
        }
        if ($Site -eq 'Guest') {
            $guard = New-GuestGuard @{ OriginalServer = $server }
            (Invoke-GuestIntent -Listener $listener -Observed $observed).Outcome |
                Should -Not -BeExactly 'NativeCreateIntentRecorded'
            (Invoke-GuestIntent -Listener $server -Observed ([Diagnostics.Stopwatch]::GetTimestamp())).Outcome |
                Should -Not -BeExactly 'NativeCreateIntentRecorded'
        } else {
            $now = [Diagnostics.Stopwatch]::GetTimestamp()
            $siteType = $fenceType.GetConstructors()[0].GetParameters()[0].ParameterType
            $finite = (New-GuestStarted).Binding
            $fence = [Activator]::CreateInstance($fenceType, [object[]]@(
                [Enum]::Parse($siteType, 'HostDispatch'), $finite, $server, $now,
                [long]($now + 30 * $clockFrequency), [long](60 * $clockFrequency), [long](10 * $clockFrequency)))
            $arguments = @{
                Fence = $fence; Binding = $case.Binding; OriginalServer = $server
                Listener = $listener; ListenerObservedTimestamp = $observed; OfflineContract = $true
            }
            $denied = Invoke-GuestApi 'Use-CtsPilotGuestReservationHostDispatchFence' $arguments
            $denied.State | Should -BeIn @('Lost', 'Uncertain')
            $arguments.Listener = $server
            $arguments.ListenerObservedTimestamp = [Diagnostics.Stopwatch]::GetTimestamp()
            $retry = Invoke-GuestApi 'Use-CtsPilotGuestReservationHostDispatchFence' $arguments
            $retry.State | Should -BeIn @('Lost', 'Uncertain')
            $fence.IsSpent() | Should -BeFalse
        }
    }

    It 'rejects exact listener-age equality at both local-clock sites' -Skip {
        # GetTimestamp advances inside the wrapper. Exact equality cannot be
        # arranged deterministically without a forbidden injected clock seam.
        # Source evidence: PilotGuestReservation.ps1 ListenerFailure rejects >=;
        # host dispatch calls CtsFiniteFence.Spend, whose age comparison is >=.
    }

    It 'does not export offline guest authority or turn on the existing live providers' {
        $product.ExportedFunctions.Keys | Should -Not -Contain 'New-CtsPilotGuestReservationGuard'
        $product.ExportedFunctions.Keys | Should -Not -Contain 'New-CtsPilotGuestReservationOffline'
        $product.ExportedFunctions.Keys | Should -Not -Contain 'Use-CtsPilotGuestReservationHostDispatchFence'
        {
            Invoke-GuestApi 'Request-CtsPilotFiniteHostOperation' @{ Operation = 'ServerDispatch' }
        } | Should -Throw -ExceptionType ([NotSupportedException])
        {
            Invoke-GuestApi 'Request-CtsPilotFiniteGuestOperation' @{ Operation = 'LaunchGuardian' }
        } | Should -Throw -ExceptionType ([NotSupportedException])
    }
}
