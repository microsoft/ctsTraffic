#Requires -Version 7.5
<#
Purpose:
    Pester 6.2.0 independent regression tests of the internal offline and
    connected guest reservation, bounded lease, and local host-dispatch fence
    contracts. This is a Pester test file, not a standalone runner. Images are
    inert bytes; no test requests native process creation or infers exit from
    a model result.
Preconditions:
    Windows PowerShell 5.1 or PowerShell 7+ on Windows, with exact Pester 6.2.0
    imported from a PSModulePath root (...\Pester\6.2.0\Pester.psd1).
    The sibling module must contain the frozen offline and connected guest,
    host admission/authority wrapper, and native custody APIs. The current
    account must be able to create and protect C:\cts-step2-guest-<guid> and
    C:\cts-step3b1-guest-<run guid>\case-<guid> trees (the run root carries an
    owner marker) as well as HKCU test anchors under
    HKCU:\Software\ctsReliability-Test\Anchor\<guid32>. Ordinary cases use
    RequireAdminOwner false. No elevation, VM, remote session, network, or
    traffic executable is needed. Runtime execution requires a separate
    source-ready authorization.
Post-conditions:
    Pester owns result reporting. Tracked custody objects, authority signers,
    and child test processes are disposed before removing only the test-owned
    scratch trees and HKCU test anchor keys, including on assertion failure.
    Recursive deletion is limited to case trees this run created under its
    marker-validated run root, and HKCU anchor leaves this run created; shared
    anchor parent keys are removed only if this run created them and they are empty.
    Cleanup failure blocks later fixtures and is not suppressed. No traffic
    process, durable machine enrollment, job, live provider, or global
    configuration is created. Exact clock-boundary equality is an explicit
    skipped coverage gap.
#>

Describe 'Offline guest reservation frozen contracts' -Tag 'PilotGuestReservation' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        $pester = Get-Module Pester
        $pesterManifest = if ($null -ne $pester) { Join-Path $pester.ModuleBase 'Pester.psd1' }
        $pesterRoot = if ($null -ne $pester) { Split-Path (Split-Path $pester.ModuleBase) }
        if ($null -eq $pester -or $pester.Version -ne [version]'6.2.0' -or
            -not [IO.Path]::IsPathRooted($pester.ModuleBase) -or
            -not (Test-Path -LiteralPath $pesterManifest -PathType Leaf) -or
            [string][version](Import-PowerShellDataFile -LiteralPath $pesterManifest).ModuleVersion -ne '6.2.0' -or
            -not [string]::Equals((Split-Path $pester.ModuleBase -Leaf), '6.2.0', [StringComparison]::OrdinalIgnoreCase) -or
            -not @($env:PSModulePath -split ';' | Where-Object { $_ -and [string]::Equals($_.TrimEnd('\'), $pesterRoot.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase) })) {
            throw 'Fixture prerequisite: import the pinned absolute Pester 6.2.0 manifest from a trusted module path in a fresh runspace.'
        }
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            throw 'Fixture prerequisite: Windows native custody is required.'
        }
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
            throw 'Earlier custody is uncertain; no guest fixture may start.'
        }
        # Use the module's classes, not dot-sourced ones. -Force, because an earlier file in this
        # process may have dot-sourced src and left the loaded module's classes bound to its scope.
        $product = Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force -PassThru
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
            if ([IO.Directory]::Exists($case.Root)) {
                if ($case.Root -cnotmatch '\AC:\\cts-step2-guest-[0-9a-f]{32}\z' -or
                    ([IO.File]::GetAttributes($case.Root) -band [IO.FileAttributes]::ReparsePoint)) {
                    throw "Refusing recursive cleanup outside the owned offline root grammar: $($case.Root)"
                }
                [IO.Directory]::Delete($case.Root, $true)
            }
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

Describe 'Connected guest reservation frozen contracts' -Tag 'PilotGuestReservation' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        $pester = Get-Module Pester
        $pesterManifest = if ($null -ne $pester) { Join-Path $pester.ModuleBase 'Pester.psd1' }
        $pesterRoot = if ($null -ne $pester) { Split-Path (Split-Path $pester.ModuleBase) }
        if ($null -eq $pester -or $pester.Version -ne [version]'6.2.0' -or
            -not [IO.Path]::IsPathRooted($pester.ModuleBase) -or
            -not (Test-Path -LiteralPath $pesterManifest -PathType Leaf) -or
            [string][version](Import-PowerShellDataFile -LiteralPath $pesterManifest).ModuleVersion -ne '6.2.0' -or
            -not [string]::Equals((Split-Path $pester.ModuleBase -Leaf), '6.2.0', [StringComparison]::OrdinalIgnoreCase) -or
            -not @($env:PSModulePath -split ';' | Where-Object { $_ -and [string]::Equals($_.TrimEnd('\'), $pesterRoot.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase) })) {
            throw 'Fixture prerequisite: import the pinned absolute Pester 6.2.0 manifest from a trusted module path in a fresh runspace.'
        }
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            throw 'Fixture prerequisite: Windows native custody is required.'
        }
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
            throw 'Earlier custody is uncertain; no guest fixture may start.'
        }

        $modulePath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\CtsReliability.psm1')).Path
        # -Force for the same reason as in the offline Describe.
        $product = Import-Module $modulePath -Force -PassThru
        $required = @(
            'New-CtsPilotGuestReservationConnected',
            'New-CtsPilotGuestReservationGuardConnected',
            'New-CtsPilotHostAdmissionStoreOffline',
            'Start-CtsPilotHostAdmissionAttempt',
            'New-CtsPilotHostLaunchReservation',
            'Use-CtsPilotHostLaunchReservation',
            'New-CtsPilotAuthoritySigner',
            'New-CtsPilotHostAuthorityBinding',
            'Invoke-CtsPilotAnchoredAdmission',
            'ConvertTo-CtsPilotConnectedHostUseReceipt',
            'Open-CtsPilotVerifiedExecutable'
        )
        foreach ($name in $required) {
            $command = & $product { param($Name) Get-Command $Name -CommandType Function -ErrorAction SilentlyContinue } $name
            if ($null -eq $command) {
                throw "Frozen API absent: $name. Source readiness is not a behavioral test pass."
            }
        }

        $guardConnectedCmd = & $product { Get-Command New-CtsPilotGuestReservationGuardConnected }
        $startedType = $guardConnectedCmd.Parameters['OriginalServer'].ParameterType
        $bindingType = $startedType.GetProperty('Binding').PropertyType
        $clockFrequency = [Diagnostics.Stopwatch]::Frequency
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $runId = [guid]::NewGuid().ToString('N')
        $scratchBase = "C:\cts-step3b1-guest-$runId"
        $scratchMarker = Join-Path $scratchBase '.cts-test-owner'
        $testAnchorRootKey = 'HKCU:\Software\ctsReliability-Test'
        $testAnchorContainerKey = 'HKCU:\Software\ctsReliability-Test\Anchor'
        $suite = @{
            Blocked = $false
            OwnedCases = [Collections.Generic.List[string]]::new()
            RootKeyPreexisted = (Test-Path -LiteralPath $testAnchorRootKey)
            ContainerKeyPreexisted = (Test-Path -LiteralPath $testAnchorContainerKey)
        }

        $currentExe = if ($PSVersionTable.PSEdition -eq 'Desktop') {
            Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        } else {
            Join-Path $PSHOME 'pwsh.exe'
        }
        if (-not (Test-Path -LiteralPath $currentExe -PathType Leaf)) {
            throw "Fixture prerequisite missing current edition executable: $currentExe"
        }

        if (-not ('CtsGuestConnectedTest.Native' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace CtsGuestConnectedTest {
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

        function Invoke-ConnectedApi([string]$Name, [hashtable]$Arguments) {
            & $product { param($Name, $Arguments) & $Name @Arguments } $Name $Arguments
        }

        function Protect-ConnectedPath([string]$Path, [switch]$File) {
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

        function Set-ConnectedHkcuAcl([string]$FullPath, [System.Security.AccessControl.RegistrySecurity]$Acl) {
            $subKey = $FullPath -replace '^HKCU:\\', ''
            $rights = [System.Security.AccessControl.RegistryRights]::ReadPermissions -bor
                [System.Security.AccessControl.RegistryRights]::ChangePermissions
            $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey(
                $subKey,
                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                $rights)
            if ($null -ne $k) {
                try { $k.SetAccessControl($Acl) } finally { $k.Dispose() }
            }
        }

        function Assert-ConnectedRunRootOwned {
            $info = [IO.DirectoryInfo]::new($scratchBase)
            if (-not $info.Exists -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Connected run root is missing or redirected: $scratchBase"
            }
            if (-not [IO.File]::Exists($scratchMarker) -or [IO.File]::ReadAllText($scratchMarker) -cne $runId) {
                throw "Connected run root lacks this run's owner marker: $scratchBase"
            }
        }

        function New-ConnectedRunRoot {
            if ([IO.Directory]::Exists($scratchBase)) {
                Assert-ConnectedRunRootOwned
                return
            }
            if ([IO.File]::Exists($scratchBase)) { throw "Connected run root path is occupied by a file: $scratchBase" }
            $null = [IO.Directory]::CreateDirectory($scratchBase)
            [IO.File]::WriteAllText($scratchMarker, $runId)
        }

        # Recursive deletion is limited to a case directory this run created under its marked run root.
        function Remove-ConnectedCaseTree([string]$CaseRoot) {
            if ($CaseRoot -cnotmatch ('\A' + [regex]::Escape($scratchBase) + '\\case-[0-9a-f]{32}\z') -or
                $CaseRoot -cne [IO.Path]::GetFullPath($CaseRoot) -or
                -not $suite.OwnedCases.Contains($CaseRoot)) {
                throw "Refusing recursive cleanup of a path this run did not create: $CaseRoot"
            }
            Assert-ConnectedRunRootOwned
            if ([IO.Directory]::Exists($CaseRoot)) {
                if ([IO.File]::GetAttributes($CaseRoot) -band [IO.FileAttributes]::ReparsePoint) {
                    throw "Refusing cleanup of a redirected case root: $CaseRoot"
                }
                [IO.Directory]::Delete($CaseRoot, $true)
            }
        }

        function Remove-ConnectedRunRoot {
            if (-not [IO.Directory]::Exists($scratchBase)) { return }
            Assert-ConnectedRunRootOwned
            $others = @([IO.Directory]::GetFileSystemEntries($scratchBase) | Where-Object { $_ -ine $scratchMarker })
            if ($others.Count -gt 0) {
                throw "Connected run root still holds uncleaned entries: $($others -join ', ')"
            }
            [IO.File]::Delete($scratchMarker)
            [IO.Directory]::Delete($scratchBase, $false)
        }

        function Get-ConnectedImageReceipt([string]$Path) {
            $parent = [CtsGuestConnectedTest.Native]::Read([IO.Path]::GetDirectoryName($Path), $true)
            $leaf = [CtsGuestConnectedTest.Native]::Read($Path, $false)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $hash = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '') }
            finally { $sha.Dispose() }
            @{
                VolumeGuid = $leaf.VolumeGuid; DirectoryFileId = $parent.FileId; FileId = $leaf.FileId
                ByteLength = [long][IO.FileInfo]::new($Path).Length; Sha256 = $hash
            }
        }

        function ConvertFrom-ConnectedJsonToHashtable([object]$Value) {
            if ($null -eq $Value) { return $null }
            if ($Value -is [System.Collections.IDictionary]) {
                $map = @{}
                foreach ($k in $Value.Keys) { $map[[string]$k] = ConvertFrom-ConnectedJsonToHashtable $Value[$k] }
                return $map
            }
            if ($Value -is [pscustomobject]) {
                $map = @{}
                foreach ($p in $Value.PSObject.Properties) {
                    if ($p.MemberType -eq [System.Management.Automation.PSMemberTypes]::NoteProperty) {
                        $map[[string]$p.Name] = ConvertFrom-ConnectedJsonToHashtable $p.Value
                    }
                }
                return $map
            }
            if ($Value -is [System.Array]) {
                $arr = @()
                foreach ($item in $Value) { $arr += ,(ConvertFrom-ConnectedJsonToHashtable $item) }
                return $arr
            }
            return $Value
        }

        function New-ConnectedHostFixture([string]$Role = 'Server', [switch]$Anchored) {
            foreach ($leaf in 'guest', 'host', 'images') {
                $path = Join-Path $case.Root $leaf
                $null = [IO.Directory]::CreateDirectory($path)
                Protect-ConnectedPath $path
                $case[$leaf] = $path
            }
            $case.Image = Join-Path $case.images 'inert-image.bin'
            [IO.File]::WriteAllBytes($case.Image, [byte[]](17, 31, 47, 63, 79, 95))
            Protect-ConnectedPath $case.Image -File
            $case.ImageReceipt = Get-ConnectedImageReceipt $case.Image
            $case.Executable = Invoke-ConnectedApi 'Open-CtsPilotVerifiedExecutable' @{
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
            $hostCreated = Invoke-ConnectedApi 'New-CtsPilotHostAdmissionStoreOffline' @{
                TrustedRootPath = $case.host; HostInstallation = $case.Binding.HostInstallation
                SupervisorPin = [guid]::NewGuid(); RequireAdminOwner = $false
            }
            $case.HostEnrollment = $hostCreated.Enrollment
            $roleBinding = $case.Binding.Clone()
            foreach ($field in 'HostInstallation', 'Run', 'Attempt', 'Epoch', 'Reservation') { $roleBinding.Remove($field) }

            if ($Anchored) {
                $signer = Invoke-ConnectedApi 'New-CtsPilotAuthoritySigner' @{}
                $case.Signers.Add($signer)
                $storeIdN = ([guid]$case.HostEnrollment.StoreId).ToString('N')
                $anchorPath = "HKCU:\Software\ctsReliability-Test\Anchor\$storeIdN"
                if (Test-Path -LiteralPath $anchorPath) { throw 'Fixture requires an unused anchor leaf.' }
                $case.RegistryLeaves.Add($anchorPath)
                $authorityBinding = Invoke-ConnectedApi 'New-CtsPilotHostAuthorityBinding' @{
                    StoreEnrollment = $case.HostEnrollment
                    AuthorityPublicKeySha256 = $signer.PublicKeySha256
                    RegistryAnchorPath = $anchorPath
                    RequireMachineScope = $false
                }
                $started = Invoke-ConnectedApi 'Invoke-CtsPilotAnchoredAdmission' @{
                    Binding = $authorityBinding; Operation = 'Start'
                    Data = @{
                        Run = $case.Binding.Run; Attempt = $case.Binding.Attempt
                        Epoch = $case.Binding.Epoch; ExpectedRoles = [hashtable[]]@($roleBinding)
                    }
                }
                $case.Session = $started.AttemptSession
                $null = Invoke-ConnectedApi 'Invoke-CtsPilotAnchoredAdmission' @{
                    Binding = $authorityBinding; Operation = 'Reserve'
                    AttemptSession = $case.Session; Data = $case.Binding
                }
                $anchoredUse = Invoke-ConnectedApi 'Invoke-CtsPilotAnchoredAdmission' @{
                    Binding = $authorityBinding; Operation = 'Use'
                    AttemptSession = $case.Session
                    Data = @{ Binding = $case.Binding; Start = $case.Start }
                }
                $case.AnchoredUse = $anchoredUse
                $case.HostUse = Invoke-ConnectedApi 'ConvertTo-CtsPilotConnectedHostUseReceipt' @{
                    UseResult = $anchoredUse
                }
            } else {
                $started = Invoke-ConnectedApi 'Start-CtsPilotHostAdmissionAttempt' @{
                    Enrollment = $case.HostEnrollment; Run = $case.Binding.Run; Attempt = $case.Binding.Attempt
                    Epoch = $case.Binding.Epoch; ExpectedRoles = [hashtable[]]@($roleBinding); RequireAdminOwner = $false
                }
                $case.Session = $started.AttemptSession
                $null = Invoke-ConnectedApi 'New-CtsPilotHostLaunchReservation' @{
                    Enrollment = $case.HostEnrollment; AttemptSession = $case.Session
                    Binding = $case.Binding; RequireAdminOwner = $false
                }
                $case.HostUse = Invoke-ConnectedApi 'Use-CtsPilotHostLaunchReservation' @{
                    Enrollment = $case.HostEnrollment; AttemptSession = $case.Session
                    Binding = $case.Binding; Start = $case.Start; RequireAdminOwner = $false
                }
            }
            $case.HostUse.Disposition | Should -BeExactly 'Recorded'
            $case.HostUse.Kind | Should -BeExactly 'Use'
        }

        function New-ConnectedStarted([hashtable]$Binding = $case.Binding, [guid]$Start = $case.Start) {
            $finite = [Activator]::CreateInstance($bindingType)
            foreach ($name in 'Run', 'Attempt', 'Epoch', 'Vm', 'Boot', 'SpecHash',
                'ExecutableHash', 'GuardianPin', 'Reservation') { $finite.$name = $Binding[$name] }
            $finite.Role = [Enum]::Parse($bindingType.GetProperty('Role').PropertyType, $Binding.Role, $false)
            $started = [Activator]::CreateInstance($startedType)
            $started.Binding = $finite; $started.Start = $Start
            $started.ChildPin = [guid]::NewGuid(); $started.Created = [long]1
            $started
        }

        function New-ConnectedServer {
            $binding = $case.Binding.Clone()
            $binding.Role = 'Server'; $binding.Vm = [guid]::NewGuid()
            $binding.Reservation = [guid]::NewGuid(); $binding.GuardianPin = [guid]::NewGuid()
            New-ConnectedStarted $binding ([guid]::NewGuid())
        }

        function Assert-ConnectedBlocked([scriptblock]$Operation, [string]$ExpectedCode = 'PilotGuestReservation') {
            $failure = $null
            $values = @()
            try { $values = @(& $Operation) } catch { $failure = $_ }
            $values.Count | Should -Be 0
            $failure | Should -Not -BeNullOrEmpty
            $failure.FullyQualifiedErrorId | Should -Match $ExpectedCode
            $failure
        }

        function Read-ConnectedSlot([byte[]]$Bytes, [int]$Index) {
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

        function Get-ExpectedAttemptFrame([hashtable]$Binding) {
            "ATTEMPT|$($Binding.Run)|$($Binding.Attempt)|$($Binding.Epoch)|$($Binding.Role)|$($Binding.Reservation)`n"
        }

        function Invoke-ConnectedChildScript([string]$ScriptText, [string]$ChildName = 'child') {
            $childDir = Join-Path $case.Root $ChildName
            if (-not [IO.Directory]::Exists($childDir)) {
                $null = [IO.Directory]::CreateDirectory($childDir)
                Protect-ConnectedPath $childDir
            }
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = $currentExe
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' +
                [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ScriptText))
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.WorkingDirectory = $childDir
            $start.EnvironmentVariables['TEMP'] = $childDir
            $start.EnvironmentVariables['TMP'] = $childDir
            $proc = [Diagnostics.Process]::new()
            $proc.StartInfo = $start
            $started = $false
            try {
                $started = $proc.Start()
                if (-not $started) { throw "Failed to start child process: $currentExe" }
                $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
                $stderrTask = $proc.StandardError.ReadToEndAsync()
                if (-not $proc.WaitForExit(45000)) {
                    throw "Child process timed out: $currentExe"
                }
                if (-not $stdoutTask.Wait(5000) -or -not $stderrTask.Wait(5000)) {
                    throw 'Child process output did not settle.'
                }
                return [pscustomobject]@{
                    ExitCode = $proc.ExitCode
                    StdOut   = $stdoutTask.Result.Trim()
                    StdErr   = $stderrTask.Result.Trim()
                }
            }
            finally {
                try {
                    if ($started -and -not $proc.HasExited) {
                        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                        if (-not $proc.WaitForExit(5000)) {
                            throw "Child process $($proc.Id) is still running after Stop-Process."
                        }
                    }
                }
                finally {
                    $proc.Dispose()
                }
            }
        }
    }

    BeforeEach {
        if ($suite.Blocked) { throw 'Fixture blocked: earlier custody cleanup was not confirmed.' }
        New-ConnectedRunRoot
        $case = @{
            Root           = Join-Path $scratchBase ('case-' + [guid]::NewGuid().ToString('N'))
            Handles        = [Collections.Generic.List[IDisposable]]::new()
            Signers        = [Collections.Generic.List[object]]::new()
            RegistryLeaves = [Collections.Generic.List[string]]::new()
            Guard          = $null
            Session        = $null
        }
        if ([IO.Directory]::Exists($case.Root) -or [IO.File]::Exists($case.Root)) {
            throw 'Fixture requires an unused owned path.'
        }
        $null = [IO.Directory]::CreateDirectory($case.Root)
        $suite.OwnedCases.Add($case.Root)
        Protect-ConnectedPath $case.Root
    }

    AfterEach {
        try {
            try {
                try {
                    for ($i = $case.Handles.Count - 1; $i -ge 0; --$i) { $case.Handles[$i].Dispose() }
                } finally {
                    try {
                        if ($case.Session -is [IDisposable]) { $case.Session.Dispose() }
                    } finally {
                        foreach ($s in $case.Signers) {
                            try { if ($null -ne $s) { $s.Dispose() } } catch { }
                        }
                    }
                }
            } finally {
                try {
                    foreach ($leaf in $case.RegistryLeaves) {
                        if ($leaf -cnotmatch '\AHKCU:\\Software\\ctsReliability-Test\\Anchor\\[0-9a-f]{32}\z') {
                            throw "Refusing registry cleanup outside test anchor grammar: $leaf"
                        }
                        if (Test-Path -LiteralPath $leaf) {
                            try {
                                $acl = New-Object System.Security.AccessControl.RegistrySecurity
                                $acl.SetAccessRuleProtection($true, $false)
                                $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
                                    $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
                                Set-ConnectedHkcuAcl -FullPath $leaf -Acl $acl
                            } catch { }
                            Remove-Item -LiteralPath $leaf -Recurse -Force -ErrorAction Stop
                        }
                        (Test-Path -LiteralPath $leaf) | Should -BeFalse
                    }
                } finally {
                    Remove-ConnectedCaseTree $case.Root
                    [IO.Directory]::Exists($case.Root) | Should -BeFalse
                }
            }
        } catch { $suite.Blocked = $true; throw }
    }

    AfterAll {
        try {
            # Shared anchor keys are removed only when this run created them and they are empty.
            foreach ($entry in @(
                @{ Path = $testAnchorContainerKey; Preexisted = $suite.ContainerKeyPreexisted }
                @{ Path = $testAnchorRootKey; Preexisted = $suite.RootKeyPreexisted })) {
                if (-not $entry.Preexisted -and (Test-Path -LiteralPath $entry.Path)) {
                    $remaining = @(Get-ChildItem -LiteralPath $entry.Path -ErrorAction Stop)
                    if ($remaining.Count -eq 0) {
                        Remove-Item -LiteralPath $entry.Path -Force -ErrorAction Stop
                    }
                }
            }
        } finally {
            Remove-ConnectedRunRoot
            [IO.Directory]::Exists($scratchBase) | Should -BeFalse
        }
    }

    It 'refuses recursive cleanup of paths this run did not create and keeps a foreign sibling intact' {
        $foreign = Join-Path $scratchBase ('case-' + [guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($foreign)
        try {
            $sentinel = Join-Path $foreign 'keep.txt'
            [IO.File]::WriteAllText($sentinel, 'keep')
            { Remove-ConnectedCaseTree $foreign } | Should -Throw '*did not create*'
            { Remove-ConnectedCaseTree $scratchBase } | Should -Throw '*did not create*'
            { Remove-ConnectedCaseTree ('C:\cts-step3b1-guest-scratch\case-' + [guid]::NewGuid().ToString('N')) } | Should -Throw '*did not create*'
            { Remove-ConnectedRunRoot } | Should -Throw '*uncleaned entries*'
            [IO.File]::ReadAllText($sentinel) | Should -BeExactly 'keep'
            [IO.File]::ReadAllText($scratchMarker) | Should -BeExactly $runId
            [IO.Directory]::Exists($case.Root) | Should -BeTrue
        } finally {
            if ([IO.Directory]::Exists($foreign)) { [IO.Directory]::Delete($foreign, $true) }
        }
    }

    It 'returns pure inert connected receipt, creates pristine 8192-byte lock file, and refuses missing or non-empty directories' {
        New-ConnectedHostFixture

        $missing = Join-Path $case.Root 'missing-guest'
        $null = Assert-ConnectedBlocked {
            Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
                TrustedRootPath = $missing; Binding = $case.Binding; RequireAdminOwner = $false
            }
        }
        [IO.Directory]::Exists($missing) | Should -BeFalse

        $nonEmpty = Join-Path $case.Root 'non-empty-guest'
        $null = [IO.Directory]::CreateDirectory($nonEmpty)
        Protect-ConnectedPath $nonEmpty
        $marker = Join-Path $nonEmpty 'existing.txt'
        [IO.File]::WriteAllText($marker, 'do-not-touch')
        Protect-ConnectedPath $marker -File
        $null = Assert-ConnectedBlocked {
            Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
                TrustedRootPath = $nonEmpty; Binding = $case.Binding; RequireAdminOwner = $false
            }
        } 'PilotGuestReservationBlocked'
        [IO.File]::ReadAllText($marker) | Should -BeExactly 'do-not-touch'
        [IO.File]::Exists((Join-Path $nonEmpty 'reservation.pilot-lock')) | Should -BeFalse

        $receipt = Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
            TrustedRootPath = $case.guest; Binding = $case.Binding; RequireAdminOwner = $false
        }
        $receipt.GetType() | Should -Be ([hashtable])
        foreach ($key in 'TrustedRootPath', 'FileReceipt', 'DirectoryReceipt', 'Binding',
            'RequireAdminOwner', 'StrictVolumeRootAcl', 'EnrollmentSha256',
            'AuthorityModel', 'AntiRollbackBoundary') {
            $receipt.Keys | Should -Contain $key
        }
        $receipt.Count | Should -Be 9
        foreach ($val in $receipt.Values) {
            if ($null -ne $val) {
                $val.GetType().FullName | Should -Not -BeExactly 'CtsReliability.PilotGuestReservation.PilotGuestReservationEnrollment'
            }
        }
        $receipt.AuthorityModel | Should -BeExactly 'ConnectedGuestProvisionedState'
        $receipt.AntiRollbackBoundary | Should -BeExactly 'LocalCrashAndJournalTruncationOnly'
        $receipt.EnrollmentSha256 | Should -Match '\A[0-9A-F]{64}\z'
        $receipt.TrustedRootPath | Should -BeExactly $case.guest
        $receipt.RequireAdminOwner | Should -BeFalse
        $receipt.StrictVolumeRootAcl | Should -BeFalse
        $receipt.FileReceipt.Keys | Should -Contain 'VolumeGuid'
        $receipt.FileReceipt.Keys | Should -Contain 'DirectoryFileId'
        $receipt.FileReceipt.Keys | Should -Contain 'FileId'
        $receipt.DirectoryReceipt.Keys | Should -Contain 'VolumeGuid'
        $receipt.DirectoryReceipt.Keys | Should -Contain 'DirectoryFileId'
        $receipt.DirectoryReceipt.VolumeGuid | Should -BeExactly $receipt.FileReceipt.VolumeGuid
        $receipt.DirectoryReceipt.DirectoryFileId | Should -BeExactly $receipt.FileReceipt.DirectoryFileId
        $receipt.Binding.Count | Should -Be 12

        $roundtripped = ($receipt | ConvertTo-Json -Depth 6) | ConvertFrom-Json
        $roundtripped.EnrollmentSha256 | Should -BeExactly $receipt.EnrollmentSha256
        $roundtripped.FileReceipt.FileId | Should -BeExactly $receipt.FileReceipt.FileId

        $files = @([IO.Directory]::GetFiles($case.guest))
        $files.Count | Should -Be 1
        [IO.Path]::GetFileName($files[0]) | Should -BeExactly 'reservation.pilot-lock'
        $bytes = [IO.File]::ReadAllBytes($files[0])
        $bytes.Length | Should -Be 8192
        (Read-ConnectedSlot $bytes 0).Count | Should -Be 20
        @($bytes[2048..8191] | Where-Object { $_ -ne 0 }).Count | Should -Be 0

        $null = Assert-ConnectedBlocked {
            Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
                TrustedRootPath = $case.guest; Binding = $case.Binding; RequireAdminOwner = $false
            }
        } 'PilotGuestReservationBlocked'
    }

    It 'requires -ConnectedContract before creating reservation.attempt' {
        New-ConnectedHostFixture -Anchored
        $connected = Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
            TrustedRootPath = $case.guest; Binding = $case.Binding; RequireAdminOwner = $false
        }
        $attemptPath = Join-Path $case.guest 'reservation.attempt'

        $missingFlag = Assert-ConnectedBlocked {
            Invoke-ConnectedApi 'New-CtsPilotGuestReservationGuardConnected' @{
                TrustedRootPath = $case.guest
                FileReceipt = $connected.FileReceipt
                Binding = $case.Binding
                HostUseReceipt = $case.HostUse
                OriginalServer = $null
                LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
                MaximumLeaseTicks = [long](60 * $clockFrequency)
                MaximumListenerAgeTicks = [long](10 * $clockFrequency)
                RequireAdminOwner = $false
            }
        } 'PilotGuestReservationConnectedContractRequired'
        $missingFlag | Should -Not -BeNullOrEmpty
        [IO.File]::Exists($attemptPath) | Should -BeFalse

        $falseFlag = Assert-ConnectedBlocked {
            Invoke-ConnectedApi 'New-CtsPilotGuestReservationGuardConnected' @{
                TrustedRootPath = $case.guest
                FileReceipt = $connected.FileReceipt
                Binding = $case.Binding
                HostUseReceipt = $case.HostUse
                OriginalServer = $null
                LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
                MaximumLeaseTicks = [long](60 * $clockFrequency)
                MaximumListenerAgeTicks = [long](10 * $clockFrequency)
                RequireAdminOwner = $false
                ConnectedContract = $false
            }
        } 'PilotGuestReservationConnectedContractRequired'
        $falseFlag | Should -Not -BeNullOrEmpty
        [IO.File]::Exists($attemptPath) | Should -BeFalse

        $guard = Invoke-ConnectedApi 'New-CtsPilotGuestReservationGuardConnected' @{
            TrustedRootPath = $case.guest
            FileReceipt = $connected.FileReceipt
            Binding = $case.Binding
            HostUseReceipt = $case.HostUse
            OriginalServer = $null
            LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
            MaximumLeaseTicks = [long](60 * $clockFrequency)
            MaximumListenerAgeTicks = [long](10 * $clockFrequency)
            RequireAdminOwner = $false
            ConnectedContract = $true
        }
        $case.Handles.Add($guard)
        [string]$guard.Tick().State | Should -BeExactly 'Claimed'
        [IO.File]::Exists($attemptPath) | Should -BeTrue
    }

    It 'completes full <Role> lifecycle using JSON-roundtripped FileReceipt and 11-field HostUseReceipt' -TestCases @(
        @{ Role = 'Server' },
        @{ Role = 'Client' }
    ) {
        param($Role)
        New-ConnectedHostFixture -Role $Role -Anchored
        $connected = Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
            TrustedRootPath = $case.guest; Binding = $case.Binding; RequireAdminOwner = $false
        }
        $connectedJson = $connected | ConvertTo-Json -Depth 6
        $hostUseJson = $case.HostUse | ConvertTo-Json -Depth 6
        $parsedConnected = $connectedJson | ConvertFrom-Json
        $roundtrippedHostUse = ConvertFrom-ConnectedJsonToHashtable ($hostUseJson | ConvertFrom-Json)
        $roundtrippedHostUse.Count | Should -Be 11

        $server = if ($Role -eq 'Client') { New-ConnectedServer } else { $null }
        $guard = Invoke-ConnectedApi 'New-CtsPilotGuestReservationGuardConnected' @{
            TrustedRootPath = $case.guest
            FileReceipt = $parsedConnected.FileReceipt
            Binding = $case.Binding
            HostUseReceipt = $roundtrippedHostUse
            OriginalServer = $server
            LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
            MaximumLeaseTicks = [long](60 * $clockFrequency)
            MaximumListenerAgeTicks = [long](10 * $clockFrequency)
            RequireAdminOwner = $false
            ConnectedContract = $true
        }
        $case.Handles.Add($guard)

        $attemptPath = Join-Path $case.guest 'reservation.attempt'
        [IO.File]::Exists($attemptPath) | Should -BeTrue
        $expectedAttemptBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes((Get-ExpectedAttemptFrame $case.Binding))
        $actualAttemptBytes = [IO.File]::ReadAllBytes($attemptPath)
        [Convert]::ToBase64String($actualAttemptBytes) | Should -BeExactly ([Convert]::ToBase64String($expectedAttemptBytes))

        $lockPath = Join-Path $case.guest 'reservation.pilot-lock'
        {
            try { $h = [IO.File]::Open($lockPath, 'Open', 'ReadWrite', 'ReadWrite') }
            catch { throw $_.Exception.GetBaseException() }
            try { throw 'Exclusive reservation.pilot-lock was unexpectedly accessible.' } finally { $h.Dispose() }
        } | Should -Throw -ExceptionType ([IO.IOException])

        $tick = $guard.Tick()
        [string]$tick.State | Should -BeExactly 'Claimed'
        [string]$tick.Outcome | Should -BeExactly 'LeaseValid'

        $listener = if ($Role -eq 'Client') { $server } else { $null }
        $observed = if ($Role -eq 'Client') { [Diagnostics.Stopwatch]::GetTimestamp() } else { [long]0 }
        $intent = $guard.ReserveNativeCreateIntent($case.Binding, $roundtrippedHostUse, $case.Executable, $listener, $observed)
        [string]$intent.State | Should -BeExactly 'Spent'
        [string]$intent.Outcome | Should -BeExactly 'NativeCreateIntentRecorded'
        if ($Role -eq 'Client') {
            $intent.OriginalServerKey | Should -BeExactly $server.Key()
        } else {
            $intent.OriginalServerKey | Should -BeNullOrEmpty
        }

        $child = New-ConnectedStarted
        $bound = $guard.BindOriginalChild($child)
        [string]$bound.State | Should -BeExactly 'Spent'
        [string]$bound.Outcome | Should -BeExactly 'OriginalChildBound'
        $bound.OriginalChildKey | Should -BeExactly $child.Key()

        $guard.Dispose()
        $bytes = [IO.File]::ReadAllBytes($lockPath)
        $bytes.Length | Should -Be 8192
        $claimed = Read-ConnectedSlot $bytes 1
        $intentSlot = Read-ConnectedSlot $bytes 2
        $disposedSlot = Read-ConnectedSlot $bytes 3
        ($intentSlot -join '|') | Should -BeExactly ($claimed -join '|')
        $disposedSlot.Count | Should -Be 20
        $disposedSlot[19] | Should -BeExactly 'Disposed'
    }

    It 'denies retry in a fresh child process after CLAIMED and Dispose via reservation.attempt collision' {
        New-ConnectedHostFixture -Role 'Server' -Anchored
        $connected = Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
            TrustedRootPath = $case.guest; Binding = $case.Binding; RequireAdminOwner = $false
        }
        $connectedJsonPath = Join-Path $case.Root 'connected-receipt.json'
        $hostUseJsonPath = Join-Path $case.Root 'host-use.json'
        [IO.File]::WriteAllText($connectedJsonPath, ($connected | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($hostUseJsonPath, ($case.HostUse | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))

        $child1Script = @"
`$ErrorActionPreference = 'Stop'
`$m = Import-Module '$($modulePath -replace "'", "''")' -PassThru -Force -ErrorAction Stop
function Convert-JsonMap(`$v) {
    if (`$null -eq `$v) { return `$null }
    if (`$v -is [pscustomobject]) {
        `$h = @{}
        foreach (`$p in `$v.PSObject.Properties) {
            if (`$p.MemberType -eq [Management.Automation.PSMemberTypes]::NoteProperty) {
                `$h[[string]`$p.Name] = Convert-JsonMap `$p.Value
            }
        }
        return `$h
    }
    return `$v
}
`$conn = Get-Content -LiteralPath '$($connectedJsonPath -replace "'", "''")' -Raw | ConvertFrom-Json
`$useObj = Get-Content -LiteralPath '$($hostUseJsonPath -replace "'", "''")' -Raw | ConvertFrom-Json
`$binding = Convert-JsonMap `$conn.Binding
`$useMap = Convert-JsonMap `$useObj
`$freq = [Diagnostics.Stopwatch]::Frequency
`$guard = & `$m {
    param(`$root, `$fr, `$b, `$u, `$dl, `$ml, `$la)
    New-CtsPilotGuestReservationGuardConnected -TrustedRootPath `$root -FileReceipt `$fr ``
        -Binding `$b -HostUseReceipt `$u -OriginalServer `$null ``
        -LeaseDeadlineTimestamp `$dl -MaximumLeaseTicks `$ml -MaximumListenerAgeTicks `$la ``
        -RequireAdminOwner:`$false -ConnectedContract
} ([string]`$conn.TrustedRootPath) `$conn.FileReceipt `$binding `$useMap ([long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * `$freq)) ([long](60 * `$freq)) ([long](10 * `$freq))
try {
    `$tick = `$guard.Tick()
    if ([string]`$tick.State -cne 'Claimed' -or [string]`$tick.Outcome -cne 'LeaseValid') {
        throw "Unexpected state: `$(`$tick.State)/`$(`$tick.Outcome)"
    }
    Write-Output "CLAIMED|`$(`$tick.State)|`$(`$tick.Outcome)"
} finally {
    `$guard.Dispose()
}
"@
        $res1 = Invoke-ConnectedChildScript -ScriptText $child1Script -ChildName 'child-claim'
        $res1.ExitCode | Should -Be 0 -Because "Child1 stderr: $($res1.StdErr)"
        $res1.StdOut | Should -BeExactly 'CLAIMED|Claimed|LeaseValid'

        $attemptPath = Join-Path $case.guest 'reservation.attempt'
        $lockPath = Join-Path $case.guest 'reservation.pilot-lock'
        [IO.File]::Exists($attemptPath) | Should -BeTrue
        $bytesAfter1 = [IO.File]::ReadAllBytes($lockPath)
        $claimed1 = Read-ConnectedSlot $bytesAfter1 1
        $lost1 = Read-ConnectedSlot $bytesAfter1 3
        $lost1[19] | Should -BeExactly 'Disposed'

        $child2Script = @"
`$ErrorActionPreference = 'Stop'
`$m = Import-Module '$($modulePath -replace "'", "''")' -PassThru -Force -ErrorAction Stop
function Convert-JsonMap(`$v) {
    if (`$null -eq `$v) { return `$null }
    if (`$v -is [pscustomobject]) {
        `$h = @{}
        foreach (`$p in `$v.PSObject.Properties) {
            if (`$p.MemberType -eq [Management.Automation.PSMemberTypes]::NoteProperty) {
                `$h[[string]`$p.Name] = Convert-JsonMap `$p.Value
            }
        }
        return `$h
    }
    return `$v
}
`$conn = Get-Content -LiteralPath '$($connectedJsonPath -replace "'", "''")' -Raw | ConvertFrom-Json
`$useObj = Get-Content -LiteralPath '$($hostUseJsonPath -replace "'", "''")' -Raw | ConvertFrom-Json
`$binding = Convert-JsonMap `$conn.Binding
`$useMap = Convert-JsonMap `$useObj
`$freq = [Diagnostics.Stopwatch]::Frequency
try {
    `$guard = & `$m {
        param(`$root, `$fr, `$b, `$u, `$dl, `$ml, `$la)
        New-CtsPilotGuestReservationGuardConnected -TrustedRootPath `$root -FileReceipt `$fr ``
            -Binding `$b -HostUseReceipt `$u -OriginalServer `$null ``
            -LeaseDeadlineTimestamp `$dl -MaximumLeaseTicks `$ml -MaximumListenerAgeTicks `$la ``
            -RequireAdminOwner:`$false -ConnectedContract
    } ([string]`$conn.TrustedRootPath) `$conn.FileReceipt `$binding `$useMap ([long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * `$freq)) ([long](60 * `$freq)) ([long](10 * `$freq))
    if (`$null -ne `$guard) { `$guard.Dispose() }
    throw 'UNEXPECTED_SUCCESS'
} catch {
    Write-Output "DENIED|`$(`$_.FullyQualifiedErrorId)"
}
"@
        $res2 = Invoke-ConnectedChildScript -ScriptText $child2Script -ChildName 'child-retry'
        $res2.ExitCode | Should -Be 0 -Because "Child2 stderr: $($res2.StdErr)"
        $res2.StdOut | Should -Match '^DENIED\|PilotGuestReservationBlocked'

        $bytesAfter2 = [IO.File]::ReadAllBytes($lockPath)
        [Convert]::ToBase64String($bytesAfter2) | Should -BeExactly ([Convert]::ToBase64String($bytesAfter1))
        ((Read-ConnectedSlot $bytesAfter2 1) -join '|') | Should -BeExactly ($claimed1 -join '|')
    }

    It 'permanently burns directory on pre-claim failure (<Fault>) so retry with valid inputs throws PilotGuestReservationBlocked' -TestCases @(
        @{ Fault = 'BadHostUseReceipt'; ExpectedCode = 'PilotGuestReservationInvalidInput'; Role = 'Server' },
        @{ Fault = 'BadFileReceipt'; ExpectedCode = 'PilotGuestReservationCustodyMismatch'; Role = 'Server' },
        @{ Fault = 'WrongOriginalServer'; ExpectedCode = 'PilotGuestReservationInvalidInput'; Role = 'Client' }
    ) {
        param($Fault, $ExpectedCode, $Role)
        New-ConnectedHostFixture -Role $Role -Anchored
        $connected = Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
            TrustedRootPath = $case.guest; Binding = $case.Binding; RequireAdminOwner = $false
        }

        $badFileReceipt = $connected.FileReceipt
        $badHostUse = $case.HostUse
        $badServer = if ($Role -eq 'Client') { New-ConnectedServer } else { $null }

        switch ($Fault) {
            'BadHostUseReceipt' {
                $badHostUse = ConvertFrom-ConnectedJsonToHashtable (($case.HostUse | ConvertTo-Json -Depth 6) | ConvertFrom-Json)
                $badHostUse.Kind = 'Reserve'
            }
            'BadFileReceipt' {
                $badFileReceipt = $connected.FileReceipt.Clone()
                $origId = [string]$badFileReceipt.FileId
                $flipped = if ($origId[0] -eq '0') { '1' } else { '0' }
                $badFileReceipt.FileId = $flipped + $origId.Substring(1)
            }
            'WrongOriginalServer' {
                $badServer = $null
            }
        }

        $null = Assert-ConnectedBlocked {
            Invoke-ConnectedApi 'New-CtsPilotGuestReservationGuardConnected' @{
                TrustedRootPath = $case.guest
                FileReceipt = $badFileReceipt
                Binding = $case.Binding
                HostUseReceipt = $badHostUse
                OriginalServer = $badServer
                LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
                MaximumLeaseTicks = [long](60 * $clockFrequency)
                MaximumListenerAgeTicks = [long](10 * $clockFrequency)
                RequireAdminOwner = $false
                ConnectedContract = $true
            }
        } $ExpectedCode

        $attemptPath = Join-Path $case.guest 'reservation.attempt'
        [IO.File]::Exists($attemptPath) | Should -BeTrue
        $expectedAttemptBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes((Get-ExpectedAttemptFrame $case.Binding))
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($attemptPath)) |
            Should -BeExactly ([Convert]::ToBase64String($expectedAttemptBytes))

        $lockPath = Join-Path $case.guest 'reservation.pilot-lock'
        $bytesAfterFail = [IO.File]::ReadAllBytes($lockPath)
        $bytesAfterFail.Length | Should -Be 8192
        @($bytesAfterFail[2048..8191] | Where-Object { $_ -ne 0 }).Count | Should -Be 0

        $validServer = if ($Role -eq 'Client') { New-ConnectedServer } else { $null }
        $null = Assert-ConnectedBlocked {
            Invoke-ConnectedApi 'New-CtsPilotGuestReservationGuardConnected' @{
                TrustedRootPath = $case.guest
                FileReceipt = $connected.FileReceipt
                Binding = $case.Binding
                HostUseReceipt = $case.HostUse
                OriginalServer = $validServer
                LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
                MaximumLeaseTicks = [long](60 * $clockFrequency)
                MaximumListenerAgeTicks = [long](10 * $clockFrequency)
                RequireAdminOwner = $false
                ConnectedContract = $true
            }
        } 'PilotGuestReservationBlocked'

        $bytesAfterRetry = [IO.File]::ReadAllBytes($lockPath)
        @($bytesAfterRetry[2048..8191] | Where-Object { $_ -ne 0 }).Count | Should -Be 0
    }

    It 'rejects raw 14-key anchored Use receipt directly while accepting 11-key ConvertTo-CtsPilotConnectedHostUseReceipt projection' {
        New-ConnectedHostFixture -Role 'Server' -Anchored
        $case.AnchoredUse.Count | Should -Be 14
        foreach ($extraKey in 'RegistryAnchorPath', 'AuthorityAnchorSequence', 'AuthorityAnchorTailHash') {
            $case.AnchoredUse.Keys | Should -Contain $extraKey
        }
        $case.HostUse.Count | Should -Be 11
        foreach ($extraKey in 'RegistryAnchorPath', 'AuthorityAnchorSequence', 'AuthorityAnchorTailHash') {
            $case.HostUse.Keys | Should -Not -Contain $extraKey
        }

        $rawDir = Join-Path $case.Root 'guest-raw-14'
        $null = [IO.Directory]::CreateDirectory($rawDir)
        Protect-ConnectedPath $rawDir
        $connectedRaw = Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
            TrustedRootPath = $rawDir; Binding = $case.Binding; RequireAdminOwner = $false
        }
        $null = Assert-ConnectedBlocked {
            Invoke-ConnectedApi 'New-CtsPilotGuestReservationGuardConnected' @{
                TrustedRootPath = $rawDir
                FileReceipt = $connectedRaw.FileReceipt
                Binding = $case.Binding
                HostUseReceipt = $case.AnchoredUse
                OriginalServer = $null
                LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
                MaximumLeaseTicks = [long](60 * $clockFrequency)
                MaximumListenerAgeTicks = [long](10 * $clockFrequency)
                RequireAdminOwner = $false
                ConnectedContract = $true
            }
        } 'PilotGuestReservationInvalidInput'
        [IO.File]::Exists((Join-Path $rawDir 'reservation.attempt')) | Should -BeTrue
        $rawLockBytes = [IO.File]::ReadAllBytes((Join-Path $rawDir 'reservation.pilot-lock'))
        @($rawLockBytes[2048..8191] | Where-Object { $_ -ne 0 }).Count | Should -Be 0

        $connectedProjected = Invoke-ConnectedApi 'New-CtsPilotGuestReservationConnected' @{
            TrustedRootPath = $case.guest; Binding = $case.Binding; RequireAdminOwner = $false
        }
        $guard = Invoke-ConnectedApi 'New-CtsPilotGuestReservationGuardConnected' @{
            TrustedRootPath = $case.guest
            FileReceipt = $connectedProjected.FileReceipt
            Binding = $case.Binding
            HostUseReceipt = $case.HostUse
            OriginalServer = $null
            LeaseDeadlineTimestamp = [long]([Diagnostics.Stopwatch]::GetTimestamp() + 30 * $clockFrequency)
            MaximumLeaseTicks = [long](60 * $clockFrequency)
            MaximumListenerAgeTicks = [long](10 * $clockFrequency)
            RequireAdminOwner = $false
            ConnectedContract = $true
        }
        $case.Handles.Add($guard)
        [string]$guard.Tick().State | Should -BeExactly 'Claimed'
        $intent = $guard.ReserveNativeCreateIntent($case.Binding, $case.HostUse, $case.Executable, $null, [long]0)
        [string]$intent.State | Should -BeExactly 'Spent'
        [string]$intent.Outcome | Should -BeExactly 'NativeCreateIntentRecorded'
        $guard.Dispose()
    }

    It 'does not export connected guest reservation functions from CtsReliability.psm1' {
        $product.ExportedFunctions.Keys | Should -Not -Contain 'New-CtsPilotGuestReservationConnected'
        $product.ExportedFunctions.Keys | Should -Not -Contain 'New-CtsPilotGuestReservationGuardConnected'
    }
}
