#Requires -Version 5.1
<#
Purpose:
    Internal, definition-only dot-sourced library for retaining an existing original
    process handle, observing exit, and making one termination request per owner.
    Identity and handle provenance are CallerSuppliedOfflineContract, not authenticated
    launch authority. This does not enable the finite pilot or feed its exit model.
Preconditions:
    Windows PowerShell 5.1 / .NET Framework 4.8 or PowerShell 7 on Windows; no elevation
    required. Capture requires -OfflineContract, an actual CtsFiniteStartedBinding
    (PilotFiniteFence.ps1), and an already-owned SafeHandle with duplicate/query/
    synchronize/terminate access. Created is the exact positive Windows creation
    FILETIME, not a timestamp in another unit. Types compile lazily using Add-Type.
Post-conditions:
    Dot-sourcing defines functions only. Capture returns an IDisposable owner of a
    non-inheritable duplicate; callers must Dispose in finally. Failure closes only
    the candidate duplicate, never the supplied handle. Dispose never stops or waits
    for a process. Stop delivery is not exit evidence; Observe alone can prove exit.
    No process creation, PID reopening, persistent outputs, network, jobs or sessions.
    Preconditions/capture failures terminate; operational refusals are typed results.
    One-shot state is per owner, not durable: never recapture to retry an unknown stop.
#>

function Initialize-CtsPilotOriginalProcessHandleType {
    [CmdletBinding()]
    param()

    try {
        $typeNames = @('PilotOriginalProcessIdentity', 'PilotOriginalProcessHandle', 'PilotOriginalProcessResult',
            'PilotOriginalProcessExitState', 'PilotOriginalProcessDelivery', 'PilotOriginalProcessOutcome')
        $loaded = @($typeNames | Where-Object { $null -ne (("CtsReliability.$_") -as [type]) })
        if ($loaded.Count -gt 0 -and $loaded.Count -ne $typeNames.Count) {
            throw [TypeLoadException]::new('Partial original-process type contract is already loaded.')
        }
        if ($loaded.Count -eq 0) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace CtsReliability
{
    public enum PilotOriginalProcessExitState { Unknown, Running, Exited }
    public enum PilotOriginalProcessDelivery { NotRequested, Unknown, Delivered }
    public enum PilotOriginalProcessOutcome
    {
        ObservedRunning, ObservedExited, ObservationUnknown, StopDelivered, StopUnknown,
        AlreadyReserved, AlreadyExited, IdentityMismatch, Disposed
    }

    public sealed class PilotOriginalProcessIdentity
    {
        public Guid Run { get; private set; }
        public Guid Attempt { get; private set; }
        public long Epoch { get; private set; }
        public string Role { get; private set; }
        public Guid Vm { get; private set; }
        public Guid Boot { get; private set; }
        public string SpecHash { get; private set; }
        public string ExecutableHash { get; private set; }
        public Guid GuardianPin { get; private set; }
        public Guid Reservation { get; private set; }
        public Guid Start { get; private set; }
        public Guid ChildPin { get; private set; }
        public long Created { get; private set; }
        public string Key { get; private set; }

        public PilotOriginalProcessIdentity(Guid run, Guid attempt, long epoch, string role,
            Guid vm, Guid boot, string specHash, string executableHash, Guid guardianPin,
            Guid reservation, Guid start, Guid childPin, long created)
        {
            if (run == Guid.Empty || attempt == Guid.Empty || vm == Guid.Empty || boot == Guid.Empty ||
                guardianPin == Guid.Empty || reservation == Guid.Empty || start == Guid.Empty || childPin == Guid.Empty)
                throw new ArgumentException("All identity GUIDs must be nonempty.");
            if (epoch <= 0 || created <= 0)
                throw new ArgumentOutOfRangeException("epoch", "Epoch and creation FILETIME must be positive.");
            if (role != "Server" && role != "Client")
                throw new ArgumentException("Role must be exactly Server or Client.");
            if (specHash == null || executableHash == null ||
                !Regex.IsMatch(specHash, @"\A[0-9A-F]{64}\z") ||
                !Regex.IsMatch(executableHash, @"\A[0-9A-F]{64}\z"))
                throw new ArgumentException("Hashes must be 64 uppercase hexadecimal characters.");
            Run = run; Attempt = attempt; Epoch = epoch; Role = role; Vm = vm; Boot = boot;
            SpecHash = specHash; ExecutableHash = executableHash; GuardianPin = guardianPin;
            Reservation = reservation; Start = start; ChildPin = childPin; Created = created;
            Key = String.Join("|", new string[] {
                run.ToString("D"), attempt.ToString("D"), epoch.ToString(CultureInfo.InvariantCulture), role,
                vm.ToString("D"), boot.ToString("D"), specHash, executableHash, guardianPin.ToString("D"),
                reservation.ToString("D"), start.ToString("D"), childPin.ToString("D"),
                created.ToString(CultureInfo.InvariantCulture) });
        }
    }

    public sealed class PilotOriginalProcessResult
    {
        public PilotOriginalProcessIdentity Identity { get; private set; }
        public string AuthorityModel { get { return "CallerSuppliedOfflineContract"; } }
        public PilotOriginalProcessOutcome Outcome { get; private set; }
        public PilotOriginalProcessExitState ExitState { get; private set; }
        public bool OriginalExitObserved { get { return ExitCode.HasValue; } }
        public uint? ExitCode { get; private set; }
        public bool StopReserved { get; private set; }
        public bool StopAttempted { get; private set; }
        public PilotOriginalProcessDelivery StopDelivery { get; private set; }
        public uint? RequestedExitCode { get; private set; }
        public uint? WaitStatus { get; private set; }
        public int? NativeError { get; private set; }

        internal PilotOriginalProcessResult(PilotOriginalProcessIdentity identity,
            PilotOriginalProcessOutcome outcome, PilotOriginalProcessExitState exitState, uint? exitCode,
            bool reserved, bool attempted, PilotOriginalProcessDelivery delivery, uint? requested,
            uint? waitStatus, int? error)
        {
            Identity = identity; Outcome = outcome; ExitState = exitState; ExitCode = exitCode;
            StopReserved = reserved; StopAttempted = attempted; StopDelivery = delivery;
            RequestedExitCode = requested; WaitStatus = waitStatus; NativeError = error;
        }
    }

    public sealed class PilotOriginalProcessHandle : IDisposable
    {
        private readonly object gate = new object();
        private readonly NativeProcessHandle owned;
        private bool disposed;
        private bool reserved;
        private PilotOriginalProcessDelivery delivery;
        private uint? requested;
        private uint? observed;
        public PilotOriginalProcessIdentity Identity { get; private set; }
        public uint ProcessId { get; private set; }
        public string AuthorityModel { get { return "CallerSuppliedOfflineContract"; } }

        private PilotOriginalProcessHandle(NativeProcessHandle handle,
            PilotOriginalProcessIdentity binding, uint processId)
        {
            owned = handle; Identity = binding; ProcessId = processId;
        }

        // Borrow the caller's SafeHandle only for marshalling; transfer only our duplicate.
        public static PilotOriginalProcessHandle Retain(SafeHandle originalHandle,
            PilotOriginalProcessIdentity binding, bool offlineContract)
        {
            if (!offlineContract) throw new NotSupportedException("An explicit offline contract is required.");
            if (binding == null) throw new ArgumentNullException("binding");
            if (originalHandle == null) throw new ArgumentNullException("originalHandle");
            if (originalHandle.IsClosed) throw new ObjectDisposedException("originalHandle");
            if (originalHandle.IsInvalid) throw new ArgumentException("Invalid original handle.", "originalHandle");
            NativeProcessHandle candidate = null;
            try
            {
                IntPtr current = GetCurrentProcess();
                if (!DuplicateHandle(current, originalHandle, current, out candidate, 0x00101001, false, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                NativeFileTime creation, exit, kernel, user;
                if (!GetProcessTimes(candidate, out creation, out exit, out kernel, out user))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (creation.Value != binding.Created)
                    throw new InvalidOperationException("Original process creation FILETIME differs from binding.");
                uint processId = GetProcessId(candidate);
                if (processId == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
                PilotOriginalProcessHandle result = new PilotOriginalProcessHandle(candidate, binding, processId);
                candidate = null;
                return result;
            }
            finally { if (candidate != null) candidate.Dispose(); }
        }

        // All mutable owner state, native use and disposal are serialized by this owner's gate.
        public PilotOriginalProcessResult Observe(PilotOriginalProcessIdentity binding)
        {
            if (binding == null) throw new ArgumentNullException("binding");
            lock (gate)
            {
                if (!Matches(binding)) return Rejected(PilotOriginalProcessOutcome.IdentityMismatch);
                if (disposed) return Rejected(PilotOriginalProcessOutcome.Disposed);
                if (observed.HasValue) return Snapshot(PilotOriginalProcessOutcome.ObservedExited, false,
                    PilotOriginalProcessExitState.Exited, 0, null);
                uint status = WaitForSingleObject(owned, 0);
                if (status == 0xFFFFFFFF)
                {
                    int error = Marshal.GetLastWin32Error();
                    return Snapshot(PilotOriginalProcessOutcome.ObservationUnknown, false,
                        PilotOriginalProcessExitState.Unknown, status, error);
                }
                if (status == 258) return Snapshot(PilotOriginalProcessOutcome.ObservedRunning, false,
                    PilotOriginalProcessExitState.Running, status, null);
                if (status != 0) return Snapshot(PilotOriginalProcessOutcome.ObservationUnknown, false,
                    PilotOriginalProcessExitState.Unknown, status, null);
                uint code;
                if (!GetExitCodeProcess(owned, out code))
                {
                    int error = Marshal.GetLastWin32Error();
                    return Snapshot(PilotOriginalProcessOutcome.ObservationUnknown, false,
                        PilotOriginalProcessExitState.Unknown, status, error);
                }
                // A signaled original object, not the value of its DWORD code, proves exit.
                observed = code;
                return Snapshot(PilotOriginalProcessOutcome.ObservedExited, false,
                    PilotOriginalProcessExitState.Exited, status, null);
            }
        }

        public PilotOriginalProcessResult RequestStop(PilotOriginalProcessIdentity binding, uint exitCode)
        {
            if (binding == null) throw new ArgumentNullException("binding");
            lock (gate)
            {
                if (!Matches(binding)) return Rejected(PilotOriginalProcessOutcome.IdentityMismatch);
                if (disposed) return Rejected(PilotOriginalProcessOutcome.Disposed);
                if (reserved) return Snapshot(PilotOriginalProcessOutcome.AlreadyReserved, false,
                    PilotOriginalProcessExitState.Unknown, null, null);
                if (observed.HasValue) return Snapshot(PilotOriginalProcessOutcome.AlreadyExited, false,
                    PilotOriginalProcessExitState.Exited, 0, null);
                // Reserve before the sole native request; no pre-stop observation or retry.
                reserved = true; requested = exitCode; delivery = PilotOriginalProcessDelivery.Unknown;
                if (!TerminateProcess(owned, exitCode))
                {
                    int error = Marshal.GetLastWin32Error();
                    return Snapshot(PilotOriginalProcessOutcome.StopUnknown, true,
                        PilotOriginalProcessExitState.Unknown, null, error);
                }
                delivery = PilotOriginalProcessDelivery.Delivered;
                return Snapshot(PilotOriginalProcessOutcome.StopDelivered, true,
                    PilotOriginalProcessExitState.Unknown, null, null);
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                if (disposed) return;
                disposed = true;
                owned.Dispose();
            }
        }

        private bool Matches(PilotOriginalProcessIdentity binding)
        {
            return String.Equals(Identity.Key, binding.Key, StringComparison.Ordinal);
        }

        private PilotOriginalProcessResult Rejected(PilotOriginalProcessOutcome outcome)
        {
            return new PilotOriginalProcessResult(Identity, outcome, PilotOriginalProcessExitState.Unknown,
                null, reserved, false, delivery, requested, null, null);
        }

        private PilotOriginalProcessResult Snapshot(PilotOriginalProcessOutcome outcome, bool attempted,
            PilotOriginalProcessExitState state, uint? waitStatus, int? error)
        {
            return new PilotOriginalProcessResult(Identity, outcome,
                observed.HasValue ? PilotOriginalProcessExitState.Exited : state, observed,
                reserved, attempted, delivery, requested, observed.HasValue ? (uint?)0 : waitStatus, error);
        }

        private sealed class NativeProcessHandle : SafeHandle
        {
            public NativeProcessHandle() : base(IntPtr.Zero, true) { }
            public override bool IsInvalid { get { return handle == IntPtr.Zero || handle == new IntPtr(-1); } }
            protected override bool ReleaseHandle() { return CloseHandle(handle); }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeFileTime
        {
            public uint Low;
            public uint High;
            public long Value { get { return unchecked((long)(((ulong)High << 32) | Low)); } }
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DuplicateHandle(IntPtr sourceProcess, SafeHandle source,
            IntPtr targetProcess, out NativeProcessHandle target, uint access,
            [MarshalAs(UnmanagedType.Bool)] bool inherit, uint options);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(NativeProcessHandle process, out NativeFileTime creation,
            out NativeFileTime exit, out NativeFileTime kernel, out NativeFileTime user);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetProcessId(NativeProcessHandle process);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(NativeProcessHandle handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetExitCodeProcess(NativeProcessHandle process, out uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(NativeProcessHandle process, uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);
    }
}
'@
        }

        # Reject a partial or incompatible prior Add-Type definition instead of silently adopting it.
        $contracts = @{
            PilotOriginalProcessIdentity = @{
                Run = [guid]; Attempt = [guid]; Epoch = [long]; Role = [string]; Vm = [guid]; Boot = [guid]
                SpecHash = [string]; ExecutableHash = [string]; GuardianPin = [guid]; Reservation = [guid]
                Start = [guid]; ChildPin = [guid]; Created = [long]; Key = [string]
            }
            PilotOriginalProcessHandle = @{
                Identity = 'CtsReliability.PilotOriginalProcessIdentity'; ProcessId = [uint32]; AuthorityModel = [string]
            }
            PilotOriginalProcessResult = @{
                Identity = 'CtsReliability.PilotOriginalProcessIdentity'; AuthorityModel = [string]
                Outcome = 'CtsReliability.PilotOriginalProcessOutcome'; ExitState = 'CtsReliability.PilotOriginalProcessExitState'
                OriginalExitObserved = [bool]; ExitCode = [Nullable[uint32]]; StopReserved = [bool]; StopAttempted = [bool]
                StopDelivery = 'CtsReliability.PilotOriginalProcessDelivery'; RequestedExitCode = [Nullable[uint32]]
                WaitStatus = [Nullable[uint32]]; NativeError = [Nullable[int]]
            }
        }
        $assembly = ('CtsReliability.PilotOriginalProcessHandle' -as [type]).Assembly
        foreach ($name in $typeNames) {
            $type = "CtsReliability.$name" -as [type]
            if ($null -eq $type -or -not $type.IsPublic -or -not $type.IsSealed -or $type.Assembly -ne $assembly) {
                throw [TypeLoadException]::new('Incompatible original-process type definition.')
            }
            if (-not $contracts.ContainsKey($name)) { continue }
            if ($type.GetFields().Count -ne 0 -or $type.GetProperties().Count -ne $contracts[$name].Count) {
                throw [TypeLoadException]::new('Incompatible original-process property contract.')
            }
            foreach ($entry in $contracts[$name].GetEnumerator()) {
                $property = $type.GetProperty($entry.Key)
                $expectedType = $entry.Value -as [type]
                if ($null -eq $property -or $property.PropertyType -ne $expectedType -or
                    $null -eq $property.GetGetMethod() -or $null -ne $property.GetSetMethod() -or
                    $property.GetGetMethod().IsStatic -or $property.GetIndexParameters().Count -ne 0) {
                    throw [TypeLoadException]::new('Incompatible original-process immutable property.')
                }
            }
        }
        $enums = @{
            PilotOriginalProcessExitState = 'Unknown,Running,Exited'
            PilotOriginalProcessDelivery = 'NotRequested,Unknown,Delivered'
            PilotOriginalProcessOutcome = 'ObservedRunning,ObservedExited,ObservationUnknown,StopDelivered,StopUnknown,AlreadyReserved,AlreadyExited,IdentityMismatch,Disposed'
        }
        foreach ($name in $enums.Keys) {
            $type = "CtsReliability.$name" -as [type]
            if (-not $type.IsEnum -or ([Enum]::GetNames($type) -join ',') -cne $enums[$name]) {
                throw [TypeLoadException]::new('Incompatible original-process enum contract.')
            }
        }
        $ownerType = 'CtsReliability.PilotOriginalProcessHandle' -as [type]
        $identityType = 'CtsReliability.PilotOriginalProcessIdentity' -as [type]
        $resultType = 'CtsReliability.PilotOriginalProcessResult' -as [type]
        $identityParameters = [type[]]@([guid], [guid], [long], [string], [guid], [guid], [string],
            [string], [guid], [guid], [guid], [guid], [long])
        if ($null -eq $identityType.GetConstructor($identityParameters) -or
            $identityType.GetConstructors().Count -ne 1 -or $ownerType.GetConstructors().Count -ne 0 -or
            $resultType.GetConstructors().Count -ne 0 -or -not [IDisposable].IsAssignableFrom($ownerType)) {
            throw [TypeLoadException]::new('Incompatible original-process construction contract.')
        }
        $methods = @(
            @('Retain', [type[]]@([Runtime.InteropServices.SafeHandle], $identityType, [bool]), $ownerType, $true),
            @('Observe', [type[]]@($identityType), $resultType, $false),
            @('RequestStop', [type[]]@($identityType, [uint32]), $resultType, $false),
            @('Dispose', [type[]]@(), [void], $false))
        foreach ($method in $methods) {
            $member = $ownerType.GetMethod($method[0], $method[1])
            if ($null -eq $member -or $member.ReturnType -ne $method[2] -or $member.IsStatic -ne $method[3]) {
                throw [TypeLoadException]::new('Incompatible original-process method contract.')
            }
        }
    }
    catch {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            $_.Exception, 'PilotOriginalProcessTypeLoadFailed', [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
    }
}

function ConvertTo-CtsPilotOriginalProcessIdentity {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()][object]$Binding)

    $finiteType = 'CtsFiniteStartedBinding' -as [type]
    if ($null -eq $finiteType) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [InvalidOperationException]::new('PilotFiniteFence.ps1 must be loaded first.'),
            'PilotOriginalProcessPrerequisiteUnavailable', [Management.Automation.ErrorCategory]::ResourceUnavailable, $null))
    }
    Initialize-CtsPilotOriginalProcessHandleType
    try {
        if ($null -eq $Binding -or $Binding.GetType() -ne $finiteType -or -not $Binding.Key()) {
            throw [ArgumentException]::new('A complete CtsFiniteStartedBinding is required.')
        }
        $roleBinding = $Binding.Binding
        [CtsReliability.PilotOriginalProcessIdentity]::new(
            $roleBinding.Run, $roleBinding.Attempt, $roleBinding.Epoch, $roleBinding.Role.ToString(),
            $roleBinding.Vm, $roleBinding.Boot, $roleBinding.SpecHash, $roleBinding.ExecutableHash,
            $roleBinding.GuardianPin, $roleBinding.Reservation, $Binding.Start, $Binding.ChildPin, $Binding.Created)
    }
    catch {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            $_.Exception, 'PilotOriginalProcessInvalidBinding', [Management.Automation.ErrorCategory]::InvalidArgument, $Binding))
    }
}

function New-CtsPilotOriginalProcessHandle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()][Runtime.InteropServices.SafeHandle]$OriginalHandle,
        [Parameter(Mandatory)][AllowNull()][object]$Binding,
        [switch]$OfflineContract
    )

    if (-not $OfflineContract) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [NotSupportedException]::new('Only an explicit caller-supplied offline contract is supported.'),
            'PilotOriginalProcessOfflineOnly', [Management.Automation.ErrorCategory]::PermissionDenied, $null))
    }
    $identity = ConvertTo-CtsPilotOriginalProcessIdentity -Binding $Binding
    try { [CtsReliability.PilotOriginalProcessHandle]::Retain($OriginalHandle, $identity, $true) }
    catch {
        $failure = $_.Exception
        while ($null -ne $failure.InnerException) { $failure = $failure.InnerException }
        $id = 'PilotOriginalProcessInvalidHandle'
        $category = [Management.Automation.ErrorCategory]::InvalidArgument
        if ($failure -is [ComponentModel.Win32Exception]) {
            $id = 'PilotOriginalProcessNativeFailure'; $category = [Management.Automation.ErrorCategory]::OpenError
        }
        elseif ($failure -is [InvalidOperationException] -and $failure -isnot [ObjectDisposedException]) {
            $id = 'PilotOriginalProcessCreationMismatch'; $category = [Management.Automation.ErrorCategory]::InvalidData
        }
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new($failure, $id, $category, $null))
    }
}

function Get-CtsPilotOriginalProcessObservation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()][object]$Handle,
        [Parameter(Mandatory)][AllowNull()][object]$Binding
    )

    $identity = ConvertTo-CtsPilotOriginalProcessIdentity -Binding $Binding
    if ($null -eq $Handle -or $Handle.GetType() -ne ('CtsReliability.PilotOriginalProcessHandle' -as [type])) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [ArgumentException]::new('An original-process owner is required.'), 'PilotOriginalProcessInvalidHandle',
            [Management.Automation.ErrorCategory]::InvalidArgument, $null))
    }
    $Handle.Observe($identity)
}

function Request-CtsPilotOriginalProcessStop {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()][object]$Handle,
        [Parameter(Mandatory)][AllowNull()][object]$Binding,
        [uint32]$ExitCode = 1
    )

    $identity = ConvertTo-CtsPilotOriginalProcessIdentity -Binding $Binding
    if ($null -eq $Handle -or $Handle.GetType() -ne ('CtsReliability.PilotOriginalProcessHandle' -as [type])) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [ArgumentException]::new('An original-process owner is required.'), 'PilotOriginalProcessInvalidHandle',
            [Management.Automation.ErrorCategory]::InvalidArgument, $null))
    }
    $Handle.RequestStop($identity, $ExitCode)
}

function Close-CtsPilotOriginalProcessHandle {
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowNull()][object]$Handle)

    Initialize-CtsPilotOriginalProcessHandleType
    if ($null -eq $Handle -or $Handle.GetType() -ne ('CtsReliability.PilotOriginalProcessHandle' -as [type])) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [ArgumentException]::new('An original-process owner is required.'), 'PilotOriginalProcessInvalidHandle',
            [Management.Automation.ErrorCategory]::InvalidArgument, $null))
    }
    $Handle.Dispose()
}
