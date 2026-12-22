#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }
<#
Purpose:
    Pester regression tests of the private, caller-supplied offline original
    process-handle contract. Exercises only inert children created by this file;
    never starts ctsTraffic or enables finite-pilot live operations.
Preconditions:
    Windows PowerShell 5.1 or PowerShell 7 on Windows, Pester 6.2.0, the sibling
    finite-binding and original-handle sources, powershell.exe, and Add-Type.
    No elevation, network, VM, credentials, or external executables are needed.
Post-conditions:
    Returns Pester assertions, not a standalone exit code. Named readiness and
    release events and retained handles are disposed. Every started child is
    bounded and cleaned up through its original owned handle in finally.
    Writes no fixture files and makes no persistent host configuration changes.
#>

BeforeAll {
    . (Join-Path $PSScriptRoot '..\src\PilotFiniteFence.ps1')
    . (Join-Path $PSScriptRoot '..\src\PilotOriginalProcessHandle.ps1')
    Initialize-CtsPilotOriginalProcessHandleType

    if (-not ('CtsOriginalHandleTestNative' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class CtsOriginalHandleTestNative
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(IntPtr sourceProcess, SafeHandle source,
        IntPtr targetProcess, out SafeFileHandle target, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeHandle process, out long created,
        out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeHandle process, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeHandle process, uint code);

    public static SafeFileHandle Duplicate(SafeHandle source)
    {
        SafeFileHandle duplicate;
        if (!DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(),
            out duplicate, 0, false, 2)) throw new Win32Exception();
        return duplicate;
    }

    public static long Created(SafeHandle handle)
    {
        long created, exited, kernel, user;
        if (!GetProcessTimes(handle, out created, out exited, out kernel, out user))
            throw new Win32Exception();
        return created;
    }

    public static bool Wait(SafeHandle handle, uint milliseconds)
    {
        uint result = WaitForSingleObject(handle, milliseconds);
        if (result == 0) return true;
        if (result == 258) return false;
        throw new Win32Exception();
    }

    public static void Cleanup(SafeHandle handle)
    {
        if (!Wait(handle, 0) && !TerminateProcess(handle, 240))
        {
            int error = Marshal.GetLastWin32Error();
            // A delivered product stop can finish between the wait and terminate.
            if (!Wait(handle, 10000)) throw new Win32Exception(error);
        }
        if (!Wait(handle, 10000)) throw new TimeoutException("Owned child did not exit.");
    }

    // Managed workers use the actual retained object, never PowerShell runspaces.
    public static object[] Race(object handle, object identity, int count)
    {
        MethodInfo stop = handle.GetType().GetMethod("RequestStop");
        object[] results = new object[count];
        Thread[] workers = new Thread[count];
        using (ManualResetEvent gate = new ManualResetEvent(false))
        {
            for (int i = 0; i < count; ++i)
            {
                int slot = i;
                workers[i] = new Thread(delegate()
                {
                    try
                    {
                        if (!gate.WaitOne(10000)) throw new TimeoutException("Race start timed out.");
                        results[slot] = stop.Invoke(handle, new object[] { identity, (uint)17 });
                    }
                    catch (Exception error) { results[slot] = error; }
                });
                workers[i].IsBackground = true;
                workers[i].Start();
            }
            gate.Set();
            for (int i = 0; i < count; ++i)
                if (!workers[i].Join(10000)) throw new TimeoutException("Stop worker did not settle.");
        }
        return results;
    }
}
'@
    }

    function New-OriginalBinding([long]$Created) {
        [CtsFiniteStartedBinding]@{
            Binding = [CtsFiniteBinding]@{
                Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = 7; Role = 'Server'
                Vm = [guid]::NewGuid(); Boot = [guid]::NewGuid()
                SpecHash = ('A' * 64); ExecutableHash = ('B' * 64)
                GuardianPin = [guid]::NewGuid(); Reservation = [guid]::NewGuid()
            }
            Start = [guid]::NewGuid(); ChildPin = [guid]::NewGuid(); Created = $Created
        }
    }

    function Copy-OriginalBinding($Binding) {
        $copy = New-OriginalBinding $Binding.Created
        foreach ($name in 'Run', 'Attempt', 'Epoch', 'Role', 'Vm', 'Boot',
            'SpecHash', 'ExecutableHash', 'GuardianPin', 'Reservation') {
            $copy.Binding.$name = $Binding.Binding.$name
        }
        $copy.Start = $Binding.Start
        $copy.ChildPin = $Binding.ChildPin
        return $copy
    }

    function Set-OriginalBindingMismatch($Binding, [string]$Field) {
        $target = $Binding.Binding
        if ($Field -in 'Start', 'ChildPin', 'Created') { $target = $Binding }
        $target.$Field = switch ($Field) {
            'Role' { 'Client'; break }
            { $_ -in 'Epoch', 'Created' } { $target.$Field + 1; break }
            { $_ -in 'SpecHash', 'ExecutableHash' } { 'F' * 64; break }
            default { [guid]::NewGuid() }
        }
    }

    function Start-OriginalHandleChild([uint32]$ExitCode = 0) {
        $token = [guid]::NewGuid().ToString('N')
        $readyName = 'Local\cts-original-ready-' + $token
        $releaseName = 'Local\cts-original-release-' + $token
        $fixture = [pscustomobject]@{
            Ready = $null; Release = $null; Process = $null; CleanupHandle = $null
            Source = $null; Binding = $null; Retained = $null
        }
        try {
            $fixture.Ready = [Threading.EventWaitHandle]::new(
                $false, [Threading.EventResetMode]::ManualReset, $readyName)
            $fixture.Release = [Threading.EventWaitHandle]::new(
                $false, [Threading.EventResetMode]::ManualReset, $releaseName)
            $childScript = @"
<#
Purpose: Inert owned child for original-handle tests; waits for release then exits.
Preconditions: Parent-created named events, Windows PowerShell 5.1 and Add-Type.
Post-conditions: Exits within 45 seconds after readiness; creates no child or file.
#>
`$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class CtsOwnedChildExit { [DllImport("kernel32.dll")] public static extern void ExitProcess(uint code); }'
`$ready = [Threading.EventWaitHandle]::OpenExisting('$readyName')
`$release = [Threading.EventWaitHandle]::OpenExisting('$releaseName')
try {
    [void]`$ready.Set()
    if (-not `$release.WaitOne(45000)) { [CtsOwnedChildExit]::ExitProcess(241) }
    [CtsOwnedChildExit]::ExitProcess([uint32]::Parse('$ExitCode', [Globalization.CultureInfo]::InvariantCulture))
} finally { `$release.Dispose(); `$ready.Dispose() }
"@
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
            $fixture.Process = [Diagnostics.Process]::new()
            $fixture.Process.StartInfo.FileName = (Get-Command powershell.exe -ErrorAction Stop).Source
            $fixture.Process.StartInfo.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' + $encoded
            $fixture.Process.StartInfo.UseShellExecute = $false
            $fixture.Process.StartInfo.CreateNoWindow = $true
            if (-not $fixture.Process.Start()) { throw 'Fixture setup: inert child did not start.' }
            # Process owns this raw handle throughout cleanup, including on Windows PS 5.1.
            $fixture.CleanupHandle = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new($fixture.Process.Handle, $false)
            if (-not $fixture.Ready.WaitOne(30000)) { throw 'Fixture setup: child readiness timed out.' }
            if ([CtsOriginalHandleTestNative]::Wait($fixture.CleanupHandle, 0)) {
                throw 'Fixture setup: child exited before release.'
            }
            $fixture.Source = [CtsOriginalHandleTestNative]::Duplicate($fixture.CleanupHandle)
            $fixture.Binding = New-OriginalBinding ([CtsOriginalHandleTestNative]::Created($fixture.CleanupHandle))
            return $fixture
        }
        catch {
            Remove-OriginalHandleChild $fixture
            throw
        }
    }

    function Remove-OriginalHandleChild($Fixture) {
        try {
            if ($null -ne $Fixture.Retained) { Close-CtsPilotOriginalProcessHandle -Handle $Fixture.Retained }
        }
        finally {
            try {
                if ($null -ne $Fixture.CleanupHandle) {
                    [CtsOriginalHandleTestNative]::Cleanup($Fixture.CleanupHandle)
                }
            }
            finally {
                foreach ($item in $Fixture.Source, $Fixture.CleanupHandle, $Fixture.Process,
                    $Fixture.Release, $Fixture.Ready) {
                    if ($null -ne $item) { $item.Dispose() }
                }
            }
        }
    }

    function Retain-OriginalHandle($Fixture) {
        $Fixture.Retained = New-CtsPilotOriginalProcessHandle -OriginalHandle $Fixture.Source `
            -Binding $Fixture.Binding -OfflineContract
        return $Fixture.Retained
    }

    function Wait-OriginalChildExit($Fixture) {
        if (-not [CtsOriginalHandleTestNative]::Wait($Fixture.CleanupHandle, 10000)) {
            throw 'Fixture setup: released owned child did not exit within the bound.'
        }
    }

    function Assert-NoOriginalExitProof($Result) {
        $Result.OriginalExitObserved | Should -BeFalse
        $Result.ExitState.ToString() | Should -Not -Be 'Exited'
        $Result.ExitCode | Should -BeNullOrEmpty
    }
}

Describe 'offline original process identity' {
    It 'snapshots the actual full thirteen-field binding and immutable key' {
        $binding = New-OriginalBinding 123456789L
        $identity = ConvertTo-CtsPilotOriginalProcessIdentity -Binding $binding
        $identity.GetType().FullName | Should -Be 'CtsReliability.PilotOriginalProcessIdentity'
        $identity.Key | Should -BeExactly $binding.Key()
        foreach ($name in 'Run', 'Attempt', 'Epoch', 'Role', 'Vm', 'Boot', 'SpecHash',
            'ExecutableHash', 'GuardianPin', 'Reservation', 'Start', 'ChildPin', 'Created') {
            $expected = if ($name -in 'Start', 'ChildPin', 'Created') {
                $binding.$name
            }
            else { $binding.Binding.$name }
            $identity.$name.ToString() | Should -BeExactly $expected.ToString()
            $property = $identity.GetType().GetProperty($name)
            $property.GetSetMethod() | Should -BeNullOrEmpty -Because "$name must not have a public setter"
        }
        $identity.GetType().GetProperty('Key').GetSetMethod() | Should -BeNullOrEmpty
        $original = $identity.Key
        foreach ($name in 'Run', 'Attempt', 'Epoch', 'Role', 'Vm', 'Boot', 'SpecHash',
            'ExecutableHash', 'GuardianPin', 'Reservation', 'Start', 'ChildPin', 'Created') {
            Set-OriginalBindingMismatch $binding $name
        }
        $identity.Key | Should -BeExactly $original
    }

    It 'rejects a malformed <Field> without repairing or normalizing the binding' -ForEach @(
        @{ Field = 'Run'; Value = [guid]::Empty }
        @{ Field = 'Epoch'; Value = 0L }
        @{ Field = 'Role'; Value = 'Invalid' }
        @{ Field = 'SpecHash'; Value = ('a' * 64) }
        @{ Field = 'ExecutableHash'; Value = ('B' * 63) }
        @{ Field = 'Start'; Value = [guid]::Empty }
        @{ Field = 'ChildPin'; Value = [guid]::Empty }
        @{ Field = 'Created'; Value = 0L }
    ) {
        $binding = New-OriginalBinding 123456789L
        $target = $binding.Binding
        if ($Field -in 'Start', 'ChildPin', 'Created') { $target = $binding }
        $target.$Field = $Value
        { ConvertTo-CtsPilotOriginalProcessIdentity -Binding $binding } | Should -Throw
    }

    It 'rejects null and structurally similar untyped identities' {
        { ConvertTo-CtsPilotOriginalProcessIdentity -Binding $null } | Should -Throw
        $binding = New-OriginalBinding 123456789L
        $untyped = [pscustomobject]@{
            Binding = $binding.Binding; Start = $binding.Start
            ChildPin = $binding.ChildPin; Created = $binding.Created
        }
        { ConvertTo-CtsPilotOriginalProcessIdentity -Binding $untyped } | Should -Throw
    }
}

Describe 'retained handle admission and observation' {
    It 'requires explicit true offline opt-in before retaining an owned handle' {
        $fixture = Start-OriginalHandleChild
        try {
            { New-CtsPilotOriginalProcessHandle -OriginalHandle $fixture.Source -Binding $fixture.Binding -OfflineContract:$false } |
                Should -Throw
            { New-CtsPilotOriginalProcessHandle -OriginalHandle $fixture.Source -Binding $fixture.Binding } |
                Should -Throw -ErrorId 'PilotOriginalProcessOfflineOnly*'
            [CtsOriginalHandleTestNative]::Wait($fixture.CleanupHandle, 0) | Should -BeFalse
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'rejects null and invalid source handles' {
        $binding = New-OriginalBinding 123456789L
        $invalid = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]::Zero, $false)
        $minusOne = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr](-1), $false)
        try {
            foreach ($handle in $null, $invalid, $minusOne) {
                { New-CtsPilotOriginalProcessHandle -OriginalHandle $handle -Binding $binding -OfflineContract } |
                    Should -Throw
            }
        }
        finally { $invalid.Dispose(); $minusOne.Dispose() }
    }

    It 'rejects a formerly valid but now disposed source without affecting the original child' {
        $fixture = Start-OriginalHandleChild
        try {
            $fixture.Source.Dispose()
            { New-CtsPilotOriginalProcessHandle -OriginalHandle $fixture.Source -Binding $fixture.Binding -OfflineContract } |
                Should -Throw
            [CtsOriginalHandleTestNative]::Wait($fixture.CleanupHandle, 0) | Should -BeFalse
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'rejects a valid binding with the wrong actual creation FILETIME' {
        $fixture = Start-OriginalHandleChild
        try {
            $fixture.Binding.Created++
            { New-CtsPilotOriginalProcessHandle -OriginalHandle $fixture.Source -Binding $fixture.Binding -OfflineContract } |
                Should -Throw
            [CtsOriginalHandleTestNative]::Wait($fixture.CleanupHandle, 0) | Should -BeFalse
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'observes running without treating STILL_ACTIVE 259 as an exit code' {
        $fixture = Start-OriginalHandleChild
        try {
            $handle = Retain-OriginalHandle $fixture
            $result = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $result.AuthorityModel.ToString() | Should -Be 'CallerSuppliedOfflineContract'
            $result.Identity.Key | Should -BeExactly $fixture.Binding.Key()
            $result.Outcome.ToString() | Should -Be 'ObservedRunning'
            $result.ExitState.ToString() | Should -Be 'Running'
            Assert-NoOriginalExitProof $result
            $result.StopReserved | Should -BeFalse
            $result.StopAttempted | Should -BeFalse
            $result.StopDelivery.ToString() | Should -Be 'NotRequested'
            $result.RequestedExitCode | Should -BeNullOrEmpty
            $result.WaitStatus | Should -Be 258
            $result.NativeError | Should -BeNullOrEmpty
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'observes actual natural DWORD exit <Code>, including 259 and the high bit' -ForEach @(
        @{ Code = 0L }, @{ Code = 37L }, @{ Code = 259L }, @{ Code = 4294967294L }
    ) {
        $fixture = Start-OriginalHandleChild ([uint32]$Code)
        try {
            $handle = Retain-OriginalHandle $fixture
            [void]$fixture.Release.Set()
            Wait-OriginalChildExit $fixture
            $result = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $result.Outcome.ToString() | Should -Be 'ObservedExited'
            $result.ExitState.ToString() | Should -Be 'Exited'
            $result.OriginalExitObserved | Should -BeTrue
            $result.ExitCode | Should -Be ([uint32]$Code)
            $result.ExitCode.GetType() | Should -Be ([uint32])
            $result.WaitStatus | Should -Be 0
            $result.StopReserved | Should -BeFalse
            $result.StopAttempted | Should -BeFalse
            $result.StopDelivery.ToString() | Should -Be 'NotRequested'
            $again = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $again.ExitCode | Should -Be ([uint32]$Code)
            $again.OriginalExitObserved | Should -BeTrue
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'retains a duplicate independently of the caller source SafeHandle lifetime' {
        $fixture = Start-OriginalHandleChild 259
        try {
            $handle = Retain-OriginalHandle $fixture
            $fixture.Source.Dispose()
            (Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding).Outcome.ToString() |
                Should -Be 'ObservedRunning'
            [void]$fixture.Release.Set()
            Wait-OriginalChildExit $fixture
            $result = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $result.OriginalExitObserved | Should -BeTrue
            $result.ExitCode | Should -Be 259
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'retains the original snapshot when the caller mutates its binding' {
        $fixture = Start-OriginalHandleChild
        try {
            $original = Copy-OriginalBinding $fixture.Binding
            $handle = Retain-OriginalHandle $fixture
            Set-OriginalBindingMismatch $fixture.Binding 'Boot'
            $mismatch = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $mismatch.Outcome.ToString() | Should -Be 'IdentityMismatch'
            Assert-NoOriginalExitProof $mismatch
            $mismatch.Identity.Key | Should -BeExactly $original.Key()
            (Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $original).Outcome.ToString() |
                Should -Be 'ObservedRunning'
        }
        finally { Remove-OriginalHandleChild $fixture }
    }
}

Describe 'exact identity and one-shot stop authority' {
    It 'rejects a changed <Field> for observation and stop without spending the original request' -ForEach @(
        @{ Field = 'Run' }, @{ Field = 'Attempt' }, @{ Field = 'Epoch' }, @{ Field = 'Role' }
        @{ Field = 'Vm' }, @{ Field = 'Boot' }, @{ Field = 'SpecHash' }, @{ Field = 'ExecutableHash' }
        @{ Field = 'GuardianPin' }, @{ Field = 'Reservation' }, @{ Field = 'Start' }
        @{ Field = 'ChildPin' }, @{ Field = 'Created' }
    ) {
        $fixture = Start-OriginalHandleChild
        try {
            $handle = Retain-OriginalHandle $fixture
            $changed = Copy-OriginalBinding $fixture.Binding
            Set-OriginalBindingMismatch $changed $Field
            foreach ($operation in 'Observe', 'Stop') {
                $result = if ($operation -eq 'Observe') {
                    Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $changed
                }
                else { Request-CtsPilotOriginalProcessStop -Handle $handle -Binding $changed }
                $result.Outcome.ToString() | Should -Be 'IdentityMismatch'
                $result.StopAttempted | Should -BeFalse
                $result.StopReserved | Should -BeFalse
                Assert-NoOriginalExitProof $result
            }
            [CtsOriginalHandleTestNative]::Wait($fixture.CleanupHandle, 0) | Should -BeFalse
            $valid = Request-CtsPilotOriginalProcessStop -Handle $handle -Binding $fixture.Binding
            $valid.Outcome.ToString() | Should -Be 'StopDelivered'
            $valid.StopAttempted | Should -BeTrue
            $valid.RequestedExitCode | Should -Be 1
            Assert-NoOriginalExitProof $valid
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'delivers stop once with DWORD <Code> but requires a separate wait observation for proof' -ForEach @(
        @{ Code = 0L }, @{ Code = 259L }, @{ Code = 4294967294L }
    ) {
        $fixture = Start-OriginalHandleChild
        try {
            $handle = Retain-OriginalHandle $fixture
            $first = Request-CtsPilotOriginalProcessStop -Handle $handle -Binding $fixture.Binding -ExitCode ([uint32]$Code)
            $first.Outcome.ToString() | Should -Be 'StopDelivered'
            $first.StopReserved | Should -BeTrue
            $first.StopAttempted | Should -BeTrue
            $first.StopDelivery.ToString() | Should -Be 'Delivered'
            $first.RequestedExitCode | Should -Be ([uint32]$Code)
            Assert-NoOriginalExitProof $first
            Wait-OriginalChildExit $fixture
            $repeat = Request-CtsPilotOriginalProcessStop -Handle $handle -Binding $fixture.Binding -ExitCode 91
            $repeat.Outcome.ToString() | Should -Be 'AlreadyReserved'
            $repeat.StopReserved | Should -BeTrue
            $repeat.StopAttempted | Should -BeFalse
            $repeat.RequestedExitCode | Should -Be ([uint32]$Code)
            Assert-NoOriginalExitProof $repeat
            $observed = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $observed.Outcome.ToString() | Should -Be 'ObservedExited'
            $observed.OriginalExitObserved | Should -BeTrue
            $observed.ExitCode | Should -Be ([uint32]$Code)
            $observed.StopAttempted | Should -BeFalse
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'does not infer previously unobserved natural exit during RequestStop' {
        $fixture = Start-OriginalHandleChild 37
        try {
            $handle = Retain-OriginalHandle $fixture
            [void]$fixture.Release.Set()
            Wait-OriginalChildExit $fixture
            $stop = Request-CtsPilotOriginalProcessStop -Handle $handle -Binding $fixture.Binding
            $stop.Outcome.ToString() | Should -BeIn @('StopDelivered', 'StopUnknown')
            $stop.StopReserved | Should -BeTrue
            $stop.StopAttempted | Should -BeTrue
            Assert-NoOriginalExitProof $stop
            $repeat = Request-CtsPilotOriginalProcessStop -Handle $handle -Binding $fixture.Binding
            $repeat.Outcome.ToString() | Should -Be 'AlreadyReserved'
            $repeat.StopAttempted | Should -BeFalse
            $observed = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $observed.ExitCode | Should -Be 37
            $observed.OriginalExitObserved | Should -BeTrue
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'does not reserve or terminate after an independently observed original exit' {
        $fixture = Start-OriginalHandleChild 259
        try {
            $handle = Retain-OriginalHandle $fixture
            [void]$fixture.Release.Set()
            Wait-OriginalChildExit $fixture
            $observed = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $observed.OriginalExitObserved | Should -BeTrue
            $stop = Request-CtsPilotOriginalProcessStop -Handle $handle -Binding $fixture.Binding
            $stop.Outcome.ToString() | Should -Be 'AlreadyExited'
            $stop.StopReserved | Should -BeFalse
            $stop.StopAttempted | Should -BeFalse
            $stop.StopDelivery.ToString() | Should -Be 'NotRequested'
            $stop.OriginalExitObserved | Should -BeTrue
            $stop.ExitCode | Should -Be 259
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'reserves exactly one native stop attempt under bounded simultaneous managed callers' {
        $fixture = Start-OriginalHandleChild
        try {
            $handle = Retain-OriginalHandle $fixture
            $identity = ConvertTo-CtsPilotOriginalProcessIdentity -Binding $fixture.Binding
            $results = [CtsOriginalHandleTestNative]::Race($handle, $identity, 8)
            @($results).Count | Should -Be 8
            @($results | Where-Object { $_ -is [Exception] }).Count | Should -Be 0
            @($results | Where-Object StopAttempted).Count | Should -Be 1
            @($results | Where-Object { $_.Outcome.ToString() -eq 'AlreadyReserved' }).Count | Should -Be 7
            foreach ($result in $results) {
                $result.StopReserved | Should -BeTrue
                $result.RequestedExitCode | Should -Be 17
                Assert-NoOriginalExitProof $result
            }
            Wait-OriginalChildExit $fixture
            (Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding).ExitCode |
                Should -Be 17
        }
        finally { Remove-OriginalHandleChild $fixture }
    }
}

Describe 'disposal and closed live boundaries' {
    It 'disposes idempotently without killing its child or fabricating exit proof' {
        $fixture = Start-OriginalHandleChild 37
        try {
            $handle = Retain-OriginalHandle $fixture
            Close-CtsPilotOriginalProcessHandle -Handle $handle
            Close-CtsPilotOriginalProcessHandle -Handle $handle
            [CtsOriginalHandleTestNative]::Wait($fixture.CleanupHandle, 0) | Should -BeFalse
            $observation = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $stop = Request-CtsPilotOriginalProcessStop -Handle $handle -Binding $fixture.Binding
            foreach ($result in $observation, $stop) {
                $result.Outcome.ToString() | Should -Be 'Disposed'
                $result.StopAttempted | Should -BeFalse
                Assert-NoOriginalExitProof $result
            }
            [CtsOriginalHandleTestNative]::Wait($fixture.CleanupHandle, 0) | Should -BeFalse
            [void]$fixture.Release.Set()
            Wait-OriginalChildExit $fixture
            $after = Get-CtsPilotOriginalProcessObservation -Handle $handle -Binding $fixture.Binding
            $after.Outcome.ToString() | Should -Be 'Disposed'
            Assert-NoOriginalExitProof $after
        }
        finally { Remove-OriginalHandleChild $fixture }
    }

    It 'leaves existing finite live providers refusing their operations' {
        foreach ($operation in 'Admit', 'ServerDispatch', 'ClientDispatch', 'CreateWorker') {
            { Request-CtsPilotFiniteHostOperation -Operation $operation } |
                Should -Throw -ErrorId 'PilotSupervisorUnavailable*'
        }
        { Request-CtsPilotFiniteGuestOperation -Operation LaunchGuardian } |
            Should -Throw -ErrorId 'PilotGuestReservationUnavailable*'
    }

    It 'does not add original-handle primitives to the public export list' {
        $moduleSource = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Raw
        foreach ($name in 'Initialize-CtsPilotOriginalProcessHandleType', 'ConvertTo-CtsPilotOriginalProcessIdentity',
            'New-CtsPilotOriginalProcessHandle', 'Get-CtsPilotOriginalProcessObservation',
            'Request-CtsPilotOriginalProcessStop', 'Close-CtsPilotOriginalProcessHandle') {
            $moduleSource | Should -Not -Match ([regex]::Escape("'$name'"))
        }
    }

    It 'has no PID reopen or process-name lookup authority in the primitive source' {
        $wrapperPath = Join-Path $PSScriptRoot '..\src\PilotOriginalProcessHandle.ps1'
        $source = Get-Content -LiteralPath $wrapperPath -Raw
        $source | Should -Not -Match '\b(OpenProcess|GetProcessById|GetProcessesByName|Start-Process|Stop-Process)\b'
        $source | Should -Not -Match 'Get-Process\b'
        $native = $source
        $native | Should -Not -Match '\b(OpenProcess|GetProcessById|GetProcessesByName)\s*\('
        $native | Should -Match '\bDuplicateHandle\s*\('
        $native | Should -Match '\bWaitForSingleObject\s*\('
        $native | Should -Match '\bGetExitCodeProcess\s*\('
    }
}
