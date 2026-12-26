#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }
<#
Purpose:
    Independent Pester 6.2.0 contract tests for TestScripts\Reliability\src\PilotSuspendedLaunch.ps1
    (Step 3A Slice 3A-2 and Step 3B Slice 3B-1). Covers LaunchSpec validation and
    canonical hashing, 64-bit native and 64->32 WOW64 verified suspended launches,
    32-bit parent -> 64-bit child rejection, suspended pre-resume state and
    marker proof, custody disposal/faulting/locking between Start and Complete,
    binding snapshot immutability, session state-machine enforcement,
    ResumeArbitrator pre-resume gating / watchdog-loss arbitration / post-resume
    ownership, and CtsReliability module non-export/refusal boundaries.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 6.2.0.
    - Sibling scripts PilotCustodyNative.ps1, PilotFiniteFence.ps1,
      PilotOriginalProcessHandle.ps1, PilotSuspendedLaunch.ps1, and
      CtsReliability.psm1 present.
    - System binaries C:\Windows\System32\cmd.exe, C:\Windows\SysWOW64\cmd.exe,
      C:\Windows\System32\PING.EXE, and
      C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe present.
    - Current account (unelevated supported) can create protected directories
      under C:\cts-step3a-suspended-scratch and C:\cts-step3b1-suspended-scratch.
    - Strictly offline: no network, VM, Hyper-V, service, or D: drive usage.

Post-conditions:
    - Returns Pester assertion results only (not a standalone exit code).
    - Disposes every SuspendedSession, PilotOriginalProcessHandle, and
      FileCustody in AfterEach/finally, waits/terminates any child process
      before cleanup, and removes all created scratch folders under
      C:\cts-step3a-suspended-scratch and C:\cts-step3b1-suspended-scratch
      (plus the roots if empty) in AfterAll.
    - Leaves zero surviving child processes and zero persistent host changes.
#>

BeforeAll {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'Fixture unavailable: Windows is required.'
    }
    if ((Get-Module Pester).Version -ne [version]'6.2.0') {
        throw 'Fixture requires Pester exactly 6.2.0.'
    }

    $srcRoot = Join-Path $PSScriptRoot '..\src'
    . (Join-Path $srcRoot 'PilotCustodyNative.ps1')
    . (Join-Path $srcRoot 'PilotFiniteFence.ps1')
    . (Join-Path $srcRoot 'PilotOriginalProcessHandle.ps1')
    . (Join-Path $srcRoot 'PilotSuspendedLaunch.ps1')

    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force -ErrorAction Stop

    Initialize-CtsPilotCustodyNative
    Initialize-CtsPilotOriginalProcessHandleType
    Initialize-CtsPilotSuspendedLaunchType

    if (-not ('TestPilotSuspendedTimerRelay' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Threading;

public static class TestPilotSuspendedTimerRelay
{
    public static TimerCallback Wrap(TimerCallback callback, ManualResetEventSlim fired)
    {
        return delegate(object state)
        {
            try
            {
                callback(state);
            }
            finally
            {
                fired.Set();
            }
        };
    }
}
'@
    }

    $script:CurrentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $script:SystemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $script:AdminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $script:EveryoneSid = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')

    $script:ScratchBase = 'C:\cts-step3a-suspended-scratch'
    $script:RunToken = 'run-' + [guid]::NewGuid().ToString('N').Substring(0, 16)
    $script:SuiteRoot = Join-Path $script:ScratchBase $script:RunToken
    $script:BinDir = Join-Path $script:SuiteRoot 'bin'
    $script:CreatedScratchBase = -not [IO.Directory]::Exists($script:ScratchBase)

    function Set-TestProtectedDirAcl {
        param([Parameter(Mandatory)][string]$Path)
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($principal in @($script:CurrentUserSid, $script:SystemSid, $script:AdminSid)) {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        }
        $dirInfo = [IO.DirectoryInfo]::new($Path)
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            [IO.FileSystemAclExtensions]::SetAccessControl($dirInfo, $acl)
        } else {
            $dirInfo.SetAccessControl($acl)
        }
    }

    function New-TestProtectedExecutable {
        param(
            [Parameter(Mandatory)][string]$TrustedRoot,
            [Parameter(Mandatory)][string]$TargetPath,
            [Parameter(Mandatory)][string]$SourcePath
        )
        $bytes = [IO.File]::ReadAllBytes($SourcePath)
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $hash = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '')
        }
        finally {
            $sha.Dispose()
        }

        $mutable = New-CtsPilotProtectedMutableFile -TrustedRoot $TrustedRoot -FilePath $TargetPath
        try {
            $stream = $mutable.BorrowStream()
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush()
            $id = $mutable.IdentityReceipt
            $receipt = @{
                VolumeGuid      = $id.VolumeGuid
                DirectoryFileId = $id.DirectoryFileId
                FileId          = $id.FileId
                ByteLength      = [long]$bytes.Length
                Sha256          = $hash
            }
        }
        finally {
            $mutable.Dispose()
        }

        return [pscustomobject]@{
            Path    = $TargetPath
            Receipt = $receipt
            Sha256  = $hash
        }
    }

    function New-TestRoleBinding {
        param(
            [Parameter(Mandatory)][string]$SpecSha256,
            [Parameter(Mandatory)][string]$ExecutableSha256,
            [ValidateSet('Server', 'Client')][string]$Role = 'Server'
        )
        $b = [CtsFiniteBinding]::new()
        $b.Run = [guid]::NewGuid()
        $b.Attempt = [guid]::NewGuid()
        $b.Epoch = 1L
        $b.Role = [CtsFiniteRole]$Role
        $b.Vm = [guid]::NewGuid()
        $b.Boot = [guid]::NewGuid()
        $b.SpecHash = $SpecSha256
        $b.ExecutableHash = $ExecutableSha256
        $b.GuardianPin = [guid]::NewGuid()
        $b.Reservation = [guid]::NewGuid()
        return $b
    }

    function Wait-TestOriginalChildExit {
        param(
            [Parameter(Mandatory)][object]$Handle,
            [Parameter(Mandatory)][object]$Binding,
            [int]$TimeoutMs = 15000
        )
        $sw = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            $obs = Get-CtsPilotOriginalProcessObservation -Handle $Handle -Binding $Binding
            if ($obs.Outcome.ToString() -eq 'ObservedExited') {
                return $obs
            }
            if ($obs.Outcome.ToString() -ne 'ObservedRunning') {
                throw "Unexpected original process observation outcome: $($obs.Outcome)"
            }
            if ($sw.ElapsedMilliseconds -ge $TimeoutMs) {
                throw "Timed out waiting for child exit after ${TimeoutMs}ms."
            }
            Start-Sleep -Milliseconds 15
        }
    }

    function Assert-TestProcessNotRunning {
        param([Parameter(Mandatory)][uint32]$ProcessId)
        $proc = $null
        try {
            $proc = [Diagnostics.Process]::GetProcessById([int]$ProcessId)
        }
        catch [ArgumentException] {
            return
        }
        try {
            if (-not $proc.HasExited) {
                throw "Child process PID $ProcessId is still running."
            }
        }
        finally {
            $proc.Dispose()
        }
    }

    $null = [IO.Directory]::CreateDirectory($script:SuiteRoot)
    Set-TestProtectedDirAcl -Path $script:SuiteRoot
    $null = [IO.Directory]::CreateDirectory($script:BinDir)
    Set-TestProtectedDirAcl -Path $script:BinDir

    $sysCmd64 = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $sysCmd32 = Join-Path $env:SystemRoot 'SysWOW64\cmd.exe'
    $script:SysPs32 = Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'

    $script:Exe64 = New-TestProtectedExecutable `
        -TrustedRoot $script:SuiteRoot `
        -TargetPath (Join-Path $script:BinDir 'cmd64.exe') `
        -SourcePath $sysCmd64
    $script:Exe32 = New-TestProtectedExecutable `
        -TrustedRoot $script:SuiteRoot `
        -TargetPath (Join-Path $script:BinDir 'cmd32.exe') `
        -SourcePath $sysCmd32

    $script:ScratchBase3b1 = 'C:\cts-step3b1-suspended-scratch'
    $script:SuiteRoot3b1 = Join-Path $script:ScratchBase3b1 $script:RunToken
    $script:BinDir3b1 = Join-Path $script:SuiteRoot3b1 'bin'
    $script:CreatedScratchBase3b1 = -not [IO.Directory]::Exists($script:ScratchBase3b1)
    $null = [IO.Directory]::CreateDirectory($script:SuiteRoot3b1)
    Set-TestProtectedDirAcl -Path $script:SuiteRoot3b1
    $null = [IO.Directory]::CreateDirectory($script:BinDir3b1)
    Set-TestProtectedDirAcl -Path $script:BinDir3b1

    $sysPing64 = Join-Path $env:SystemRoot 'System32\PING.EXE'
    $script:Exe64_3b1 = New-TestProtectedExecutable `
        -TrustedRoot $script:SuiteRoot3b1 `
        -TargetPath (Join-Path $script:BinDir3b1 'cmd64.exe') `
        -SourcePath $sysCmd64
    $script:Ping64_3b1 = New-TestProtectedExecutable `
        -TrustedRoot $script:SuiteRoot3b1 `
        -TargetPath (Join-Path $script:BinDir3b1 'ping64.exe') `
        -SourcePath $sysPing64
}

AfterAll {
    if ($null -ne $script:SuiteRoot -and [IO.Directory]::Exists($script:SuiteRoot)) {
        Remove-Item -LiteralPath $script:SuiteRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($script:CreatedScratchBase -and $null -ne $script:ScratchBase -and [IO.Directory]::Exists($script:ScratchBase)) {
        $remaining = @(Get-ChildItem -LiteralPath $script:ScratchBase -Force -ErrorAction SilentlyContinue)
        if ($remaining.Count -eq 0) {
            Remove-Item -LiteralPath $script:ScratchBase -Force -ErrorAction SilentlyContinue
        }
    }
    if ($null -ne $script:SuiteRoot3b1 -and [IO.Directory]::Exists($script:SuiteRoot3b1)) {
        Remove-Item -LiteralPath $script:SuiteRoot3b1 -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($script:CreatedScratchBase3b1 -and $null -ne $script:ScratchBase3b1 -and [IO.Directory]::Exists($script:ScratchBase3b1)) {
        $remaining3b1 = @(Get-ChildItem -LiteralPath $script:ScratchBase3b1 -Force -ErrorAction SilentlyContinue)
        if ($remaining3b1.Count -eq 0) {
            Remove-Item -LiteralPath $script:ScratchBase3b1 -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'LaunchSpec validation, normalization, and deterministic hashing' -Tag 'PilotSuspendedLaunch' {
    BeforeEach {
        $caseToken = 'case-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $case = @{
            Work = Join-Path $script:SuiteRoot $caseToken
        }
        $null = [IO.Directory]::CreateDirectory($case.Work)
        Set-TestProtectedDirAcl -Path $case.Work
    }

    AfterEach {
        if ($null -ne $case -and [IO.Directory]::Exists($case.Work)) {
            Remove-Item -LiteralPath $case.Work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'builds canonical CommandLine for empty and quoted Arguments and normalizes WorkingDirectory' {
        $app = $script:Exe64.Path
        $specEmpty = New-CtsPilotLaunchSpec -ApplicationPath $app -Arguments '' -WorkingDirectory 'C:\'
        $specEmpty.ApplicationPath | Should -BeExactly $app
        $specEmpty.Arguments | Should -BeExactly ''
        $specEmpty.CommandLine | Should -BeExactly "`"$app`""
        $specEmpty.WorkingDirectory | Should -BeExactly 'C:\'
        $specEmpty.SpecSha256 | Should -MatchExactly '\A[0-9A-F]{64}\z'

        $argsQuoted = '/c "echo ""quoted""" && exit 0'
        $specQuoted = New-CtsPilotLaunchSpec -ApplicationPath $app -Arguments $argsQuoted -WorkingDirectory ($case.Work + '\')
        $specQuoted.CommandLine | Should -BeExactly "`"$app`" $argsQuoted"
        $specQuoted.WorkingDirectory | Should -BeExactly $case.Work
        $specQuoted.SpecSha256 | Should -Not -BeExactly $specEmpty.SpecSha256
    }

    It 'sorts EnvironmentVariables case-insensitively and computes deterministic SpecSha256' {
        $envA = [ordered]@{ Z_VAR = 'last'; a_var = 'first'; M_VAR = 'mid' }
        $envB = @{ M_VAR = 'mid'; a_var = 'first'; Z_VAR = 'last' }
        $htA = @{}; foreach ($k in $envA.Keys) { $htA[$k] = $envA[$k] }

        $spec1 = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '/c exit 0' -WorkingDirectory $case.Work -EnvironmentVariables $htA
        $spec2 = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '/c exit 0' -WorkingDirectory $case.Work -EnvironmentVariables $envB
        $specNullEnv = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '/c exit 0' -WorkingDirectory $case.Work -EnvironmentVariables $null
        $specEmptyEnv = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '/c exit 0' -WorkingDirectory $case.Work -EnvironmentVariables @{}

        @($spec1.EnvironmentVariables.Keys) | Should -Be @('a_var', 'M_VAR', 'Z_VAR')
        $spec1.SortedEnvDigest | Should -BeExactly $spec2.SortedEnvDigest
        $spec1.SpecSha256 | Should -BeExactly $spec2.SpecSha256
        $specNullEnv.SortedEnvDigest | Should -BeExactly $specEmptyEnv.SortedEnvDigest
        $specNullEnv.SpecSha256 | Should -BeExactly $specEmptyEnv.SpecSha256
        $spec1.SpecSha256 | Should -Not -BeExactly $specEmptyEnv.SpecSha256
    }

    It 'rejects invalid ApplicationPath or WorkingDirectory form: <Kind>' -ForEach @(
        @{ Kind = 'nul-in-app' }
        @{ Kind = 'nul-in-dir' }
        @{ Kind = 'nul-in-args' }
        @{ Kind = 'relative-app' }
        @{ Kind = 'relative-dir' }
        @{ Kind = 'forward-slash' }
        @{ Kind = 'dot-current-app' }
        @{ Kind = 'dot-parent-app' }
        @{ Kind = 'dot-parent-dir' }
        @{ Kind = 'unc-app' }
        @{ Kind = 'unc-dir' }
        @{ Kind = 'device-win32-app' }
        @{ Kind = 'device-ns-dir' }
        @{ Kind = 'trailing-slash-app' }
        @{ Kind = 'reserved-dos-name' }
    ) {
        $app = $script:Exe64.Path
        $dir = $case.Work
        $cmdArgs = '/c exit 0'

        switch ($Kind) {
            'nul-in-app'       { $app = $script:Exe64.Path + [char]0 + '.exe' }
            'nul-in-dir'       { $dir = $case.Work + [char]0 + '\sub' }
            'nul-in-args'      { $cmdArgs = '/c echo' + [char]0 + 'hi' }
            'relative-app'     { $app = 'bin\cmd64.exe' }
            'relative-dir'     { $dir = 'work' }
            'forward-slash'    { $app = $script:Exe64.Path.Replace('\', '/') }
            'dot-current-app'  { $app = $script:BinDir + '\.\cmd64.exe' }
            'dot-parent-app'   { $app = $script:BinDir + '\sub\..\cmd64.exe' }
            'dot-parent-dir'   { $dir = $case.Work + '\sub\..' }
            'unc-app'          { $app = '\\localhost\c$\Windows\System32\cmd.exe' }
            'unc-dir'          { $dir = '\\localhost\c$\Windows' }
            'device-win32-app' { $app = '\\?\' + $script:Exe64.Path }
            'device-ns-dir'    { $dir = '\\.\C:\Windows' }
            'trailing-slash-app' { $app = $script:Exe64.Path + '\' }
            'reserved-dos-name'  { $app = $script:BinDir + '\NUL.exe' }
        }

        { New-CtsPilotLaunchSpec -ApplicationPath $app -Arguments $cmdArgs -WorkingDirectory $dir } |
            Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidSpec*'
    }

    It 'rejects invalid EnvironmentVariables (<Kind>)' -ForEach @(
        @{ Kind = 'duplicate-case-insensitive' }
        @{ Kind = 'equals-in-key' }
        @{ Kind = 'nul-in-key' }
        @{ Kind = 'nul-in-value' }
        @{ Kind = 'empty-key' }
        @{ Kind = 'non-string-value' }
    ) {
        $envTable = switch ($Kind) {
            'duplicate-case-insensitive' {
                $ht = [hashtable]::new([StringComparer]::Ordinal)
                $ht['FOO_KEY'] = 'one'
                $ht['foo_key'] = 'two'
                $ht
            }
            'equals-in-key'    { @{ 'BAD=KEY' = 'value' } }
            'nul-in-key'       { @{ ("KEY" + [char]0 + "A") = 'value' } }
            'nul-in-value'     { @{ GOOD_KEY = ("val" + [char]0 + "ue") } }
            'empty-key'        { @{ '' = 'value' } }
            'non-string-value' { @{ GOOD_KEY = 42 } }
        }

        { New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '' -WorkingDirectory $case.Work -EnvironmentVariables $envTable } |
            Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidSpec*'
    }

    It 'enforces strict CommandLine length < 32767 characters' {
        $app = $script:Exe64.Path
        $prefixLen = $app.Length + 3 # `"$app" `
        $maxArgs = 'a' * (32766 - $prefixLen)
        $specMax = New-CtsPilotLaunchSpec -ApplicationPath $app -Arguments $maxArgs -WorkingDirectory $case.Work
        $specMax.CommandLine.Length | Should -Be 32766

        $tooLongArgs = 'a' * (32767 - $prefixLen)
        { New-CtsPilotLaunchSpec -ApplicationPath $app -Arguments $tooLongArgs -WorkingDirectory $case.Work } |
            Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidSpec*'
    }
}

Describe 'Verified suspended launch across 64-bit native and WOW64 boundaries' -Tag 'PilotSuspendedLaunch' {
    BeforeEach {
        $caseToken = 'case-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $case = @{
            Work      = Join-Path $script:SuiteRoot $caseToken
            Custodies = [Collections.Generic.List[IDisposable]]::new()
            Handles   = [Collections.Generic.List[IDisposable]]::new()
            Sessions  = [Collections.Generic.List[IDisposable]]::new()
            Pids      = [Collections.Generic.List[uint32]]::new()
        }
        $null = [IO.Directory]::CreateDirectory($case.Work)
        Set-TestProtectedDirAcl -Path $case.Work
    }

    AfterEach {
        if ($null -eq $case) { return }
        for ($i = $case.Sessions.Count - 1; $i -ge 0; $i--) {
            try { $case.Sessions[$i].Dispose() } catch {}
        }
        for ($i = $case.Handles.Count - 1; $i -ge 0; $i--) {
            try { $case.Handles[$i].Dispose() } catch {}
        }
        for ($i = $case.Custodies.Count - 1; $i -ge 0; $i--) {
            try { $case.Custodies[$i].Dispose() } catch {}
        }
        foreach ($procId in $case.Pids) {
            Assert-TestProcessNotRunning -ProcessId $procId
        }
        if ([IO.Directory]::Exists($case.Work)) {
            Remove-Item -LiteralPath $case.Work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'launches 64-bit native child and observes exact exit code <ExitCode>' -ForEach @(
        @{ ExitCode = 0 }
        @{ ExitCode = 42 }
        @{ ExitCode = 259 }
    ) {
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe64.Path `
            -Receipt $script:Exe64.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64.Path `
            -Arguments "/c `"exit $ExitCode`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256
        $startId = [guid]::NewGuid()
        $childPin = [guid]::NewGuid()

        $result = Invoke-CtsPilotSuspendedVerifiedLaunch `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding -StartId $startId -ChildPin $childPin
        $case.Handles.Add($result.OriginalProcessHandle)
        $case.Pids.Add($result.ProcessId)

        $result.GetType().FullName | Should -Be 'CtsReliability.PilotSuspended.VerifiedLaunchResult'
        $result.ChildIsWow64 | Should -BeFalse
        $result.ExecutionUnknown | Should -BeFalse
        $result.ProcessId | Should -BeGreaterThan 0
        $result.ThreadId | Should -BeGreaterThan 0
        $result.CreationFileTimeUtc | Should -BeGreaterThan 0
        $result.VerifiedDosPath | Should -BeExactly $script:Exe64.Path
        $result.VerifiedNtPath | Should -Match '\\Device\\HarddiskVolume\d+\\'
        $result.BindingSnapshot.Key | Should -BeExactly $binding.Key()
        $result.StartedBinding.Start | Should -Be $startId
        $result.StartedBinding.ChildPin | Should -Be $childPin
        $result.StartedBinding.Created | Should -Be $result.CreationFileTimeUtc

        $obs = Wait-TestOriginalChildExit -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
        $obs.OriginalExitObserved | Should -BeTrue
        $obs.ExitState.ToString() | Should -Be 'Exited'
        $obs.ExitCode | Should -Be ([uint32]$ExitCode)
    }

    It 'applies LaunchSpec WorkingDirectory and EnvironmentVariables to launched child' {
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe64.Path `
            -Receipt $script:Exe64.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64.Path `
            -Arguments '/c "if /i "%CD%"=="%CTS_EXPECT_DIR%" (if "%CTS_TEST_VAR%"=="ok_3a2" (exit 7) else (exit 8)) else (exit 9)"' `
            -WorkingDirectory $case.Work `
            -EnvironmentVariables @{
                CTS_EXPECT_DIR = [string]$case.Work
                CTS_TEST_VAR   = 'ok_3a2'
                SystemRoot     = [string]$env:SystemRoot
            }
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $result = Invoke-CtsPilotSuspendedVerifiedLaunch `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Handles.Add($result.OriginalProcessHandle)
        $case.Pids.Add($result.ProcessId)

        $obs = Wait-TestOriginalChildExit -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
        $obs.OriginalExitObserved | Should -BeTrue
        $obs.ExitCode | Should -Be 7
    }

    It 'launches 32-bit WOW64 child from 64-bit parent, verifies PEB32, and observes exit <ExitCode>' -ForEach @(
        @{ ExitCode = 37 }
        @{ ExitCode = 259 }
    ) {
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe32.Path `
            -Receipt $script:Exe32.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe32.Path `
            -Arguments "/c `"exit $ExitCode`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $result = Invoke-CtsPilotSuspendedVerifiedLaunch `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Handles.Add($result.OriginalProcessHandle)
        $case.Pids.Add($result.ProcessId)

        $result.ChildIsWow64 | Should -BeTrue
        $result.ExecutionUnknown | Should -BeFalse
        $result.VerifiedDosPath | Should -BeExactly $script:Exe32.Path
        $result.VerifiedNtPath | Should -Match '\\Device\\HarddiskVolume\d+\\'

        $obs = Wait-TestOriginalChildExit -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
        $obs.OriginalExitObserved | Should -BeTrue
        $obs.ExitCode | Should -Be ([uint32]$ExitCode)
    }

    It 'rejects 64-bit child from a 32-bit WOW64 parent and terminates the suspended child' {
        $marker = Join-Path $case.Work 'wow64-rejected.marker'
        $receiptJson = $script:Exe64.Receipt | ConvertTo-Json -Compress
        $srcDir = Join-Path $PSScriptRoot '..\src'

        $childScript = @"
`$ErrorActionPreference = 'Stop'
. '$($srcDir.Replace("'", "''"))\PilotCustodyNative.ps1'
. '$($srcDir.Replace("'", "''"))\PilotFiniteFence.ps1'
. '$($srcDir.Replace("'", "''"))\PilotOriginalProcessHandle.ps1'
. '$($srcDir.Replace("'", "''"))\PilotSuspendedLaunch.ps1'

`$receiptObj = '$($receiptJson.Replace("'", "''"))' | ConvertFrom-Json
`$receipt = @{
    VolumeGuid      = `$receiptObj.VolumeGuid
    DirectoryFileId = `$receiptObj.DirectoryFileId
    FileId          = `$receiptObj.FileId
    ByteLength      = [long]`$receiptObj.ByteLength
    Sha256          = `$receiptObj.Sha256
}

`$custody = Open-CtsPilotVerifiedExecutable -TrustedRoot '$($script:SuiteRoot.Replace("'", "''"))' -FilePath '$($script:Exe64.Path.Replace("'", "''"))' -Receipt `$receipt
`$session = `$null
try {
    `$spec = New-CtsPilotLaunchSpec -ApplicationPath '$($script:Exe64.Path.Replace("'", "''"))' -Arguments '/c "echo ran > "$($marker.Replace("'", "''"))" && exit 0"' -WorkingDirectory '$($case.Work.Replace("'", "''"))'
    `$b = [CtsFiniteBinding]::new()
    `$b.Run = [guid]::NewGuid(); `$b.Attempt = [guid]::NewGuid(); `$b.Epoch = 1L; `$b.Role = [CtsFiniteRole]::Server
    `$b.Vm = [guid]::NewGuid(); `$b.Boot = [guid]::NewGuid()
    `$b.SpecHash = `$spec.SpecSha256; `$b.ExecutableHash = `$custody.ContentReceipt.Sha256
    `$b.GuardianPin = [guid]::NewGuid(); `$b.Reservation = [guid]::NewGuid()

    `$session = Start-CtsPilotSuspendedSession -Custody `$custody -LaunchSpec `$spec -RoleBinding `$b -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
    `$childPid = `$session.ProcessId
    `$errId = ''
    `$terminated = `$false
    `$termUnconfirmed = `$false
    try {
        `$null = Complete-CtsPilotSuspendedLaunch -Session `$session
        throw 'Expected UnsupportedBitness failure.'
    }
    catch {
        `$errId = `$_.FullyQualifiedErrorId
        if (`$null -ne `$_.TargetObject) {
            `$terminated = [bool]`$_.TargetObject.Terminated
            `$termUnconfirmed = [bool]`$_.TargetObject.TerminationUnconfirmed
        }
    }
    [pscustomobject]@{
        PtrSize                = [IntPtr]::Size
        ErrorId                = `$errId
        Terminated             = `$terminated
        TerminationUnconfirmed = `$termUnconfirmed
        SessionState           = `$session.State.ToString()
        ChildPid               = `$childPid
        MarkerExists           = [IO.File]::Exists('$($marker.Replace("'", "''"))')
    } | ConvertTo-Json -Compress
}
finally {
    if (`$null -ne `$session) { `$session.Dispose() }
    if (`$null -ne `$custody) { `$custody.Dispose() }
}
"@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
        $psi = [Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $script:SysPs32
        $psi.Arguments = "-ExecutionPolicy Bypass -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded"
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true

        $proc = [Diagnostics.Process]::new()
        $proc.StartInfo = $psi
        try {
            if (-not $proc.Start()) { throw 'Failed to start 32-bit PowerShell host.' }
            $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
            $stderrTask = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit(30000)) {
                $proc.Kill()
                $proc.WaitForExit(5000) | Out-Null
                throw '32-bit PowerShell host timed out.'
            }
            $stdout = $stdoutTask.GetAwaiter().GetResult()
            $stderr = $stderrTask.GetAwaiter().GetResult()
            $proc.ExitCode | Should -Be 0 -Because "32-bit child failed: $stderr"
            $report = $stdout.Trim() | ConvertFrom-Json
            $report.PtrSize | Should -Be 4
            $report.ErrorId | Should -BeLike 'PilotSuspendedLaunchUnsupportedBitness*'
            $report.Terminated | Should -BeTrue
            $report.TerminationUnconfirmed | Should -BeFalse
            $report.SessionState | Should -Be 'Terminated'
            $report.MarkerExists | Should -BeFalse
            Assert-TestProcessNotRunning -ProcessId ([uint32]$report.ChildPid)
            [IO.File]::Exists($marker) | Should -BeFalse
        }
        finally {
            if (-not $proc.HasExited) {
                try { $proc.Kill() } catch {}
                try { $proc.WaitForExit(5000) | Out-Null } catch {}
            }
            $proc.Dispose()
        }
    }
}

Describe 'Suspended session state, fail-closed aborts, custody locking, and binding immutability' -Tag 'PilotSuspendedLaunch' {
    BeforeEach {
        $caseToken = 'case-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $case = @{
            Work      = Join-Path $script:SuiteRoot $caseToken
            Custodies = [Collections.Generic.List[IDisposable]]::new()
            Handles   = [Collections.Generic.List[IDisposable]]::new()
            Sessions  = [Collections.Generic.List[IDisposable]]::new()
            Pids      = [Collections.Generic.List[uint32]]::new()
        }
        $null = [IO.Directory]::CreateDirectory($case.Work)
        Set-TestProtectedDirAcl -Path $case.Work
    }

    AfterEach {
        if ($null -eq $case) { return }
        for ($i = $case.Sessions.Count - 1; $i -ge 0; $i--) {
            try { $case.Sessions[$i].Dispose() } catch {}
        }
        for ($i = $case.Handles.Count - 1; $i -ge 0; $i--) {
            try { $case.Handles[$i].Dispose() } catch {}
        }
        for ($i = $case.Custodies.Count - 1; $i -ge 0; $i--) {
            try { $case.Custodies[$i].Dispose() } catch {}
        }
        foreach ($procId in $case.Pids) {
            Assert-TestProcessNotRunning -ProcessId $procId
        }
        if ([IO.Directory]::Exists($case.Work)) {
            Remove-Item -LiteralPath $case.Work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'holds child suspended without executing until Complete-CtsPilotSuspendedLaunch resumes it' {
        $marker = Join-Path $case.Work 'resumed.marker'
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe64.Path `
            -Receipt $script:Exe64.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64.Path `
            -Arguments "/c `"echo ran > `"$marker`" && exit 0`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $session = Start-CtsPilotSuspendedSession `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Sessions.Add($session)
        $case.Pids.Add($session.ProcessId)

        $session.State.ToString() | Should -Be 'Created'
        $session.Terminated | Should -BeFalse
        $session.IsDisposed | Should -BeFalse
        Start-Sleep -Milliseconds 150
        [IO.File]::Exists($marker) | Should -BeFalse

        $proc = [Diagnostics.Process]::GetProcessById([int]$session.ProcessId)
        try {
            $proc.HasExited | Should -BeFalse
            $proc.Threads[0].ThreadState.ToString() | Should -Be 'Wait'
            $proc.Threads[0].WaitReason.ToString() | Should -Be 'Suspended'
        }
        finally {
            $proc.Dispose()
        }

        $result = Complete-CtsPilotSuspendedLaunch -Session $session
        $case.Handles.Add($result.OriginalProcessHandle)
        $session.State.ToString() | Should -Be 'Resumed'

        $obs = Wait-TestOriginalChildExit -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
        $obs.OriginalExitObserved | Should -BeTrue
        $obs.ExitCode | Should -Be 0
        [IO.File]::Exists($marker) | Should -BeTrue
    }

    It 'fails closed and terminates suspended child if Custody is disposed between Start and Complete' {
        $marker = Join-Path $case.Work 'disposed-custody.marker'
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe64.Path `
            -Receipt $script:Exe64.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64.Path `
            -Arguments "/c `"echo ran > `"$marker`" && exit 0`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $session = Start-CtsPilotSuspendedSession `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Sessions.Add($session)
        $case.Pids.Add($session.ProcessId)

        $custody.Dispose()

        $caught = $null
        try {
            $null = Complete-CtsPilotSuspendedLaunch -Session $session
            throw 'Expected PilotSuspendedLaunchCustodyDisposed error.'
        }
        catch {
            $caught = $_
        }

        $caught.FullyQualifiedErrorId | Should -BeLike 'PilotSuspendedLaunchCustodyDisposed*'
        $caught.TargetObject | Should -Not -BeNullOrEmpty
        $caught.TargetObject.Terminated | Should -BeTrue
        $caught.TargetObject.TerminationUnconfirmed | Should -BeFalse
        $caught.TargetObject.Session.State.ToString() | Should -Be 'Terminated'
        $session.Terminated | Should -BeTrue
        [IO.File]::Exists($marker) | Should -BeFalse
        Assert-TestProcessNotRunning -ProcessId $session.ProcessId
    }

    It 'fails closed and terminates suspended child if Custody faults on unsafe ACL between Start and Complete' {
        $isolatedExe = New-TestProtectedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -TargetPath (Join-Path $case.Work 'cmd-isolated.exe') `
            -SourcePath (Join-Path $env:SystemRoot 'System32\cmd.exe')
        $marker = Join-Path $case.Work 'faulted-custody.marker'

        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $isolatedExe.Path `
            -Receipt $isolatedExe.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $isolatedExe.Path `
            -Arguments "/c `"echo ran > `"$marker`" && exit 0`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $session = Start-CtsPilotSuspendedSession `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Sessions.Add($session)
        $case.Pids.Add($session.ProcessId)

        # Weaken parent directory DACL while child is suspended; pre-resume recheck must fault and abort.
        $item = [IO.DirectoryInfo]::new($case.Work)
        $accessSection = [Security.AccessControl.AccessControlSections]::Access
        $acl = if ($PSVersionTable.PSVersion.Major -ge 7) {
            [IO.FileSystemAclExtensions]::GetAccessControl($item, $accessSection)
        } else {
            $item.GetAccessControl($accessSection)
        }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $script:EveryoneSid, 'WriteData', 'None', 'None', 'Allow'))
        if ($PSVersionTable.PSVersion.Major -ge 7) {
            [IO.FileSystemAclExtensions]::SetAccessControl($item, $acl)
        } else {
            $item.SetAccessControl($acl)
        }

        $caught = $null
        try {
            $null = Complete-CtsPilotSuspendedLaunch -Session $session
            throw 'Expected PilotSuspendedLaunchCustodyFaulted error.'
        }
        catch {
            $caught = $_
        }

        $caught.FullyQualifiedErrorId | Should -BeLike 'PilotSuspendedLaunchCustodyFaulted*'
        $caught.TargetObject.Terminated | Should -BeTrue
        $caught.TargetObject.TerminationUnconfirmed | Should -BeFalse
        $session.Terminated | Should -BeTrue
        $custody.IsFaulted | Should -BeTrue
        [IO.File]::Exists($marker) | Should -BeFalse
        Assert-TestProcessNotRunning -ProcessId $session.ProcessId
    }

    It 'locks Custody across an active suspended session and releases lock after session ends' {
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe64.Path `
            -Receipt $script:Exe64.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '/c "exit 0"' -WorkingDirectory $case.Work
        $binding1 = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256
        $binding2 = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $session1 = Start-CtsPilotSuspendedSession `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding1 `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Sessions.Add($session1)
        $case.Pids.Add($session1.ProcessId)

        {
            Start-CtsPilotSuspendedSession `
                -Custody $custody -LaunchSpec $spec -RoleBinding $binding2 `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchCustodyLocked*'

        $session1.Dispose()
        Assert-TestProcessNotRunning -ProcessId $session1.ProcessId

        $session2 = Start-CtsPilotSuspendedSession `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding2 `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Sessions.Add($session2)
        $case.Pids.Add($session2.ProcessId)
        $result = Complete-CtsPilotSuspendedLaunch -Session $session2
        $case.Handles.Add($result.OriginalProcessHandle)
        $obs = Wait-TestOriginalChildExit -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
        $obs.ExitCode | Should -Be 0
    }

    It 'rejects mismatched RoleBinding ExecutableHash, SpecHash, or Custody path before CreateProcess' {
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe64.Path `
            -Receipt $script:Exe64.Receipt
        $case.Custodies.Add($custody)

        $spec64 = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '/c "exit 0"' -WorkingDirectory $case.Work
        $spec32 = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe32.Path -Arguments '/c "exit 0"' -WorkingDirectory $case.Work

        $badExeHash = New-TestRoleBinding -SpecSha256 $spec64.SpecSha256 -ExecutableSha256 ('0' * 64)
        {
            Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $spec64 -RoleBinding $badExeHash `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchSpecMismatch*'

        $badSpecHash = New-TestRoleBinding -SpecSha256 ('F' * 64) -ExecutableSha256 $custody.ContentReceipt.Sha256
        {
            Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $spec64 -RoleBinding $badSpecHash `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchSpecMismatch*'

        $pathMismatchBinding = New-TestRoleBinding -SpecSha256 $spec32.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256
        {
            Start-CtsPilotSuspendedSession -Custody $custody -LaunchSpec $spec32 -RoleBinding $pathMismatchBinding `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        } | Should -Throw -ErrorId 'PilotSuspendedLaunchSpecMismatch*'
    }

    It 'snapshots RoleBinding immutably so later caller mutations cannot alter BindingSnapshot' {
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe64.Path `
            -Receipt $script:Exe64.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '/c "exit 0"' -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256
        $originalKey = $binding.Key()
        $originalSpecHash = $binding.SpecHash
        $originalExeHash = $binding.ExecutableHash

        $session = Start-CtsPilotSuspendedSession `
            -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Sessions.Add($session)
        $case.Pids.Add($session.ProcessId)

        $binding.ExecutableHash = '0' * 64
        $binding.SpecHash = 'F' * 64
        $binding.Boot = [guid]::NewGuid()
        $binding.Epoch = 999L
        $binding.Role = [CtsFiniteRole]::Client

        $session.BindingSnapshot.Key | Should -BeExactly $originalKey
        $session.BindingSnapshot.ExecutableHash | Should -BeExactly $originalExeHash
        $session.BindingSnapshot.SpecHash | Should -BeExactly $originalSpecHash

        $result = Complete-CtsPilotSuspendedLaunch -Session $session
        $case.Handles.Add($result.OriginalProcessHandle)
        $result.BindingSnapshot.Key | Should -BeExactly $originalKey
        $result.StartedBinding.Binding.Key() | Should -BeExactly $originalKey

        $obs = Wait-TestOriginalChildExit -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
        $obs.ExitCode | Should -Be 0
    }

    It 'enforces session state machine: DuplicateComplete, Complete after Dispose, InvalidState, and Dispose cleanup' {
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot `
            -FilePath $script:Exe64.Path `
            -Receipt $script:Exe64.Receipt
        $case.Custodies.Add($custody)

        $markerUncompleted = Join-Path $case.Work 'never-runs.marker'
        $specAbort = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64.Path `
            -Arguments "/c `"echo ran > `"$markerUncompleted`" && exit 0`"" `
            -WorkingDirectory $case.Work
        $bindingAbort = New-TestRoleBinding -SpecSha256 $specAbort.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $sessionAbort = Start-CtsPilotSuspendedSession `
            -Custody $custody -LaunchSpec $specAbort -RoleBinding $bindingAbort `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Sessions.Add($sessionAbort)
        $case.Pids.Add($sessionAbort.ProcessId)

        $sessionAbort.Dispose()
        $sessionAbort.Dispose() # idempotent
        $sessionAbort.IsDisposed | Should -BeTrue
        $sessionAbort.State.ToString() | Should -Be 'Disposed'
        [IO.File]::Exists($markerUncompleted) | Should -BeFalse
        Assert-TestProcessNotRunning -ProcessId $sessionAbort.ProcessId

        { Complete-CtsPilotSuspendedLaunch -Session $sessionAbort } |
            Should -Throw -ErrorId 'PilotSuspendedLaunchDuplicateComplete*'

        $directInvalidErr = $null
        try {
            $null = $sessionAbort.ResumeVerified([Action]{}, $null, $null)
            throw 'Expected InvalidState exception.'
        }
        catch {
            $directInvalidErr = $_.Exception
            while ($null -ne $directInvalidErr.InnerException) { $directInvalidErr = $directInvalidErr.InnerException }
        }
        $directInvalidErr | Should -BeOfType ([CtsReliability.PilotSuspended.SuspendedLaunchException])
        $directInvalidErr.Code.ToString() | Should -Be 'InvalidState'

        $specRun = New-CtsPilotLaunchSpec -ApplicationPath $script:Exe64.Path -Arguments '/c "exit 0"' -WorkingDirectory $case.Work
        $bindingRun = New-TestRoleBinding -SpecSha256 $specRun.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256
        $sessionRun = Start-CtsPilotSuspendedSession `
            -Custody $custody -LaunchSpec $specRun -RoleBinding $bindingRun `
            -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
        $case.Sessions.Add($sessionRun)
        $case.Pids.Add($sessionRun.ProcessId)

        $result = Complete-CtsPilotSuspendedLaunch -Session $sessionRun
        $case.Handles.Add($result.OriginalProcessHandle)

        { Complete-CtsPilotSuspendedLaunch -Session $sessionRun } |
            Should -Throw -ErrorId 'PilotSuspendedLaunchDuplicateComplete*'

        $obs = Wait-TestOriginalChildExit -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
        $obs.ExitCode | Should -Be 0
    }
}

Describe 'ResumeArbitrator pre-resume gating, watchdog loss, and post-resume ownership' -Tag 'PilotSuspendedLaunch' {
    BeforeEach {
        $caseToken = 'case3b1-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
        $case = @{
            Work        = Join-Path $script:SuiteRoot3b1 $caseToken
            Custodies   = [Collections.Generic.List[IDisposable]]::new()
            Handles     = [Collections.Generic.List[IDisposable]]::new()
            Sessions    = [Collections.Generic.List[IDisposable]]::new()
            Disposables = [Collections.Generic.List[IDisposable]]::new()
            Pids        = [Collections.Generic.List[uint32]]::new()
        }
        $null = [IO.Directory]::CreateDirectory($case.Work)
        Set-TestProtectedDirAcl -Path $case.Work
    }

    AfterEach {
        if ($null -eq $case) { return }
        for ($i = $case.Disposables.Count - 1; $i -ge 0; $i--) {
            try { $case.Disposables[$i].Dispose() } catch {}
        }
        for ($i = $case.Sessions.Count - 1; $i -ge 0; $i--) {
            try { $case.Sessions[$i].Dispose() } catch {}
        }
        for ($i = $case.Handles.Count - 1; $i -ge 0; $i--) {
            try { $case.Handles[$i].Dispose() } catch {}
        }
        for ($i = $case.Custodies.Count - 1; $i -ge 0; $i--) {
            try { $case.Custodies[$i].Dispose() } catch {}
        }
        foreach ($procId in $case.Pids) {
            Assert-TestProcessNotRunning -ProcessId $procId
        }
        if ([IO.Directory]::Exists($case.Work)) {
            Remove-Item -LiteralPath $case.Work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'TS-1: aborts pre-resume when [Threading.Timer] watchdog callback fires without a PowerShell runspace' {
        $marker = Join-Path $case.Work 'ts1-timer-pre-resume.marker'
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot3b1 `
            -FilePath $script:Exe64_3b1.Path `
            -Receipt $script:Exe64_3b1.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64_3b1.Path `
            -Arguments "/c `"echo ran > `"$marker`" && exit 0`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $session = $null
        $timer = $null
        $arbitrator = New-CtsPilotSuspendedResumeArbitrator
        try {
            $session = Start-CtsPilotSuspendedSession `
                -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
            $case.Sessions.Add($session)
            $case.Pids.Add($session.ProcessId)

            # Fire CreateWatchdogTimerCallback from a CLR ThreadPool timer thread (no PowerShell runspace).
            $callback = $arbitrator.CreateWatchdogTimerCallback()
            $timer = [Threading.Timer]::new($callback, 'TimerExpired', 10, [Threading.Timeout]::Infinite)
            $case.Disposables.Add($timer)

            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not $arbitrator.IsWatchdogLost) {
                if ($sw.ElapsedMilliseconds -ge 5000) {
                    throw 'Timed out waiting for Threading.Timer watchdog loss callback.'
                }
                [Threading.Thread]::Sleep(10)
            }

            $gateState = @{ Entered = $false }
            $caught = $null
            try {
                $null = Complete-CtsPilotSuspendedLaunch `
                    -Session $session `
                    -Arbitrator $arbitrator `
                    -PreResumeGate { $gateState.Entered = $true }
                throw 'Expected PilotSuspendedLaunchWatchdogLost error.'
            }
            catch {
                $caught = $_
            }

            $caught.FullyQualifiedErrorId | Should -BeLike 'PilotSuspendedLaunchWatchdogLost*'
            $gateState.Entered | Should -BeFalse
            $arbitrator.IsWatchdogLost | Should -BeTrue
            $arbitrator.LossReason | Should -BeExactly 'TimerExpired'
            $arbitrator.IsResumed | Should -BeFalse
            $arbitrator.PostResumeStopIssued | Should -BeTrue
            $session.Terminated | Should -BeTrue
            $caught.TargetObject.Terminated | Should -BeTrue
            $caught.TargetObject.TerminationUnconfirmed | Should -BeFalse
            [IO.File]::Exists($marker) | Should -BeFalse
            Assert-TestProcessNotRunning -ProcessId $session.ProcessId
        }
        finally {
            if ($null -ne $timer) { $timer.Dispose() }
            if ($null -ne $session) { $session.Dispose() }
            foreach ($procId in $case.Pids) {
                Assert-TestProcessNotRunning -ProcessId $procId
            }
        }
    }

    It 'TS-2: aborts and terminates suspended child when PreResumeGate throws an exception' {
        $marker = Join-Path $case.Work 'ts2-gate-throw.marker'
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot3b1 `
            -FilePath $script:Exe64_3b1.Path `
            -Receipt $script:Exe64_3b1.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64_3b1.Path `
            -Arguments "/c `"echo ran > `"$marker`" && exit 0`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $session = $null
        $arbitrator = New-CtsPilotSuspendedResumeArbitrator
        try {
            $session = Start-CtsPilotSuspendedSession `
                -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
            $case.Sessions.Add($session)
            $case.Pids.Add($session.ProcessId)

            $caught = $null
            try {
                $null = Complete-CtsPilotSuspendedLaunch `
                    -Session $session `
                    -Arbitrator $arbitrator `
                    -PreResumeGate { throw 'ListenerStale' }
                throw 'Expected PreResumeGate exception.'
            }
            catch {
                $caught = $_
            }

            $caught.Exception.Message | Should -Match 'ListenerStale'
            $caught.TargetObject | Should -Not -BeNullOrEmpty
            $caught.TargetObject.Terminated | Should -BeTrue
            $caught.TargetObject.TerminationUnconfirmed | Should -BeFalse
            $session.Terminated | Should -BeTrue
            $session.State.ToString() | Should -Be 'Terminated'
            $arbitrator.IsResumed | Should -BeFalse
            $arbitrator.IsWatchdogLost | Should -BeFalse
            $arbitrator.PostResumeStopIssued | Should -BeFalse
            [IO.File]::Exists($marker) | Should -BeFalse
            Assert-TestProcessNotRunning -ProcessId $session.ProcessId
        }
        finally {
            if ($null -ne $session) { $session.Dispose() }
            foreach ($procId in $case.Pids) {
                Assert-TestProcessNotRunning -ProcessId $procId
            }
        }
    }

    It 'TS-3: transfers post-resume watchdog ownership to ResumeArbitrator and terminates live child via RequestStop' {
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot3b1 `
            -FilePath $script:Ping64_3b1.Path `
            -Receipt $script:Ping64_3b1.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Ping64_3b1.Path `
            -Arguments '-n 20 127.0.0.1' `
            -WorkingDirectory $case.Work `
            -EnvironmentVariables @{
                SystemRoot = [string]$env:SystemRoot
            }
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $timer = $null
        $result = $null
        $arbitrator = New-CtsPilotSuspendedResumeArbitrator
        try {
            $result = Invoke-CtsPilotSuspendedVerifiedLaunch `
                -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid()) `
                -Arbitrator $arbitrator
            $case.Handles.Add($result.OriginalProcessHandle)
            $case.Pids.Add($result.ProcessId)

            $arbitrator.IsResumed | Should -BeTrue
            $arbitrator.IsWatchdogLost | Should -BeFalse
            $arbitrator.PostResumeStopIssued | Should -BeFalse
            [object]::ReferenceEquals($arbitrator.RetainedOriginalHandle, $result.OriginalProcessHandle) | Should -BeTrue

            $runningObs = Get-CtsPilotOriginalProcessObservation -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
            $runningObs.Outcome.ToString() | Should -Be 'ObservedRunning'

            $callback = $arbitrator.CreateWatchdogTimerCallback()
            $timer = [Threading.Timer]::new($callback, 'PostResumeTimerExpired', 25, [Threading.Timeout]::Infinite)
            $case.Disposables.Add($timer)

            $sw = [Diagnostics.Stopwatch]::StartNew()
            while (-not $arbitrator.PostResumeStopIssued) {
                if ($sw.ElapsedMilliseconds -ge 10000) {
                    throw 'Timed out waiting for post-resume watchdog stop.'
                }
                [Threading.Thread]::Sleep(10)
            }

            $arbitrator.IsWatchdogLost | Should -BeTrue
            $arbitrator.LossReason | Should -BeExactly 'PostResumeTimerExpired'
            $arbitrator.PostResumeStopIssued | Should -BeTrue

            $exitObs = Wait-TestOriginalChildExit -Handle $result.OriginalProcessHandle -Binding $result.StartedBinding
            $exitObs.OriginalExitObserved | Should -BeTrue
            $exitObs.ExitState.ToString() | Should -Be 'Exited'
            $exitObs.ExitCode | Should -Be 1

            $arbitrator.TryTriggerWatchdogLoss('DuplicateAfterTimer') | Should -BeFalse
            $arbitrator.LossReason | Should -BeExactly 'PostResumeTimerExpired'
            Assert-TestProcessNotRunning -ProcessId $result.ProcessId
        }
        finally {
            if ($null -ne $timer) { $timer.Dispose() }
            if ($null -ne $result -and $null -ne $result.OriginalProcessHandle) {
                $result.OriginalProcessHandle.Dispose()
            }
            foreach ($procId in $case.Pids) {
                Assert-TestProcessNotRunning -ProcessId $procId
            }
        }
    }

    It 'TS-3b: aborts pre-resume without running ResumeThread when a [Threading.Timer] fires during PreResumeGate' {
        $marker = Join-Path $case.Work 'ts3b-timer-gate-loss.marker'
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot3b1 `
            -FilePath $script:Exe64_3b1.Path `
            -Receipt $script:Exe64_3b1.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64_3b1.Path `
            -Arguments "/c `"echo ran > `"$marker`" && exit 0`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $session = $null
        $arbitrator = New-CtsPilotSuspendedResumeArbitrator
        $timerFired = [Threading.ManualResetEventSlim]::new($false)
        $case.Disposables.Add($timerFired)
        $timerHolder = @{ Timer = $null }
        $gateState = @{ TimerSignaled = $false }

        try {
            $session = Start-CtsPilotSuspendedSession `
                -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
            $case.Sessions.Add($session)
            $case.Pids.Add($session.ProcessId)

            $wrappedCallback = [TestPilotSuspendedTimerRelay]::Wrap(
                $arbitrator.CreateWatchdogTimerCallback(),
                $timerFired)

            $caught = $null
            try {
                $null = Complete-CtsPilotSuspendedLaunch `
                    -Session $session `
                    -Arbitrator $arbitrator `
                    -PreResumeGate {
                        $timerHolder.Timer = [Threading.Timer]::new(
                            $wrappedCallback,
                            'ConcurrentTimerDuringGate',
                            10,
                            [Threading.Timeout]::Infinite)
                        $gateState.TimerSignaled = $timerFired.Wait(2000)
                    }
                throw 'Expected PilotSuspendedLaunchWatchdogLost error.'
            }
            catch {
                $caught = $_
            }

            $gateState.TimerSignaled | Should -BeTrue
            $caught.FullyQualifiedErrorId | Should -BeLike 'PilotSuspendedLaunchWatchdogLost*'
            $caught.Exception.Message | Should -Match 'Watchdog loss was triggered during pre-resume gate'
            $caught.Exception.Message | Should -Match 'ConcurrentTimerDuringGate'
            $arbitrator.IsWatchdogLost | Should -BeTrue
            $arbitrator.IsAtomicWatchdogLost | Should -BeTrue
            $arbitrator.LossReason | Should -BeExactly 'ConcurrentTimerDuringGate'
            $arbitrator.IsResumed | Should -BeFalse
            $arbitrator.PostResumeStopIssued | Should -BeTrue
            $session.Terminated | Should -BeTrue
            $caught.TargetObject.Terminated | Should -BeTrue
            $caught.TargetObject.TerminationUnconfirmed | Should -BeFalse
            [IO.File]::Exists($marker) | Should -BeFalse
            Assert-TestProcessNotRunning -ProcessId $session.ProcessId
        }
        finally {
            if ($null -ne $timerHolder.Timer) {
                $timerDisposed = [Threading.ManualResetEvent]::new($false)
                try {
                    if ($timerHolder.Timer.Dispose($timerDisposed)) {
                        $null = $timerDisposed.WaitOne(2000)
                    }
                }
                finally {
                    $timerDisposed.Dispose()
                }
            }
            $timerFired.Dispose()
            if ($null -ne $session) { $session.Dispose() }
            foreach ($procId in $case.Pids) {
                Assert-TestProcessNotRunning -ProcessId $procId
            }
        }
    }

    It 'TS-4: enforces synchronous TryTriggerWatchdogLoss inside PreResumeGate and PublishRetainedHandle contracts' {
        $marker = Join-Path $case.Work 'ts4-sync-gate-loss.marker'
        $custody = Open-CtsPilotVerifiedExecutable `
            -TrustedRoot $script:SuiteRoot3b1 `
            -FilePath $script:Exe64_3b1.Path `
            -Receipt $script:Exe64_3b1.Receipt
        $case.Custodies.Add($custody)

        $spec = New-CtsPilotLaunchSpec `
            -ApplicationPath $script:Exe64_3b1.Path `
            -Arguments "/c `"echo ran > `"$marker`" && exit 0`"" `
            -WorkingDirectory $case.Work
        $binding = New-TestRoleBinding -SpecSha256 $spec.SpecSha256 -ExecutableSha256 $custody.ContentReceipt.Sha256

        $session = $null
        $arbitrator = New-CtsPilotSuspendedResumeArbitrator
        try {
            $session = Start-CtsPilotSuspendedSession `
                -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
                -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid())
            $case.Sessions.Add($session)
            $case.Pids.Add($session.ProcessId)

            $gateState = @{ First = $null; Second = $null }
            $caught = $null
            try {
                $null = Complete-CtsPilotSuspendedLaunch `
                    -Session $session `
                    -Arbitrator $arbitrator `
                    -PreResumeGate {
                        $gateState.First = $arbitrator.TryTriggerWatchdogLoss('GateTriggeredLoss')
                        $gateState.Second = $arbitrator.TryTriggerWatchdogLoss('DuplicateInGate')
                    }
                throw 'Expected PilotSuspendedLaunchWatchdogLost error.'
            }
            catch {
                $caught = $_
            }

            $caught.FullyQualifiedErrorId | Should -BeLike 'PilotSuspendedLaunchWatchdogLost*'
            $caught.Exception.Message | Should -Match 'GateTriggeredLoss'
            $gateState.First | Should -BeTrue
            $gateState.Second | Should -BeFalse
            $arbitrator.IsWatchdogLost | Should -BeTrue
            $arbitrator.LossReason | Should -BeExactly 'GateTriggeredLoss'
            $arbitrator.IsResumed | Should -BeFalse
            $arbitrator.PostResumeStopIssued | Should -BeTrue
            $session.Terminated | Should -BeTrue
            $caught.TargetObject.Terminated | Should -BeTrue
            $caught.TargetObject.TerminationUnconfirmed | Should -BeFalse
            [IO.File]::Exists($marker) | Should -BeFalse
            Assert-TestProcessNotRunning -ProcessId $session.ProcessId

            # PublishRetainedHandle null, invalid type, and duplicate publish checks.
            $freshArb = New-CtsPilotSuspendedResumeArbitrator
            $nullErr = $null
            try { $freshArb.PublishRetainedHandle($null); throw 'Expected ArgumentNullException.' }
            catch {
                $nullErr = $_.Exception
                while ($null -ne $nullErr.InnerException) { $nullErr = $nullErr.InnerException }
            }
            $nullErr | Should -BeOfType ([ArgumentNullException])

            $invalidErr = $null
            try { $freshArb.PublishRetainedHandle('not-a-handle'); throw 'Expected ArgumentException.' }
            catch {
                $invalidErr = $_.Exception
                while ($null -ne $invalidErr.InnerException) { $invalidErr = $invalidErr.InnerException }
            }
            $invalidErr | Should -BeOfType ([ArgumentException])

            $fakeIdentityErr = $null
            try {
                $freshArb.PublishRetainedHandle([pscustomobject]@{ Identity = 'invalid' })
                throw 'Expected ArgumentException.'
            }
            catch {
                $fakeIdentityErr = $_.Exception
                while ($null -ne $fakeIdentityErr.InnerException) { $fakeIdentityErr = $fakeIdentityErr.InnerException }
            }
            $fakeIdentityErr | Should -BeOfType ([ArgumentException])

            $dupErr = $null
            try {
                $arbitrator.PublishRetainedHandle($arbitrator.RetainedOriginalHandle)
                throw 'Expected InvalidOperationException.'
            }
            catch {
                $dupErr = $_.Exception
                while ($null -ne $dupErr.InnerException) { $dupErr = $dupErr.InnerException }
            }
            $dupErr | Should -BeOfType ([InvalidOperationException])

            $freshArb.TryTriggerWatchdogLoss('') | Should -BeTrue
            $freshArb.LossReason | Should -BeExactly 'Watchdog lost.'
            $freshArb.TryTriggerWatchdogLoss('Ignored') | Should -BeFalse

            # Invalid -Arbitrator argument rejection on Complete and Invoke.
            {
                Invoke-CtsPilotSuspendedVerifiedLaunch `
                    -Custody $custody -LaunchSpec $spec -RoleBinding $binding `
                    -StartId ([guid]::NewGuid()) -ChildPin ([guid]::NewGuid()) `
                    -Arbitrator 'not-an-arbitrator'
            } | Should -Throw -ErrorId 'PilotSuspendedLaunchInvalidArgument*'
        }
        finally {
            if ($null -ne $session) { $session.Dispose() }
            foreach ($procId in $case.Pids) {
                Assert-TestProcessNotRunning -ProcessId $procId
            }
        }
    }
}

Describe 'CtsReliability module non-export and existing live-operation refusals' -Tag 'PilotSuspendedLaunch' {
    It 'does not export any PilotSuspendedLaunch functions from CtsReliability.psm1' {
        $mod = Get-Module CtsReliability
        $internalNames = @(
            'Initialize-CtsPilotSuspendedLaunchType',
            'Assert-CtsPilotSuspendedLaunchPrerequisites',
            'ConvertTo-CtsPilotSuspendedErrorRecord',
            'New-CtsPilotSuspendedResumeArbitrator',
            'New-CtsPilotLaunchSpec',
            'Start-CtsPilotSuspendedSession',
            'New-CtsPilotStartedBindingFromSnapshot',
            'Complete-CtsPilotSuspendedLaunch',
            'Invoke-CtsPilotSuspendedVerifiedLaunch'
        )
        foreach ($name in $internalNames) {
            $mod.ExportedCommands.ContainsKey($name) | Should -BeFalse -Because "$name must stay internal"
        }
        Get-Command -Module CtsReliability -Name '*Arbitrator*' | Should -BeNullOrEmpty
    }

    It 'preserves existing live-operation refusals in CtsReliability' {
        InModuleScope CtsReliability {
            foreach ($op in 'Admit', 'ServerDispatch', 'ClientDispatch', 'CreateWorker') {
                { Request-CtsPilotFiniteHostOperation -Operation $op } |
                    Should -Throw -ErrorId 'PilotSupervisorUnavailable*'
            }
            { Request-CtsPilotFiniteGuestOperation -Operation LaunchGuardian } |
                Should -Throw -ErrorId 'PilotGuestReservationUnavailable*'
        }
    }

    It 'defines functions lazily on dot-source without compiling types or starting processes' {
        $psExe = if ($PSVersionTable.PSVersion.Major -ge 7) {
            (Get-Process -Id $PID).Path
        } else {
            Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        }
        $libPath = (Join-Path $PSScriptRoot '..\src\PilotSuspendedLaunch.ps1').Replace("'", "''")
        $probe = @"
`$ErrorActionPreference = 'Stop'
. '$libPath'
[pscustomobject]@{
    TypeLoadedBeforeInit = `$null -ne ('CtsReliability.PilotSuspended.SuspendedSession' -as [type])
    HasStart             = `$null -ne (Get-Command Start-CtsPilotSuspendedSession -CommandType Function -ErrorAction SilentlyContinue)
    HasComplete          = `$null -ne (Get-Command Complete-CtsPilotSuspendedLaunch -CommandType Function -ErrorAction SilentlyContinue)
} | ConvertTo-Json -Compress
"@
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probe))
        $raw = & $psExe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded
        $LASTEXITCODE | Should -Be 0
        $res = ($raw | Out-String).Trim() | ConvertFrom-Json
        $res.TypeLoadedBeforeInit | Should -BeFalse
        $res.HasStart | Should -BeTrue
        $res.HasComplete | Should -BeTrue
    }
}
