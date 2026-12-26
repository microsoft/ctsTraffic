#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; RequiredVersion = '6.2.0' }

<#
Purpose:
    Independent offline Pester 6.2.0 contract tests for
    `src\PilotHostAdmissionWrapper.ps1` (Step 3A Slice 3A-1 & Step 3B Slice 3B-1).
    Covers ephemeral and persisted CNG KSP ECDSA P-256 authority signing and
    verification (including cross-edition interchange between PowerShell 5.1
    and PowerShell 7+), persisted key ExportPolicy=None and Security Descr
    protection, atomic `RegCreateKeyExW` registry anchor creation, full
    ancestor-to-leaf ACL enforcement, DPAPI anchor corruption handling,
    complete `StoreEnrollment` persistence and fresh-process
    `Open-CtsPilotHostAuthorityBinding` recovery, monotonic anchored lifecycle
    transitions, rollback and ahead-of-anchor detection, pre-mutation Pending
    crash simulation, post-failure Pending rollback, post-commit Reconcile crash
    recovery, malformed Pending Reconcile rejection, EnrollmentReceipt
    tampering, abandoned-mutex fail-closed handling, exact 11-key
    `ConvertTo-CtsPilotConnectedHostUseReceipt` projection verified against
    `CtsReliability.PilotGuestReservation.Engine::HostReceipt`, module
    non-export boundaries, and preserved live execution refusals. Not a
    standalone runner.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 6.2.0.
    - Both `pwsh.exe` and `powershell.exe` available on PATH / System32 for
      cross-edition signature interchange and fresh-process recovery tests.
    - Sibling `..\CtsReliability.psm1`, `..\src\PilotCustodyNative.ps1`,
      `..\src\PilotFiniteFence.ps1`, `..\src\PilotGuestReservation.ps1`,
      `..\src\PilotHostAdmissionStore.ps1`, and
      `..\src\PilotHostAdmissionWrapper.ps1` exist.
    - Strictly offline and unelevated-safe (`-RequireMachineScope:$false`); uses
      no Hyper-V, no VM, no network, and no D: drive access.

Post-conditions:
    - Pester owns test results; this file does not return a standalone exit code.
    - Disposes every signer, mutex, child process, and handle created per test
      in `AfterEach` `finally` blocks.
    - Deletes all test-owned persisted CNG keys (`Remove-CtsPilotPersistedAuthoritySigner`),
      all test-owned registry subkeys under
      `HKCU:\Software\ctsReliability-Test\Anchor\<guid32>`, and all test scratch
      directories under `C:\cts-step3a-wrapper-scratch` and
      `C:\cts-step3b1-wrapper-scratch` in `AfterEach` / `AfterAll` `finally`
      blocks so 0 test CNG keys, 0 test registry keys, and 0 scratch items
      remain.
    - Leaves module exports and live execution refusals unchanged.
#>

Describe 'PilotHostAdmissionWrapper offline authority contract' -Tag 'PilotHostAdmissionWrapper' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            throw 'Fixture prerequisite: Windows host is required.'
        }
        if ((Get-Module Pester).Version -ne [version]'6.2.0') {
            throw 'Fixture prerequisite: Pester exactly 6.2.0 is required.'
        }

        $script:ModulePath = Join-Path $PSScriptRoot '..\CtsReliability.psm1'
        $script:CustodyPath = Join-Path $PSScriptRoot '..\src\PilotCustodyNative.ps1'
        $script:FencePath = Join-Path $PSScriptRoot '..\src\PilotFiniteFence.ps1'
        $script:GuestReservationPath = Join-Path $PSScriptRoot '..\src\PilotGuestReservation.ps1'
        $script:StorePath = Join-Path $PSScriptRoot '..\src\PilotHostAdmissionStore.ps1'
        $script:WrapperPath = Join-Path $PSScriptRoot '..\src\PilotHostAdmissionWrapper.ps1'
        foreach ($required in @(
                $script:ModulePath,
                $script:CustodyPath,
                $script:FencePath,
                $script:GuestReservationPath,
                $script:StorePath,
                $script:WrapperPath
            )) {
            if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
                throw "Fixture prerequisite missing: $required"
            }
        }

        $script:ProductModule = Import-Module $script:ModulePath -PassThru -Force -ErrorAction Stop

        . $script:CustodyPath
        . $script:FencePath
        . $script:GuestReservationPath
        . $script:StorePath
        . $script:WrapperPath

        $script:WrapperFunctionNames = @(
            'Initialize-CtsPilotHostAdmissionAuthority',
            'New-CtsPilotAuthoritySigner',
            'New-CtsPilotPersistedAuthoritySigner',
            'Open-CtsPilotPersistedAuthoritySigner',
            'Remove-CtsPilotPersistedAuthoritySigner',
            'New-CtsPilotSignedReconciliation',
            'Test-CtsPilotSignedReconciliation',
            'New-CtsPilotHostAuthorityBinding',
            'Open-CtsPilotHostAuthorityBinding',
            'Get-CtsPilotAnchoredReconciliationPreview',
            'Invoke-CtsPilotAnchoredAdmission',
            'Resolve-CtsPilotAuthorizedReconciliation',
            'ConvertTo-CtsPilotConnectedHostUseReceipt'
        )
        foreach ($fnName in $script:WrapperFunctionNames) {
            $null = Get-Command -Name $fnName -CommandType Function -ErrorAction Stop
        }

        $script:OtherEditionExe = if ($PSVersionTable.PSEdition -eq 'Desktop') {
            (Get-Command -Name 'pwsh.exe' -ErrorAction Stop).Source
        }
        else {
            Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        }
        if (-not (Test-Path -LiteralPath $script:OtherEditionExe -PathType Leaf)) {
            throw "Fixture prerequisite missing other PowerShell edition: $($script:OtherEditionExe)"
        }

        $script:CurrentEditionExe = if ($PSVersionTable.PSEdition -eq 'Desktop') {
            Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        }
        else {
            (Get-Command -Name 'pwsh.exe' -ErrorAction Stop).Source
        }

        $script:CurrentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $script:ScratchBase = 'C:\cts-step3a-wrapper-scratch'
        $script:ScratchBase3b1 = 'C:\cts-step3b1-wrapper-scratch'
        $script:TestAnchorRootKey = 'HKCU:\Software\ctsReliability-Test'
        $script:TestAnchorContainerKey = 'HKCU:\Software\ctsReliability-Test\Anchor'

        function Set-TestDirectoryAcl {
            param(
                [Parameter(Mandatory)][string]$Path,
                [Parameter(Mandatory)][System.Security.AccessControl.DirectorySecurity]$Acl
            )
            $di = [IO.DirectoryInfo]::new($Path)
            if ('System.IO.FileSystemAclExtensions' -as [type]) {
                [System.IO.FileSystemAclExtensions]::SetAccessControl($di, $Acl)
            }
            else {
                $di.SetAccessControl($Acl)
            }
        }

        function Get-TestFileAcl {
            param([Parameter(Mandatory)][string]$Path)
            $fi = [IO.FileInfo]::new($Path)
            if ('System.IO.FileSystemAclExtensions' -as [type]) {
                return [System.IO.FileSystemAclExtensions]::GetAccessControl($fi)
            }
            return $fi.GetAccessControl()
        }

        function Set-TestFileAcl {
            param(
                [Parameter(Mandatory)][string]$Path,
                [Parameter(Mandatory)][System.Security.AccessControl.FileSecurity]$Acl
            )
            $fi = [IO.FileInfo]::new($Path)
            if ('System.IO.FileSystemAclExtensions' -as [type]) {
                [System.IO.FileSystemAclExtensions]::SetAccessControl($fi, $Acl)
            }
            else {
                $fi.SetAccessControl($Acl)
            }
        }

        function Get-TestHkcuRegistryAcl {
            param([Parameter(Mandatory)][string]$FullPath)
            $subKey = $FullPath -replace '^HKCU:\\', ''
            $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ReadPermissions -bor [System.Security.AccessControl.RegistryRights]::ChangePermissions)
            if ($null -eq $k) { throw "Registry key not found: $FullPath" }
            try { return $k.GetAccessControl() } finally { $k.Dispose() }
        }

        function Set-TestHkcuRegistryAcl {
            param(
                [Parameter(Mandatory)][string]$FullPath,
                [Parameter(Mandatory)][System.Security.AccessControl.RegistrySecurity]$Acl
            )
            $subKey = $FullPath -replace '^HKCU:\\', ''
            $rights = [System.Security.AccessControl.RegistryRights]::ReadPermissions -bor
                [System.Security.AccessControl.RegistryRights]::ChangePermissions
            $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($subKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $rights)
            if ($null -eq $k) { throw "Registry key not found: $FullPath" }
            try { $k.SetAccessControl($Acl) } finally { $k.Dispose() }
        }

        function New-WrapperScratchDir {
            param(
                [string]$Prefix = 'store',
                [string]$BasePath = $script:ScratchBase
            )
            if (-not [IO.Directory]::Exists($BasePath)) {
                $null = [IO.Directory]::CreateDirectory($BasePath)
            }
            $name = "$Prefix-" + [guid]::NewGuid().ToString('N')
            $dir = Join-Path $BasePath $name
            if ([IO.Directory]::Exists($dir) -or [IO.File]::Exists($dir)) {
                throw "Scratch path already exists: $dir"
            }
            $null = [IO.Directory]::CreateDirectory($dir)
            if ($null -ne $script:OwnedRoots) {
                $script:OwnedRoots.Add($dir)
            }
            $acl = [Security.AccessControl.DirectorySecurity]::new()
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($principal in @(
                    $script:CurrentUserSid,
                    [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
                    [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                        $principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
            }
            Set-TestDirectoryAcl -Path $dir -Acl $acl
            return $dir
        }

        $script:OwnedRoots = $null
        $script:OwnedPersistedKeyNames = $null

        function New-Wrapper3b1ScratchDir {
            param([string]$Prefix = 'store3b1')
            return New-WrapperScratchDir -Prefix $Prefix -BasePath $script:ScratchBase3b1
        }

        $compilerScratch = $null
        $oldTemp, $oldTmp = $env:TEMP, $env:TMP
        try {
            $compilerScratch = New-WrapperScratchDir -Prefix 'csc'
            $env:TEMP = $env:TMP = $compilerScratch
            Initialize-CtsPilotCustodyNative
            Initialize-CtsPilotGuestReservationType
            Initialize-CtsPilotHostAdmissionEngine
            Initialize-CtsPilotHostAdmissionAuthority
            if (-not ('Cts.Pilot.TestHelpers.MutexAbandoner' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.Reflection;
using System.Threading;

namespace Cts.Pilot.TestHelpers
{
    public static class MutexAbandoner
    {
        public static Mutex AbandonAnchorMutexOnExitedThread(Type authorityEngineType, string anchorPath, bool requireMachineScope)
        {
            Mutex held = null;
            Exception failure = null;
            Thread t = new Thread(() =>
            {
                try
                {
                    MethodInfo method = authorityEngineType.GetMethod(
                        "AcquireAnchorMutex",
                        BindingFlags.Public | BindingFlags.Static);
                    if (method == null)
                    {
                        throw new MissingMethodException(authorityEngineType.FullName, "AcquireAnchorMutex");
                    }
                    held = (Mutex)method.Invoke(null, new object[] { anchorPath, requireMachineScope, 10000 });
                }
                catch (Exception ex)
                {
                    failure = ex;
                }
                // Intentionally return without calling ReleaseMutex() so the kernel marks it abandoned.
            });
            t.IsBackground = true;
            t.Start();
            if (!t.Join(10000))
            {
                throw new TimeoutException("Mutex abandoner thread did not complete within 10s.");
            }
            if (failure != null)
            {
                throw new InvalidOperationException("Failed to acquire anchor mutex in helper thread.", failure);
            }
            return held;
        }
    }
}
'@ -ErrorAction Stop
            }
        }
        finally {
            $env:TEMP, $env:TMP = $oldTemp, $oldTmp
            if ($null -ne $compilerScratch -and [IO.Directory]::Exists($compilerScratch)) {
                [IO.Directory]::Delete($compilerScratch, $true)
            }
            if ([IO.Directory]::Exists($script:ScratchBase)) {
                $leftover = @([IO.Directory]::GetFileSystemEntries($script:ScratchBase))
                if ($leftover.Count -eq 0) {
                    [IO.Directory]::Delete($script:ScratchBase, $false)
                }
            }
        }

        function New-TrackedSigner {
            $s = New-CtsPilotAuthoritySigner
            $script:OwnedSigners.Add($s)
            return $s
        }

        function New-TrackedPersistedKeyName {
            $name = 'ctsPilotAuth-' + [guid]::NewGuid().ToString('N')
            if ($null -ne $script:OwnedPersistedKeyNames) {
                $script:OwnedPersistedKeyNames.Add($name)
            }
            return $name
        }

        function New-TrackedPersistedSigner {
            param([string]$KeyName = (New-TrackedPersistedKeyName))
            if ($null -ne $script:OwnedPersistedKeyNames -and -not $script:OwnedPersistedKeyNames.Contains($KeyName)) {
                $script:OwnedPersistedKeyNames.Add($KeyName)
            }
            $s = New-CtsPilotPersistedAuthoritySigner -KeyName $KeyName -RequireMachineScope:$false
            $script:OwnedSigners.Add($s)
            return $s
        }

        function Set-TestPersistedKeySecurityDescriptor {
            param(
                [Parameter(Mandatory)][string]$KeyName,
                [switch]$UnprotectDacl,
                [string]$AddAllowSid
            )
            $ck = [System.Security.Cryptography.CngKey]::Open(
                $KeyName,
                [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                [System.Security.Cryptography.CngKeyOpenOptions]::None
            )
            try {
                $prop = $ck.GetProperty('Security Descr', [System.Security.Cryptography.CngPropertyOptions](1 -bor 4))
                $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($prop.GetValue(), 0)
                $flags = $sd.ControlFlags
                if ($UnprotectDacl) {
                    $flags = $flags -band (-bnot [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)
                }
                else {
                    $flags = $flags -bor [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
                }
                $dacl = $sd.DiscretionaryAcl
                if (-not [string]::IsNullOrEmpty($AddAllowSid)) {
                    $sid = [System.Security.Principal.SecurityIdentifier]::new($AddAllowSid)
                    $dacl.InsertAce(
                        $dacl.Count,
                        [System.Security.AccessControl.CommonAce]::new(
                            [System.Security.AccessControl.AceFlags]::None,
                            [System.Security.AccessControl.AceQualifier]::AccessAllowed,
                            0x10000000,
                            $sid,
                            $false,
                            $null
                        )
                    )
                }
                $newSd = [System.Security.AccessControl.RawSecurityDescriptor]::new($flags, $sd.Owner, $sd.Group, $sd.SystemAcl, $dacl)
                $bytes = New-Object byte[] $newSd.BinaryLength
                $newSd.GetBinaryForm($bytes, 0)
                $persistDacl = [System.Security.Cryptography.CngPropertyOptions]([int]-2147483644) # NCRYPT_PERSIST_FLAG | DACL_SECURITY_INFORMATION
                $ck.SetProperty([System.Security.Cryptography.CngProperty]::new('Security Descr', $bytes, $persistDacl))
            }
            finally {
                $ck.Dispose()
            }
        }

        function New-AnchoredStoreFixture {
            param(
                [switch]$SkipAnchor,
                [switch]$UsePersistedSigner,
                [switch]$Use3b1Scratch
            )
            $root = if ($Use3b1Scratch) { New-Wrapper3b1ScratchDir -Prefix 'store3b1' } else { New-WrapperScratchDir -Prefix 'store' }
            $hostId = [guid]::NewGuid()
            $supervisor = [guid]::NewGuid()
            $created = New-CtsPilotHostAdmissionStoreOffline -TrustedRootPath $root `
                -HostInstallation $hostId -SupervisorPin $supervisor -RequireAdminOwner:$false
            $created.Disposition | Should -BeExactly 'EnrolledOffline'

            $signer = if ($UsePersistedSigner) { New-TrackedPersistedSigner } else { New-TrackedSigner }
            $storeIdN = ([guid]$created.Enrollment.StoreId).ToString('N')
            $anchorPath = "HKCU:\Software\ctsReliability-Test\Anchor\$storeIdN"
            $script:OwnedRegistryLeaves.Add($anchorPath)

            $binding = $null
            if (-not $SkipAnchor) {
                $bindArgs = @{
                    StoreEnrollment          = $created.Enrollment
                    AuthorityPublicKeySha256 = $signer.PublicKeySha256
                    RegistryAnchorPath       = $anchorPath
                    RequireMachineScope      = $false
                }
                if ($UsePersistedSigner) {
                    $bindArgs['AuthorityKeyName'] = $signer.KeyName
                }
                $binding = New-CtsPilotHostAuthorityBinding @bindArgs
            }

            $roles = @(
                @{
                    Role              = 'Server'
                    Vm                = [guid]::NewGuid()
                    Boot              = [guid]::NewGuid()
                    GuestInstallation = [guid]::NewGuid()
                    SpecHash          = 'A' * 64
                    ExecutableHash    = 'B' * 64
                    GuardianPin       = [guid]::NewGuid()
                }
                @{
                    Role              = 'Client'
                    Vm                = [guid]::NewGuid()
                    Boot              = [guid]::NewGuid()
                    GuestInstallation = [guid]::NewGuid()
                    SpecHash          = 'C' * 64
                    ExecutableHash    = 'D' * 64
                    GuardianPin       = [guid]::NewGuid()
                }
            )

            return [pscustomobject]@{
                Root       = $root
                Host       = $hostId
                Supervisor = $supervisor
                Enrollment = $created.Enrollment
                Signer     = $signer
                AnchorPath = $anchorPath
                Binding    = $binding
                Run        = [guid]::NewGuid()
                Attempt    = [guid]::NewGuid()
                Epoch      = [long]1
                Roles      = $roles
                Session    = $null
            }
        }

        function New-BindingForSlot {
            param($Fixture, [int]$Slot = 0)
            $b = $Fixture.Roles[$Slot].Clone()
            $b.HostInstallation = $Fixture.Host
            $b.Run = $Fixture.Run
            $b.Attempt = $Fixture.Attempt
            $b.Epoch = $Fixture.Epoch
            $b.Reservation = [guid]::NewGuid()
            return $b
        }

        function New-ObservationPayload {
            param($Fixture, [string]$Kind, $Launch)
            $o = @{
                Kind              = $Kind
                ObservationId     = [guid]::NewGuid()
                Run               = $Fixture.Run
                Attempt           = $Fixture.Attempt
                Epoch             = $Fixture.Epoch
                Reservation       = [guid]::Empty
                Start             = [guid]::Empty
                ChildPin          = [guid]::Empty
                Created           = [long]0
                ExitCode          = $null
                PositiveExitProof = $false
                EvidenceDigest    = 'E' * 64
            }
            if ($null -ne $Launch) {
                $o.Reservation = $Launch.Binding.Reservation
                $o.Start = $Launch.Start
                $o.ChildPin = $Launch.Child
                $o.Created = $Launch.Created
            }
            if ($Kind -ceq 'PositiveExit') {
                $o.ExitCode = [int]0
                $o.PositiveExitProof = $true
            }
            return $o
        }

        function New-SignedAuthorizationFromPreview {
            param($Signer, $Preview, [guid]$AuthorizationId = ([guid]::NewGuid()))
            New-CtsPilotSignedReconciliation `
                -Signer $Signer `
                -AuthorizationId $AuthorizationId `
                -StoreId ([guid]$Preview.StoreId) `
                -HostInstallation ([guid]$Preview.HostInstallation) `
                -SupervisorPin ([guid]$Preview.SupervisorPin) `
                -Run ([guid]$Preview.Run) `
                -Attempt ([guid]$Preview.Attempt) `
                -Epoch ([long]$Preview.Epoch) `
                -FrozenSequence ([long]$Preview.FrozenSequence) `
                -FrozenTailHash ([string]$Preview.FrozenTailHash) `
                -EvidenceDigest ([string]$Preview.EvidenceDigest)
        }

        function Invoke-ChildEditionScript {
            param(
                [Parameter(Mandatory)][string]$Executable,
                [Parameter(Mandatory)][string]$ScriptText,
                [hashtable]$Environment = @{},
                [switch]$Use3b1Scratch
            )
            $childScratch = if ($Use3b1Scratch) { New-Wrapper3b1ScratchDir -Prefix 'xplat3b1' } else { New-WrapperScratchDir -Prefix 'xplat' }
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = $Executable
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' +
                [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ScriptText))
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.WorkingDirectory = $childScratch
            $start.EnvironmentVariables['TEMP'] = $childScratch
            $start.EnvironmentVariables['TMP'] = $childScratch
            foreach ($k in $Environment.Keys) {
                $start.EnvironmentVariables[$k] = [string]$Environment[$k]
            }
            $proc = [Diagnostics.Process]::new()
            $proc.StartInfo = $start
            $started = $false
            try {
                $started = $proc.Start()
                if (-not $started) { throw "Failed to start child process: $Executable" }
                $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
                $stderrTask = $proc.StandardError.ReadToEndAsync()
                if (-not $proc.WaitForExit(45000)) {
                    throw "Child process timed out: $Executable"
                }
                if (-not $stdoutTask.Wait(5000) -or -not $stderrTask.Wait(5000)) {
                    throw 'Child process output did not settle.'
                }
                if ($proc.ExitCode -ne 0) {
                    throw "Child process exited $($proc.ExitCode): $($stderrTask.Result)"
                }
                return $stdoutTask.Result.Trim()
            }
            finally {
                try {
                    if ($started -and -not $proc.HasExited) {
                        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                        $null = $proc.WaitForExit(5000)
                    }
                }
                finally {
                    $proc.Dispose()
                }
            }
        }

        function Read-TestAnchorRaw {
            param([string]$AnchorPath)
            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ReadAnchor($AnchorPath, $false)
        }

        function Write-TestAnchorRaw {
            param([string]$AnchorPath, [hashtable]$Blob)
            [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::WriteAnchor($AnchorPath, $false, $Blob)
        }

        function Flip-FirstHexChar {
            param([Parameter(Mandatory)][string]$Hex)
            $rep = if ($Hex[0] -eq '0') { '1' } else { '0' }
            return $rep + $Hex.Substring(1)
        }
    }

    BeforeEach {
        $script:OwnedRoots = [Collections.Generic.List[string]]::new()
        $script:OwnedRegistryLeaves = [Collections.Generic.List[string]]::new()
        $script:OwnedSigners = [Collections.Generic.List[object]]::new()
        $script:OwnedPersistedKeyNames = [Collections.Generic.List[string]]::new()
        $script:OwnedMutexes = [Collections.Generic.List[System.Threading.Mutex]]::new()
    }

    AfterEach {
        try {
            foreach ($s in $script:OwnedSigners) {
                try { if ($null -ne $s) { $s.Dispose() } } catch { }
            }
            $script:OwnedSigners.Clear()

            foreach ($m in $script:OwnedMutexes) {
                try { if ($null -ne $m) { $m.Dispose() } } catch { }
            }
            $script:OwnedMutexes.Clear()
        }
        finally {
            try {
                foreach ($keyName in $script:OwnedPersistedKeyNames) {
                    if ([System.Security.Cryptography.CngKey]::Exists(
                            $keyName,
                            [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                            [System.Security.Cryptography.CngKeyOpenOptions]::None)) {
                        Remove-CtsPilotPersistedAuthoritySigner -KeyName $keyName -RequireMachineScope:$false
                    }
                    [System.Security.Cryptography.CngKey]::Exists(
                        $keyName,
                        [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                        [System.Security.Cryptography.CngKeyOpenOptions]::None) | Should -BeFalse
                }
                $script:OwnedPersistedKeyNames.Clear()
            }
            finally {
                try {
                    foreach ($leaf in $script:OwnedRegistryLeaves) {
                        if ($leaf -cnotmatch '\AHKCU:\\Software\\ctsReliability-Test\\Anchor\\[0-9a-f]{32}\z') {
                            throw "Refusing registry cleanup outside test anchor grammar: $leaf"
                        }
                        if (Test-Path -LiteralPath $leaf) {
                            try {
                                $acl = New-Object System.Security.AccessControl.RegistrySecurity
                                $acl.SetAccessRuleProtection($true, $false)
                                $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
                                    $script:CurrentUserSid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
                                Set-TestHkcuRegistryAcl -FullPath $leaf -Acl $acl
                            }
                            catch { }
                            Remove-Item -LiteralPath $leaf -Recurse -Force -ErrorAction Stop
                        }
                        (Test-Path -LiteralPath $leaf) | Should -BeFalse
                    }
                }
                finally {
                    foreach ($root in $script:OwnedRoots) {
                        if ($root -cnotmatch '\AC:\\cts-step(?:3a|3b1)-wrapper-scratch\\[A-Za-z0-9_-]+\z') {
                            throw "Refusing scratch cleanup outside owned directory grammar: $root"
                        }
                        if ([IO.Directory]::Exists($root)) {
                            [IO.Directory]::Delete($root, $true)
                        }
                        [IO.Directory]::Exists($root) | Should -BeFalse
                    }
                }
            }
        }
    }

    AfterAll {
        try {
            if (Test-Path -LiteralPath $script:TestAnchorContainerKey) {
                $remainingLeaves = @(Get-ChildItem -LiteralPath $script:TestAnchorContainerKey -ErrorAction SilentlyContinue)
                if ($remainingLeaves.Count -eq 0) {
                    Remove-Item -LiteralPath $script:TestAnchorContainerKey -Force -ErrorAction Stop
                }
            }
            if (Test-Path -LiteralPath $script:TestAnchorRootKey) {
                $remainingContainers = @(Get-ChildItem -LiteralPath $script:TestAnchorRootKey -ErrorAction SilentlyContinue)
                if ($remainingContainers.Count -eq 0) {
                    Remove-Item -LiteralPath $script:TestAnchorRootKey -Force -ErrorAction Stop
                }
            }
        }
        finally {
            foreach ($baseDir in @($script:ScratchBase, $script:ScratchBase3b1)) {
                if ([IO.Directory]::Exists($baseDir)) {
                    $remainingItems = @([IO.Directory]::GetFileSystemEntries($baseDir))
                    if ($remainingItems.Count -eq 0) {
                        [IO.Directory]::Delete($baseDir, $false)
                    }
                }
            }
        }
    }

    Context '1. Signer & ECDSA-P256 Signatures' {
        It 'generates uncompressed P-256 PublicKeyHex/SHA256 without exposing private scalar D and enforces Dispose()' {
            $signer = New-TrackedSigner
            $signer.IsDisposed | Should -BeFalse
            $signer.Algorithm | Should -BeExactly 'ECDSA_P256_SHA256'
            $signer.KeyCustodyBoundary | Should -BeExactly 'EphemeralInMemoryCngOnly'
            $signer.PublicKeyHex | Should -MatchExactly '\A04[0-9A-F]{128}\z'
            $signer.PublicKeySha256 | Should -MatchExactly '\A[0-9A-F]{64}\z'

            $pubBytes = for ($i = 0; $i -lt $signer.PublicKeyHex.Length; $i += 2) {
                [Convert]::ToByte($signer.PublicKeyHex.Substring($i, 2), 16)
            }
            $sha = [Security.Cryptography.SHA256]::Create()
            try {
                $expectedHash = ([BitConverter]::ToString($sha.ComputeHash([byte[]]$pubBytes)).Replace('-', '').ToUpperInvariant())
            }
            finally {
                $sha.Dispose()
            }
            $signer.PublicKeySha256 | Should -BeExactly $expectedHash

            $null -eq $signer.PSObject.Properties['D'] | Should -BeTrue
            $memberNames = @($signer.GetType().GetMembers() | ForEach-Object { $_.Name })
            $memberNames | Should -Not -Contain 'D'
            $memberNames | Should -Not -Contain 'ExportParameters'
            $memberNames | Should -Not -Contain 'ExportECPrivateKey'

            $signer.Dispose()
            $signer.IsDisposed | Should -BeTrue
            $signer.Dispose() # Idempotent

            {
                New-CtsPilotSignedReconciliation `
                    -Signer $signer `
                    -AuthorizationId ([guid]::NewGuid()) `
                    -StoreId ([guid]::NewGuid()) `
                    -HostInstallation ([guid]::NewGuid()) `
                    -SupervisorPin ([guid]::NewGuid()) `
                    -Run ([guid]::NewGuid()) `
                    -Attempt ([guid]::NewGuid()) `
                    -Epoch 1 `
                    -FrozenSequence 2 `
                    -FrozenTailHash ('A' * 64) `
                    -EvidenceDigest ('B' * 64)
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityDisposed*'
        }

        It 'verifies an exact signed reconciliation payload and returns $true' {
            $signer = New-TrackedSigner
            $ids = @{
                AuthorizationId  = [guid]::NewGuid()
                StoreId          = [guid]::NewGuid()
                HostInstallation = [guid]::NewGuid()
                SupervisorPin    = [guid]::NewGuid()
                Run              = [guid]::NewGuid()
                Attempt          = [guid]::NewGuid()
                Epoch            = [long]3
                FrozenSequence   = [long]7
                FrozenTailHash   = 'A' * 64
                EvidenceDigest   = 'C' * 64
            }

            $auth = New-CtsPilotSignedReconciliation -Signer $signer @ids
            $auth.Purpose | Should -BeExactly 'ReconcileHostAdmission'
            $auth.Algorithm | Should -BeExactly 'ECDSA_P256_SHA256'
            $auth.CanonicalFormat | Should -BeExactly 'CTSR1'
            $auth.PublicKeyHex | Should -BeExactly $signer.PublicKeyHex
            $auth.PublicKeySha256 | Should -BeExactly $signer.PublicKeySha256

            $verified = Test-CtsPilotSignedReconciliation `
                -Authorization $auth `
                -ExpectedPublicKeySha256 $signer.PublicKeySha256 `
                -ExpectedStoreId $ids.StoreId `
                -ExpectedHostInstallation $ids.HostInstallation `
                -ExpectedSupervisorPin $ids.SupervisorPin `
                -ExpectedRun $ids.Run `
                -ExpectedAttempt $ids.Attempt `
                -ExpectedEpoch $ids.Epoch `
                -ExpectedFrozenSequence $ids.FrozenSequence `
                -ExpectedFrozenTailHash $ids.FrozenTailHash `
                -ExpectedEvidenceDigest $ids.EvidenceDigest
            $verified | Should -BeOfType ([bool])
            $verified | Should -BeTrue
        }

        It 'interchanges ECDSA-P256 reconciliation signatures bidirectionally across PowerShell 5.1 and 7+' {
            $ids = @{
                AuthorizationId  = [guid]::NewGuid().ToString('D')
                StoreId          = [guid]::NewGuid().ToString('D')
                HostInstallation = [guid]::NewGuid().ToString('D')
                SupervisorPin    = [guid]::NewGuid().ToString('D')
                Run              = [guid]::NewGuid().ToString('D')
                Attempt          = [guid]::NewGuid().ToString('D')
                Epoch            = [long]2
                FrozenSequence   = [long]5
                FrozenTailHash   = '1234567890ABCDEF' * 4
                EvidenceDigest   = 'FEDCBA0987654321' * 4
            }

            # Direction 1: sign in the OTHER PowerShell edition, verify in CURRENT edition
            $signScript = @'
$ErrorActionPreference = 'Stop'
. $env:CTS_WRAPPER_PATH
Initialize-CtsPilotHostAdmissionAuthority
$inputs = $env:CTS_SIGN_INPUT_JSON | ConvertFrom-Json
$signer = New-CtsPilotAuthoritySigner
try {
    $auth = New-CtsPilotSignedReconciliation `
        -Signer $signer `
        -AuthorizationId ([guid]$inputs.AuthorizationId) `
        -StoreId ([guid]$inputs.StoreId) `
        -HostInstallation ([guid]$inputs.HostInstallation) `
        -SupervisorPin ([guid]$inputs.SupervisorPin) `
        -Run ([guid]$inputs.Run) `
        -Attempt ([guid]$inputs.Attempt) `
        -Epoch ([long]$inputs.Epoch) `
        -FrozenSequence ([long]$inputs.FrozenSequence) `
        -FrozenTailHash ([string]$inputs.FrozenTailHash) `
        -EvidenceDigest ([string]$inputs.EvidenceDigest)
    $auth | ConvertTo-Json -Compress
}
finally {
    $signer.Dispose()
}
'@
            $rawAuthJson = Invoke-ChildEditionScript -Executable $script:OtherEditionExe -ScriptText $signScript -Environment @{
                CTS_WRAPPER_PATH    = $script:WrapperPath
                CTS_SIGN_INPUT_JSON = ($ids | ConvertTo-Json -Compress)
            }
            $parsed = $rawAuthJson | ConvertFrom-Json
            $otherSignedAuth = @{
                Purpose          = [string]$parsed.Purpose
                AuthorizationId  = [string]$parsed.AuthorizationId
                StoreId          = [string]$parsed.StoreId
                HostInstallation = [string]$parsed.HostInstallation
                SupervisorPin    = [string]$parsed.SupervisorPin
                Run              = [string]$parsed.Run
                Attempt          = [string]$parsed.Attempt
                Epoch            = [long]$parsed.Epoch
                FrozenSequence   = [long]$parsed.FrozenSequence
                FrozenTailHash   = [string]$parsed.FrozenTailHash
                EvidenceDigest   = [string]$parsed.EvidenceDigest
                PublicKeyHex     = [string]$parsed.PublicKeyHex
                PublicKeySha256  = [string]$parsed.PublicKeySha256
                SignatureBase64  = [string]$parsed.SignatureBase64
            }

            $verifiedInCurrent = Test-CtsPilotSignedReconciliation `
                -Authorization $otherSignedAuth `
                -ExpectedPublicKeySha256 $otherSignedAuth.PublicKeySha256 `
                -ExpectedStoreId ([guid]$ids.StoreId) `
                -ExpectedHostInstallation ([guid]$ids.HostInstallation) `
                -ExpectedSupervisorPin ([guid]$ids.SupervisorPin) `
                -ExpectedRun ([guid]$ids.Run) `
                -ExpectedAttempt ([guid]$ids.Attempt) `
                -ExpectedEpoch ([long]$ids.Epoch) `
                -ExpectedFrozenSequence ([long]$ids.FrozenSequence) `
                -ExpectedFrozenTailHash $ids.FrozenTailHash `
                -ExpectedEvidenceDigest $ids.EvidenceDigest
            $verifiedInCurrent | Should -BeTrue

            # Direction 2: sign in CURRENT edition, verify in the OTHER PowerShell edition
            $localSigner = New-TrackedSigner
            $localAuth = New-CtsPilotSignedReconciliation `
                -Signer $localSigner `
                -AuthorizationId ([guid]$ids.AuthorizationId) `
                -StoreId ([guid]$ids.StoreId) `
                -HostInstallation ([guid]$ids.HostInstallation) `
                -SupervisorPin ([guid]$ids.SupervisorPin) `
                -Run ([guid]$ids.Run) `
                -Attempt ([guid]$ids.Attempt) `
                -Epoch ([long]$ids.Epoch) `
                -FrozenSequence ([long]$ids.FrozenSequence) `
                -FrozenTailHash $ids.FrozenTailHash `
                -EvidenceDigest $ids.EvidenceDigest

            $verifyScript = @'
$ErrorActionPreference = 'Stop'
. $env:CTS_WRAPPER_PATH
Initialize-CtsPilotHostAdmissionAuthority
$obj = $env:CTS_VERIFY_AUTH_JSON | ConvertFrom-Json
$auth = @{
    Purpose          = [string]$obj.Purpose
    AuthorizationId  = [string]$obj.AuthorizationId
    StoreId          = [string]$obj.StoreId
    HostInstallation = [string]$obj.HostInstallation
    SupervisorPin    = [string]$obj.SupervisorPin
    Run              = [string]$obj.Run
    Attempt          = [string]$obj.Attempt
    Epoch            = [long]$obj.Epoch
    FrozenSequence   = [long]$obj.FrozenSequence
    FrozenTailHash   = [string]$obj.FrozenTailHash
    EvidenceDigest   = [string]$obj.EvidenceDigest
    PublicKeyHex     = [string]$obj.PublicKeyHex
    PublicKeySha256  = [string]$obj.PublicKeySha256
    SignatureBase64  = [string]$obj.SignatureBase64
}
$ok = Test-CtsPilotSignedReconciliation `
    -Authorization $auth `
    -ExpectedPublicKeySha256 $auth.PublicKeySha256 `
    -ExpectedStoreId ([guid]$auth.StoreId) `
    -ExpectedHostInstallation ([guid]$auth.HostInstallation) `
    -ExpectedSupervisorPin ([guid]$auth.SupervisorPin) `
    -ExpectedRun ([guid]$auth.Run) `
    -ExpectedAttempt ([guid]$auth.Attempt) `
    -ExpectedEpoch ([long]$auth.Epoch) `
    -ExpectedFrozenSequence ([long]$auth.FrozenSequence) `
    -ExpectedFrozenTailHash $auth.FrozenTailHash `
    -ExpectedEvidenceDigest $auth.EvidenceDigest
if (-not $ok) { throw 'Expected true from Test-CtsPilotSignedReconciliation.' }
'VERIFIED_TRUE'
'@
            $verifyOut = Invoke-ChildEditionScript -Executable $script:OtherEditionExe -ScriptText $verifyScript -Environment @{
                CTS_WRAPPER_PATH     = $script:WrapperPath
                CTS_VERIFY_AUTH_JSON = ($localAuth | ConvertTo-Json -Compress)
            }
            $verifyOut | Should -BeExactly 'VERIFIED_TRUE'
        }

        It 'rejects tampered <Field> in both binding mismatch and signature verification checks' -TestCases @(
            @{ Field = 'FrozenSequence' }
            @{ Field = 'FrozenTailHash' }
            @{ Field = 'EvidenceDigest' }
            @{ Field = 'AuthorizationId' }
            @{ Field = 'StoreId' }
            @{ Field = 'HostInstallation' }
            @{ Field = 'SupervisorPin' }
            @{ Field = 'Run' }
            @{ Field = 'Attempt' }
            @{ Field = 'Epoch' }
        ) {
            param($Field)
            $signer = New-TrackedSigner
            $ids = @{
                AuthorizationId  = [guid]::NewGuid()
                StoreId          = [guid]::NewGuid()
                HostInstallation = [guid]::NewGuid()
                SupervisorPin    = [guid]::NewGuid()
                Run              = [guid]::NewGuid()
                Attempt          = [guid]::NewGuid()
                Epoch            = [long]2
                FrozenSequence   = [long]4
                FrozenTailHash   = 'A' * 64
                EvidenceDigest   = 'B' * 64
            }
            $auth = New-CtsPilotSignedReconciliation -Signer $signer @ids

            $tampered = $auth.Clone()
            $expected = @{
                ExpectedPublicKeySha256  = $signer.PublicKeySha256
                ExpectedStoreId          = $ids.StoreId
                ExpectedHostInstallation = $ids.HostInstallation
                ExpectedSupervisorPin    = $ids.SupervisorPin
                ExpectedRun              = $ids.Run
                ExpectedAttempt          = $ids.Attempt
                ExpectedEpoch            = $ids.Epoch
                ExpectedFrozenSequence   = $ids.FrozenSequence
                ExpectedFrozenTailHash   = $ids.FrozenTailHash
                ExpectedEvidenceDigest   = $ids.EvidenceDigest
            }

            switch ($Field) {
                'FrozenSequence' { $tampered.FrozenSequence = [long]($ids.FrozenSequence + 1) }
                'Epoch' { $tampered.Epoch = [long]($ids.Epoch + 1) }
                'FrozenTailHash' { $tampered.FrozenTailHash = Flip-FirstHexChar $ids.FrozenTailHash }
                'EvidenceDigest' { $tampered.EvidenceDigest = Flip-FirstHexChar $ids.EvidenceDigest }
                default { $tampered[$Field] = [guid]::NewGuid().ToString('D') }
            }

            # Reject when only Authorization is tampered (caught by binding match or ECDSA signature for AuthorizationId)
            { Test-CtsPilotSignedReconciliation -Authorization $tampered @expected } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthoritySignatureInvalid*'

            # Reject even when Expected* is shifted to match tampered value (caught by ECDSA signature)
            if ($Field -ne 'AuthorizationId') {
                $expected["Expected$Field"] = if ($Field -in @('FrozenSequence', 'Epoch')) {
                    [long]$tampered[$Field]
                } elseif ($Field -in @('FrozenTailHash', 'EvidenceDigest')) {
                    [string]$tampered[$Field]
                } else {
                    [guid]$tampered[$Field]
                }
                { Test-CtsPilotSignedReconciliation -Authorization $tampered @expected } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthoritySignatureInvalid*'
            }
        }

        It 'rejects wrong ExpectedPublicKeySha256, malformed SignatureBase64, and missing expected bindings' {
            $signer = New-TrackedSigner
            $otherSigner = New-TrackedSigner
            $ids = @{
                AuthorizationId  = [guid]::NewGuid()
                StoreId          = [guid]::NewGuid()
                HostInstallation = [guid]::NewGuid()
                SupervisorPin    = [guid]::NewGuid()
                Run              = [guid]::NewGuid()
                Attempt          = [guid]::NewGuid()
                Epoch            = [long]1
                FrozenSequence   = [long]1
                FrozenTailHash   = 'C' * 64
                EvidenceDigest   = 'D' * 64
            }
            $auth = New-CtsPilotSignedReconciliation -Signer $signer @ids
            $baseExpected = @{
                ExpectedPublicKeySha256  = $signer.PublicKeySha256
                ExpectedStoreId          = $ids.StoreId
                ExpectedHostInstallation = $ids.HostInstallation
                ExpectedSupervisorPin    = $ids.SupervisorPin
                ExpectedRun              = $ids.Run
                ExpectedAttempt          = $ids.Attempt
                ExpectedEpoch            = $ids.Epoch
                ExpectedFrozenSequence   = $ids.FrozenSequence
                ExpectedFrozenTailHash   = $ids.FrozenTailHash
                ExpectedEvidenceDigest   = $ids.EvidenceDigest
            }

            # Wrong ExpectedPublicKeySha256 (mismatch & another signer's hash)
            $wrongHashExpected = $baseExpected.Clone()
            $wrongHashExpected.ExpectedPublicKeySha256 = $otherSigner.PublicKeySha256
            { Test-CtsPilotSignedReconciliation -Authorization $auth @wrongHashExpected } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthoritySignatureInvalid*'

            # Mismatched PublicKeyHex even with original ExpectedPublicKeySha256
            $wrongKeyAuth = $auth.Clone()
            $wrongKeyAuth.PublicKeyHex = $otherSigner.PublicKeyHex
            { Test-CtsPilotSignedReconciliation -Authorization $wrongKeyAuth @baseExpected } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthoritySignatureInvalid*'

            # Malformed SignatureBase64 variants
            foreach ($badSig in @('not!valid!base64', '', [Convert]::ToBase64String([byte[]](1..63)), [Convert]::ToBase64String([byte[]](1..64)))) {
                $badSigAuth = $auth.Clone()
                $badSigAuth.SignatureBase64 = $badSig
                { Test-CtsPilotSignedReconciliation -Authorization $badSigAuth @baseExpected } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthoritySignatureInvalid*'
            }

            # Missing required authorization fields
            foreach ($missingField in @('SignatureBase64', 'PublicKeyHex', 'AuthorizationId', 'EvidenceDigest', 'Purpose')) {
                $incomplete = $auth.Clone()
                $incomplete.Remove($missingField)
                { Test-CtsPilotSignedReconciliation -Authorization $incomplete @baseExpected } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthoritySignatureInvalid*'
            }

            # Wrong Purpose
            $badPurpose = $auth.Clone()
            $badPurpose.Purpose = 'OtherPurpose'
            { Test-CtsPilotSignedReconciliation -Authorization $badPurpose @baseExpected } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthoritySignatureInvalid*'
        }
    }

    Context '2. Atomic Registry Anchor & ACL Checks' {
        It 'fails atomically with KeyExists if an empty key already exists at the target anchor path' {
            $f = New-AnchoredStoreFixture -SkipAnchor
            # Ensure protected containers exist via a temporary sibling fixture, or create directly with protected ACL
            $null = New-Item -Path $f.AnchorPath -Force
            $acl = New-Object System.Security.AccessControl.RegistrySecurity
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($sid in @($script:CurrentUserSid, [Security.Principal.SecurityIdentifier]::new('S-1-5-18'), [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
                $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
                    $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
            }
            if (Test-Path -LiteralPath $script:TestAnchorContainerKey) {
                Set-TestHkcuRegistryAcl -FullPath $script:TestAnchorContainerKey -Acl $acl
            }
            Set-TestHkcuRegistryAcl -FullPath $f.AnchorPath -Acl $acl

            {
                New-CtsPilotHostAuthorityBinding `
                    -StoreEnrollment $f.Enrollment `
                    -AuthorityPublicKeySha256 $f.Signer.PublicKeySha256 `
                    -RegistryAnchorPath $f.AnchorPath `
                    -RequireMachineScope:$false
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityKeyExists*'

            # Pre-existing empty key must not have AnchorBlob written to it
            (Get-ItemProperty -LiteralPath $f.AnchorPath).PSObject.Properties['AnchorBlob'] | Should -BeNullOrEmpty
        }

        It 'fails with KeyExists on duplicate binding for an already-anchored store without altering AnchorBlob' {
            $f = New-AnchoredStoreFixture
            $before = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            {
                New-CtsPilotHostAuthorityBinding `
                    -StoreEnrollment $f.Enrollment `
                    -AuthorityPublicKeySha256 $f.Signer.PublicKeySha256 `
                    -RegistryAnchorPath $f.AnchorPath `
                    -RequireMachineScope:$false
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityKeyExists*'
            $after = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $after.BlobSha256 | Should -BeExactly $before.BlobSha256
        }

        It 'rejects scope-mismatched and arbitrary non-ctsReliability registry paths' {
            $f = New-AnchoredStoreFixture -SkipAnchor
            $guidN = ([guid]$f.Enrollment.StoreId).ToString('N')

            # HKLM rejected when RequireMachineScope=$false
            {
                New-CtsPilotHostAuthorityBinding `
                    -StoreEnrollment $f.Enrollment `
                    -AuthorityPublicKeySha256 $f.Signer.PublicKeySha256 `
                    -RegistryAnchorPath "HKLM:\SOFTWARE\ctsReliability\Anchor\$guidN" `
                    -RequireMachineScope:$false
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'

            # Arbitrary non-ctsReliability HKCU paths rejected
            foreach ($badPath in @(
                    "HKCU:\Software\OtherProduct\Anchor\$guidN",
                    "HKCU:\Software\ctsReliability-Test\WrongLeaf\$guidN",
                    'HKCU:\Software\ctsReliability-Test\Anchor\not-a-32hex-guid',
                    "HKCU:\Software\ctsReliability-Test\Anchor\$($guidN.ToUpperInvariant())"
                )) {
                {
                    New-CtsPilotHostAuthorityBinding `
                        -StoreEnrollment $f.Enrollment `
                        -AuthorityPublicKeySha256 $f.Signer.PublicKeySha256 `
                        -RegistryAnchorPath $badPath `
                        -RequireMachineScope:$false
                } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
            }

            # HKCU rejected when RequireMachineScope=$true (engine ValidateAnchorPath + BindingMismatch)
            {
                New-CtsPilotHostAuthorityBinding `
                    -StoreEnrollment $f.Enrollment `
                    -AuthorityPublicKeySha256 $f.Signer.PublicKeySha256 `
                    -RegistryAnchorPath "HKCU:\Software\ctsReliability-Test\Anchor\$guidN" `
                    -RequireMachineScope:$true
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityBindingMismatch*'

            $subKeyOut = $null
            $ex = $null
            try {
                $null = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::ValidateAnchorPath(
                    "HKCU:\Software\ctsReliability-Test\Anchor\$guidN", $true, [ref]$subKeyOut)
            }
            catch { $ex = $_ }
            $ex | Should -Not -BeNullOrEmpty
            $ex.Exception.InnerException.Code | Should -BeExactly 'PilotHostAdmissionAuthorityInvalidInput'
        }

        It 'rejects unprotected anchor leaf DACL (AreAccessRulesProtected = $false)' {
            $f = New-AnchoredStoreFixture
            $acl = Get-TestHkcuRegistryAcl -FullPath $f.AnchorPath
            $acl.SetAccessRuleProtection($false, $true)
            Set-TestHkcuRegistryAcl -FullPath $f.AnchorPath -Acl $acl

            (Get-TestHkcuRegistryAcl -FullPath $f.AnchorPath).AreAccessRulesProtected | Should -BeFalse
            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityUnsafeAcl*'
        }

        It 'rejects untrusted write allow ACE on protected anchor leaf (Users / Everyone)' {
            $f = New-AnchoredStoreFixture
            $acl = Get-TestHkcuRegistryAcl -FullPath $f.AnchorPath
            $acl.AreAccessRulesProtected | Should -BeTrue
            $usersSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
            $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
                $usersSid, 'SetValue', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
            Set-TestHkcuRegistryAcl -FullPath $f.AnchorPath -Acl $acl

            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityUnsafeAcl*'
        }

        It 'rejects corrupted DPAPI AnchorBlob payload and missing anchor key/value' {
            $f = New-AnchoredStoreFixture
            $rawBytes = [byte[]](Get-ItemProperty -LiteralPath $f.AnchorPath -Name 'AnchorBlob').AnchorBlob
            $rawBytes.Length | Should -BeGreaterThan 32
            $tamperedBytes = [byte[]]$rawBytes.Clone()
            $tamperedBytes[$tamperedBytes.Length - 1] = $tamperedBytes[$tamperedBytes.Length - 1] -bxor 0xFF
            Set-ItemProperty -LiteralPath $f.AnchorPath -Name 'AnchorBlob' -Value $tamperedBytes -Type Binary

            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityCorruptAnchor*'

            Remove-ItemProperty -LiteralPath $f.AnchorPath -Name 'AnchorBlob'
            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityKeyMissing*'
        }

        It 'rejects non-Genesis store enrollment when creating a new authority binding' {
            $f = New-AnchoredStoreFixture -SkipAnchor
            $null = Start-CtsPilotHostAdmissionAttempt `
                -Enrollment $f.Enrollment -Run $f.Run -Attempt $f.Attempt -Epoch $f.Epoch `
                -ExpectedRoles $f.Roles -RequireAdminOwner:$false
            {
                New-CtsPilotHostAuthorityBinding `
                    -StoreEnrollment $f.Enrollment `
                    -AuthorityPublicKeySha256 $f.Signer.PublicKeySha256 `
                    -RegistryAnchorPath $f.AnchorPath `
                    -RequireMachineScope:$false
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityAnchorMismatch*'
        }
    }

    Context '3. Full Anchored Lifecycle & Failure Modes' {
        It 'runs full Open -> Start -> Reserve -> Use -> Observe -> Reconcile -> Idle lifecycle and advances Registry anchor monotonically' {
            $f = New-AnchoredStoreFixture

            $opened0 = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open
            $opened0.Disposition | Should -BeExactly 'Idle'
            $opened0.Sequence | Should -Be 0
            $opened0.AuthorityAnchorSequence | Should -Be 0
            (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Sequence | Should -Be 0

            $started = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run           = $f.Run
                Attempt       = $f.Attempt
                Epoch         = $f.Epoch
                ExpectedRoles = $f.Roles
            }
            $f.Session = $started.AttemptSession
            $started.Sequence | Should -Be 1
            $started.AuthorityAnchorSequence | Should -Be 1
            $anchor1 = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $anchor1.Sequence | Should -Be 1
            $anchor1.Pending | Should -BeNullOrEmpty

            $expectedSeq = 1L
            foreach ($slot in 0..($f.Roles.Count - 1)) {
                $slotBinding = New-BindingForSlot -Fixture $f -Slot $slot
                $res = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Reserve -AttemptSession $f.Session -Data $slotBinding
                $expectedSeq++
                $res.Sequence | Should -Be $expectedSeq
                (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Sequence | Should -Be $expectedSeq

                $startId = [guid]::NewGuid()
                $use = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Use -AttemptSession $f.Session -Data @{
                    Binding = $slotBinding
                    Start   = $startId
                }
                $expectedSeq++
                $use.Sequence | Should -Be $expectedSeq
                (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Sequence | Should -Be $expectedSeq

                $launch = @{
                    Binding = $slotBinding
                    Start   = $startId
                    Child   = [guid]::NewGuid()
                    Created = [DateTime]::UtcNow.ToFileTimeUtc()
                }
                $boundObs = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                    -Data (New-ObservationPayload -Fixture $f -Kind 'ChildBound' -Launch $launch)
                $expectedSeq++
                $boundObs.Sequence | Should -Be $expectedSeq
                (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Sequence | Should -Be $expectedSeq

                $exitObs = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                    -Data (New-ObservationPayload -Fixture $f -Kind 'PositiveExit' -Launch $launch)
                $expectedSeq++
                $exitObs.Sequence | Should -Be $expectedSeq
                (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Sequence | Should -Be $expectedSeq
            }

            $cleanObs = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                -Data (New-ObservationPayload -Fixture $f -Kind 'CleanCompletionObserved' -Launch $null)
            $expectedSeq++
            $cleanObs.Sequence | Should -Be $expectedSeq
            (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Sequence | Should -Be $expectedSeq

            $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $preview.EligibleForReconciliation | Should -BeTrue
            $preview.AnchorSequence | Should -Be $expectedSeq
            $preview.AnchorPending | Should -BeNullOrEmpty

            $auth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview
            $rec = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $auth
            $expectedSeq++
            $rec.Sequence | Should -Be $expectedSeq
            $rec.AuthorityAnchorSequence | Should -Be $expectedSeq
            $rec.ClearedPendingState | Should -BeFalse

            $anchorFinal = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $anchorFinal.Sequence | Should -Be $expectedSeq
            $anchorFinal.Pending | Should -BeNullOrEmpty

            $openedFinal = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open
            $openedFinal.Disposition | Should -BeExactly 'Idle'
            $openedFinal.Reason | Should -BeExactly 'LocallyUnoccupied'
            $openedFinal.Sequence | Should -Be $expectedSeq
        }

        It 'blocks on Loss, reconciles with signed authorization to Idle, and denies replayed AuthorizationId' {
            $f = New-AnchoredStoreFixture
            $started = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }
            $f.Session = $started.AttemptSession

            $slotBinding = New-BindingForSlot -Fixture $f -Slot 0
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Reserve -AttemptSession $f.Session -Data $slotBinding
            $startId = [guid]::NewGuid()
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Use -AttemptSession $f.Session -Data @{
                Binding = $slotBinding; Start = $startId
            }

            # Loss while child is unclosed -> Blocked and NOT yet eligible for reconciliation
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                -Data (New-ObservationPayload -Fixture $f -Kind 'Loss' -Launch $null)

            $blockedOpen = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open
            $blockedOpen.Disposition | Should -BeExactly 'Blocked'
            $blockedOpen.Loss | Should -BeTrue

            {
                Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                    Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = [long]2; ExpectedRoles = $f.Roles
                }
            } | Should -Throw -ErrorId 'PilotHostAdmissionBlocked*'

            $ineligiblePreview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $ineligiblePreview.EligibleForReconciliation | Should -BeFalse
            $ineligibleAuth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $ineligiblePreview
            { Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $ineligibleAuth } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityReconciliationDenied*'

            # Bind & positively exit the launched child -> still Blocked, now EligibleForReconciliation
            $launch = @{
                Binding = $slotBinding; Start = $startId
                Child = [guid]::NewGuid(); Created = [DateTime]::UtcNow.ToFileTimeUtc()
            }
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                -Data (New-ObservationPayload -Fixture $f -Kind 'ChildBound' -Launch $launch)
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                -Data (New-ObservationPayload -Fixture $f -Kind 'PositiveExit' -Launch $launch)

            $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $preview.EligibleForReconciliation | Should -BeTrue
            $usedAuthId = [guid]::NewGuid()
            $auth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview -AuthorizationId $usedAuthId
            $null = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $auth

            $idle = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open
            $idle.Disposition | Should -BeExactly 'Idle'

            # Next attempt starts cleanly, and replaying the prior AuthorizationId is denied
            $f.Run = [guid]::NewGuid()
            $f.Attempt = [guid]::NewGuid()
            $f.Epoch = [long]2
            $nextStart = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }
            $f.Session = $nextStart.AttemptSession
            $nextPreview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $replayedAuth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $nextPreview -AuthorizationId $usedAuthId
            { Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $replayedAuth } |
                Should -Throw -ErrorId 'PilotHostAdmissionReplay*'
        }

        It 'detects coherent filesystem rollback of journal and witness while Registry anchor is ahead' {
            $f = New-AnchoredStoreFixture
            $journalPath = Join-Path $f.Root 'admission.journal'
            $witnessPath = Join-Path $f.Root 'admission.witness'

            # Snapshot the initial Genesis Idle bytes (preserving original FileIds later via overwrite)
            $idleJournalBytes = [IO.File]::ReadAllBytes($journalPath)
            $idleWitnessBytes = [IO.File]::ReadAllBytes($witnessPath)

            # Advance anchored lifecycle and reconcile back to Idle at a higher sequence
            $started = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }
            $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $auth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview
            $rec = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $auth
            $rec.Sequence | Should -Be 2

            # Coherently overwrite existing journal and witness files back to sequence 0 Idle snapshot
            [IO.File]::WriteAllBytes($journalPath, $idleJournalBytes)
            [IO.File]::WriteAllBytes($witnessPath, $idleWitnessBytes)

            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityAnchorMismatch*'
            { Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityAnchorMismatch*'
            (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Sequence | Should -Be 2
        }

        It 'detects ahead-of-anchor filesystem journal and never auto-syncs the Registry anchor' {
            $f = New-AnchoredStoreFixture
            # Bypass wrapper and advance store directly to Sequence 1
            $directStart = Start-CtsPilotHostAdmissionAttempt `
                -Enrollment $f.Enrollment -Run $f.Run -Attempt $f.Attempt -Epoch $f.Epoch `
                -ExpectedRoles $f.Roles -RequireAdminOwner:$false
            $directStart.Sequence | Should -Be 1
            (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Sequence | Should -Be 0

            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityAnchorMismatch*'
            { Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityAnchorMismatch*'

            # Anchor must remain untouched at Sequence 0
            $anchorAfter = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $anchorAfter.Sequence | Should -Be 0
            $anchorAfter.Pending | Should -BeNullOrEmpty
        }

        It 'blocks operations when anchor Pending intent is set and recovers only via signed reconciliation' {
            # Scenario A: Pending set before journal mutation on an occupied store
            $f = New-AnchoredStoreFixture
            $started = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }
            $f.Session = $started.AttemptSession

            $anchorBefore = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $pendingBlob = @{}
            foreach ($k in $anchorBefore.Keys) { $pendingBlob[$k] = $anchorBefore[$k] }
            $pendingBlob['Pending'] = @{
                Operation            = 'Reserve'
                ExpectedFromSequence = [long]$anchorBefore.Sequence
                ExpectedFromHash     = [string]$anchorBefore.TailHash
                StartedUtc           = [DateTime]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
            }
            Write-TestAnchorRaw -AnchorPath $f.AnchorPath -Blob $pendingBlob

            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityPendingUncertain*'
            {
                Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Reserve `
                    -AttemptSession $f.Session -Data (New-BindingForSlot -Fixture $f -Slot 0)
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityPendingUncertain*'

            $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $preview.AnchorPending | Should -Not -BeNullOrEmpty
            $auth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview
            $rec = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $auth
            $rec.ClearedPendingState | Should -BeTrue

            $openedAfter = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open
            $openedAfter.Disposition | Should -BeExactly 'Idle'
            (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Pending | Should -BeNullOrEmpty

            # Scenario B: Pending set on Start and journal advanced (simulating crash after journal write, before anchor settle)
            $f2 = New-AnchoredStoreFixture
            $anchor0 = Read-TestAnchorRaw -AnchorPath $f2.AnchorPath
            $pendingStart = @{}
            foreach ($k in $anchor0.Keys) { $pendingStart[$k] = $anchor0[$k] }
            $pendingStart['Pending'] = @{
                Operation            = 'Start'
                ExpectedFromSequence = [long]$anchor0.Sequence
                ExpectedFromHash     = [string]$anchor0.TailHash
                StartedUtc           = [DateTime]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
            }
            Write-TestAnchorRaw -AnchorPath $f2.AnchorPath -Blob $pendingStart
            $null = Start-CtsPilotHostAdmissionAttempt `
                -Enrollment $f2.Enrollment -Run $f2.Run -Attempt $f2.Attempt -Epoch $f2.Epoch `
                -ExpectedRoles $f2.Roles -RequireAdminOwner:$false

            { Invoke-CtsPilotAnchoredAdmission -Binding $f2.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityPendingUncertain*'

            $preview2 = Get-CtsPilotAnchoredReconciliationPreview -Binding $f2.Binding
            $preview2.FrozenSequence | Should -Be 1
            $preview2.AnchorSequence | Should -Be 0
            $auth2 = New-SignedAuthorizationFromPreview -Signer $f2.Signer -Preview $preview2
            $rec2 = Resolve-CtsPilotAuthorizedReconciliation -Binding $f2.Binding -Authorization $auth2
            $rec2.ClearedPendingState | Should -BeTrue
            $rec2.Sequence | Should -Be 2
            (Invoke-CtsPilotAnchoredAdmission -Binding $f2.Binding -Operation Open).Disposition | Should -BeExactly 'Idle'
        }

        It 'rejects tampered EnrollmentReceipt, binding hashes, and replaced store files or directory' {
            $f = New-AnchoredStoreFixture

            # Mutate EnrollmentReceiptSha256
            $badReceiptHash = $f.Binding.Clone()
            $badReceiptHash.EnrollmentReceiptSha256 = Flip-FirstHexChar $f.Binding.EnrollmentReceiptSha256
            { Invoke-CtsPilotAnchoredAdmission -Binding $badReceiptHash -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityBindingMismatch*'

            # Mutate AuthorityBindingSha256
            $badBindingHash = $f.Binding.Clone()
            $badBindingHash.AuthorityBindingSha256 = Flip-FirstHexChar $f.Binding.AuthorityBindingSha256
            { Invoke-CtsPilotAnchoredAdmission -Binding $badBindingHash -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityBindingMismatch*'

            # Mutate StoreEnrollment.JournalReceipt.FileId (detected by EnrollmentReceiptSha256 mismatch)
            $badEnrollment = $f.Binding.Clone()
            $badEnrollment.StoreEnrollment = [Cts.Pilot.HostAdmission.Engine]::Enrollment($f.Binding.StoreEnrollment)
            $badEnrollment.StoreEnrollment.JournalReceipt.FileId = Flip-FirstHexChar $badEnrollment.StoreEnrollment.JournalReceipt.FileId
            { Invoke-CtsPilotAnchoredAdmission -Binding $badEnrollment -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityBindingMismatch*'

            # Recompute binding hashes over mutated EnrollmentReceipt -> still caught against DPAPI anchor
            $recomputedBinding = $f.Binding.Clone()
            $recomputedEnrollment = [Cts.Pilot.HostAdmission.Engine]::Enrollment($f.Binding.StoreEnrollment)
            $recomputedEnrollment.EnrollmentReceipt.FileId = Flip-FirstHexChar $recomputedEnrollment.EnrollmentReceipt.FileId
            $recomputedBinding.StoreEnrollment = $recomputedEnrollment
            $recomputedReceiptSha = ConvertTo-CtsPilotEnrollmentReceiptSha256 -ValidatedEnrollment $recomputedEnrollment
            $recomputedBinding.EnrollmentReceiptSha256 = $recomputedReceiptSha
            $recomputedBinding.AuthorityBindingSha256 = ConvertTo-CtsPilotAuthorityBindingSha256 `
                -ValidatedEnrollment $recomputedEnrollment `
                -EnrollmentReceiptSha256 $recomputedReceiptSha `
                -RegistryAnchorPath $recomputedBinding.RegistryAnchorPath `
                -AuthorityPublicKeySha256 $recomputedBinding.AuthorityPublicKeySha256 `
                -RequireMachineScope $recomputedBinding.RequireMachineScope `
                -StrictVolumeRootAcl $recomputedBinding.StrictVolumeRootAcl
            { Invoke-CtsPilotAnchoredAdmission -Binding $recomputedBinding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityBindingMismatch*'

            # Replace admission.journal file on disk (leaf FileId mismatch under native custody -> StoreUnavailable)
            $journalPath = Join-Path $f.Root 'admission.journal'
            $backupPath = Join-Path $f.Root 'journal.bak'
            $origAcl = Get-TestFileAcl -Path $journalPath
            [IO.File]::Move($journalPath, $backupPath)
            [IO.File]::Copy($backupPath, $journalPath)
            Set-TestFileAcl -Path $journalPath -Acl $origAcl
            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionStoreUnavailable*'

            # Replace store root directory while moving original leaves back (RootReceipt DirectoryFileId mismatch -> CustodyMismatch)
            $fDir = New-AnchoredStoreFixture
            $movedDir = New-WrapperScratchDir -Prefix 'moved'
            [IO.Directory]::Delete($movedDir, $true)
            [IO.Directory]::Move($fDir.Root, $movedDir)
            $null = [IO.Directory]::CreateDirectory($fDir.Root)
            $dirAcl = [Security.AccessControl.DirectorySecurity]::new()
            $dirAcl.SetAccessRuleProtection($true, $false)
            foreach ($principal in @(
                    $script:CurrentUserSid,
                    [Security.Principal.SecurityIdentifier]::new('S-1-5-18'),
                    [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))) {
                $dirAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                        $principal, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
            }
            Set-TestDirectoryAcl -Path $fDir.Root -Acl $dirAcl
            foreach ($leaf in @('admission.enrollment', 'admission.journal', 'admission.witness')) {
                [IO.File]::Move((Join-Path $movedDir $leaf), (Join-Path $fDir.Root $leaf))
            }
            { Invoke-CtsPilotAnchoredAdmission -Binding $fDir.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionCustodyMismatch*'
        }

        It 'clears Pending cleanly if underlying store rejects an invalid pre-write mutation' {
            $f = New-AnchoredStoreFixture
            $started = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }

            {
                Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                    Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = [long]2; ExpectedRoles = $f.Roles
                }
            } | Should -Throw -ErrorId 'PilotHostAdmissionBlocked*'

            $anchorAfter = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $anchorAfter.Sequence | Should -Be 1
            $anchorAfter.Pending | Should -BeNullOrEmpty
        }

        It 'restores Pending to $null on pre-write PilotHostAdmissionReplay during settled Resolve-CtsPilotAuthorizedReconciliation' {
            $f = New-AnchoredStoreFixture
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }

            $authId1 = [guid]::NewGuid()
            $preview1 = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $auth1 = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview1 -AuthorizationId $authId1
            $rec1 = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $auth1
            $rec1.Status | Should -BeExactly 'Reconciled'
            (Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open).Disposition | Should -BeExactly 'Idle'

            # Trigger a second blocked attempt
            $f.Run = [guid]::NewGuid()
            $f.Attempt = [guid]::NewGuid()
            $f.Epoch = [long]2
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                -Data (New-ObservationPayload -Fixture $f -Kind 'Loss' -Launch $null)
            (Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open).Disposition | Should -BeExactly 'Blocked'

            $preview2 = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $preview2.EligibleForReconciliation | Should -BeTrue
            $replayedAuth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview2 -AuthorizationId $authId1

            { Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $replayedAuth } |
                Should -Throw -ErrorId 'PilotHostAdmissionReplay*'

            # Anchor must not be stranded on Pending = Reconcile
            $anchorAfterReplay = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            ($null -eq $anchorAfterReplay.Pending) | Should -BeTrue
            $anchorAfterReplay.Sequence | Should -Be ([long]$preview2.FrozenSequence)

            # Retrying with a fresh AuthorizationId succeeds cleanly to Idle
            $authId2 = [guid]::NewGuid()
            $freshAuth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview2 -AuthorizationId $authId2
            $rec2 = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $freshAuth
            $rec2.Status | Should -BeExactly 'Reconciled'
            $rec2.ClearedPendingState | Should -BeFalse
            ($null -eq (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Pending) | Should -BeTrue
            (Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open).Disposition | Should -BeExactly 'Idle'
        }

        It 'restores prior Pending = Start without corrupting ExpectedFromSequence on pre-write PilotHostAdmissionReplay' {
            $f = New-AnchoredStoreFixture
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }

            $authId1 = [guid]::NewGuid()
            $preview1 = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $auth1 = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview1 -AuthorizationId $authId1
            $null = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $auth1

            # Create ahead-of-anchor state: Anchor.Sequence = 2 with Pending = Start, ExpectedFromSequence = 2 while Journal.Sequence = 3
            $anchorSettled = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $anchorSeq = [long]$anchorSettled.Sequence
            $anchorTail = [string]$anchorSettled.TailHash
            $pendingStartBlob = @{}
            foreach ($k in $anchorSettled.Keys) { $pendingStartBlob[$k] = $anchorSettled[$k] }
            $pendingStartBlob['Pending'] = @{
                Operation            = 'Start'
                ExpectedFromSequence = $anchorSeq
                ExpectedFromHash     = $anchorTail
                StartedUtc           = [DateTime]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
            }
            Write-TestAnchorRaw -AnchorPath $f.AnchorPath -Blob $pendingStartBlob

            $f.Run = [guid]::NewGuid()
            $f.Attempt = [guid]::NewGuid()
            $f.Epoch = [long]2
            $directStart = Start-CtsPilotHostAdmissionAttempt `
                -Enrollment $f.Enrollment -Run $f.Run -Attempt $f.Attempt -Epoch $f.Epoch `
                -ExpectedRoles $f.Roles -RequireAdminOwner:$false
            $directStart.Sequence | Should -Be ($anchorSeq + 1L)

            $preview2 = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $preview2.FrozenSequence | Should -Be ($anchorSeq + 1L)
            $preview2.AnchorSequence | Should -Be $anchorSeq
            $replayedAuth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview2 -AuthorizationId $authId1

            { Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $replayedAuth } |
                Should -Throw -ErrorId 'PilotHostAdmissionReplay*'

            # Prior Pending = Start must be restored intact with ExpectedFromSequence matching anchor Sequence (not FrozenSequence)
            $anchorAfterReplay = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $anchorAfterReplay.Sequence | Should -Be $anchorSeq
            $anchorAfterReplay.Pending | Should -Not -BeNullOrEmpty
            $anchorAfterReplay.Pending.Operation | Should -BeExactly 'Start'
            ([long]$anchorAfterReplay.Pending.ExpectedFromSequence) | Should -Be $anchorSeq
            ([long]$anchorAfterReplay.Pending.ExpectedFromSequence) | Should -Not -Be ([long]$preview2.FrozenSequence)
            $anchorAfterReplay.Pending.ExpectedFromHash | Should -BeExactly $anchorTail

            # Retrying with a fresh signed AuthorizationId settles cleanly and clears Pending
            $authId2 = [guid]::NewGuid()
            $freshAuth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview2 -AuthorizationId $authId2
            $rec2 = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $freshAuth
            $rec2.Status | Should -BeExactly 'Reconciled'
            $rec2.ClearedPendingState | Should -BeTrue
            $rec2.Sequence | Should -Be ($preview2.FrozenSequence + 1L)
            ($null -eq (Read-TestAnchorRaw -AnchorPath $f.AnchorPath).Pending) | Should -BeTrue
            (Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open).Disposition | Should -BeExactly 'Idle'
        }

        It 'recovers deterministically when a crash occurs after Resolve-CtsPilotHostAdmissionReconciliation commits Idle while Pending = Reconcile remains' {
            $f = New-AnchoredStoreFixture
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }

            $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $authId = [guid]::NewGuid()
            $auth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $preview -AuthorizationId $authId
            $anchorBefore = Read-TestAnchorRaw -AnchorPath $f.AnchorPath

            # Simulate post-commit crash window: journal advances to Idle at TargetFrozenSequence + 1 while anchor retains Pending = Reconcile
            $storeAuth = @{
                Purpose          = 'ReconcileHostAdmission'
                AuthorizationId  = ([guid]$auth.AuthorizationId).ToString('D')
                StoreId          = ([guid]$preview.StoreId).ToString('D')
                HostInstallation = ([guid]$preview.HostInstallation).ToString('D')
                SupervisorPin    = ([guid]$preview.SupervisorPin).ToString('D')
                Run              = ([guid]$preview.Run).ToString('D')
                Attempt          = ([guid]$preview.Attempt).ToString('D')
                Epoch            = [long]$preview.Epoch
                FrozenSequence   = [long]$preview.FrozenSequence
                FrozenTailHash   = [string]$preview.FrozenTailHash
                EvidenceDigest   = [string]$preview.EvidenceDigest
            }
            $directRec = Resolve-CtsPilotHostAdmissionReconciliation `
                -Enrollment $f.Enrollment `
                -Authorization $storeAuth `
                -RequireAdminOwner:$false `
                -ExpectedMinSequence ([long]$preview.FrozenSequence) `
                -ExpectedTailHash ([string]$preview.FrozenTailHash)
            $directRec.Sequence | Should -Be ([long]$preview.FrozenSequence + 1L)

            $pendingReconcileBlob = @{}
            foreach ($k in $anchorBefore.Keys) { $pendingReconcileBlob[$k] = $anchorBefore[$k] }
            $pendingReconcileBlob['Pending'] = @{
                Operation             = 'Reconcile'
                ExpectedFromSequence  = [long]$anchorBefore.Sequence
                ExpectedFromHash      = [string]$anchorBefore.TailHash
                StartedUtc            = [DateTime]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
                TargetAuthorizationId = $storeAuth.AuthorizationId
                TargetRun             = $storeAuth.Run
                TargetAttempt         = $storeAuth.Attempt
                TargetEpoch           = [long]$storeAuth.Epoch
                TargetFrozenSequence  = [long]$preview.FrozenSequence
                TargetFrozenTailHash  = [string]$preview.FrozenTailHash
                TargetEvidenceDigest  = [string]$preview.EvidenceDigest
            }
            Write-TestAnchorRaw -AnchorPath $f.AnchorPath -Blob $pendingReconcileBlob

            # (a) Start still fails closed with PendingUncertain
            {
                Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                    Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = [long]2; ExpectedRoles = $f.Roles
                }
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityPendingUncertain*'

            # (b) Preview reports PendingReconcileCommitted = $true and matching target metadata
            $committedPreview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $committedPreview.PendingReconcileCommitted | Should -BeTrue
            $committedPreview.TargetAuthorizationId | Should -BeExactly $storeAuth.AuthorizationId
            $committedPreview.Run | Should -BeExactly $storeAuth.Run
            $committedPreview.Attempt | Should -BeExactly $storeAuth.Attempt
            ([long]$committedPreview.Epoch) | Should -Be ([long]$storeAuth.Epoch)
            ([long]$committedPreview.FrozenSequence) | Should -Be ([long]$preview.FrozenSequence)
            $committedPreview.FrozenTailHash | Should -BeExactly ([string]$preview.FrozenTailHash)
            $committedPreview.EvidenceDigest | Should -BeExactly ([string]$preview.EvidenceDigest)

            # (c) Different AuthorizationId or tampered signature fails closed without clearing Pending
            $differentAuth = New-SignedAuthorizationFromPreview -Signer $f.Signer -Preview $committedPreview -AuthorizationId ([guid]::NewGuid())
            { Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $differentAuth } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityReconciliationDenied*'

            $anchorStillPending1 = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $anchorStillPending1.Pending | Should -Not -BeNullOrEmpty
            $anchorStillPending1.Pending.Operation | Should -BeExactly 'Reconcile'
            $anchorStillPending1.Sequence | Should -Be ([long]$anchorBefore.Sequence)

            $tamperedAuth = $auth.Clone()
            $tamperedAuth.SignatureBase64 = [Convert]::ToBase64String([byte[]](1..64))
            { Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $tamperedAuth } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthoritySignatureInvalid*'

            $anchorStillPending2 = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            $anchorStillPending2.Pending | Should -Not -BeNullOrEmpty
            $anchorStillPending2.Pending.Operation | Should -BeExactly 'Reconcile'
            $anchorStillPending2.Sequence | Should -Be ([long]$anchorBefore.Sequence)

            # (d) Exact matching signed authorization settles the anchor and allows subsequent Start
            $settled = Resolve-CtsPilotAuthorizedReconciliation -Binding $f.Binding -Authorization $auth
            $settled.Status | Should -BeExactly 'Reconciled'
            $settled.ClearedPendingState | Should -BeTrue
            $settled.Sequence | Should -Be ([long]$preview.FrozenSequence + 1L)
            $settled.AuthorityAnchorSequence | Should -Be ([long]$preview.FrozenSequence + 1L)

            $anchorSettled = Read-TestAnchorRaw -AnchorPath $f.AnchorPath
            ($null -eq $anchorSettled.Pending) | Should -BeTrue
            $anchorSettled.Sequence | Should -Be ([long]$preview.FrozenSequence + 1L)

            $nextStart = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = [guid]::NewGuid(); Attempt = [guid]::NewGuid(); Epoch = [long]2; ExpectedRoles = $f.Roles
            }
            $nextStart.Sequence | Should -Be ([long]$preview.FrozenSequence + 2L)
        }

        It 'rejects malformed Pending = Reconcile anchor state fail-closed (<Case>)' -TestCases @(
            @{ Case = 'missing TargetFrozenSequence' }
            @{ Case = 'negative TargetFrozenSequence' }
            @{ Case = 'TargetFrozenSequence below ExpectedFromSequence' }
            @{ Case = 'missing TargetAuthorizationId' }
            @{ Case = 'malformed TargetAuthorizationId' }
        ) {
            param($Case)
            $f = New-AnchoredStoreFixture
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }
            $preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding
            $anchor = Read-TestAnchorRaw -AnchorPath $f.AnchorPath

            $pending = @{
                Operation             = 'Reconcile'
                ExpectedFromSequence  = [long]$anchor.Sequence
                ExpectedFromHash      = [string]$anchor.TailHash
                StartedUtc            = [DateTime]::UtcNow.ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
                TargetAuthorizationId = [guid]::NewGuid().ToString('D')
                TargetRun             = [string]$preview.Run
                TargetAttempt         = [string]$preview.Attempt
                TargetEpoch           = [long]$preview.Epoch
                TargetFrozenSequence  = [long]$preview.FrozenSequence
                TargetFrozenTailHash  = [string]$preview.FrozenTailHash
                TargetEvidenceDigest  = [string]$preview.EvidenceDigest
            }
            switch ($Case) {
                'missing TargetFrozenSequence' { $pending.Remove('TargetFrozenSequence') }
                'negative TargetFrozenSequence' { $pending['TargetFrozenSequence'] = -1L }
                'TargetFrozenSequence below ExpectedFromSequence' {
                    $pending['ExpectedFromSequence'] = 2L
                    $pending['TargetFrozenSequence'] = 1L
                }
                'missing TargetAuthorizationId' { $pending.Remove('TargetAuthorizationId') }
                'malformed TargetAuthorizationId' { $pending['TargetAuthorizationId'] = 'not-a-valid-guid' }
            }

            $corruptBlob = @{}
            foreach ($k in $anchor.Keys) { $corruptBlob[$k] = $anchor[$k] }
            $corruptBlob['Pending'] = $pending
            Write-TestAnchorRaw -AnchorPath $f.AnchorPath -Blob $corruptBlob

            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityCorruptAnchor*'
            { Get-CtsPilotAnchoredReconciliationPreview -Binding $f.Binding } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityCorruptAnchor*'
        }

        It 'fails closed with MutexAbandoned on abandoned anchor mutex without hanging and releases cleanly' {
            $f = New-AnchoredStoreFixture
            $abandonedMutex = [Cts.Pilot.TestHelpers.MutexAbandoner]::AbandonAnchorMutexOnExitedThread(
                [Cts.Pilot.HostAdmission.Authority.AuthorityEngine], $f.AnchorPath, $false)
            $script:OwnedMutexes.Add($abandonedMutex)

            { Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityMutexAbandoned*'

            # Wrapper released the mutex in catch(AbandonedMutexException), so subsequent Open succeeds without hanging
            $opened = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open
            $opened.Disposition | Should -BeExactly 'Idle'
        }
    }

    Context '4. Non-export & Preserved Live Refusals' {
        It 'does not export any PilotHostAdmissionWrapper functions from CtsReliability.psm1' {
            $exported = $script:ProductModule.ExportedCommands
            foreach ($fnName in $script:WrapperFunctionNames) {
                $exported.ContainsKey($fnName) | Should -BeFalse -Because "$fnName must remain internal"
            }
            $moduleText = [IO.File]::ReadAllText($script:ModulePath)
            foreach ($fnName in $script:WrapperFunctionNames) {
                $moduleText | Should -Not -Match ([regex]::Escape("'" + $fnName + "'"))
            }
        }

        It 'preserves existing live execution refusals' {
            InModuleScope CtsReliability {
                foreach ($op in @('Admit', 'ServerDispatch', 'ClientDispatch', 'CreateWorker')) {
                    { Request-CtsPilotFiniteHostOperation -Operation $op } |
                        Should -Throw -ErrorId 'PilotSupervisorUnavailable*'
                }
                { Request-CtsPilotFiniteGuestOperation -Operation 'LaunchGuardian' } |
                    Should -Throw -ErrorId 'PilotGuestReservationUnavailable*'
                { Assert-CtsFinitePilotExecutionSupported } |
                    Should -Throw -ErrorId 'ExecutionUnsupported*'

                $dummyApproval = [pscustomobject]@{
                    ServerVMName  = 'ctsRel-A'
                    ClientVMName  = 'ctsRel-B'
                    ServerAddress = '192.168.1.1'
                    ClientAddress = '192.168.1.2'
                }
                $cred = [pscredential]::new('test', [Security.SecureString]::new())
                {
                    Invoke-CtsFinitePilotRun `
                        -Approval $dummyApproval `
                        -ReferenceSnapshotPath 'C:\ref' `
                        -ReferenceSnapshotId 'ref' `
                        -CurrentSnapshotPath 'C:\cur' `
                        -Credential $cred `
                        -Apply
                } | Should -Throw -ErrorId 'ExecutionUnsupported*'
            }
        }
    }

    Context '5. Persisted CNG Authority Signer (Slice 3B-1)' {
        It 'creates non-exportable persisted CNG key with protected ACL, survives Dispose() + reopen, and removes cleanly' {
            $kn = New-TrackedPersistedKeyName
            $signer = New-TrackedPersistedSigner -KeyName $kn

            $signer.IsDisposed | Should -BeFalse
            $signer.Algorithm | Should -BeExactly 'ECDSA_P256_SHA256'
            $signer.KeyCustodyBoundary | Should -BeExactly 'PersistedCngKeyStorageProvider'
            $signer.KeyName | Should -BeExactly $kn
            $signer.RequireMachineScope | Should -BeFalse
            $signer.PublicKeyHex | Should -MatchExactly '\A04[0-9A-F]{128}\z'
            $signer.PublicKeySha256 | Should -MatchExactly '\A[0-9A-F]{64}\z'

            $origHex = $signer.PublicKeyHex
            $origSha = $signer.PublicKeySha256

            # Verify raw CngKey properties: ExportPolicy == None, non-exportable, protected ACL with SYSTEM/Administrators/CurrentUser
            $rawKey = [System.Security.Cryptography.CngKey]::Open(
                $kn,
                [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                [System.Security.Cryptography.CngKeyOpenOptions]::None
            )
            try {
                $rawKey.ExportPolicy | Should -Be ([System.Security.Cryptography.CngExportPolicies]::None)
                { $rawKey.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob) } | Should -Throw

                $prop = $rawKey.GetProperty('Security Descr', [System.Security.Cryptography.CngPropertyOptions](1 -bor 4))
                $sd = [System.Security.AccessControl.RawSecurityDescriptor]::new($prop.GetValue(), 0)
                ($sd.ControlFlags -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclPresent) | Should -Not -Be 0
                ($sd.ControlFlags -band [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) | Should -Not -Be 0
                $sd.Owner.Value | Should -BeExactly $script:CurrentUserSid.Value

                $actualSids = [System.Collections.Generic.List[string]]::new()
                foreach ($ace in $sd.DiscretionaryAcl) {
                    $ace.AceType | Should -Be ([System.Security.AccessControl.AceType]::AccessAllowed)
                    $ace.IsCallback | Should -BeFalse
                    $actualSids.Add($ace.SecurityIdentifier.Value)
                }
                $expectedSids = @('S-1-5-18', 'S-1-5-32-544')
                if ($script:CurrentUserSid.Value -notin $expectedSids) {
                    $expectedSids += $script:CurrentUserSid.Value
                }
                ($actualSids | Sort-Object -Unique) | Should -BeExactly ($expectedSids | Sort-Object -Unique)
            }
            finally {
                $rawKey.Dispose()
            }

            # Disposing signer closes handle without deleting persisted CNG key
            $signer.Dispose()
            $signer.IsDisposed | Should -BeTrue
            [System.Security.Cryptography.CngKey]::Exists(
                $kn,
                [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                [System.Security.Cryptography.CngKeyOpenOptions]::None) | Should -BeTrue

            # Reopen and sign/verify
            $reopened = Open-CtsPilotPersistedAuthoritySigner -KeyName $kn -RequireMachineScope:$false
            $script:OwnedSigners.Add($reopened)
            $reopened.KeyCustodyBoundary | Should -BeExactly 'PersistedCngKeyStorageProvider'
            $reopened.KeyName | Should -BeExactly $kn
            $reopened.PublicKeyHex | Should -BeExactly $origHex
            $reopened.PublicKeySha256 | Should -BeExactly $origSha

            $ids = @{
                AuthorizationId  = [guid]::NewGuid()
                StoreId          = [guid]::NewGuid()
                HostInstallation = [guid]::NewGuid()
                SupervisorPin    = [guid]::NewGuid()
                Run              = [guid]::NewGuid()
                Attempt          = [guid]::NewGuid()
                Epoch            = [long]1
                FrozenSequence   = [long]4
                FrozenTailHash   = 'A' * 64
                EvidenceDigest   = 'B' * 64
            }
            $auth = New-CtsPilotSignedReconciliation -Signer $reopened @ids
            $auth.AuthorityCustodyBoundary | Should -BeExactly 'PersistedCngKeyStorageProvider'
            (Test-CtsPilotSignedReconciliation `
                -Authorization $auth `
                -ExpectedPublicKeySha256 $origSha `
                -ExpectedStoreId $ids.StoreId `
                -ExpectedHostInstallation $ids.HostInstallation `
                -ExpectedSupervisorPin $ids.SupervisorPin `
                -ExpectedRun $ids.Run `
                -ExpectedAttempt $ids.Attempt `
                -ExpectedEpoch $ids.Epoch `
                -ExpectedFrozenSequence $ids.FrozenSequence `
                -ExpectedFrozenTailHash $ids.FrozenTailHash `
                -ExpectedEvidenceDigest $ids.EvidenceDigest) | Should -BeTrue

            $reopened.Dispose()
            Remove-CtsPilotPersistedAuthoritySigner -KeyName $kn -RequireMachineScope:$false
            [System.Security.Cryptography.CngKey]::Exists(
                $kn,
                [System.Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider,
                [System.Security.Cryptography.CngKeyOpenOptions]::None) | Should -BeFalse
            { Open-CtsPilotPersistedAuthoritySigner -KeyName $kn -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityKeyMissing*'
        }

        It 'signs and verifies with persisted CNG keys bidirectionally across PowerShell 5.1 and 7+' {
            $ids = @{
                AuthorizationId  = [guid]::NewGuid().ToString('D')
                StoreId          = [guid]::NewGuid().ToString('D')
                HostInstallation = [guid]::NewGuid().ToString('D')
                SupervisorPin    = [guid]::NewGuid().ToString('D')
                Run              = [guid]::NewGuid().ToString('D')
                Attempt          = [guid]::NewGuid().ToString('D')
                Epoch            = [long]3
                FrozenSequence   = [long]6
                FrozenTailHash   = '1234567890ABCDEF' * 4
                EvidenceDigest   = 'FEDCBA0987654321' * 4
            }

            # Direction 1: create persisted key in current edition, open + sign in other edition, verify in current edition
            $kn1 = New-TrackedPersistedKeyName
            $s1 = New-TrackedPersistedSigner -KeyName $kn1
            $sha1 = $s1.PublicKeySha256
            $s1.Dispose()

            $childOpenAndSign = @'
$ErrorActionPreference = 'Stop'
. $env:CTS_WRAPPER_PATH
Initialize-CtsPilotHostAdmissionAuthority
$inputs = $env:CTS_SIGN_INPUT_JSON | ConvertFrom-Json
$signer = Open-CtsPilotPersistedAuthoritySigner -KeyName $env:CTS_KEY_NAME -RequireMachineScope:$false
try {
    $auth = New-CtsPilotSignedReconciliation `
        -Signer $signer `
        -AuthorizationId ([guid]$inputs.AuthorizationId) `
        -StoreId ([guid]$inputs.StoreId) `
        -HostInstallation ([guid]$inputs.HostInstallation) `
        -SupervisorPin ([guid]$inputs.SupervisorPin) `
        -Run ([guid]$inputs.Run) `
        -Attempt ([guid]$inputs.Attempt) `
        -Epoch ([long]$inputs.Epoch) `
        -FrozenSequence ([long]$inputs.FrozenSequence) `
        -FrozenTailHash ([string]$inputs.FrozenTailHash) `
        -EvidenceDigest ([string]$inputs.EvidenceDigest)
    $auth | ConvertTo-Json -Compress
}
finally {
    $signer.Dispose()
}
'@
            $auth1Json = Invoke-ChildEditionScript -Executable $script:OtherEditionExe -ScriptText $childOpenAndSign -Use3b1Scratch -Environment @{
                CTS_WRAPPER_PATH    = $script:WrapperPath
                CTS_KEY_NAME        = $kn1
                CTS_SIGN_INPUT_JSON = ($ids | ConvertTo-Json -Compress)
            }
            $parsed1 = $auth1Json | ConvertFrom-Json
            $auth1 = @{
                Purpose          = [string]$parsed1.Purpose
                AuthorizationId  = [string]$parsed1.AuthorizationId
                StoreId          = [string]$parsed1.StoreId
                HostInstallation = [string]$parsed1.HostInstallation
                SupervisorPin    = [string]$parsed1.SupervisorPin
                Run              = [string]$parsed1.Run
                Attempt          = [string]$parsed1.Attempt
                Epoch            = [long]$parsed1.Epoch
                FrozenSequence   = [long]$parsed1.FrozenSequence
                FrozenTailHash   = [string]$parsed1.FrozenTailHash
                EvidenceDigest   = [string]$parsed1.EvidenceDigest
                PublicKeyHex     = [string]$parsed1.PublicKeyHex
                PublicKeySha256  = [string]$parsed1.PublicKeySha256
                SignatureBase64  = [string]$parsed1.SignatureBase64
            }
            (Test-CtsPilotSignedReconciliation `
                -Authorization $auth1 `
                -ExpectedPublicKeySha256 $sha1 `
                -ExpectedStoreId ([guid]$ids.StoreId) `
                -ExpectedHostInstallation ([guid]$ids.HostInstallation) `
                -ExpectedSupervisorPin ([guid]$ids.SupervisorPin) `
                -ExpectedRun ([guid]$ids.Run) `
                -ExpectedAttempt ([guid]$ids.Attempt) `
                -ExpectedEpoch ([long]$ids.Epoch) `
                -ExpectedFrozenSequence ([long]$ids.FrozenSequence) `
                -ExpectedFrozenTailHash $ids.FrozenTailHash `
                -ExpectedEvidenceDigest $ids.EvidenceDigest) | Should -BeTrue

            # Direction 2: create persisted key + sign in other edition, open + verify + re-sign in current edition, verify in other edition
            $kn2 = New-TrackedPersistedKeyName
            $childCreateAndSign = @'
$ErrorActionPreference = 'Stop'
. $env:CTS_WRAPPER_PATH
Initialize-CtsPilotHostAdmissionAuthority
$inputs = $env:CTS_SIGN_INPUT_JSON | ConvertFrom-Json
$signer = New-CtsPilotPersistedAuthoritySigner -KeyName $env:CTS_KEY_NAME -RequireMachineScope:$false
try {
    $auth = New-CtsPilotSignedReconciliation `
        -Signer $signer `
        -AuthorizationId ([guid]$inputs.AuthorizationId) `
        -StoreId ([guid]$inputs.StoreId) `
        -HostInstallation ([guid]$inputs.HostInstallation) `
        -SupervisorPin ([guid]$inputs.SupervisorPin) `
        -Run ([guid]$inputs.Run) `
        -Attempt ([guid]$inputs.Attempt) `
        -Epoch ([long]$inputs.Epoch) `
        -FrozenSequence ([long]$inputs.FrozenSequence) `
        -FrozenTailHash ([string]$inputs.FrozenTailHash) `
        -EvidenceDigest ([string]$inputs.EvidenceDigest)
    $auth | ConvertTo-Json -Compress
}
finally {
    $signer.Dispose()
}
'@
            $auth2Json = Invoke-ChildEditionScript -Executable $script:OtherEditionExe -ScriptText $childCreateAndSign -Use3b1Scratch -Environment @{
                CTS_WRAPPER_PATH    = $script:WrapperPath
                CTS_KEY_NAME        = $kn2
                CTS_SIGN_INPUT_JSON = ($ids | ConvertTo-Json -Compress)
            }
            $parsed2 = $auth2Json | ConvertFrom-Json
            $auth2 = @{
                Purpose          = [string]$parsed2.Purpose
                AuthorizationId  = [string]$parsed2.AuthorizationId
                StoreId          = [string]$parsed2.StoreId
                HostInstallation = [string]$parsed2.HostInstallation
                SupervisorPin    = [string]$parsed2.SupervisorPin
                Run              = [string]$parsed2.Run
                Attempt          = [string]$parsed2.Attempt
                Epoch            = [long]$parsed2.Epoch
                FrozenSequence   = [long]$parsed2.FrozenSequence
                FrozenTailHash   = [string]$parsed2.FrozenTailHash
                EvidenceDigest   = [string]$parsed2.EvidenceDigest
                PublicKeyHex     = [string]$parsed2.PublicKeyHex
                PublicKeySha256  = [string]$parsed2.PublicKeySha256
                SignatureBase64  = [string]$parsed2.SignatureBase64
            }

            $reopened2 = Open-CtsPilotPersistedAuthoritySigner -KeyName $kn2 -RequireMachineScope:$false
            $script:OwnedSigners.Add($reopened2)
            $reopened2.PublicKeySha256 | Should -BeExactly $auth2.PublicKeySha256
            (Test-CtsPilotSignedReconciliation `
                -Authorization $auth2 `
                -ExpectedPublicKeySha256 $reopened2.PublicKeySha256 `
                -ExpectedStoreId ([guid]$ids.StoreId) `
                -ExpectedHostInstallation ([guid]$ids.HostInstallation) `
                -ExpectedSupervisorPin ([guid]$ids.SupervisorPin) `
                -ExpectedRun ([guid]$ids.Run) `
                -ExpectedAttempt ([guid]$ids.Attempt) `
                -ExpectedEpoch ([long]$ids.Epoch) `
                -ExpectedFrozenSequence ([long]$ids.FrozenSequence) `
                -ExpectedFrozenTailHash $ids.FrozenTailHash `
                -ExpectedEvidenceDigest $ids.EvidenceDigest) | Should -BeTrue
        }

        It 'rejects invalid KeyName, duplicate key, missing key, and tampered Security Descr' {
            foreach ($badName in @('bad', 'ctsPilotAuth-short', 'ctsPilotAuth-has space', ('ctsPilotAuth-' + ('a' * 97)), 'otherPrefix-12345678')) {
                { New-CtsPilotPersistedAuthoritySigner -KeyName $badName -RequireMachineScope:$false } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
                { Open-CtsPilotPersistedAuthoritySigner -KeyName $badName -RequireMachineScope:$false } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
                { Remove-CtsPilotPersistedAuthoritySigner -KeyName $badName -RequireMachineScope:$false } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
            }

            $missingKey = 'ctsPilotAuth-missing-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
            { Open-CtsPilotPersistedAuthoritySigner -KeyName $missingKey -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityKeyMissing*'
            { Remove-CtsPilotPersistedAuthoritySigner -KeyName $missingKey -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityKeyMissing*'

            $kn = New-TrackedPersistedKeyName
            $s = New-TrackedPersistedSigner -KeyName $kn
            $s.Dispose()

            { New-CtsPilotPersistedAuthoritySigner -KeyName $kn -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityKeyExists*'

            # Tamper 1: unprotected DACL on persisted CNG key
            Set-TestPersistedKeySecurityDescriptor -KeyName $kn -UnprotectDacl
            { Open-CtsPilotPersistedAuthoritySigner -KeyName $kn -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityUnsafeAcl*'

            # Tamper 2: protected DACL with extra untrusted ACE (Users S-1-5-32-545)
            Set-TestPersistedKeySecurityDescriptor -KeyName $kn -AddAllowSid 'S-1-5-32-545'
            { Open-CtsPilotPersistedAuthoritySigner -KeyName $kn -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityUnsafeAcl*'
        }
    }

    Context '6. StoreEnrollment Persistence & Fresh-Process Recovery (Slice 3B-1)' {
        It 'persists complete StoreEnrollment and recovers + reconciles a Blocked store in a brand-new child PowerShell process (same and cross edition)' {
            foreach ($targetExe in @($script:CurrentEditionExe, $script:OtherEditionExe)) {
                $f = New-AnchoredStoreFixture -UsePersistedSigner -Use3b1Scratch
                $f.Binding.AuthorityKeyName | Should -BeExactly $f.Signer.KeyName
                $f.Binding.LiveDebt | Should -BeExactly 'PrivilegeSeparatedAdminRollback'
                $expectedPubSha = $f.Signer.PublicKeySha256
                $f.Signer.Dispose()

                $started = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                    Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
                }
                $f.Session = $started.AttemptSession

                $slotBinding = New-BindingForSlot -Fixture $f -Slot 0
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Reserve -AttemptSession $f.Session -Data $slotBinding
                $startId = [guid]::NewGuid()
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Use -AttemptSession $f.Session -Data @{
                    Binding = $slotBinding; Start = $startId
                }

                # Drive store to Blocked (Loss) then close out launch so it is EligibleForReconciliation
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                    -Data (New-ObservationPayload -Fixture $f -Kind 'Loss' -Launch $null)
                $launch = @{
                    Binding = $slotBinding; Start = $startId
                    Child = [guid]::NewGuid(); Created = [DateTime]::UtcNow.ToFileTimeUtc()
                }
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                    -Data (New-ObservationPayload -Fixture $f -Kind 'ChildBound' -Launch $launch)
                $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Observe `
                    -Data (New-ObservationPayload -Fixture $f -Kind 'PositiveExit' -Launch $launch)

                $blocked = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open
                $blocked.Disposition | Should -BeExactly 'Blocked'

                # Fresh child process: receives ONLY RegistryAnchorPath + ExpectedAuthorityPublicKeySha256 (zero in-memory enrollment/binding/signer)
                $recoverScript = @'
$ErrorActionPreference = 'Stop'
. $env:CTS_CUSTODY_PATH
. $env:CTS_STORE_PATH
. $env:CTS_WRAPPER_PATH

$binding = Open-CtsPilotHostAuthorityBinding `
    -RegistryAnchorPath $env:CTS_ANCHOR_PATH `
    -RequireMachineScope:$false `
    -ExpectedAuthorityPublicKeySha256 $env:CTS_EXPECTED_PUB_SHA256

if ([string]::IsNullOrEmpty($binding.AuthorityKeyName)) { throw 'Reopened binding missing AuthorityKeyName.' }
if ($binding.LiveDebt -cne 'PrivilegeSeparatedAdminRollback') { throw "Unexpected LiveDebt: $($binding.LiveDebt)" }

$opened = Invoke-CtsPilotAnchoredAdmission -Binding $binding -Operation Open
if ($opened.Disposition -cne 'Blocked') { throw "Expected Blocked, got $($opened.Disposition)" }

$preview = Get-CtsPilotAnchoredReconciliationPreview -Binding $binding
if (-not $preview.EligibleForReconciliation) { throw 'Expected EligibleForReconciliation = $true.' }

$signer = Open-CtsPilotPersistedAuthoritySigner -KeyName $binding.AuthorityKeyName -RequireMachineScope:$false
try {
    $auth = New-CtsPilotSignedReconciliation `
        -Signer $signer `
        -AuthorizationId ([guid]::NewGuid()) `
        -StoreId ([guid]$preview.StoreId) `
        -HostInstallation ([guid]$preview.HostInstallation) `
        -SupervisorPin ([guid]$preview.SupervisorPin) `
        -Run ([guid]$preview.Run) `
        -Attempt ([guid]$preview.Attempt) `
        -Epoch ([long]$preview.Epoch) `
        -FrozenSequence ([long]$preview.FrozenSequence) `
        -FrozenTailHash ([string]$preview.FrozenTailHash) `
        -EvidenceDigest ([string]$preview.EvidenceDigest)
    $rec = Resolve-CtsPilotAuthorizedReconciliation -Binding $binding -Authorization $auth
    if ($rec.Status -cne 'Reconciled') { throw "Expected Reconciled, got $($rec.Status)" }
    $after = Invoke-CtsPilotAnchoredAdmission -Binding $binding -Operation Open
    if ($after.Disposition -cne 'Idle') { throw "Expected Idle after reconciliation, got $($after.Disposition)" }
    "$($rec.Sequence)|$($after.Disposition)"
}
finally {
    $signer.Dispose()
}
'@
                $childResult = Invoke-ChildEditionScript -Executable $targetExe -ScriptText $recoverScript -Use3b1Scratch -Environment @{
                    CTS_CUSTODY_PATH          = $script:CustodyPath
                    CTS_STORE_PATH            = $script:StorePath
                    CTS_WRAPPER_PATH          = $script:WrapperPath
                    CTS_ANCHOR_PATH           = $f.AnchorPath
                    CTS_EXPECTED_PUB_SHA256   = $expectedPubSha
                }
                $childResult | Should -BeExactly '7|Idle'

                $parentAfter = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Open
                $parentAfter.Disposition | Should -BeExactly 'Idle'
                $parentAfter.Sequence | Should -Be 7
            }
        }

        It 'rejects ExpectedAuthorityPublicKeySha256 mismatch on Open-CtsPilotHostAuthorityBinding' {
            $f = New-AnchoredStoreFixture -UsePersistedSigner -Use3b1Scratch
            $wrongSha = Flip-FirstHexChar $f.Signer.PublicKeySha256
            $f.Signer.Dispose()

            {
                Open-CtsPilotHostAuthorityBinding `
                    -RegistryAnchorPath $f.AnchorPath `
                    -RequireMachineScope:$false `
                    -ExpectedAuthorityPublicKeySha256 $wrongSha
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityBindingMismatch*'

            {
                Open-CtsPilotHostAuthorityBinding `
                    -RegistryAnchorPath $f.AnchorPath `
                    -RequireMachineScope:$false `
                    -ExpectedAuthorityPublicKeySha256 'not-valid-hex'
            } | Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
        }

        It 'fails closed on missing or corrupted StoreEnrollment, tampered CNG Security Descr, and missing CNG key' {
            # (a) Missing StoreEnrollment in anchor blob -> CorruptAnchor
            $fMissing = New-AnchoredStoreFixture -UsePersistedSigner -Use3b1Scratch
            $fMissing.Signer.Dispose()
            $blobMissing = Read-TestAnchorRaw -AnchorPath $fMissing.AnchorPath
            $blobMissing.Remove('StoreEnrollment')
            Write-TestAnchorRaw -AnchorPath $fMissing.AnchorPath -Blob $blobMissing
            { Open-CtsPilotHostAuthorityBinding -RegistryAnchorPath $fMissing.AnchorPath -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityCorruptAnchor*'

            # (b) Corrupted StoreEnrollment type/schema -> CorruptAnchor
            $fBadType = New-AnchoredStoreFixture -UsePersistedSigner -Use3b1Scratch
            $fBadType.Signer.Dispose()
            $blobBadType = Read-TestAnchorRaw -AnchorPath $fBadType.AnchorPath
            $blobBadType['StoreEnrollment'] = 'corrupted-enrollment-string'
            Write-TestAnchorRaw -AnchorPath $fBadType.AnchorPath -Blob $blobBadType
            { Open-CtsPilotHostAuthorityBinding -RegistryAnchorPath $fBadType.AnchorPath -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityCorruptAnchor*'

            $fBadSchema = New-AnchoredStoreFixture -UsePersistedSigner -Use3b1Scratch
            $fBadSchema.Signer.Dispose()
            $blobBadSchema = Read-TestAnchorRaw -AnchorPath $fBadSchema.AnchorPath
            $blobBadSchema['StoreEnrollment']['StoreId'] = 'not-a-guid'
            Write-TestAnchorRaw -AnchorPath $fBadSchema.AnchorPath -Blob $blobBadSchema
            { Open-CtsPilotHostAuthorityBinding -RegistryAnchorPath $fBadSchema.AnchorPath -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityCorruptAnchor*'

            # (c) Tampered StoreEnrollment receipt inside anchor blob -> BindingMismatch
            $fReceipt = New-AnchoredStoreFixture -UsePersistedSigner -Use3b1Scratch
            $fReceipt.Signer.Dispose()
            $blobReceipt = Read-TestAnchorRaw -AnchorPath $fReceipt.AnchorPath
            $blobReceipt['StoreEnrollment']['JournalReceipt']['FileId'] = Flip-FirstHexChar ([string]$blobReceipt['StoreEnrollment']['JournalReceipt']['FileId'])
            Write-TestAnchorRaw -AnchorPath $fReceipt.AnchorPath -Blob $blobReceipt
            { Open-CtsPilotHostAuthorityBinding -RegistryAnchorPath $fReceipt.AnchorPath -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityBindingMismatch*'

            # (d) Tampered Security Descr on persisted CNG key -> UnsafeAcl
            $fKeyAcl = New-AnchoredStoreFixture -UsePersistedSigner -Use3b1Scratch
            $knAcl = $fKeyAcl.Signer.KeyName
            $fKeyAcl.Signer.Dispose()

            Set-TestPersistedKeySecurityDescriptor -KeyName $knAcl -UnprotectDacl
            { Open-CtsPilotHostAuthorityBinding -RegistryAnchorPath $fKeyAcl.AnchorPath -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityUnsafeAcl*'

            Set-TestPersistedKeySecurityDescriptor -KeyName $knAcl -AddAllowSid 'S-1-5-32-545'
            { Open-CtsPilotHostAuthorityBinding -RegistryAnchorPath $fKeyAcl.AnchorPath -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityUnsafeAcl*'

            # (e) Missing persisted CNG key -> KeyMissing
            Remove-CtsPilotPersistedAuthoritySigner -KeyName $knAcl -RequireMachineScope:$false
            { Open-CtsPilotHostAuthorityBinding -RegistryAnchorPath $fKeyAcl.AnchorPath -RequireMachineScope:$false } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityKeyMissing*'
        }
    }

    Context '7. Connected HostUseReceipt Projection (Slice 3B-1)' {
        It 'projects 14-key Use output to exact 11 keys accepted directly by PilotGuestReservation.Engine::HostReceipt' {
            $f = New-AnchoredStoreFixture -UsePersistedSigner -Use3b1Scratch
            $started = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }
            $f.Session = $started.AttemptSession

            $slotBinding = New-BindingForSlot -Fixture $f -Slot 0
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Reserve -AttemptSession $f.Session -Data $slotBinding
            $startId = [guid]::NewGuid()
            $useResult = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Use -AttemptSession $f.Session -Data @{
                Binding = $slotBinding; Start = $startId
            }

            $useResult.Count | Should -Be 14
            $useResult.ContainsKey('RegistryAnchorPath') | Should -BeTrue
            $useResult.ContainsKey('AuthorityAnchorSequence') | Should -BeTrue
            $useResult.ContainsKey('AuthorityAnchorTailHash') | Should -BeTrue

            # Raw 14-key wrapper result must be rejected directly by PilotGuestReservation.Engine::HostReceipt
            { [CtsReliability.PilotGuestReservation.Engine]::HostReceipt($useResult, $slotBinding) } |
                Should -Throw

            $receipt = ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $useResult
            $expectedKeys = @(
                'AntiRollbackBoundary', 'AuthorityModel', 'Binding', 'Disposition',
                'HostInstallation', 'Kind', 'RecordId', 'Sequence',
                'StoreId', 'SupervisorPin', 'TailHash'
            )
            $receipt.Count | Should -Be 11
            (@($receipt.Keys) | Sort-Object) | Should -BeExactly $expectedKeys

            # Direct verification against PilotGuestReservation.Engine::HostReceipt
            $validated = [CtsReliability.PilotGuestReservation.Engine]::HostReceipt($receipt, $slotBinding)
            $validated.Count | Should -Be 11
            $validated.Disposition | Should -BeExactly 'Recorded'
            $validated.Kind | Should -BeExactly 'Use'
            $validated.RecordId | Should -BeExactly $startId.ToString('D')
            $validated.StoreId | Should -BeExactly ([string]$f.Enrollment.StoreId)
            $validated.HostInstallation | Should -BeExactly $f.Host.ToString('D')
            $validated.SupervisorPin | Should -BeExactly $f.Supervisor.ToString('D')
            ([long]$validated.Sequence) | Should -Be ([long]$useResult.Sequence)
            $validated.TailHash | Should -BeExactly $useResult.TailHash
            $validated.AuthorityModel | Should -BeExactly 'CallerSuppliedOfflineContract'
            $validated.AntiRollbackBoundary | Should -BeExactly 'LocalCrashAndJournalTruncationOnly'

            # Deep-copy isolation check
            $useResult.Binding.Binding.Role = 'Mutated'
            $receipt.Binding.Binding.Role | Should -BeExactly 'Server'
        }

        It 'rejects wrong Disposition, wrong Kind, missing required keys, and malformed fields with InvalidInput' {
            $f = New-AnchoredStoreFixture -Use3b1Scratch
            $started = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Start -Data @{
                Run = $f.Run; Attempt = $f.Attempt; Epoch = $f.Epoch; ExpectedRoles = $f.Roles
            }
            $f.Session = $started.AttemptSession
            $slotBinding = New-BindingForSlot -Fixture $f -Slot 0
            $null = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Reserve -AttemptSession $f.Session -Data $slotBinding
            $useResult = Invoke-CtsPilotAnchoredAdmission -Binding $f.Binding -Operation Use -AttemptSession $f.Session -Data @{
                Binding = $slotBinding; Start = [guid]::NewGuid()
            }

            foreach ($badDisp in @('Idle', 'Blocked', 'Occupied')) {
                $bad = $useResult.Clone()
                $bad['Disposition'] = $badDisp
                { ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $bad } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
            }

            foreach ($badKind in @('Start', 'Reserve', 'Observe', 'Reconcile')) {
                $bad = $useResult.Clone()
                $bad['Kind'] = $badKind
                { ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $bad } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
            }

            foreach ($reqKey in @(
                    'Disposition', 'Kind', 'RecordId', 'StoreId',
                    'HostInstallation', 'SupervisorPin', 'Binding',
                    'Sequence', 'TailHash', 'AntiRollbackBoundary', 'AuthorityModel'
                )) {
                $missing = $useResult.Clone()
                $missing.Remove($reqKey)
                { ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $missing } |
                    Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
            }

            $badSeq = $useResult.Clone()
            $badSeq['Sequence'] = 0L
            { ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $badSeq } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'

            $badTail = $useResult.Clone()
            $badTail['TailHash'] = 'not-64-hex'
            { ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $badTail } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'

            $badNested = $useResult.Clone()
            $badNested['Binding'] = @{ Binding = $slotBinding }
            { ConvertTo-CtsPilotConnectedHostUseReceipt -UseResult $badNested } |
                Should -Throw -ErrorId 'PilotHostAdmissionAuthorityInvalidInput*'
        }
    }
}
