#Requires -Version 5.1
<#
Purpose:
    Pester 6.2.0 contract tests for internal native pilot custody primitives.
    Uses inert files and independently collected handle identities, never
    executes a file, and is not a standalone test runner.

Preconditions:
    Windows PowerShell 5.1 or PowerShell 7+ on Windows, Pester exactly 6.2.0,
    and the sibling CtsReliability module containing the frozen custody API.
    The current account must be able to create a short directory on C:\ and
    protect its DACL. No elevation is required for ordinary cases. Privileged
    owner and symbolic-link fixture failures are reported as skipped gaps.

Post-conditions:
    Pester reports contract failures separately from fixture setup failures.
    Only a fresh C:\cts-step2-custody-<guid> tree has its ACLs changed.
    Disposes tracked custody objects before removing that tree; preserves it
    and blocks later fixtures if disposal cannot be confirmed. Starts no
    processes, traffic, VMs, jobs, or remote sessions.
#>

Describe 'Native pilot custody frozen contracts' -Tag 'PilotCustodyNative' {
    BeforeAll {
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            throw 'Fixture unavailable: Windows native file handles are required.'
        }
        if ((Get-Module Pester).Version -ne [version]'6.2.0') {
            throw 'Fixture requires the verified local Pester exactly 6.2.0.'
        }
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
            throw 'Earlier custody is uncertain; no fixture may start.'
        }
        Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force -ErrorAction Stop
        $product = Get-Module CtsReliability
        $required = @('Initialize-CtsPilotCustodyNative', 'Open-CtsPilotProtectedDirectory',
            'New-CtsPilotProtectedMutableFile', 'Open-CtsPilotProtectedMutableFile',
            'Open-CtsPilotVerifiedExecutable')
        foreach ($name in $required) {
            if (-not (& $product { param($Name) Get-Command $Name -CommandType Function -ErrorAction SilentlyContinue } $name)) {
                throw "Frozen API absent: $name. This is not a fixture pass or a behavioral baseline."
            }
        }
        & $product { Initialize-CtsPilotCustodyNative }
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
        $adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
        $everyoneSid = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
        $suite = @{ Blocked = $false }

        if (-not ('CtsStep2CustodyTest.Native' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace CtsStep2CustodyTest
{
    public sealed class Identity
    {
        public string VolumeGuid, FileId, NativePath;
    }

    public static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct IdInfo { public ulong Volume, Low, High; }

        public static SafeFileHandle Open(string path, uint access, bool directory)
        {
            SafeFileHandle h = CreateFileW(path, access, 7, IntPtr.Zero, 3,
                0x00200000U | (directory ? 0x02000000U : 0U), IntPtr.Zero);
            if (h.IsInvalid) {
                int error = Marshal.GetLastWin32Error();
                h.Dispose();
                throw new Win32Exception(error);
            }
            return h;
        }

        public static Identity ReadIdentity(string path, bool directory)
        {
            using (SafeFileHandle h = Open(path, 0, directory)) {
                IdInfo id;
                if (!GetFileInformationByHandleEx(h, 18, out id, 24))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                StringBuilder name = new StringBuilder(32768);
                uint length = GetFinalPathNameByHandleW(h, name, (uint)name.Capacity, 1);
                if (length == 0 || length >= name.Capacity)
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                string final = name.ToString();
                int end = final.IndexOf("}\\", StringComparison.Ordinal);
                if (end < 0) throw new InvalidOperationException("No native volume GUID root.");
                return new Identity {
                    VolumeGuid = @"\\?\Volume{" + new Guid(final.Substring(11, end - 11)).ToString("D") + @"}\",
                    FileId = BitConverter.ToString(BitConverter.GetBytes(id.Low)).Replace("-", "") +
                        BitConverter.ToString(BitConverter.GetBytes(id.High)).Replace("-", ""),
                    NativePath = final
                };
            }
        }

        public static int Probe(string path, uint access, bool directory)
        {
            using (SafeFileHandle h = CreateFileW(path, access, 7, IntPtr.Zero, 3,
                0x00200000U | (directory ? 0x02000000U : 0U), IntPtr.Zero))
                return h.IsInvalid ? Marshal.GetLastWin32Error() : 0;
        }

        public static int Rename(string source, string destination)
        {
            return MoveFileExW(source, destination, 0) ? 0 : Marshal.GetLastWin32Error();
        }
        public static int Delete(string path, bool directory)
        {
            bool ok = directory ? RemoveDirectoryW(path) : DeleteFileW(path);
            return ok ? 0 : Marshal.GetLastWin32Error();
        }
        public static int HardLink(string link, string target)
        {
            return CreateHardLinkW(link, target, IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
        }
        public static int Symlink(string link, string target, bool directory)
        {
            uint flags = directory ? 1U : 0U;
            if (CreateSymbolicLinkW(link, target, flags | 2U)) return 0;
            int error = Marshal.GetLastWin32Error();
            if (error != 87) return error;
            return CreateSymbolicLinkW(link, target, flags) ? 0 : Marshal.GetLastWin32Error();
        }
        public static string ShortPath(string path)
        {
            StringBuilder name = new StringBuilder(32768);
            uint size = GetShortPathNameW(path, name, (uint)name.Capacity);
            if (size == 0 || size >= name.Capacity)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return name.ToString();
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int kind, out IdInfo id, uint size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder name, uint size, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetShortPathNameW(string path, StringBuilder name, uint size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool MoveFileExW(string source, string destination, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool DeleteFileW(string path);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool RemoveDirectoryW(string path);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CreateHardLinkW(string link, string target, IntPtr security);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool CreateSymbolicLinkW(string link, string target, uint flags);
    }
}
'@
        }

        function Set-TestProtectedAcl([string]$Path, [switch]$File, [string]$Owner = $sid.Value, [switch]$ExcludeUser) {
            $acl = if ($File) { [Security.AccessControl.FileSecurity]::new() }
                else { [Security.AccessControl.DirectorySecurity]::new() }
            $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($Owner))
            $acl.SetAccessRuleProtection($true, $false)
            $principals = if ($ExcludeUser) { @($systemSid, $adminSid) } else { @($sid, $systemSid, $adminSid) }
            foreach ($principal in $principals) {
                $inherit = if ($File) { 'None' } else { 'ContainerInherit, ObjectInherit' }
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $principal, 'FullControl', $inherit, 'None', 'Allow'))
            }
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        }

        function Invoke-CustodyApi([string]$Name, [hashtable]$Arguments) {
            $value = & $product { param($Name, $Arguments) & $Name @Arguments } $Name $Arguments
            if ($null -ne $value -and $value -is [IDisposable]) { $case.Handles.Add($value) }
            return $value
        }

        function Get-TestReceipt([string]$Path = $case.Image, [switch]$IdentityOnly) {
            $parent = [CtsStep2CustodyTest.Native]::ReadIdentity([IO.Path]::GetDirectoryName($Path), $true)
            $leaf = [CtsStep2CustodyTest.Native]::ReadIdentity($Path, $false)
            if ($IdentityOnly) {
                return @{
                    VolumeGuid = $leaf.VolumeGuid; DirectoryFileId = $parent.FileId; FileId = $leaf.FileId
                }
            }
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $digest = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($Path))).Replace('-', '') }
            finally { $sha.Dispose() }
            return @{
                VolumeGuid = $leaf.VolumeGuid; DirectoryFileId = $parent.FileId; FileId = $leaf.FileId
                ByteLength = [long][IO.FileInfo]::new($Path).Length; Sha256 = $digest
            }
        }

        function Open-TestExecutable($Receipt = $case.Receipt, [string]$Path = $case.Image) {
            Invoke-CustodyApi 'Open-CtsPilotVerifiedExecutable' @{
                TrustedRoot = $case.Root; FilePath = $Path; Receipt = $Receipt
            }
        }

        function Open-TestMutable($Receipt, [string]$Path = $case.Mutable) {
            Invoke-CustodyApi 'Open-CtsPilotProtectedMutableFile' @{
                TrustedRoot = $case.Root; FilePath = $Path; IdentityReceipt = $Receipt
            }
        }

        function Open-TestDirectory([string]$Path = $case.Child, [hashtable]$Policy = @{}) {
            $arguments = @{ TrustedRoot = $case.Root; DirectoryPath = $Path }
            foreach ($key in $Policy.Keys) { $arguments[$key] = $Policy[$key] }
            Invoke-CustodyApi 'Open-CtsPilotProtectedDirectory' $arguments
        }

        function Assert-TestExecutableAccepted {
            $custody = Open-TestExecutable
            $custody.VerifyStillPinned()
            $custody.RecheckBeforeNativeCreate()
            $custody.Dispose()
        }

        function Get-TestAccessAcl([string]$Path) {
            $existing = Get-Acl -LiteralPath $Path -ErrorAction Stop
            $acl = if ([IO.Directory]::Exists($Path)) {
                [Security.AccessControl.DirectorySecurity]::new()
            } else { [Security.AccessControl.FileSecurity]::new() }
            $access = [Security.AccessControl.AccessControlSections]::Access
            $acl.SetSecurityDescriptorSddlForm($existing.GetSecurityDescriptorSddlForm($access), $access)
            return $acl
        }

        function Set-TestAccessAcl([string]$Path, $Acl) {
            $item = Get-Item -LiteralPath $Path -ErrorAction Stop
            if ($PSVersionTable.PSVersion.Major -ge 7) {
                [IO.FileSystemAclExtensions]::SetAccessControl($item, $Acl)
            } else {
                $item.SetAccessControl($Acl)
            }
        }

        function Add-TestAllow([string]$Path, [string]$Principal = 'S-1-1-0',
            [string]$Rights = 'WriteData', [string]$Propagation = 'None') {
            $acl = Get-TestAccessAcl $Path
            $inherit = if ($Propagation -eq 'InheritOnly') { 'ContainerInherit, ObjectInherit' } else { 'None' }
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                [Security.Principal.SecurityIdentifier]::new($Principal), $Rights, $inherit, $Propagation, 'Allow'))
            Set-TestAccessAcl $Path $acl
        }
    }

    BeforeEach {
        if ($suite.Blocked) { throw 'Fixture blocked: earlier custody disposal was not confirmed.' }
        $root = 'C:\cts-step2-custody-' + [guid]::NewGuid().ToString('N')
        $case = @{ Root = $root; Child = "$root\parent"; Lower = "$root\parent\lower"
            Image = "$root\parent\inert.bin"; Mutable = "$root\parent\state.bin"
            Handles = [Collections.Generic.List[IDisposable]]::new(); Links = @() }
        try {
            $null = [IO.Directory]::CreateDirectory($case.Lower)
            foreach ($path in @($case.Root, $case.Child, $case.Lower)) { Set-TestProtectedAcl $path }
            [IO.File]::WriteAllBytes($case.Image, [byte[]](17, 29, 43, 61, 79, 97))
            Set-TestProtectedAcl $case.Image -File
            $case.Receipt = Get-TestReceipt
        } catch { throw "Fixture setup failure (not product evidence), root '$root': $_" }
    }

    AfterEach {
        if ($null -eq $case) { return }
        $failed = $false
        for ($i = $case.Handles.Count - 1; $i -ge 0; $i--) {
            try { $case.Handles[$i].Dispose() } catch { $failed = $true }
        }
        if ($failed) {
            $suite.Blocked = $true
            $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK = "Unconfirmed native test disposal: $($case.Root)"
            throw $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK
        }
        # Remove links themselves before recursive cleanup; never traverse their targets.
        foreach ($link in $case.Links) {
            if ($link.Directory) { [IO.Directory]::Delete($link.Path) }
            else { [IO.File]::Delete($link.Path) }
        }
        if ([IO.Directory]::Exists($case.Root)) {
            try { Remove-Item -LiteralPath $case.Root -Recurse -Force -ErrorAction Stop }
            catch {
                $suite.Blocked = $true
                $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK = "Native test cleanup unconfirmed: $($case.Root)"
                throw "Fixture cleanup failure; preserve remaining tree: $_"
            }
        }
    }

    It 'opens a user-owned protected root inclusively and compares independent directory identities' {
        foreach ($path in @($case.Root, $case.Child, $case.Lower)) {
            $expected = [CtsStep2CustodyTest.Native]::ReadIdentity($path, $true)
            $custody = Open-TestDirectory $path
            $custody.VolumeGuid | Should -BeExactly $expected.VolumeGuid
            $custody.DirectoryFileId | Should -BeExactly $expected.FileId
            $custody.DirectoryPath | Should -BeExactly $path
            $custody.NativeDirectoryPath | Should -BeExactly $expected.NativePath
            $custody.VerifyStillPinned()
            $custody.Dispose()
        }
    }

    It 'accepts native receipt instances as well as independent hashtables' {
        $r = $case.Receipt
        $native = [CtsReliability.PilotCustody.ProvisionReceipt]::new(
            $r.VolumeGuid, $r.DirectoryFileId, $r.FileId, $r.ByteLength, $r.Sha256)
        $custody = Open-TestExecutable $native
        $custody.ContentReceipt.Sha256 | Should -BeExactly $r.Sha256
        $custody.ContentReceipt.ByteLength | Should -Be $r.ByteLength
        $custody.IdentityReceipt.FileId | Should -BeExactly $r.FileId
        $custody.IsExecutable | Should -BeTrue
        $custody.CanWrite | Should -BeFalse
    }

    It 'refuses a current-user owner under admin-owner policy at <Level>' -ForEach @(
        @{ Level = 'trusted-root' }, @{ Level = 'lower-directory' }
    ) {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $elevated = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole($adminSid) }
        finally { $identity.Dispose() }
        if (-not $elevated) { Set-ItResult -Skipped -Because 'Isolating owner rejection requires an admin-only DACL that an unelevated fixture cannot retain access to.'; return }
        if ($Level -eq 'lower-directory') { Set-TestProtectedAcl $case.Root -Owner $adminSid.Value -ExcludeUser }
        $path = if ($Level -eq 'trusted-root') { $case.Root } else { $case.Child }
        Set-TestProtectedAcl $path -Owner $sid.Value -ExcludeUser
        $custody = Open-TestDirectory $path
        $custody.VerifyStillPinned()
        $custody.Dispose()
        { Open-TestDirectory $path @{ RequireAdminOwner = $true } } | Should -Throw
    }

    It 'accepts admin-owner policy when the entire test-owned chain has an allowed owner' {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $elevated = [Security.Principal.WindowsPrincipal]::new($identity).IsInRole($adminSid) }
        finally { $identity.Dispose() }
        if (-not $elevated) { Set-ItResult -Skipped -Because 'Admin-only owner/DACL positive requires elevation; normal protected-root cases remain unelevated.'; return }
        try {
            foreach ($path in @($case.Root, $case.Child, $case.Lower)) {
                Set-TestProtectedAcl $path -Owner $adminSid.Value -ExcludeUser
            }
        } catch { Set-ItResult -Skipped -Because "Privileged owner setup unavailable: $_"; return }
        $custody = Open-TestDirectory $case.Lower @{ RequireAdminOwner = $true }
        $custody.VerifyStillPinned()
    }

    It 'rejects an unsafe allow at the inclusive <Level>' -ForEach @(
        @{ Level = 'trusted-root' }, @{ Level = 'lower-directory' }, @{ Level = 'leaf' }
    ) {
        Assert-TestExecutableAccepted
        $path = switch ($Level) {
            'trusted-root' { $case.Root } 'lower-directory' { $case.Child } 'leaf' { $case.Image }
        }
        Add-TestAllow $path
        { Open-TestExecutable } | Should -Throw
    }

    It 'rejects non-allowlisted read access even when it cannot write' {
        $ok = Open-TestDirectory; $ok.Dispose()
        Add-TestAllow $case.Child -Rights 'ReadAndExecute'
        { Open-TestDirectory } | Should -Throw
    }

    It 'allows trusted SID ACEs and only inherit-only CREATOR OWNER' {
        Add-TestAllow $case.Child -Principal 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' -Rights 'FullControl'
        Add-TestAllow $case.Child -Principal 'S-1-3-0' -Rights 'FullControl' -Propagation 'InheritOnly'
        $custody = Open-TestDirectory
        $custody.VerifyStillPinned()
        $custody.Dispose()
        Add-TestAllow $case.Child -Principal 'S-1-3-0' -Rights 'FullControl'
        $actual = [Security.AccessControl.RawSecurityDescriptor]::new(
            (Get-Acl -LiteralPath $case.Child).GetSecurityDescriptorBinaryForm(), 0)
        $effectiveCreator = $false
        for ($i = 0; $i -lt $actual.DiscretionaryAcl.Count; $i++) {
            $ace = $actual.DiscretionaryAcl[$i]
            if ($ace -is [Security.AccessControl.CommonAce] -and
                $ace.SecurityIdentifier.Value -eq 'S-1-3-0' -and
                ([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -eq 0) {
                $effectiveCreator = $true
            }
        }
        if (-not $effectiveCreator) {
            Set-ItResult -Skipped -Because 'Trusted SID and inherit-only positive executed; filesystem normalized the requested effective CREATOR OWNER ACE, so its negative fixture is unavailable.'
            return
        }
        { Open-TestDirectory } | Should -Throw
    }

    It 'does not let a deny ACE cancel an unsafe allow ACE' {
        $acl = Get-TestAccessAcl $case.Child
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($everyoneSid, 'WriteData', 'Deny'))
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($everyoneSid, 'WriteData', 'Allow'))
        Set-TestAccessAcl $case.Child $acl
        { Open-TestDirectory } | Should -Throw
    }

    It 'rejects a callback allow ACE even for SYSTEM' {
        $ok = Open-TestDirectory; $ok.Dispose()
        try {
            $acl = Get-TestAccessAcl $case.Child
            $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
            $ace = [Security.AccessControl.CommonAce]::new(
                [Security.AccessControl.AceFlags]::None, [Security.AccessControl.AceQualifier]::AccessAllowed,
                1, $systemSid, $true, [byte[]](0, 0, 0, 0))
            $raw.DiscretionaryAcl.InsertAce($raw.DiscretionaryAcl.Count, $ace)
            $binary = [byte[]]::new($raw.BinaryLength)
            $raw.GetBinaryForm($binary, 0)
            $acl.SetSecurityDescriptorBinaryForm($binary, [Security.AccessControl.AccessControlSections]::Access)
            Set-TestAccessAcl $case.Child $acl
            $check = [Security.AccessControl.RawSecurityDescriptor]::new(
                (Get-Acl -LiteralPath $case.Child).GetSecurityDescriptorBinaryForm(), 0)
            if (-not @($check.DiscretionaryAcl | Where-Object { $_.IsCallback }).Count) {
                throw 'Filesystem did not preserve the callback ACE.'
            }
        } catch { Set-ItResult -Skipped -Because "Callback ACL fixture unavailable: $_"; return }
        { Open-TestDirectory } | Should -Throw
    }

    It 'rejects the ordinary system-volume root when strict-volume ACL checking is requested' {
        $rootAcl = Get-Acl -LiteralPath 'C:\' -ErrorAction Stop
        $unsafe = @($rootAcl.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate(
                [Security.Principal.SecurityIdentifier]).Value -in @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545') -and
            ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, ChangePermissions, TakeOwnership')
        })
        if (-not $unsafe.Count) { Set-ItResult -Skipped -Because 'C:\ has no ordinary dangerous allow ACE to exercise strict-volume rejection.'; return }
        $ok = Open-TestDirectory; $ok.Dispose()
        { Open-TestDirectory $case.Child @{ StrictVolumeRootAcl = $true } } | Should -Throw
    }

    It 'rejects executable receipts with missing <Field> while the complete receipt works' -ForEach @(
        @{ Field = 'VolumeGuid' }, @{ Field = 'DirectoryFileId' }, @{ Field = 'FileId' },
        @{ Field = 'ByteLength' }, @{ Field = 'Sha256' }
    ) {
        Assert-TestExecutableAccepted
        $receipt = $case.Receipt.Clone()
        $receipt.Remove($Field)
        { Open-TestExecutable $receipt } | Should -Throw
    }

    It 'rejects independently mismatching executable receipt field <Field>' -ForEach @(
        @{ Field = 'VolumeGuid' }, @{ Field = 'DirectoryFileId' }, @{ Field = 'FileId' },
        @{ Field = 'ByteLength' }, @{ Field = 'Sha256' }
    ) {
        Assert-TestExecutableAccepted
        $receipt = $case.Receipt.Clone()
        switch ($Field) {
            'VolumeGuid' { $receipt[$Field] = '\\?\Volume{' + [guid]::NewGuid().ToString('D') + '}\' }
            'DirectoryFileId' { $receipt[$Field] = 'F' * 32; if ($receipt[$Field] -ceq $case.Receipt[$Field]) { $receipt[$Field] = 'E' * 32 } }
            'FileId' { $receipt[$Field] = 'F' * 32; if ($receipt[$Field] -ceq $case.Receipt[$Field]) { $receipt[$Field] = 'E' * 32 } }
            'ByteLength' { $receipt[$Field] = [long]$receipt[$Field] + 1 }
            'Sha256' { $receipt[$Field] = 'F' * 64; if ($receipt[$Field] -ceq $case.Receipt[$Field]) { $receipt[$Field] = 'E' * 64 } }
        }
        { Open-TestExecutable $receipt } | Should -Throw
    }

    It 'rejects absent or malformed executable receipt <Kind>' -ForEach @(
        @{ Kind = 'null' }, @{ Kind = 'empty-map' }, @{ Kind = 'identity-only' },
        @{ Kind = 'negative-length' }, @{ Kind = 'malformed-file-id' }, @{ Kind = 'malformed-hash' }
    ) {
        Assert-TestExecutableAccepted
        $receipt = $case.Receipt.Clone()
        switch ($Kind) {
            'null' { $receipt = $null }
            'empty-map' { $receipt = @{} }
            'identity-only' { $receipt.Remove('ByteLength'); $receipt.Remove('Sha256') }
            'negative-length' { $receipt.ByteLength = [long]-1 }
            'malformed-file-id' { $receipt.FileId = 'not-a-file-identity' }
            'malformed-hash' { $receipt.Sha256 = 'not-a-content-digest' }
        }
        { Open-TestExecutable $receipt } | Should -Throw
    }

    It 'rejects invalid path form <Kind> without creating a mutable file' -ForEach @(
        @{ Kind = 'relative' }, @{ Kind = 'parent-component' }, @{ Kind = 'current-component' },
        @{ Kind = 'alternate-stream' }, @{ Kind = 'trailing-dot' }, @{ Kind = 'device-prefix' },
        @{ Kind = 'prefix-sibling' }, @{ Kind = 'reserved-device' }, @{ Kind = 'trailing-space' }
    ) {
        $path = switch ($Kind) {
            'relative' { 'parent\state.bin' }
            'parent-component' { "$($case.Child)\lower\..\state.bin" }
            'current-component' { "$($case.Child)\.\state.bin" }
            'alternate-stream' { "$($case.Image):named-stream" }
            'trailing-dot' { "$($case.Child)\state.bin." }
            'device-prefix' { '\\?\' + $case.Mutable }
            'prefix-sibling' { $case.Root + '-sibling\state.bin' }
            'reserved-device' { "$($case.Child)\NUL" }
            'trailing-space' { "$($case.Child)\state.bin " }
        }
        { Invoke-CustodyApi 'New-CtsPilotProtectedMutableFile' @{ TrustedRoot = $case.Root; FilePath = $path } } | Should -Throw
        [IO.File]::Exists($case.Mutable) | Should -BeFalse
    }

    It 'rejects missing directories and missing state instead of manufacturing either' {
        $missing = "$($case.Root)\missing"
        { Open-TestDirectory $missing } | Should -Throw
        [IO.File]::WriteAllBytes($case.Mutable, [byte[]](67))
        Set-TestProtectedAcl $case.Mutable -File
        $receipt = Get-TestReceipt $case.Mutable -IdentityOnly
        [IO.File]::Delete($case.Mutable)
        { Open-TestMutable $receipt } | Should -Throw
        { Invoke-CustodyApi 'New-CtsPilotProtectedMutableFile' @{
            TrustedRoot = $case.Root; FilePath = "$missing\state.bin"
        } } | Should -Throw
        [IO.Directory]::Exists($missing) | Should -BeFalse
        [IO.File]::Exists($case.Mutable) | Should -BeFalse
        [IO.File]::Delete($case.Image)
        { Open-TestExecutable } | Should -Throw
        [IO.File]::Exists($case.Image) | Should -BeFalse
    }

    It 'rejects hard-linked executable and mutable leaves with otherwise valid identities' {
        Assert-TestExecutableAccepted
        $identity = @{ VolumeGuid = $case.Receipt.VolumeGuid
            DirectoryFileId = $case.Receipt.DirectoryFileId; FileId = $case.Receipt.FileId }
        $ok = Open-TestMutable $identity $case.Image
        $ok.Dispose()
        $link = "$($case.Child)\second-name.bin"
        [CtsStep2CustodyTest.Native]::HardLink($link, $case.Image) | Should -Be 0 -Because 'hard-link fixture must be established'
        $receipt = Get-TestReceipt
        { Open-TestExecutable $receipt } | Should -Throw
        { Open-TestMutable $identity $case.Image } | Should -Throw
        [IO.File]::ReadAllBytes($case.Image).Length | Should -Be 6
    }

    It 'rejects a reparse <Kind> with a valid target and receipt' -ForEach @(
        @{ Kind = 'leaf' }, @{ Kind = 'ancestor' }
    ) {
        Assert-TestExecutableAccepted
        $directory = $Kind -eq 'ancestor'
        $target = if ($directory) { $case.Child } else { $case.Image }
        $link = "$($case.Root)\alias"
        $errorCode = [CtsStep2CustodyTest.Native]::Symlink($link, $target, $directory)
        if ($errorCode -ne 0) { Set-ItResult -Skipped -Because "Symbolic-link fixture unavailable: Win32 $errorCode"; return }
        $case.Links += @{ Path = $link; Directory = $directory }
        $path = if ($directory) { "$link\inert.bin" } else { $link }
        { Open-TestExecutable $case.Receipt $path } | Should -Throw
        if ($directory) { { Open-TestDirectory $link } | Should -Throw }
        else { { Open-TestMutable (Get-TestReceipt -IdentityOnly) $path } | Should -Throw }
    }

    It 'rejects a real short-name alias rather than trusting its matching identity' {
        Assert-TestExecutableAccepted
        try { $alias = [CtsStep2CustodyTest.Native]::ShortPath($case.Image) }
        catch { Set-ItResult -Skipped -Because "Short-name alias fixture unavailable: $_"; return }
        if ($alias -ieq $case.Image) { Set-ItResult -Skipped -Because '8.3 aliases are unavailable on this volume.'; return }
        $observed = [CtsStep2CustodyTest.Native]::ReadIdentity($alias, $false)
        $observed.FileId | Should -BeExactly $case.Receipt.FileId
        { Open-TestExecutable $case.Receipt $alias } | Should -Throw
    }

    It 'pins executable bytes against real write delete and rename requests until disposal' {
        [CtsStep2CustodyTest.Native]::Probe($case.Image, 2, $false) | Should -Be 0
        [CtsStep2CustodyTest.Native]::Probe($case.Image, 0x10000, $false) | Should -Be 0
        $custody = Open-TestExecutable
        [CtsStep2CustodyTest.Native]::Probe($case.Image, 1, $false) | Should -Be 0
        [CtsStep2CustodyTest.Native]::Probe($case.Image, 2, $false) | Should -Be 32
        [CtsStep2CustodyTest.Native]::Probe($case.Image, 0x10000, $false) | Should -Be 32
        [CtsStep2CustodyTest.Native]::Delete($case.Image, $false) | Should -Be 32
        [CtsStep2CustodyTest.Native]::Rename($case.Image, "$($case.Child)\renamed.bin") | Should -Be 32
        $custody.VerifyStillPinned()
        $custody.RecheckBeforeNativeCreate()
        $custody.Dispose()
        [CtsStep2CustodyTest.Native]::Probe($case.Image, 2, $false) | Should -Be 0
        [CtsStep2CustodyTest.Native]::Rename($case.Image, "$($case.Child)\renamed.bin") | Should -Be 0
    }

    It 'retains ancestor handles without share-delete for all custody modes' -ForEach @(
        @{ Mode = 'directory' }, @{ Mode = 'executable' }, @{ Mode = 'mutable' }
    ) {
        $custody = switch ($Mode) {
            'directory' { Open-TestDirectory $case.Lower }
            'executable' { Open-TestExecutable }
            'mutable' { Invoke-CustodyApi 'New-CtsPilotProtectedMutableFile' @{
                TrustedRoot = $case.Root; FilePath = $case.Mutable
            } }
        }
        foreach ($path in @($case.Root, $case.Child)) {
            [CtsStep2CustodyTest.Native]::Probe($path, 0x10000, $true) | Should -Be 32
            [CtsStep2CustodyTest.Native]::Rename($path, ($path + '-renamed')) | Should -Be 32
        }
        if ($Mode -eq 'directory') { [CtsStep2CustodyTest.Native]::Delete($case.Lower, $true) | Should -Be 32 }
        $custody.VerifyStillPinned()
        $custody.Dispose()
        [CtsStep2CustodyTest.Native]::Probe($case.Child, 0x10000, $true) | Should -Be 0
    }

    It 'refuses executable custody while an independent writer already owns a handle' {
        $writer = [CtsStep2CustodyTest.Native]::Open($case.Image, 2, $false)
        try { { Open-TestExecutable } | Should -Throw }
        finally { $writer.Dispose() }
        Assert-TestExecutableAccepted
    }

    It 'borrows a read-only executable stream without permitting content mutation' {
        $custody = Open-TestExecutable
        $stream = $custody.BorrowStream()
        $case.Handles.Add($stream)
        $stream.CanWrite | Should -BeFalse
        $stream.ReadByte() | Should -Be 17
        { $stream.WriteByte(101) } | Should -Throw
        $custody.VerifyStillPinned()
        $custody.RecheckBeforeNativeCreate()
        $custody.ContentReceipt.Sha256 | Should -BeExactly $case.Receipt.Sha256
    }

    It 'rejects <Change> executable bytes against the original provisioning content receipt' -ForEach @(
        @{ Change = 'same-length' }, @{ Change = 'longer' }
    ) {
        Assert-TestExecutableAccepted
        $bytes = if ($Change -eq 'same-length') { [byte[]](19, 29, 43, 61, 79, 97) }
            else { [byte[]](17, 29, 43, 61, 79, 97, 113) }
        [IO.File]::WriteAllBytes($case.Image, $bytes)
        $current = Get-TestReceipt
        $current.FileId | Should -BeExactly $case.Receipt.FileId
        { Open-TestExecutable } | Should -Throw
        $custody = Open-TestExecutable $current
        $custody.RecheckBeforeNativeCreate()
    }

    It 'creates protected mutable state exclusively and reopens evolving bytes by identity only' {
        $custody = Invoke-CustodyApi 'New-CtsPilotProtectedMutableFile' @{
            TrustedRoot = $case.Root; FilePath = $case.Mutable
        }
        $custody.CanWrite | Should -BeTrue
        $custody.IsExecutable | Should -BeFalse
        $acl = Get-Acl -LiteralPath $case.Mutable
        $acl.AreAccessRulesProtected | Should -BeTrue
        $stream = $custody.BorrowStream(); $case.Handles.Add($stream)
        $stream.Length | Should -Be 0
        $stream.WriteByte(31); $stream.Flush()
        $identity = $custody.IdentityReceipt
        $stream.Dispose(); $custody.Dispose()
        $native = [CtsReliability.PilotCustody.FileIdentityReceipt]::new(
            $identity.VolumeGuid, $identity.DirectoryFileId, $identity.FileId)
        $reopened = Open-TestMutable $native
        $stream = $reopened.BorrowStream(); $case.Handles.Add($stream)
        $stream.Length | Should -Be 1
        $null = $stream.Seek(0, [IO.SeekOrigin]::End)
        $stream.WriteByte(47); $stream.Flush(); $stream.Dispose(); $reopened.Dispose()
        $receipt = Get-TestReceipt $case.Mutable -IdentityOnly
        $receipt.FileId | Should -BeExactly $identity.FileId
        $identityOnly = @{ VolumeGuid = $receipt.VolumeGuid; DirectoryFileId = $receipt.DirectoryFileId; FileId = $receipt.FileId }
        $final = Open-TestMutable $identityOnly
        $stream = $final.BorrowStream(); $case.Handles.Add($stream)
        $stream.Length | Should -Be 2
        $stream.ReadByte() | Should -Be 31
        $stream.ReadByte() | Should -Be 47
        $final.VerifyStillPinned()
    }

    It 'does not overwrite existing mutable state or grant a second exclusive owner' {
        $custody = Invoke-CustodyApi 'New-CtsPilotProtectedMutableFile' @{
            TrustedRoot = $case.Root; FilePath = $case.Mutable
        }
        $stream = $custody.BorrowStream(); $case.Handles.Add($stream)
        $stream.WriteByte(53); $stream.Flush()
        $identity = $custody.IdentityReceipt
        { Open-TestMutable $identity } | Should -Throw
        [CtsStep2CustodyTest.Native]::Probe($case.Mutable, 2, $false) | Should -Be 32
        [CtsStep2CustodyTest.Native]::Delete($case.Mutable, $false) | Should -Be 32
        [CtsStep2CustodyTest.Native]::Rename($case.Mutable, "$($case.Child)\renamed-state.bin") | Should -Be 32
        $stream.Dispose(); $custody.Dispose()
        { Invoke-CustodyApi 'New-CtsPilotProtectedMutableFile' @{
            TrustedRoot = $case.Root; FilePath = $case.Mutable
        } } | Should -Throw
        [BitConverter]::ToString([IO.File]::ReadAllBytes($case.Mutable)) | Should -BeExactly '35'
        $reopened = Open-TestMutable $identity
        $reopened.VerifyStillPinned()
    }

    It 'rejects mutable receipt <Field> independently while valid identity-only state reopens' -ForEach @(
        @{ Field = 'VolumeGuid' }, @{ Field = 'DirectoryFileId' }, @{ Field = 'FileId' }, @{ Field = 'missing-receipt' }
    ) {
        [IO.File]::WriteAllBytes($case.Mutable, [byte[]](71))
        Set-TestProtectedAcl $case.Mutable -File
        $full = Get-TestReceipt $case.Mutable
        $receipt = @{ VolumeGuid = $full.VolumeGuid; DirectoryFileId = $full.DirectoryFileId; FileId = $full.FileId }
        $ok = Open-TestMutable $receipt; $ok.Dispose()
        if ($Field -eq 'missing-receipt') { $receipt = $null }
        elseif ($Field -eq 'VolumeGuid') { $receipt.VolumeGuid = '\\?\Volume{' + [guid]::NewGuid().ToString('D') + '}\' }
        else { $receipt[$Field] = 'F' * 32; if ($receipt[$Field] -ceq $full[$Field]) { $receipt[$Field] = 'E' * 32 } }
        { Open-TestMutable $receipt } | Should -Throw
        [BitConverter]::ToString([IO.File]::ReadAllBytes($case.Mutable)) | Should -BeExactly '47'
    }

    It 'rejects unsafe <UnsafeAt> ACLs for mutable state' -ForEach @(
        @{ UnsafeAt = 'file' }, @{ UnsafeAt = 'ancestor' }
    ) {
        if ($UnsafeAt -eq 'file') {
            [IO.File]::WriteAllBytes($case.Mutable, [byte[]](83))
            Set-TestProtectedAcl $case.Mutable -File
            $receipt = Get-TestReceipt $case.Mutable -IdentityOnly
            $ok = Open-TestMutable $receipt; $ok.Dispose()
            Add-TestAllow $case.Mutable
            { Open-TestMutable $receipt } | Should -Throw
            [BitConverter]::ToString([IO.File]::ReadAllBytes($case.Mutable)) | Should -BeExactly '53'
        } else {
            $ok = Open-TestDirectory; $ok.Dispose()
            Add-TestAllow $case.Root
            { Invoke-CustodyApi 'New-CtsPilotProtectedMutableFile' @{
                TrustedRoot = $case.Root; FilePath = $case.Mutable
            } } | Should -Throw
            [IO.File]::Exists($case.Mutable) | Should -BeFalse
        }
    }

    It 'fails pin verification after disposal and permits idempotent cleanup for <Mode>' -ForEach @(
        @{ Mode = 'directory' }, @{ Mode = 'mutable' }, @{ Mode = 'executable' }
    ) {
        $custody = switch ($Mode) {
            'directory' { Open-TestDirectory }
            'mutable' { Invoke-CustodyApi 'New-CtsPilotProtectedMutableFile' @{ TrustedRoot = $case.Root; FilePath = $case.Mutable } }
            'executable' { Open-TestExecutable }
        }
        $custody.VerifyStillPinned()
        $custody.Dispose()
        { $custody.VerifyStillPinned() } | Should -Throw
        if ($Mode -ne 'directory') { { $custody.BorrowStream() } | Should -Throw }
        if ($Mode -eq 'executable') { { $custody.RecheckBeforeNativeCreate() } | Should -Throw }
        { $custody.Dispose() } | Should -Not -Throw
    }
}
