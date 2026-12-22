<#
Purpose:
    Pester 5 regression test suite for offline executable custody with inert
    files (`CtsReliability.PilotOfflineExecutableCustody`). Opt-in via
    `CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE` and fail-closed when
    `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK` is present.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 5+.
    - Unelevated runner; fresh PowerShell process without custody interop types
      already loaded.
    - When opted in: `CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE` points to an
      existing, short, dedicated local fixed-drive directory with ordinary
      ancestor directories and no overlap with `TEMP`/`TMP` or `ctsReliability`.

Post-conditions:
    - Skips cleanly when neither `CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE` nor
      `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK` is set; fails closed when an invalid
      scratch base or prior custody block is present.
    - Removes its per-run scratch subdirectory on confirmed teardown; preserves
      scratch and fails closed if custody teardown is unconfirmed.
#>
Describe 'Offline executable custody with inert files' -Skip:(-not $env:CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE -and -not $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
    BeforeAll {
        $suite = $null
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
            throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.'
        }
        if (('CtsReliability.PilotOfflineExecutableCustody' -as [type]) -or ('CtsCustodyTest.Native' -as [type])) {
            throw 'A custody test type is already loaded. Run this suite in a fresh PowerShell process.'
        }

        $scratchBase = $env:CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE
        if ($scratchBase -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}(?:\\[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62})*\z') {
            throw 'Set CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE to a short, existing, dedicated local directory with an absolute drive-letter path.'
        }
        $suitePath = [IO.Path]::Combine($scratchBase, ('cts-custody-tests-' + [guid]::NewGuid().ToString('N')))
        $rootPrefix = 'cts-pilot-offline-executable-'
        if (($suitePath.Length + 1 + $rootPrefix.Length + 32) -gt 214) {
            throw 'Use a shorter CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE: the fixture root must not exceed 214 characters.'
        }
        if ([IO.DriveInfo]::new($scratchBase.Substring(0, 3)).DriveType -ne [IO.DriveType]::Fixed) {
            throw 'The custody scratch base must be on a direct local fixed drive.'
        }
        foreach ($part in ($scratchBase.Substring(3).Split('\'))) {
            if ($part.ToUpperInvariant() -cmatch '(?:[. ]\z|\A(?:CTSRELIABILITY\z|(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?: *\.|\z)))') {
                throw "Unsupported custody scratch path component: $part"
            }
        }
        $parent = $scratchBase
        while ($parent.Length -gt 3) {
            try {
                $attributes = [IO.File]::GetAttributes($parent)
            } catch {
                throw "Cannot inspect custody scratch directory '$parent': $_"
            }
            if (-not ($attributes -band [IO.FileAttributes]::Directory) -or
                ($attributes -band [IO.FileAttributes]'Device, ReparsePoint')) {
                throw "The custody scratch base and its ancestors must be ordinary directories: $parent"
            }
            $parent = [IO.Path]::GetDirectoryName($parent)
        }

        # Windows PowerShell's Add-Type can write compiler files. Resolve the paths
        # with in-memory interop first, so aliases cannot bypass the overlap check.
        try {
            if (-not ($env:TEMP -or $env:TMP)) {
                throw 'Set TEMP or TMP to an independently controlled directory before starting PowerShell.'
            }
            $assemblyName = [Reflection.AssemblyName]::new('CtsCustodyReadOnlyPreflight')
            $run = [Reflection.Emit.AssemblyBuilderAccess]::Run
            $assembly = if ($PSVersionTable.PSEdition -eq 'Desktop') {
                [AppDomain]::CurrentDomain.DefineDynamicAssembly($assemblyName, $run)
            } else {
                [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($assemblyName, $run)
            }
            $type = $assembly.DefineDynamicModule($assemblyName.Name).DefineType('ReadOnlyDirectoryPaths',
                [Reflection.TypeAttributes]'Public, Abstract, Sealed')
            $pinvoke = [Reflection.MethodAttributes]'Public, Static, PinvokeImpl'
            $open = $type.DefinePInvokeMethod('CreateFile', 'kernel32.dll', $pinvoke,
                [Reflection.CallingConventions]::Standard, [Microsoft.Win32.SafeHandles.SafeFileHandle],
                [type[]]@([string], [uint32], [uint32], [IntPtr], [uint32], [uint32], [IntPtr]),
                [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
            $finalPath = $type.DefinePInvokeMethod('GetFinalPathNameByHandle', 'kernel32.dll', $pinvoke,
                [Reflection.CallingConventions]::Standard, [uint32],
                [type[]]@([Microsoft.Win32.SafeHandles.SafeFileHandle], [Text.StringBuilder], [uint32], [uint32]),
                [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
            foreach ($method in @($open, $finalPath)) {
                $method.SetImplementationFlags($method.GetMethodImplementationFlags() -bor
                    [Reflection.MethodImplAttributes]::PreserveSig)
            }
            $pathApi = $type.CreateType()

            function Get-CustodyCanonicalDirectory([string]$Directory) {
                if ($Directory -cnotmatch '\A[A-Za-z]:\\') {
                    throw "Expected an absolute local directory: '$Directory'"
                }
                $Directory = [IO.Path]::GetFullPath($Directory)
                if ($Directory.Length -gt 3) { $Directory = $Directory.TrimEnd('\') }
                if (-not [IO.Directory]::Exists($Directory)) { throw "Expected an existing directory: '$Directory'" }
                # Open existing without write access, following aliases for comparison.
                $handle = $pathApi::CreateFile($Directory, 0, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
                try {
                    if ($handle.IsInvalid) { throw "Cannot open directory '$Directory' for preflight." }
                    $name = [Text.StringBuilder]::new(32768)
                    # VOLUME_NAME_NT (2) compares the underlying volume, not its DOS alias.
                    $length = $pathApi::GetFinalPathNameByHandle($handle, $name, $name.Capacity, 2)
                    if ($length -eq 0 -or $length -ge $name.Capacity -or
                        $name.ToString() -notmatch '\A\\Device\\HarddiskVolume[0-9]+(?:\\|\z)') {
                        throw "Cannot establish a canonical local directory for '$Directory'."
                    }
                    return $name.ToString().TrimEnd('\') + '\'
                } finally {
                    $handle.Dispose()
                }
            }

            $scratchCanonical = Get-CustodyCanonicalDirectory $scratchBase
            $processTemp = [IO.Path]::GetTempPath()
            if (-not $processTemp) { throw 'Cannot resolve effective process temp.' }
            foreach ($tempPath in @($env:TMP; $env:TEMP; $processTemp)) {
                if (-not $tempPath) { continue }
                $tempCanonical = Get-CustodyCanonicalDirectory $tempPath
                $comparison = [StringComparison]::OrdinalIgnoreCase
                if ($tempCanonical.StartsWith($scratchCanonical, $comparison) -or
                    $scratchCanonical.StartsWith($tempCanonical, $comparison)) {
                    throw "Process temporary directory '$tempPath' overlaps the custody scratch base."
                }
            }
        } catch {
            throw "Cannot establish independent process temp for custody test compilation: $_"
        }

        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace CtsCustodyTest
{
    public static class Native
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct FileId { public ulong Volume, Low, High; }

        public const uint WriteData = 2, Delete = 0x10000;
        private const uint OpenExisting = 3, ShareAll = 7;
        private const uint BackupSemantics = 0x02000000, OpenReparsePoint = 0x00200000;

        public static string Identity(string path)
        {
            using (var handle = Open(path, 0, ShareAll, OpenExisting, 0))
            {
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                FileId id;
                if (!GetFileInformationByHandleEx(handle, 18, out id, 24))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return Hex(id.Volume) + Hex(id.Low) + Hex(id.High);
            }
        }

        private static string Hex(ulong value)
        {
            return BitConverter.ToString(BitConverter.GetBytes(value)).Replace("-", "");
        }

        public static SafeFileHandle HoldWriter(string path)
        {
            var handle = Open(path, WriteData, ShareAll, OpenExisting, OpenReparsePoint);
            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error);
            }
            return handle;
        }

        public static int Probe(string path, uint access, bool directory)
        {
            using (var handle = Open(path, access, ShareAll, OpenExisting,
                OpenReparsePoint | (directory ? BackupSemantics : 0U)))
                return handle.IsInvalid ? Marshal.GetLastWin32Error() : 0;
        }

        public static int HardLink(string link, string target)
        {
            return CreateHardLinkW(link, target, IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
        }

        public static int FileSymlink(string link, string target)
        {
            if (CreateSymbolicLinkW(link, target, 2)) return 0; // Allow unprivileged creation.
            int error = Marshal.GetLastWin32Error();
            if (error != 87) return error; // Older Windows may not support that flag.
            return CreateSymbolicLinkW(link, target, 0) ? 0 : Marshal.GetLastWin32Error();
        }

        private static SafeFileHandle Open(string path, uint access, uint share, uint disposition, uint flags)
        {
            return CreateFileW(path, access, share, IntPtr.Zero, disposition, flags, IntPtr.Zero);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out FileId id, uint size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool CreateHardLinkW(string link, string target, IntPtr security);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.U1)]
        private static extern bool CreateSymbolicLinkW(string link, string target, uint flags);
    }
}
'@
        $source = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline\PilotOfflineExecutableCustody.cs'
        Add-Type -LiteralPath $source -ErrorAction Stop

        # Reuse the helper's native checks for drive aliases and canonical paths.
        $validator = [CtsReliability.PilotOfflineExecutableCustody]
        $flags = [Reflection.BindingFlags]'NonPublic, Static'
        $drive = $scratchBase.Substring(0, 3)
        try {
            $volume = $validator.GetMethod('DirectVolume', $flags).Invoke($null, @($drive))
            $openChecked = $validator.GetMethod('OpenChecked', $flags)
            $volumePath = $volume
            $openChecked.Invoke($null, @($volumePath, $true)).Dispose()
            foreach ($part in $scratchBase.Substring(3).Split('\')) {
                $volumePath = $volumePath.TrimEnd('\') + '\' + $part
                $openChecked.Invoke($null, @($volumePath, $true)).Dispose()
            }
        } catch {
            throw "The custody scratch base must resolve to a canonical path on a direct local fixed drive: $_"
        }
        $suite = (New-Item -ItemType Directory -Path $suitePath -ErrorAction Stop).FullName

        function Get-CustodyFailure([string]$Root, [string]$Identity, [string]$Digest) {
            try {
                $null = [CtsReliability.PilotOfflineExecutableCustody]::InspectScratch($Root, $Identity, $Digest)
            } catch [System.Management.Automation.MethodInvocationException] {
                return $_.Exception.InnerException
            }
            throw 'InspectScratch unexpectedly accepted the fixture.'
        }

        function Assert-Released([string]$Leaf, [string]$Root) {
            $write = [CtsCustodyTest.Native]::Probe($Leaf, [CtsCustodyTest.Native]::WriteData, $false)
            $delete = [CtsCustodyTest.Native]::Probe($Leaf, [CtsCustodyTest.Native]::Delete, $false)
            $scratchDelete = [CtsCustodyTest.Native]::Probe($Root, [CtsCustodyTest.Native]::Delete, $true)
            Write-Host "Released Win32 opens (leaf write, leaf delete, scratch delete): $write/$delete/$scratchDelete"
            $write | Should -Be 0
            $delete | Should -Be 0
            $scratchDelete | Should -Be 0
        }
    }

    BeforeEach {
        $root = $null
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
            throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.'
        }
        $rootPath = Join-Path $suite ($rootPrefix + [guid]::NewGuid().ToString('N'))
        $leaf = Join-Path $rootPath 'workload.fixture'
        $alternate = Join-Path $rootPath 'alternate.fixture'
        $root = (New-Item -ItemType Directory -Path $rootPath -ErrorAction Stop).FullName
        $bytes = [Text.Encoding]::ASCII.GetBytes("CTS-OFFLINE-EXECUTABLE-BYTES/1`nIndependent inert fixture.`n")
        [IO.File]::WriteAllBytes($leaf, $bytes)
        $identity = [CtsCustodyTest.Native]::Identity($leaf)
        $digest = (Get-FileHash -LiteralPath $leaf -Algorithm SHA256).Hash
    }

    AfterEach {
        if ($root -and [IO.Directory]::Exists($root)) {
            if ([IO.Directory]::Exists($leaf)) { [IO.Directory]::Delete($leaf) }
            else { [IO.File]::Delete($leaf) }
            [IO.File]::Delete($alternate)
            [IO.Directory]::Delete($root)
        }
    }

    AfterAll {
        if ($suite -and [IO.Directory]::Exists($suite)) { [IO.Directory]::Delete($suite) }
    }

    It 'reports independent identity and SHA-256 with sharing errors only while held' {
        $result = [CtsReliability.PilotOfflineExecutableCustody]::InspectScratch($root, $identity, $digest)
        Write-Host "Held Win32 opens (leaf write, leaf delete, scratch delete): $($result.LeafWriteOpenError)/$($result.LeafDeleteOpenError)/$($result.ScratchDeleteOpenError)"
        $result.FileIdentity | Should -BeExactly $identity
        $result.Sha256 | Should -BeExactly $digest
        $result.Bytes | Should -Be $bytes.Length
        $result.LeafWriteOpenError | Should -Be 32
        $result.LeafDeleteOpenError | Should -Be 32
        $result.ScratchDeleteOpenError | Should -Be 32
        Assert-Released $leaf $root
        [CtsCustodyTest.Native]::Identity($leaf) | Should -BeExactly $identity
        (Get-FileHash -LiteralPath $leaf -Algorithm SHA256).Hash | Should -BeExactly $digest
    }

    It 'rejects a preexisting writer with ERROR_SHARING_VIOLATION and succeeds after it closes' {
        $writer = [CtsCustodyTest.Native]::HoldWriter($leaf)
        try {
            $errorSeen = Get-CustodyFailure $root $identity $digest
            $errorSeen | Should -BeOfType ([ComponentModel.Win32Exception])
            $errorSeen.NativeErrorCode | Should -Be 32
        } finally {
            $writer.Dispose()
        }
        ([CtsReliability.PilotOfflineExecutableCustody]::InspectScratch($root, $identity, $digest)).FileIdentity |
            Should -BeExactly $identity
        Assert-Released $leaf $root
    }

    It 'rejects same bytes pinned to a different file identity' {
        [IO.File]::WriteAllBytes($alternate, $bytes)
        $otherIdentity = [CtsCustodyTest.Native]::Identity($alternate)
        $otherIdentity | Should -Not -BeExactly $identity
        (Get-FileHash -LiteralPath $alternate -Algorithm SHA256).Hash | Should -BeExactly $digest
        $errorSeen = Get-CustodyFailure $root $otherIdentity $digest
        $errorSeen | Should -BeOfType ([IO.IOException])
        $errorSeen.Message | Should -BeExactly 'Fixture file identity does not match its pin.'
        Assert-Released $leaf $root
    }

    It 'rejects a wrong well-formed hash with the original identity intact' {
        $wrongDigest = "$(if ($digest[0] -eq 'A') { 'B' } else { 'A' })" + $digest.Substring(1)
        $errorSeen = Get-CustodyFailure $root $identity $wrongDigest
        $errorSeen | Should -BeOfType ([IO.IOException])
        $errorSeen.Message | Should -BeExactly 'Fixture SHA-256 does not match its pin.'
        Assert-Released $leaf $root
    }

    It 'does not recreate a missing leaf with formerly valid pins' {
        [IO.File]::Delete($leaf)
        $errorSeen = Get-CustodyFailure $root $identity $digest
        $errorSeen | Should -BeOfType ([ComponentModel.Win32Exception])
        $errorSeen.NativeErrorCode | Should -Be 2
        @([IO.Directory]::GetFileSystemEntries($root)).Count | Should -Be 0
        [CtsCustodyTest.Native]::Probe($root, [CtsCustodyTest.Native]::Delete, $true) | Should -Be 0
    }

    It 'rejects an extra hard link even when content and file ID match' {
        [CtsCustodyTest.Native]::HardLink($alternate, $leaf) | Should -Be 0
        [CtsCustodyTest.Native]::Identity($alternate) | Should -BeExactly $identity
        $errorSeen = Get-CustodyFailure $root $identity $digest
        $errorSeen | Should -BeOfType ([IO.IOException])
        $errorSeen.Message | Should -BeExactly 'Unsupported fixture object type, attributes, or link count.'
        [IO.File]::Delete($alternate)
        ([CtsReliability.PilotOfflineExecutableCustody]::InspectScratch($root, $identity, $digest)).Sha256 |
            Should -BeExactly $digest
    }

    It 'rejects a directory at the fixed leaf rather than treating it as a file' {
        [IO.File]::Move($leaf, $alternate)
        $null = [IO.Directory]::CreateDirectory($leaf)
        ([IO.File]::GetAttributes($leaf) -band [IO.FileAttributes]::Directory) | Should -Be ([IO.FileAttributes]::Directory)
        # A real directory open succeeds with backup semantics; the file-only open does not.
        [CtsCustodyTest.Native]::Probe($leaf, 0x81, $true) | Should -Be 0
        $errorSeen = Get-CustodyFailure $root $identity $digest
        $errorSeen | Should -BeOfType ([ComponentModel.Win32Exception])
        $errorSeen.NativeErrorCode | Should -Be 5
        [IO.Directory]::Delete($leaf)
        [IO.File]::Move($alternate, $leaf)
        ([CtsReliability.PilotOfflineExecutableCustody]::InspectScratch($root, $identity, $digest)).FileIdentity |
            Should -BeExactly $identity
    }

    It 'rejects a file symlink without following it to the pinned inert file' {
        [IO.File]::Move($leaf, $alternate)
        $linkError = [CtsCustodyTest.Native]::FileSymlink($leaf, $alternate)
        if ($linkError -eq 1314) {
            Set-ItResult -Skipped -Because 'CreateSymbolicLinkW: ERROR_PRIVILEGE_NOT_HELD (1314)'
            return
        }
        $linkError | Should -Be 0
        ([IO.File]::GetAttributes($leaf) -band [IO.FileAttributes]::ReparsePoint) |
            Should -Be ([IO.FileAttributes]::ReparsePoint)
        [CtsCustodyTest.Native]::Identity($alternate) | Should -BeExactly $identity
        (Get-FileHash -LiteralPath $alternate -Algorithm SHA256).Hash | Should -BeExactly $digest
        $errorSeen = Get-CustodyFailure $root $identity $digest
        $errorSeen | Should -BeOfType ([IO.IOException])
        $errorSeen.Message | Should -BeExactly 'Unsupported fixture object type, attributes, or link count.'
    }

    It 'rejects a scratch directory junction to the original pinned fixture' {
        $target = "$root-target"
        [IO.Directory]::Move($root, $target)
        try {
            $null = New-Item -ItemType Junction -Path $root -Target $target -ErrorAction Stop
            ([IO.File]::GetAttributes($root) -band [IO.FileAttributes]::ReparsePoint) |
                Should -Be ([IO.FileAttributes]::ReparsePoint)
            [CtsCustodyTest.Native]::Identity($leaf) | Should -BeExactly $identity
            (Get-FileHash -LiteralPath $leaf -Algorithm SHA256).Hash | Should -BeExactly $digest
            $errorSeen = Get-CustodyFailure $root $identity $digest
            $errorSeen | Should -BeOfType ([IO.IOException])
            $errorSeen.Message | Should -BeExactly 'Unsupported fixture object type, attributes, or link count.'
        } finally {
            if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root) }
            [IO.Directory]::Move($target, $root)
        }
        Assert-Released $leaf $root
    }
}
