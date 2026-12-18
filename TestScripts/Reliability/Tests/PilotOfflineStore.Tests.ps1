# Opt in with an existing, dedicated CTS_PILOT_OFFLINE_SCRATCH on a direct fixed drive.
Describe 'Fixed scratch offline store custody' -Tag 'OfflineStore' -Skip:(-not $env:CTS_PILOT_OFFLINE_SCRATCH) {
    BeforeAll {
        $scratch = (Resolve-Path -LiteralPath $env:CTS_PILOT_OFFLINE_SCRATCH -ErrorAction Stop).ProviderPath
        $offline = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline\PilotOfflineStore.ps1'
        $exe = (Get-Process -Id $PID).Path
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $session = (Get-Process -Id $PID).SessionId
        $storeId = 'c1556aa344314ab8bfc5def1d0f62526'
        for ($path = $scratch; $path; $path = [IO.Path]::GetDirectoryName($path)) {
            $attributes = [IO.File]::GetAttributes($path)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
                -not ($attributes -band [IO.FileAttributes]::Directory)) { throw "Unsafe scratch: $path" }
        }

        function New-StoreFrame([string]$Payload) {
            $bytes = [byte[]]::new(512)
            [byte[]]$text = [Text.Encoding]::ASCII.GetBytes($Payload)
            $text.CopyTo($bytes, 0)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $sha.ComputeHash($bytes, 0, 480).CopyTo($bytes, 480) }
            finally { $sha.Dispose() }
            return ,$bytes
        }

        function Set-StoreAcl([string]$Path, [switch]$Directory) {
            $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() }
                else { [Security.AccessControl.FileSecurity]::new() }
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        }

        function Assert-StoreBytes([string]$Path, [byte[]]$Expected) {
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path)) |
                Should -BeExactly ([Convert]::ToBase64String($Expected))
        }

        function Invoke-StoreProbe($Reference, [switch]$Writable, [string]$Interruption = '', $Effect) {
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = $exe
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}"' -f $fixture.Probe
            $start.WorkingDirectory = $fixture.Work
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.EnvironmentVariables['TEMP'] = $start.EnvironmentVariables['TMP'] = $fixture.Work
            $start.EnvironmentVariables['CTS_STORE_TEST_ADAPTER'] = $offline
            $start.EnvironmentVariables['CTS_STORE_TEST_ROOT'] = $Reference.Root
            $start.EnvironmentVariables['CTS_STORE_TEST_DIGEST'] = [string]$Reference.EnrollmentDigest
            $start.EnvironmentVariables['CTS_STORE_TEST_WRITABLE'] = [string][int]$Writable.IsPresent
            $start.EnvironmentVariables['CTS_STORE_TEST_INTERRUPTION'] = $Interruption
            $start.EnvironmentVariables['CTS_STORE_TEST_EFFECT'] = if ($Effect) {
                ConvertTo-Json -InputObject $Effect -Compress
            } else { '' }
            $process = [Diagnostics.Process]::new()
            $process.StartInfo = $start
            $started = $false
            $settled = $false
            try {
                if (-not $process.Start()) { throw 'Store probe did not start.' }
                $started = $true
                $childId = $process.Id
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                if (-not $process.WaitForExit(30000)) { throw "Store probe $childId timed out." }
                if (-not $stdout.Wait(5000) -or -not $stderr.Wait(5000)) { throw "Store probe $childId did not close its output." }
                $settled = $true
                $expectedExit = if ($Interruption) { 7 } else { 0 }
                if ($process.ExitCode -ne $expectedExit -or $stderr.Result) {
                    throw "Store probe $childId exited $($process.ExitCode): $($stderr.Result) $($stdout.Result)"
                }
                $lines = @($stdout.Result.Trim() -split '\r?\n')
                Write-Host "Store probe (exit $($process.ExitCode)): $($stdout.Result.Trim())"
                $lines.Count | Should -Be 1
                $report = ConvertFrom-Json -InputObject $lines[0] -ErrorAction Stop
                $report.PID | Should -Be $childId
                $report.PID | Should -Not -Be $PID
                $report.Edition | Should -BeExactly $PSVersionTable.PSEdition
                $report.Version | Should -BeExactly $PSVersionTable.PSVersion.ToString()
                $report.SID | Should -BeExactly $sid.Value
                $report.Session | Should -Be $session
                $report
            }
            finally {
                try {
                    if (-not $settled) {
                        # The probe can leave a CodeDOM compiler in case scratch even after it exits.
                        $fixture.PreserveScratch = $true
                        if ($started) {
                            try {
                                if (-not $process.HasExited) { $process.Kill() }
                                if (-not $process.WaitForExit(5000)) {
                                    Write-Warning "Store probe $childId exit unverified." -WarningAction Continue
                                }
                            }
                            catch {
                                Write-Warning "Store probe cleanup failed: $($_.Exception.Message)" -WarningAction Continue
                            }
                        }
                    }
                }
                finally { $process.Dispose() }
            }
        }

        function Assert-StoreBlocked($Reference, [string]$Reason, [switch]$Writable) {
            $probe = Invoke-StoreProbe $Reference -Writable:$Writable
            $probe.Disposition | Should -BeExactly 'Blocked'
            $probe.HasClaim | Should -BeFalse
            $probe.UnexpectedKeys | Should -BeNullOrEmpty
            $probe.Reason | Should -BeExactly $Reason
        }

        function Read-StoreClaimBytes($Claim) {
            $Claim.Journal.CanRead | Should -BeTrue
            $Claim.Journal.CanWrite | Should -BeFalse
            $Claim.Journal.Position | Should -Be 0
            $copy = [IO.MemoryStream]::new()
            try {
                $Claim.Journal.CopyTo($copy)
                return ,$copy.ToArray()
            }
            finally { $copy.Dispose() }
        }

        function New-StoreAttempt {
            @{
                Kind = 'PersistAttempt'; Role = 'None'; StoreId = [guid]$storeId; Epoch = 1
                RunId = [guid]::NewGuid(); AttemptId = [guid]::NewGuid()
                Id = [guid]::NewGuid(); ParentId = [guid]::Empty; Binding = $null
            }
        }

        function New-ExpectedStoreRecord([int]$Sequence, $Effect) {
            $fields = @('CTS-OFFLINE/1', $Sequence, $Effect.Kind, $fixture.Id, $storeId,
                $Effect.RunId.ToString('N'), $Effect.AttemptId.ToString('N'), 1,
                $Effect.Role, $Effect.Id.ToString('N'), $Effect.ParentId.ToString('N'))
            if ($Effect.Binding) {
                $fields += @($Effect.Binding.VmId.ToString('N'), $Effect.Binding.BootId.ToString('N'),
                    $Effect.Binding.SpecSha256)
            }
            New-StoreFrame ($fields -join '|')
        }

        function Assert-StoreSharingViolation([IO.FileAccess]$Access) {
            $handle = $failure = $null
            try { $handle = [IO.File]::Open($fixture.Leaf, [IO.FileMode]::Open, $Access, [IO.FileShare]::ReadWrite) }
            catch { $failure = $_.Exception.GetBaseException() }
            finally { if ($handle) { $handle.Dispose() } }
            $failure | Should -BeOfType ([IO.IOException])
            ($failure.HResult -band 0xffff) | Should -Be 32
        }

        function Assert-RejectedStoreWrite($Claim, [int]$Sequence, $Effect, [string]$Message) {
            $emitted = [Collections.Generic.List[object]]::new()
            $failure = $null
            try {
                Write-CtsPilotOfflineEnrolledJournalRecord -Claim $Claim -Sequence $Sequence -Effect $Effect |
                    ForEach-Object { $emitted.Add($_) }
            }
            catch { $failure = $_.Exception.Message }
            $failure | Should -BeExactly $Message
            $emitted.Count | Should -Be 0
        }

        . $offline
    }

    BeforeEach {
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
        $id = [guid]::NewGuid().ToString('N')
        $work = Join-Path $scratch ('store-case-' + $id.Substring(0, 12))
        $root = Join-Path $work "cts-pilot-offline-store-$id"
        $leaf = Join-Path $root 'admission.pilot-journal'
        $fixture = @{
            Id = $id; Work = $work; Root = $root; Leaf = $leaf; PreserveScratch = $false
            Probe = Join-Path $work 'probe.ps1'; Moved = Join-Path $work 'moved-root'
            Genesis = New-StoreFrame "CTS-OFFLINE/1|0|Genesis|$id|$storeId"
        }
        $null = New-Item -ItemType Directory -Path $work -ErrorAction Stop
        $fixture.Owned = $true
        $null = New-Item -ItemType Directory -Path $root -ErrorAction Stop
        Set-StoreAcl $root -Directory
        [IO.File]::WriteAllBytes($leaf, $fixture.Genesis)
        Set-StoreAcl $leaf
        [IO.File]::WriteAllText($fixture.Probe, @'
$ErrorActionPreference = 'Stop'
. $env:CTS_STORE_TEST_ADAPTER
$open = if ($env:CTS_STORE_TEST_WRITABLE -ceq '1') { 'Open-CtsPilotOfflineWritableStoreClaim' }
    else { 'Open-CtsPilotOfflineStoreClaim' }
$result = & $open -EnrolledRoot $env:CTS_STORE_TEST_ROOT -EnrollmentDigest $env:CTS_STORE_TEST_DIGEST
try {
    $report = @{
        PID = $PID; Edition = $PSVersionTable.PSEdition; Version = $PSVersionTable.PSVersion.ToString()
        SID = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        Session = (Get-Process -Id $PID).SessionId
        Disposition = $result.Disposition; Reason = $result.Reason; HasClaim = $null -ne $result.Claim
        UnexpectedKeys = @($result.Keys | Where-Object { $_ -cnotin 'Disposition', 'Reason', 'Claim' })
    }
    if ($result.Disposition -ceq 'PristineClaimed') {
        $report.CanWrite = $result.Claim.Journal.CanWrite
        $report.Start = $result.Claim.Journal.Position
        $memory = [IO.MemoryStream]::new()
        try {
            $result.Claim.Journal.CopyTo($memory)
            $report.Bytes = [Convert]::ToBase64String($memory.ToArray())
        }
        finally { $memory.Dispose() }
    }
    ConvertTo-Json -InputObject $report -Compress
    if ($env:CTS_STORE_TEST_INTERRUPTION) {
        if ($result.Disposition -cne 'WritablePristineClaimed' -or -not $result.Claim) {
            throw 'Interruption probe did not claim the original store.'
        }
        $effect = ConvertFrom-Json -InputObject $env:CTS_STORE_TEST_EFFECT
        Write-CtsPilotOfflineEnrolledJournalRecord -Claim $result.Claim -Sequence 1 -Effect $effect `
            -FixtureInterruption $env:CTS_STORE_TEST_INTERRUPTION | ConvertTo-Json -Compress
        throw 'Interruption probe unexpectedly returned from the append.'
    }
}
finally { if ($result.Claim) { $result.Claim.Dispose() } }
'@)
        # Enrollment belongs to the provisioner. The original reference stays
        # outside the store, in test-runner memory; probes never register a store.
        Assert-StoreBytes $leaf $fixture.Genesis
        $oldTemp, $oldTmp = $env:TEMP, $env:TMP
        try {
            $env:TEMP = $env:TMP = $work
            $reference = Register-CtsPilotOfflineStore -ScratchRoot $root
        }
        finally { $env:TEMP, $env:TMP = $oldTemp, $oldTmp }
        $reference.Disposition | Should -BeExactly 'Enrolled'
        $reference.Root | Should -BeExactly $root
        $reference.EnrollmentDigest | Should -MatchExactly '\A[0-9a-f]{64}\z'
        $reference.Claim | Should -BeNullOrEmpty
        Assert-StoreBytes $leaf $fixture.Genesis
        @(Get-ChildItem -LiteralPath $root -Force).Name | Should -BeExactly 'admission.pilot-journal'
    }

    AfterEach {
        if ($fixture -and $fixture.Owned) {
            if ($fixture.PreserveScratch) {
                throw "Store probe descendant exit unverified; preserving case scratch: $($fixture.Work)"
            }
            if ($fixture.JunctionAttempted -and [IO.Directory]::Exists($fixture.Root) -and
                ([IO.File]::GetAttributes($fixture.Root) -band [IO.FileAttributes]::ReparsePoint)) {
                [IO.Directory]::Delete($fixture.Root, $false)
            }
            [IO.Directory]::Delete($fixture.Work, $true)
        }
    }

    It 'pins the <Target> directory against rename without opening the journal' -ForEach @(
        @{ Target = 'store root' }
        @{ Target = 'direct parent' }
    ) {
        $path = if ($Target -eq 'store root') { $fixture.Root } else { $fixture.Work }
        $moved = "$path-directory-only"
        $volume = [CtsReliability.OfflineJournalIdentity]::DirectVolume([IO.Path]::GetPathRoot($fixture.Root))
        if (-not ('CtsStoreTestMetadataDirectory' -as [type])) {
            # Native metadata-only control for the same object and sharing flags, not the old adapter.
            $oldTemp, $oldTmp = $env:TEMP, $env:TMP
            try {
                $env:TEMP = $env:TMP = $fixture.Work
                Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class CtsStoreTestMetadataDirectory {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    public static SafeFileHandle Open(string path) {
        const uint ReadAttributesAndControl = 0x00020080, ShareReadWrite = 3;
        const uint OpenExisting = 3, OpenDirectoryWithoutFollowingReparse = 0x02200000;
        SafeFileHandle handle = CreateFile(path, ReadAttributesAndControl, ShareReadWrite,
            IntPtr.Zero, OpenExisting, OpenDirectoryWithoutFollowingReparse, IntPtr.Zero);
        if (!handle.IsInvalid) return handle;
        int error = Marshal.GetLastWin32Error();
        handle.Dispose();
        throw new Win32Exception(error);
    }
}
'@
            }
            finally { $env:TEMP = $oldTemp; $env:TMP = $oldTmp }
        }

        try {
            $metadata = [CtsStoreTestMetadataDirectory]::Open($volume.TrimEnd('\') + '\' + $path.Substring(3))
            try {
                [IO.Directory]::Move($path, $moved)
                [IO.Directory]::Exists($moved) | Should -BeTrue
                [IO.Directory]::Move($moved, $path)
            }
            finally { $metadata.Dispose() }

            $directories = [CtsReliability.OfflineStoreClaim]::OpenDirectories($volume, $fixture.Root.Substring(3))
            try {
                $directories.Journal | Should -BeNullOrEmpty
                # The leaf is still independently accessible; no open journal confounds the rename.
                Assert-StoreBytes $fixture.Leaf $fixture.Genesis
                { [IO.Directory]::Move($path, $moved) } | Should -Throw
                [IO.Directory]::Exists($path) | Should -BeTrue
                [IO.Directory]::Exists($moved) | Should -BeFalse
            }
            finally { $directories.Dispose() }

            [IO.Directory]::Move($path, $moved)
            [IO.Directory]::Exists($moved) | Should -BeTrue
        }
        finally {
            if ([IO.Directory]::Exists($moved) -and -not [IO.Directory]::Exists($path)) {
                [IO.Directory]::Move($moved, $path)
            }
        }
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
    }

    It 'applies real probe teardown after <Completion>' -ForEach @(
        @{ Completion = 'normal exit'; Stall = $false }
        @{ Completion = 'a real timeout and confirmed direct exit'; Stall = $true }
    ) {
        # Use the actual Describe teardown against an isolated sibling, not the outer fixture.
        # A failed custody check must not let the outer AfterEach delete this sibling.
        $tokens = $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot 'PilotOfflineStore.Tests.ps1'), [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        $hooks = @($ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'AfterEach'
        }, $true))
        $hooks.Count | Should -Be 1
        $teardown = $hooks[0].CommandElements[1].ScriptBlock.GetScriptBlock()

        & {
            $work = Join-Path $scratch ('store-lifecycle-' + [guid]::NewGuid().ToString('N'))
            $probePath = Join-Path $work 'probe.ps1'
            $marker = Join-Path $work 'direct-child.txt'
            $fixture = @{ Work = $work; Probe = $probePath; PreserveScratch = $false }
            $null = New-Item -ItemType Directory -Path $work -ErrorAction Stop
            $fixture.Owned = $true
            # This inert entry point never loads the adapter/compiler or creates descendants.
            $source = @'
$ErrorActionPreference = 'Stop'
$self = [Diagnostics.Process]::GetCurrentProcess()
try {
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot 'direct-child.txt'),
        "$PID|$($self.StartTime.ToUniversalTime().ToFileTimeUtc())")
    if (__STALL__) { [Threading.Thread]::Sleep(45000) }
    ConvertTo-Json -Compress -InputObject @{
        PID = $PID; Edition = $PSVersionTable.PSEdition; Version = $PSVersionTable.PSVersion.ToString()
        SID = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; Session = $self.SessionId
    }
}
finally { $self.Dispose() }
'@
            $setting = if ($Stall) { '$true' } else { '$false' }
            [IO.File]::WriteAllText($probePath, $source.Replace('__STALL__', $setting))

            if (-not $Stall) {
                $report = Invoke-StoreProbe $reference
                [IO.File]::ReadAllText($marker) | Should -MatchExactly "^$($report.PID)\|\d+$"
                $fixture.PreserveScratch | Should -BeFalse
                & $teardown
                [IO.Directory]::Exists($work) | Should -BeFalse
                return
            }

            $probeError = $null
            try { $null = Invoke-StoreProbe $reference }
            catch { $probeError = $_.Exception.Message }
            $probeError | Should -MatchExactly '\AStore probe \d+ timed out\.\z'
            $fixture.PreserveScratch | Should -BeTrue
            $originalMarker = [IO.File]::ReadAllText($marker)
            $originalMarker | Should -MatchExactly '\A\d+\|\d+\z'
            $directId, $born = $originalMarker.Split('|')
            $probeError | Should -BeExactly "Store probe $directId timed out."

            $direct = $null
            try { $direct = [Diagnostics.Process]::GetProcessById([int]$directId) }
            catch [ArgumentException] { } # The direct child was already reaped.
            if ($direct) {
                try {
                    if (-not $direct.HasExited) {
                        $direct.StartTime.ToUniversalTime().ToFileTimeUtc() | Should -Not -Be ([long]$born)
                    }
                }
                finally { $direct.Dispose() }
            }

            { & $teardown } | Should -Throw -ExpectedMessage 'Store probe descendant exit unverified; preserving case scratch:*'
            [IO.Directory]::Exists($work) | Should -BeTrue
            [IO.File]::ReadAllText($marker) | Should -BeExactly $originalMarker
            $fixture.PreserveScratch | Should -BeTrue
            Write-Host "Confirmed direct exit for inert probe $directId; teardown retained the exact marker."
            # Independent cleanup is safe only for this known inert entry point after its exit.
            [IO.Directory]::Delete($work, $true)
        }
    }

    It 'holds read-only exact genesis exclusively, then admits only with the original reference after release' {
        $result = Open-CtsPilotOfflineStoreClaim -EnrolledRoot $reference.Root -EnrollmentDigest $reference.EnrollmentDigest
        try {
            $result.Disposition | Should -BeExactly 'PristineClaimed'
            @($result.Keys | Where-Object { $_ -cnotin 'Disposition', 'Claim' }) | Should -BeNullOrEmpty
            [Convert]::ToBase64String((Read-StoreClaimBytes $result.Claim)) |
                Should -BeExactly ([Convert]::ToBase64String($fixture.Genesis))
            $writeError = $null
            try { $result.Claim.Journal.WriteByte(1) }
            catch { $writeError = $_.Exception.GetBaseException() }
            $writeError | Should -BeOfType ([NotSupportedException])
            { [IO.Directory]::Move($fixture.Root, $fixture.Moved) } | Should -Throw
            [IO.Directory]::Exists($fixture.Moved) | Should -BeFalse
            Assert-StoreBlocked $reference 'ClaimBusy'
            Assert-StoreBlocked $reference 'ClaimBusy' -Writable
        }
        finally { if ($result.Claim) { $result.Claim.Dispose() } }

        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
        Assert-StoreBlocked @{ Root = $reference.Root } 'EnrollmentRequired'
        $probe = Invoke-StoreProbe $reference
        $probe.Disposition | Should -BeExactly 'PristineClaimed'
        $probe.HasClaim | Should -BeTrue
        $probe.UnexpectedKeys | Should -BeNullOrEmpty
        $probe.CanWrite | Should -BeFalse
        $probe.Start | Should -Be 0
        $probe.Bytes | Should -BeExactly ([Convert]::ToBase64String($fixture.Genesis))
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
    }

    It 'writes the exact enrolled record chain and acknowledges only matching persisted intent' {
        $attempt = New-StoreAttempt
        $records = @($attempt)
        foreach ($role in 'Server', 'Client') {
            $dispatch = $attempt.Clone()
            $dispatch.Kind = 'PersistDispatch'
            $dispatch.Role = $role
            $dispatch.Id = [guid]::NewGuid()
            $dispatch.Binding = @{
                VmId = [guid]::NewGuid(); BootId = [guid]::NewGuid()
                SpecSha256 = if ($role -ceq 'Server') { 'a' * 64 } else { 'b' * 64 }
            }
            $final = $dispatch.Clone()
            $final.Kind = 'PersistFinalStart'
            $final.Id = [guid]::NewGuid()
            $final.ParentId = $dispatch.Id
            $records += @($dispatch, $final)
        }
        $competingReader = [IO.File]::Open($fixture.Leaf, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try { Assert-StoreBlocked $reference 'ClaimBusy' -Writable }
        finally { $competingReader.Dispose() }
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
        $result = Open-CtsPilotOfflineWritableStoreClaim -EnrolledRoot $reference.Root -EnrollmentDigest $reference.EnrollmentDigest
        try {
            $result.Disposition | Should -BeExactly 'WritablePristineClaimed'
            @($result.Keys | Where-Object { $_ -cnotin 'Disposition', 'Claim' }) | Should -BeNullOrEmpty
            $result.Claim.PSObject.Properties.Name | Should -BeExactly 'FixtureId'
            $result.Claim.FixtureId | Should -Be ([guid]$fixture.Id)
            Assert-StoreSharingViolation Read
            Assert-StoreSharingViolation ReadWrite
            Assert-StoreBlocked $reference 'ClaimBusy'
            Assert-StoreBlocked $reference 'ClaimBusy' -Writable

            $invalid = $attempt.Clone()
            $invalid.Role = 'Client'
            Assert-RejectedStoreWrite $result.Claim 1 $invalid 'Invalid enrolled journal record kind or binding.'
            $rejected = 'Enrolled journal did not acknowledge the record; preserve evidence and do not retry.'
            Assert-RejectedStoreWrite $result.Claim 2 $records[1] $rejected

            [byte[]]$expected = $fixture.Genesis
            for ($i = 0; $i -lt $records.Count; ++$i) {
                $record = $records[$i]
                $seq = $i + 1
                if ($seq -eq 2) {
                    $duplicate = $record.Clone()
                    $duplicate.Id = $attempt.Id
                    Assert-RejectedStoreWrite $result.Claim $seq $duplicate $rejected
                }
                if ($seq -eq 3) {
                    $wrongParent = $record.Clone()
                    $wrongParent.ParentId = $attempt.Id
                    Assert-RejectedStoreWrite $result.Claim $seq $wrongParent $rejected
                    $wrongBinding = $record.Clone()
                    $wrongBinding.Binding = $record.Binding.Clone()
                    $wrongBinding.Binding.SpecSha256 = 'c' * 64
                    Assert-RejectedStoreWrite $result.Claim $seq $wrongBinding $rejected
                }
                $expected += New-ExpectedStoreRecord $seq $record
                $receipt = @(Write-CtsPilotOfflineEnrolledJournalRecord -Claim $result.Claim -Sequence $seq -Effect $record)
                $receipt.Count | Should -Be 1
                $ack = $receipt[0]
                $ack | Should -BeOfType ([hashtable])
                (($ack.Keys | Sort-Object) -join ',') | Should -BeExactly 'AttemptId,Binding,Epoch,Id,Kind,ParentId,Record,Role,RunId,StoreId'
                $ack.Kind | Should -BeExactly 'FlushReadBack'
                $ack.Record | Should -BeExactly $record.Kind
                $ack.Role | Should -BeExactly $record.Role
                foreach ($key in 'RunId', 'AttemptId', 'StoreId', 'Epoch', 'Id', 'ParentId') {
                    $ack[$key] | Should -Be $record[$key]
                }
                if ($record.Binding) {
                    (($ack.Binding.Keys | Sort-Object) -join ',') | Should -BeExactly 'BootId,SpecSha256,VmId'
                    foreach ($key in 'BootId', 'VmId') { $ack.Binding[$key] | Should -Be $record.Binding[$key] }
                    $ack.Binding.SpecSha256 | Should -BeExactly $record.Binding.SpecSha256
                } else { ($null -eq $ack.Binding) | Should -BeTrue }
                (Get-Item -LiteralPath $fixture.Leaf -ErrorAction Stop).Length | Should -Be $expected.Length
                Assert-StoreSharingViolation Read
                Assert-StoreSharingViolation ReadWrite
            }
            Assert-RejectedStoreWrite $result.Claim 5 $records[-1] $rejected
        }
        finally { if ($result.Claim) { $result.Claim.Dispose() } }
        Assert-StoreBytes $fixture.Leaf $expected
        @(Get-ChildItem -LiteralPath $fixture.Root -Force).Name | Should -BeExactly 'admission.pilot-journal'
    }

    It 'consumes a pristine writable enrollment in the same process even without an append' {
        $result = Open-CtsPilotOfflineWritableStoreClaim -EnrolledRoot $reference.Root -EnrollmentDigest $reference.EnrollmentDigest
        try { $result.Disposition | Should -BeExactly 'WritablePristineClaimed' }
        finally { if ($result.Claim) { $result.Claim.Dispose() } }
        $again = Open-CtsPilotOfflineWritableStoreClaim -EnrolledRoot $reference.Root -EnrollmentDigest $reference.EnrollmentDigest
        try {
            $again.Disposition | Should -BeExactly 'Blocked'
            $again.Reason | Should -BeExactly 'AdmissionAlreadyConsumed'
            $again.Claim | Should -BeNullOrEmpty
        }
        finally { if ($again.Claim) { $again.Claim.Dispose() } }
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
    }

    It 'exits with no receipt at <Seam> and retains exactly <Length> bytes' -ForEach @(
        @{ Seam = 'BeforeAppend'; Length = 512 }
        @{ Seam = 'TornAppend'; Length = 768 }
        @{ Seam = 'AfterReadBack'; Length = 1024 }
    ) {
        $attempt = New-StoreAttempt
        [byte[]]$frame = New-ExpectedStoreRecord 1 $attempt
        [byte[]]$expected = $fixture.Genesis
        if ($Length -gt 512) { $expected += $frame[0..($Length - 513)] }
        $report = Invoke-StoreProbe $reference -Writable -Interruption $Seam -Effect $attempt
        $report.Disposition | Should -BeExactly 'WritablePristineClaimed'
        $report.HasClaim | Should -BeTrue
        $report.UnexpectedKeys | Should -BeNullOrEmpty
        Assert-StoreBytes $fixture.Leaf $expected
        if ($Length -gt 512) {
            Assert-StoreBlocked $reference 'NonPristine' -Writable
        } else {
            # The pristine window needs a separate trusted first-host pin, not writable admission.
            $readOnly = Invoke-StoreProbe $reference
            $readOnly.Disposition | Should -BeExactly 'PristineClaimed'
            $readOnly.CanWrite | Should -BeFalse
            $readOnly.Bytes | Should -BeExactly ([Convert]::ToBase64String($fixture.Genesis))
        }
        Assert-StoreBytes $fixture.Leaf $expected
        @(Get-ChildItem -LiteralPath $fixture.Root -Force).Name | Should -BeExactly 'admission.pilot-journal'
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            Write-Host "Retained $Length exact bytes at ${Seam}: $([BitConverter]::ToString($sha.ComputeHash($expected)).Replace('-', ''))"
            Write-Host "Known attempt for ${Seam}: $(ConvertTo-Json -InputObject $attempt -Compress); fixture=$($fixture.Id)"
        }
        finally { $sha.Dispose() }
    }

    It 'blocks <Condition> without altering the pristine fixture' -ForEach @(
        @{ Condition = 'a missing digest'; Reason = 'EnrollmentRequired' }
        @{ Condition = 'a malformed digest'; Reason = 'EnrollmentRequired' }
        @{ Condition = 'a valid-looking but wrong digest'; Reason = 'CustodyMismatch' }
        @{ Condition = 'a noncanonical reference path'; Reason = 'InvalidScratchRoot' }
    ) {
        $supplied = @{ Root = $reference.Root; EnrollmentDigest = $reference.EnrollmentDigest }
        switch ($Condition) {
            'a missing digest' { $supplied.Remove('EnrollmentDigest') }
            'a malformed digest' { $supplied.EnrollmentDigest = $reference.EnrollmentDigest.Substring(1) }
            'a valid-looking but wrong digest' {
                $first = if ($reference.EnrollmentDigest[0] -eq '0') { '1' } else { '0' }
                $supplied.EnrollmentDigest = $first + $reference.EnrollmentDigest.Substring(1)
            }
            'a noncanonical reference path' { $supplied.Root = $reference.Root + '\.' }
        }
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
        Assert-StoreBlocked $supplied $Reason
        Assert-StoreBlocked $supplied $Reason -Writable
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
        @(Get-ChildItem -LiteralPath $fixture.Root -Force).Name | Should -BeExactly 'admission.pilot-journal'
    }

    It 'does not recreate a missing enrolled leaf or root' -ForEach @(
        @{ Missing = 'leaf' }
        @{ Missing = 'root' }
    ) {
        if ($Missing -eq 'root') {
            [IO.Directory]::Move($fixture.Root, $fixture.Moved)
            $original = Join-Path $fixture.Moved 'admission.pilot-journal'
            $absent = $fixture.Root
        } else {
            $original = Join-Path $fixture.Work 'original-journal'
            [IO.File]::Move($fixture.Leaf, $original)
            $absent = $fixture.Leaf
        }
        Assert-StoreBytes $original $fixture.Genesis
        Assert-StoreBlocked $reference 'StoreUnavailable'
        Assert-StoreBlocked $reference 'StoreUnavailable' -Writable
        (Test-Path -LiteralPath $absent) | Should -BeFalse
        Assert-StoreBytes $original $fixture.Genesis
    }

    It 'refuses a directory at the fixed journal leaf without adopting or replacing it' {
        $original = Join-Path $fixture.Work 'original-journal'
        [IO.File]::Move($fixture.Leaf, $original)
        $null = New-Item -ItemType Directory -Path $fixture.Leaf -ErrorAction Stop
        Set-StoreAcl $fixture.Leaf -Directory
        Assert-StoreBytes $original $fixture.Genesis
        Assert-StoreBlocked $reference 'StoreUnavailable'
        [IO.Directory]::Exists($fixture.Leaf) | Should -BeTrue
        @(Get-ChildItem -LiteralPath $fixture.Leaf -Force).Count | Should -Be 0
        Assert-StoreBytes $original $fixture.Genesis
    }

    It 'refuses a new <Replaced> at the original name even with identical journal bytes and custody' -ForEach @(
        @{ Replaced = 'root' }
        @{ Replaced = 'leaf' }
    ) {
        $rootAcl = (Get-Acl -LiteralPath $fixture.Root).Sddl
        $leafAcl = (Get-Acl -LiteralPath $fixture.Leaf).Sddl
        if ($Replaced -eq 'root') {
            [IO.Directory]::Move($fixture.Root, $fixture.Moved)
            $null = New-Item -ItemType Directory -Path $fixture.Root -ErrorAction Stop
            Set-StoreAcl $fixture.Root -Directory
            # Keep the original root alive and move the original leaf back to isolate root identity.
            [IO.File]::Move((Join-Path $fixture.Moved 'admission.pilot-journal'), $fixture.Leaf)
        } else {
            $original = Join-Path $fixture.Work 'original-journal'
            [IO.File]::Move($fixture.Leaf, $original)
            [IO.File]::WriteAllBytes($fixture.Leaf, $fixture.Genesis)
            Set-StoreAcl $fixture.Leaf
        }
        (Get-Acl -LiteralPath $fixture.Root).Sddl | Should -BeExactly $rootAcl
        (Get-Acl -LiteralPath $fixture.Leaf).Sddl | Should -BeExactly $leafAcl
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
        Assert-StoreBlocked $reference 'CustodyMismatch'
        Assert-StoreBlocked $reference 'CustodyMismatch' -Writable
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
        @(Get-ChildItem -LiteralPath $fixture.Root -Force).Name | Should -BeExactly 'admission.pilot-journal'
        if ($Replaced -eq 'leaf') { Assert-StoreBytes $original $fixture.Genesis }
    }

    It 'refuses <Contents> without changing a byte or clearing the store on restart' -ForEach @(
        @{ Contents = 'a torn frame'; TailLength = 511 }
        @{ Contents = 'a complete extra frame'; TailLength = 512 }
        @{ Contents = 'a corrupt checksum'; TailLength = 0 }
        @{ Contents = 'valid genesis for a different fixture'; TailLength = 0 }
    ) {
        if ($TailLength) {
            $run, $attempt, $request = 1..3 | ForEach-Object { [guid]::NewGuid().ToString('N') }
            $tail = New-StoreFrame "CTS-OFFLINE/1|1|PersistAttempt|$($fixture.Id)|$storeId|$run|$attempt|1|None|$request|$('0' * 32)"
            [byte[]]$expected = $fixture.Genesis + $tail[0..($TailLength - 1)]
        } elseif ($Contents -eq 'a corrupt checksum') {
            [byte[]]$expected = $fixture.Genesis.Clone()
            $expected[511] = $expected[511] -bxor 1
        } else {
            $expected = New-StoreFrame "CTS-OFFLINE/1|0|Genesis|$([guid]::NewGuid().ToString('N'))|$storeId"
        }
        [IO.File]::WriteAllBytes($fixture.Leaf, $expected)
        Assert-StoreBytes $fixture.Leaf $expected
        Assert-StoreBlocked $reference 'NonPristine'
        Assert-StoreBlocked $reference 'NonPristine' -Writable
        Assert-StoreBytes $fixture.Leaf $expected
        @(Get-ChildItem -LiteralPath $fixture.Root -Force).Name | Should -BeExactly 'admission.pilot-journal'
    }

    It 'refuses a scratch junction pointing at the renamed original root' {
        [IO.Directory]::Move($fixture.Root, $fixture.Moved)
        $fixture.JunctionAttempted = $true
        try { $null = New-Item -ItemType Junction -Path $fixture.Root -Target $fixture.Moved -ErrorAction Stop }
        catch {
            Set-ItResult -Skipped -Because "Same-user junction creation unavailable: $($_.Exception.Message)"
            return
        }
        $targetLeaf = Join-Path $fixture.Moved 'admission.pilot-journal'
        (([IO.File]::GetAttributes($fixture.Root) -band [IO.FileAttributes]::ReparsePoint) -ne 0) | Should -BeTrue
        Assert-StoreBytes $targetLeaf $fixture.Genesis
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
        Assert-StoreBlocked $reference 'StoreUnavailable'
        Assert-StoreBytes $targetLeaf $fixture.Genesis
        Assert-StoreBytes $fixture.Leaf $fixture.Genesis
    }
}
