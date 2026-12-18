# Private fixture adapter. Explicitly load the rehearsal path helpers as well.

function Initialize-CtsPilotOfflineJournalInterop {
    if ('CtsReliability.OfflineJournalIdentity' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability {
    public static class OfflineJournalIdentity {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle h, [Out] uint[] information);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint info,
            [Out] byte[] security, uint length, out uint required);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string drive, StringBuilder target, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveType(string root);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPoint(string root, StringBuilder name, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder name, uint capacity, uint flags);

        private static Exception Failure() {
            return new Win32Exception(Marshal.GetLastWin32Error());
        }

        public static string FileId(SafeFileHandle h) {
            uint[] info = new uint[13]; // BY_HANDLE_FILE_INFORMATION
            if (!GetFileInformationByHandle(h, info)) throw Failure();
            return String.Format("{0:x8}:{1:x8}{2:x8}", info[7], info[11], info[12]);
        }

        public static string DirectVolume(string root) {
            var name = new StringBuilder(32768);
            if (QueryDosDevice(root.Substring(0, 2), name, (uint)name.Capacity) == 0) throw Failure();
            if (GetDriveType(root) != 3 || !System.Text.RegularExpressions.Regex.IsMatch(
                    name.ToString().Split('\0')[0], @"\A\\Device\\HarddiskVolume[0-9]+\z",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                throw new InvalidOperationException("Not a direct fixed drive.");
            name.Clear();
            if (!GetVolumeNameForVolumeMountPoint(root, name, (uint)name.Capacity)) throw Failure();
            return name.ToString();
        }

        public static string CanonicalPath(SafeFileHandle h) {
            var name = new StringBuilder(1024);
            uint size = GetFinalPathNameByHandle(h, name, (uint)name.Capacity, 1);
            if (size == 0) throw Failure();
            if (size >= name.Capacity) throw new InvalidOperationException("Canonical path exceeds fixture bounds.");
            return name.ToString();
        }

        public static byte[] Security(SafeFileHandle h) {
            const uint OwnerGroupDacl = 7;
            byte[] buffer = new byte[65536];
            uint size;
            if (!GetKernelObjectSecurity(h, OwnerGroupDacl, buffer, (uint)buffer.Length, out size))
                throw Failure();
            if (size == 0 || size > buffer.Length) throw new InvalidOperationException("Invalid security descriptor size.");
            Array.Resize(ref buffer, (int)size);
            return buffer;
        }

        public static string Digest(byte[] bytes) {
            using (var sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
        }
    }
}
'@
}

function Get-CtsPilotOfflineCustodyDigest([byte[]]$Descriptor, [string]$ExpectedSid) {
    $security = [Security.AccessControl.RawSecurityDescriptor]::new($Descriptor, 0)
    if ($null -eq $security.Owner -or $security.Owner.Value -cne $ExpectedSid -or
        $null -eq $security.DiscretionaryAcl -or $security.DiscretionaryAcl.Count -eq 0 -or
        -not ($security.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) {
        throw 'Fixture requires an explicitly protected, nonempty DACL and expected owner.'
    }
    foreach ($ace in $security.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.SecurityIdentifier.Value -cnotin @($ExpectedSid, 'S-1-5-18') -or
            $ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed) {
            throw 'Unexpected fixture DACL entry.'
        }
    }
    # Hash only the canonical owner/group/DACL representation, not descriptor layout.
    $sections = [Security.AccessControl.AccessControlSections]'Owner, Group, Access'
    return [CtsReliability.OfflineJournalIdentity]::Digest(
        [Text.Encoding]::ASCII.GetBytes($security.GetSddlForm($sections)))
}

function Open-CtsPilotOfflineJournal($Pin) {
    $path = $Pin.Path
    if ($path -cnotmatch '\A[A-Za-z]:\\(?:[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\\)+[A-Za-z0-9_-][A-Za-z0-9_.-]{0,62}\.pilot-journal\z' -or
        $path.Length -gt 240 -or $Pin.FileId -cnotmatch '\A[0-9a-f]{8}:[0-9a-f]{16}\z' -or
        $Pin.Volume -cnotmatch '\A\\\\\?\\Volume\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}\\\z' -or
        $Pin.ParentAcl -cnotmatch '\A[0-9a-f]{64}\z' -or $Pin.FileAcl -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'Invalid fixture journal pin.'
    }
    $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($Pin.Sid -cne $currentSid) { throw 'Unexpected fixture operator SID.' }
    if (-not [string]::Equals([CtsReliability.OfflineJournalIdentity]::DirectVolume($path.Substring(0, 3)),
            $Pin.Volume, [StringComparison]::OrdinalIgnoreCase)) { throw 'Unexpected fixture volume.' }
    $parent = [IO.Path]::GetDirectoryName($path)
    # Reject aliases/reparse ancestors before reading any ACL. The native open
    # repeats the walk and validates the direct mapping and final handle path.
    for ($cursor = $parent; $null -ne $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        if ($cursor.Length -gt 3 -and ([IO.Path]::GetFileName($cursor) -match '[. ]$' -or
                [IO.Path]::GetFileName($cursor) -match '\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?: *\.|$)')) {
            throw 'Invalid fixture parent component.'
        }
        $attributes = [IO.File]::GetAttributes($cursor)
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
            -not ($attributes -band [IO.FileAttributes]::Directory)) { throw 'Unsafe fixture parent.' }
    }
    $descriptor = (Get-Acl -LiteralPath $parent -ErrorAction Stop).GetSecurityDescriptorBinaryForm()
    if ((Get-CtsPilotOfflineCustodyDigest $descriptor $currentSid) -cne $Pin.ParentAcl) {
        throw 'Fixture parent custody does not match the provisioned pin.'
    }

    $stream = Open-CtsPilotRehearsalJournal -Path $path
    try {
        $handle = $stream.SafeFileHandle
        if (-not [string]::Equals([CtsReliability.OfflineJournalIdentity]::CanonicalPath($handle),
                $Pin.Volume + $path.Substring(3),
                [StringComparison]::OrdinalIgnoreCase) -or
            [CtsReliability.OfflineJournalIdentity]::FileId($handle) -cne $Pin.FileId -or
            (Get-CtsPilotOfflineCustodyDigest ([CtsReliability.OfflineJournalIdentity]::Security($handle)) $currentSid) -cne $Pin.FileAcl) {
            throw 'Opened fixture identity or custody does not match the provisioned pin.'
        }
        return $stream
    }
    catch {
        $stream.Dispose()
        throw
    }
}

function New-CtsPilotOfflineJournalFrame {
    param([guid]$FixtureId, [guid]$StoreId, [int]$Sequence = 0, $Effect)

    if ($FixtureId -eq [guid]::Empty -or $StoreId -eq [guid]::Empty -or $Sequence -lt 0 -or $Sequence -gt 5) {
        throw 'Invalid fixture record identity or sequence.'
    }
    if ($Sequence -eq 0) {
        if ($null -ne $Effect) { throw 'Genesis cannot contain an attempt.' }
        $text = "CTS-OFFLINE/1|0|Genesis|$($FixtureId.ToString('N'))|$($StoreId.ToString('N'))"
    }
    else {
        if ($null -eq $Effect -or $Effect.StoreId -ne $StoreId -or $Effect.RunId -eq [guid]::Empty -or
            $Effect.AttemptId -eq [guid]::Empty -or $Effect.Epoch -ne 1 -or $Effect.Id -eq [guid]::Empty) {
            throw 'Invalid fixture reservation envelope.'
        }
        $fields = @('CTS-OFFLINE/1', $Sequence, [string]$Effect.Kind, $FixtureId.ToString('N'),
            $StoreId.ToString('N'), $Effect.RunId.ToString('N'), $Effect.AttemptId.ToString('N'), $Effect.Epoch,
            [string]$Effect.Role, $Effect.Id.ToString('N'), $Effect.ParentId.ToString('N'))
        if ($null -ne $Effect.Binding) {
            if ($Effect.Binding.VmId -eq [guid]::Empty -or $Effect.Binding.BootId -eq [guid]::Empty -or
                $Effect.Binding.SpecSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid endpoint binding.' }
            $fields += @($Effect.Binding.VmId.ToString('N'), $Effect.Binding.BootId.ToString('N'), $Effect.Binding.SpecSha256)
        }
        $text = $fields -join '|'
    }
    $bytes = [Text.Encoding]::ASCII.GetBytes($text)
    if ($bytes.Length -gt 480) { throw 'Fixture record exceeds its payload bound.' }
    $frame = [byte[]]::new(512)
    [Array]::Copy($bytes, $frame, $bytes.Length)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [Array]::Copy($sha.ComputeHash($frame, 0, 480), 0, $frame, 480, 32) }
    finally { $sha.Dispose() }
    return ,$frame
}

function Write-CtsPilotOfflineEnrolledJournalRecord {
    param(
        [Parameter(Mandatory)]$Claim,
        [Parameter(Mandatory)][ValidateRange(1, 5)][int]$Sequence,
        [Parameter(Mandatory)]$Effect,
        [ValidateSet('', 'BeforeAppend', 'TornAppend', 'AfterReadBack')][string]$FixtureInterruption = ''
    )

    $ErrorActionPreference = 'Stop'
    if ($Claim -isnot [CtsReliability.OfflineWritableStoreClaim]) { throw 'Expected an enrolled writable claim.' }
    $store = [guid]'c1556aa3-4431-4ab8-bfc5-def1d0f62526'
    $record = [string]$Effect.Kind
    $role = [string]$Effect.Role
    $expectedKind = @('PersistAttempt', 'PersistDispatch', 'PersistFinalStart', 'PersistDispatch', 'PersistFinalStart')[$Sequence - 1]
    $expectedRole = @('None', 'Server', 'Server', 'Client', 'Client')[$Sequence - 1]
    if ($record -cne $expectedKind -or $role -cne $expectedRole -or [guid]$Effect.StoreId -ne $store -or
        $Effect.Epoch -ne 1 -or (($null -eq $Effect.Binding) -ne ($Sequence -eq 1))) {
        throw 'Invalid enrolled journal record kind or binding.'
    }
    # Snapshot exact correlations once. The result is a persistence receipt, never a permit.
    $envelope = @{
        Kind = $record; Role = $role; StoreId = $store; Epoch = 1
        RunId = [guid]$Effect.RunId; AttemptId = [guid]$Effect.AttemptId
        Id = [guid]$Effect.Id; ParentId = [guid]$Effect.ParentId; Binding = $null
    }
    $bindingKey = ''
    if ($Sequence -ne 1) {
        $envelope.Binding = @{
            VmId = [guid]$Effect.Binding.VmId; BootId = [guid]$Effect.Binding.BootId
            SpecSha256 = [string]$Effect.Binding.SpecSha256
        }
        $bindingKey = "$($envelope.Binding.VmId)|$($envelope.Binding.BootId)|$($envelope.Binding.SpecSha256)"
    }
    $frame = New-CtsPilotOfflineJournalFrame $Claim.FixtureId $store $Sequence $envelope
    try {
        $Claim.AppendAndReadBack($frame, $Sequence, $envelope.RunId, $envelope.AttemptId,
            $envelope.Id, $envelope.ParentId, $bindingKey, $FixtureInterruption)
    }
    catch {
        throw [IO.IOException]::new('Enrolled journal did not acknowledge the record; preserve evidence and do not retry.',
            $_.Exception)
    }
    $envelope.Record = $record
    $envelope.Kind = 'FlushReadBack'
    return $envelope
}

function Invoke-CtsPilotOfflineJournalWriter {
    param($Identity, $Requests, $Ingress, $Faults, $Pin, [string]$HoldAt, [string]$CrashAt, $HoldEntries, $Clock)

    $stream = $null
    $sequence = 0
    $ids = @{}
    try {
        foreach ($effect in $Requests.GetConsumingEnumerable()) {
            $receipt = @{
                StoreId = $effect.StoreId; RunId = $effect.RunId; AttemptId = $effect.AttemptId
                Epoch = $effect.Epoch; Role = $effect.Role; Binding = $effect.Binding
                Id = $effect.Id; ParentId = $effect.ParentId; Record = $effect.Kind
            }
            try {
                if ($effect.StoreId -ne $Identity.StoreId -or $effect.RunId -ne $Identity.RunId -or
                    $effect.AttemptId -ne $Identity.AttemptId -or $effect.Epoch -ne 1 -or $effect.Id -eq [guid]::Empty) {
                    throw 'Wrong journal request envelope.'
                }
                if ($HoldAt -ceq [string]$effect.Kind -or
                    ($HoldAt -ceq 'ClientDispatch' -and $effect.Kind -eq 'PersistDispatch' -and $effect.Role -eq 'Client')) {
                    $HoldEntries['Writer'] = $Clock.ElapsedTicks
                    [Threading.Thread]::Sleep([Threading.Timeout]::Infinite)
                }
                if ($effect.Kind -eq 'ClaimPristine') {
                    if ($null -ne $stream -or $effect.Role -ne 'None' -or $null -ne $effect.Binding -or
                        $effect.ParentId -ne [guid]::Empty) { throw 'Invalid pristine claim.' }
                    $stream = Open-CtsPilotOfflineJournal $Pin
                    if ($stream.Length -ne 512 -or -not (Read-CtsPilotRehearsalFrame $stream `
                            (New-CtsPilotOfflineJournalFrame $Pin.FixtureId $Identity.StoreId))) {
                        throw 'Fixture journal is not exactly genesis.'
                    }
                    $receipt.Kind = 'PristineClaimed'
                }
                else {
                    if ($null -eq $stream -or $sequence -ge 5 -or $ids.ContainsValue($effect.Id)) {
                        throw 'Journal was not claimed, exceeded capacity, or repeated an ID.'
                    }
                    $key = "$($effect.Role):$($effect.Kind)"
                    if ($ids.ContainsKey($key)) { throw 'Repeated reservation.' }
                    if ($sequence -eq 0) {
                        if ($effect.Kind -ne 'PersistAttempt' -or $effect.Role -ne 'None' -or
                            $null -ne $effect.Binding -or $effect.ParentId -ne [guid]::Empty) {
                            throw 'Attempt must be the first record.'
                        }
                    }
                    else {
                        if ($effect.Role -notin 'Server', 'Client' -or
                            $effect.Binding.VmId -ne $Identity.Bindings[[string]$effect.Role].VmId -or
                            $effect.Binding.BootId -ne $Identity.Bindings[[string]$effect.Role].BootId -or
                            $effect.Binding.SpecSha256 -cne $Identity.Bindings[[string]$effect.Role].SpecSha256 -or
                            ($effect.Role -eq 'Client' -and -not $ids.ContainsKey('Server:PersistFinalStart'))) {
                            throw 'Unexpected journal endpoint or ordering.'
                        }
                        switch ($effect.Kind) {
                            PersistDispatch {
                                if ($effect.ParentId -ne [guid]::Empty) { throw 'Unexpected dispatch parent.' }
                            }
                            PersistFinalStart {
                                $parentKey = "$($effect.Role):PersistDispatch"
                                if (-not $ids.ContainsKey($parentKey) -or $effect.ParentId -ne $ids[$parentKey]) {
                                    throw 'Wrong final-start parent.'
                                }
                            }
                            default { throw 'Unexpected journal record.' }
                        }
                    }
                    $offset = 512 * ($sequence + 1)
                    if ($stream.Length -ne $offset) { throw 'Journal length changed.' }
                    $frame = New-CtsPilotOfflineJournalFrame $Pin.FixtureId $Identity.StoreId ($sequence + 1) $effect
                    $stream.Position = $offset
                    if ($sequence -eq 0) {
                        if ($CrashAt -ceq 'BeforeAttempt') { [Environment]::Exit(7) }
                        if ($CrashAt -ceq 'TornAttempt') {
                            $stream.Write($frame, 0, 256)
                            $stream.Flush($true)
                            [Environment]::Exit(7)
                        }
                    }
                    $stream.Write($frame, 0, $frame.Length)
                    $stream.Flush($true)
                    $stream.Position = $offset
                    if ($stream.Length -ne ($offset + 512) -or -not (Read-CtsPilotRehearsalFrame $stream $frame)) {
                        throw 'Journal readback failed.'
                    }
                    if ($sequence -eq 0 -and $CrashAt -ceq 'AfterAttemptReadBack') { [Environment]::Exit(7) }
                    $sequence++
                    $ids.Add($key, $effect.Id)
                    $receipt.Kind = 'FlushReadBack'
                }
                if (-not $Ingress.TryAdd($receipt, 0)) { $null = $Faults.TryAdd('IngressCapacity', 1); return }
            }
            catch {
                $receipt.Kind = 'JournalRejected'
                if (-not $Ingress.TryAdd($receipt, 0)) { $null = $Faults.TryAdd('IngressCapacity', 1) }
                return
            }
        }
    }
    finally { if ($null -ne $stream) { $stream.Dispose() } }
}
