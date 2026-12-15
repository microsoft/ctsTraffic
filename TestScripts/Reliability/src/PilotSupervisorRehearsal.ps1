function New-CtsPilotRehearsalFrame {
    param(
        [Parameter(Mandatory)][ValidateSet('Genesis', 'Attempt', 'Server', 'Client')][string]$Kind,
        [ValidatePattern('\A[0-9a-f]{32}\z')][string]$AttemptId = '00000000000000000000000000000000',
        [ValidateRange(0, 3)][int]$Id = 0,
        [ValidateRange(0, 1)][int]$Epoch = 0
    )
    $frame = [byte[]]::new(256)
    $payload = [Text.Encoding]::ASCII.GetBytes("CTS-PILOT-REHEARSAL/1|$Kind|$AttemptId|$Id|$Epoch")
    [Array]::Copy($payload, $frame, $payload.Length)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $digest = $sha.ComputeHash($frame, 0, 224) } finally { $sha.Dispose() }
    [Array]::Copy($digest, 0, $frame, 224, 32)
    return ,$frame
}

function Read-CtsPilotRehearsalFrame {
    param([IO.FileStream]$Stream, [byte[]]$Expected)
    $buffer = [byte[]]::new($Expected.Length)
    for ($offset = 0; $offset -lt $buffer.Length; $offset += $count) {
        $count = $Stream.Read($buffer, $offset, $buffer.Length - $offset)
        if ($count -eq 0) { return $false }
    }
    return [Convert]::ToBase64String($buffer) -ceq [Convert]::ToBase64String($Expected)
}

function Open-CtsPilotRehearsalJournal {
    param([string]$Path)

    if ($Path -notmatch '\A[A-Za-z]:\\.+\.pilot-journal\z' -or
        $Path.Substring(3) -match '[:/*?"<>|\x00-\x1f]') {
        throw 'Fixture journal requires an unambiguous absolute drive-letter *.pilot-journal path.'
    }
    foreach ($component in $Path.Substring(3).Split('\')) {
        if ($component -eq '' -or $component -match '[. ]$' -or
            $component -match '\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3])(?: *\.|$)') {
            throw 'Fixture journal requires unambiguous path components without dot segments or device names.'
        }
    }
    if (-not ('CtsReliability.PilotRehearsalJournal' -as [type])) {
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace CtsReliability {
    public static class PilotRehearsalJournal {
        private const uint Directory = 0x10, Device = 0x40, ReparsePoint = 0x400;
        private const uint OpenReparsePoint = 0x00200000, OpenExisting = 3;
        private const uint GenericReadWrite = 0xC0000000, FileTypeDisk = 1, FixedDrive = 3, VolumeNameGuid = 1;

        [StructLayout(LayoutKind.Sequential)]
        private struct FileInformation {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, AccessTime, WriteTime;
            public uint VolumeSerial, SizeHigh, SizeLow, LinkCount, FileIndexHigh, FileIndexLow;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string drive, StringBuilder target, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern uint GetDriveType(string root);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPoint(string root, StringBuilder name, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributes(string path);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetLongPathName(string path, StringBuilder name, uint capacity);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);
        [DllImport("kernel32.dll")]
        private static extern uint GetFileType(SafeFileHandle file);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder name, uint capacity, uint flags);

        private static IOException NativeFailure(string operation) {
            var error = new Win32Exception(Marshal.GetLastWin32Error());
            return new IOException("Cannot " + operation + " for the fixture journal: " + error.Message, error);
        }

        private static void CheckAttributes(uint attributes, bool directory) {
            if ((attributes & ReparsePoint) != 0)
                throw new IOException("Fixture journal path cannot traverse a reparse point.");
            if ((attributes & Device) != 0 || ((attributes & Directory) != 0) != directory)
                throw new IOException("Fixture journal must be an existing regular file under existing directories.");
        }

        private static void CheckComponent(string component, bool directory) {
            uint attributes = GetFileAttributes(component);
            if (attributes == uint.MaxValue) throw NativeFailure("inspect a path component");
            CheckAttributes(attributes, directory);
        }

        public static FileStream Open(string path) {
            string root = path.Substring(0, 3);
            var name = new StringBuilder(32768);
            if (QueryDosDevice(path.Substring(0, 2), name, (uint)name.Capacity) == 0)
                throw NativeFailure("inspect the drive mapping");
            if (!Regex.IsMatch(name.ToString().Split('\0')[0], @"\A\\Device\\HarddiskVolume[0-9]+\z",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant) || GetDriveType(root) != FixedDrive)
                throw new IOException("Fixture journal requires a direct local fixed-volume drive mapping.");
            name.Clear();
            if (!GetVolumeNameForVolumeMountPoint(root, name, (uint)name.Capacity))
                throw NativeFailure("resolve the fixed volume");
            string volume = name.ToString();
            if (!Regex.IsMatch(volume, @"\A\\\\\?\\Volume\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\\\z",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
                throw new IOException("Fixture journal requires a canonical fixed-volume identity.");

            // This prefix walk assumes the trusted fixture directory and drive mapping stay stable.
            CheckComponent(root, true);
            int separator = path.IndexOf('\\', root.Length);
            while (separator >= 0) {
                CheckComponent(path.Substring(0, separator), true);
                separator = path.IndexOf('\\', separator + 1);
            }
            CheckComponent(path, false);
            name.Clear();
            uint length = GetLongPathName(path, name, (uint)name.Capacity);
            if (length == 0) throw NativeFailure("check the canonical path spelling");
            if (length >= name.Capacity || !String.Equals(path, name.ToString(), StringComparison.OrdinalIgnoreCase))
                throw new IOException("Fixture journal requires an unambiguous canonical path, not a short-name alias.");

            SafeFileHandle file = CreateFile(path, GenericReadWrite, 0, IntPtr.Zero, OpenExisting, OpenReparsePoint, IntPtr.Zero);
            try {
                if (file.IsInvalid) throw NativeFailure("open the existing file");
                if (GetFileType(file) != FileTypeDisk) throw new IOException("Fixture journal must be a regular disk file.");
                FileInformation info;
                if (!GetFileInformationByHandle(file, out info)) throw NativeFailure("inspect the opened handle");
                CheckAttributes(info.Attributes, false);
                if (info.LinkCount != 1) throw new IOException("Fixture journal cannot use a hard-link alias.");
                name.Clear();
                length = GetFinalPathNameByHandle(file, name, (uint)name.Capacity, VolumeNameGuid);
                if (length == 0) throw NativeFailure("resolve the opened handle");
                if (length >= name.Capacity || !String.Equals(volume + path.Substring(3), name.ToString(),
                    StringComparison.OrdinalIgnoreCase))
                    throw new IOException("The opened fixture journal does not match the canonical path on the fixed volume.");
                return new FileStream(file, FileAccess.ReadWrite);
            }
            catch {
                file.Dispose();
                throw;
            }
        }
    }
}
'@
    }
    return [CtsReliability.PilotRehearsalJournal]::Open($Path)
}

function Invoke-CtsPilotRehearsalWriter {
    param($Requests, $Receipts, [string]$JournalPath, [string]$HoldWriteKind, $ReleaseHold,
        $Clock, $HoldEntries, [switch]$SuppressWriteHoldSignal)
    $stream = $null
    $offset = 0
    try {
        foreach ($request in $Requests.GetConsumingEnumerable()) {
            try {
                if ($null -eq $stream) {
                    $stream = Open-CtsPilotRehearsalJournal $JournalPath
                    if ($stream.Length -ne 256 -or
                        -not (Read-CtsPilotRehearsalFrame $stream (New-CtsPilotRehearsalFrame -Kind Genesis))) {
                        throw 'Fixture journal is not pristine; keep the attempt blocked.'
                    }
                    $offset = 256
                }
                if ($request.Record -ceq $HoldWriteKind) {
                    if (-not $SuppressWriteHoldSignal) { $null = $HoldEntries.TryAdd('Writer', $Clock.ElapsedTicks) }
                    $ReleaseHold.Wait()
                    return
                }
                if ($stream.Length -ne $offset) { throw 'Fixture journal length changed.' }
                $frame = New-CtsPilotRehearsalFrame -Kind $request.Record -AttemptId $request.AttemptId `
                    -Id $request.Id -Epoch $request.Epoch
                $stream.Position = $offset
                $stream.Write($frame, 0, $frame.Length)
                $stream.Flush($true)
                $stream.Position = $offset
                if ($stream.Length -ne ($offset + $frame.Length) -or
                    -not (Read-CtsPilotRehearsalFrame $stream $frame)) { throw 'Fixture journal reread failed.' }
                $offset += $frame.Length
                $Receipts.Enqueue(@{ Kind = 'Persisted'; Id = $request.Id; Epoch = $request.Epoch
                    AttemptId = $request.AttemptId })
            }
            catch {
                $Receipts.Enqueue(@{
                    Kind = 'PersistFailed'; Id = $request.Id; Epoch = $request.Epoch
                    AttemptId = $request.AttemptId; Reason = $_.Exception.Message
                })
                return
            }
        }
    }
    finally { if ($null -ne $stream) { $stream.Dispose() } }
}

function New-CtsPilotRehearsalState {
    param(
        [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z')][string]$AttemptId,
        [ValidateRange(1, 900000)][long]$LeaseMilliseconds = 15000
    )
    $endpoints = @{}
    foreach ($role in 'Server', 'Client') {
        $endpoints[$role] = @{ Permit = $null; Consumed = $false; Sequence = 0L; LastProgress = $null
            ListenerReady = $false; ControlAvailable = $false; ExitCode = $null
            StopRequested = $false; StopReceipt = $false }
    }
    @{
        AttemptId = $AttemptId; LeaseMilliseconds = $LeaseMilliseconds; Epoch = 0; NextId = 0
        Status = 'New'; Outcome = 'Pending'; Pending = $null; CloseoutEnded = $false
        Now = -1L; StartedAt = $null; DispatchAt = $null; AbortReason = $null
        Server = $endpoints.Server; Client = $endpoints.Client
        Effects = [Collections.Generic.Queue[object]]::new()
        Timeline = [Collections.Generic.List[object]]::new()
    }
}

function Add-CtsPilotRehearsalEvent {
    param($State, [string]$Kind, [string]$Role = '', [string]$Detail = '')
    $State.Timeline.Add(@{ Kind = $Kind; Role = $Role; Detail = $Detail; At = $State.Now; Epoch = $State.Epoch })
}

function Request-CtsPilotRehearsalWrite {
    param($State, [string]$Record)
    $State.NextId++
    $State.Pending = @{ Kind = 'Write'; Record = $Record; AttemptId = $State.AttemptId
        Id = $State.NextId; Epoch = $State.Epoch }
    $State.Effects.Enqueue($State.Pending)
    Add-CtsPilotRehearsalEvent $State 'WritePending' $Record
}

function Stop-CtsPilotRehearsalAdmission {
    param($State, [string]$Reason)
    if ($State.Status -ceq 'Aborted') { return }
    $State.Status = 'Aborted'
    $State.AbortReason = $Reason
    $State.Epoch++
    $State.Pending = $null
    Add-CtsPilotRehearsalEvent $State 'Aborted' '' $Reason
    foreach ($role in 'Server', 'Client') {
        $endpoint = $State[$role]
        if (-not $endpoint.Consumed) { $endpoint.Permit = $null; continue }
        if ($null -ne $endpoint.ExitCode) { continue }
        if ($endpoint.ControlAvailable -and $State.Now - $endpoint.LastProgress -lt $State.LeaseMilliseconds) {
            $endpoint.StopRequested = $true
            $State.Effects.Enqueue(@{ Kind = 'StopIntent'; Role = $role; Id = $endpoint.Permit.Id
                Epoch = $endpoint.Permit.Epoch; AttemptId = $State.AttemptId })
            Add-CtsPilotRehearsalEvent $State 'StopIntent' $role
        }
        else { Add-CtsPilotRehearsalEvent $State 'StopUnavailable' $role }
    }
    if ($null -eq $State.DispatchAt) {
        $State.Outcome = 'Blocked'
        $State.CloseoutEnded = $true
    }
}

function Update-CtsPilotRehearsal {
    param(
        [Parameter(Mandatory)][hashtable]$State,
        [Parameter(Mandatory)][ValidateRange(0, [long]::MaxValue)][long]$NowMilliseconds,
        [hashtable]$Event = @{}
    )
    if ($NowMilliseconds -lt $State.Now) { throw 'Rehearsal clock moved backwards.' }
    if ($State.CloseoutEnded) { return }
    $State.Now = $NowMilliseconds
    if ($State.Status -notin @('New', 'Aborted')) {
        if ($null -eq $State.DispatchAt -and $State.Now - $State.StartedAt -ge $State.LeaseMilliseconds) {
            Stop-CtsPilotRehearsalAdmission $State 'ArmingDeadline'
        }
        foreach ($role in 'Server', 'Client') {
            $endpoint = $State[$role]
            if ($endpoint.Consumed -and $null -eq $endpoint.ExitCode -and
                $State.Now - $endpoint.LastProgress -ge $State.LeaseMilliseconds) {
                Stop-CtsPilotRehearsalAdmission $State "${role}ProgressLost"
            }
        }
    }
    if ($null -ne $State.DispatchAt -and $State.Now - $State.DispatchAt -ge 900000 -and $State.Outcome -eq 'Pending') {
        Stop-CtsPilotRehearsalAdmission $State 'DecisionDeadline'
        $unsettled = ($State.Server.Consumed -and $null -eq $State.Server.ExitCode) -or
            ($State.Client.Consumed -and $null -eq $State.Client.ExitCode)
        $State.Outcome = if ($unsettled) { 'Unknown' } else { 'ExitObserved' }
        Add-CtsPilotRehearsalEvent $State $State.Outcome
    }
    if ($null -ne $State.DispatchAt -and $State.Now - $State.DispatchAt -ge 1500000) {
        $State.CloseoutEnded = $true
        Add-CtsPilotRehearsalEvent $State 'CloseoutEnded'
    }
    if ($State.CloseoutEnded) { return }

    $role = $Event['Role']
    $endpoint = if ($role -cin @('Server', 'Client')) { $State[$role] }
    $kind = $Event['Kind']
    if ($kind -cin @('Persisted', 'PersistFailed', 'Consume', 'Progress', 'ExitConfirmed', 'StopReceipt') -and
        $Event['AttemptId'] -cne $State.AttemptId) { return }
    switch -CaseSensitive ($kind) {
        'Start' {
            if ($State.Status -cne 'New') { return }
            $State.StartedAt = $State.Now
            $State.Status = 'Arming'
            Request-CtsPilotRehearsalWrite $State 'Attempt'
        }
        'Intent' {
            if ($State.Status -cne 'Active' -or $null -eq $endpoint -or $null -ne $State.Pending -or
                $null -ne $endpoint.Permit -or ($role -ceq 'Client' -and
                    (-not $State.Server.ListenerReady -or $null -ne $State.Server.ExitCode))) { return }
            Request-CtsPilotRehearsalWrite $State $role
        }
        { $_ -cin @('Persisted', 'PersistFailed') } {
            $pending = $State.Pending
            if ($null -eq $pending -or $Event['Id'] -cne $pending.Id -or $Event['Epoch'] -cne $pending.Epoch) { return }
            $State.Pending = $null
            if ($kind -ceq 'PersistFailed') {
                Add-CtsPilotRehearsalEvent $State 'PersistenceFailed' $pending.Record $Event['Reason']
                Stop-CtsPilotRehearsalAdmission $State 'PersistenceFailed'
                return
            }
            Add-CtsPilotRehearsalEvent $State 'WriteConfirmed' $pending.Record
            if ($pending.Record -ceq 'Attempt') { $State.Status = 'Active'; return }
            $permit = @{ Kind = 'Permit'; Role = $pending.Record; Id = $pending.Id
                Epoch = $pending.Epoch; AttemptId = $State.AttemptId }
            $State[$pending.Record].Permit = $permit
            $State.Effects.Enqueue($permit)
            Add-CtsPilotRehearsalEvent $State 'Permit' $pending.Record
        }
        'Consume' {
            if ($State.Status -cne 'Active' -or $null -eq $endpoint -or $null -eq $endpoint.Permit -or
                $endpoint.Consumed -or $Event['Epoch'] -cne $State.Epoch -or $Event['Id'] -cne $endpoint.Permit.Id -or
                ($role -ceq 'Client' -and (-not $State.Server.ListenerReady -or $null -ne $State.Server.ExitCode))) { return }
            $endpoint.Consumed = $true
            $endpoint.LastProgress = $State.Now
            if ($null -eq $State.DispatchAt) { $State.DispatchAt = $State.Now }
            Add-CtsPilotRehearsalEvent $State 'Consumed' $role
        }
        { $_ -cin @('Progress', 'ExitConfirmed', 'StopReceipt') } {
            if ($null -eq $endpoint -or -not $endpoint.Consumed -or
                $Event['Id'] -cne $endpoint.Permit.Id -or $Event['Epoch'] -cne $endpoint.Permit.Epoch) { return }
            $sequence = $Event['Sequence']
            if ($kind -ceq 'Progress' -and $State.Status -ceq 'Active' -and $null -eq $endpoint.ExitCode -and
                ($sequence -is [int] -or $sequence -is [long]) -and $sequence -gt $endpoint.Sequence) {
                $endpoint.Sequence = $sequence
                $endpoint.LastProgress = $State.Now
                $endpoint.ListenerReady = $role -ceq 'Server' -and $Event['ListenerReady'] -eq $true
                $endpoint.ControlAvailable = $Event['ControlAvailable'] -eq $true
                Add-CtsPilotRehearsalEvent $State 'Progress' $role
                if ($Event.ContainsKey('ControlAvailable') -and $Event['ControlAvailable'] -eq $false) {
                    Stop-CtsPilotRehearsalAdmission $State "${role}ControlLost"
                }
            }
            elseif ($kind -ceq 'ExitConfirmed' -and $null -eq $endpoint.ExitCode -and $Event['ExitCode'] -is [int]) {
                $endpoint.ExitCode = $Event['ExitCode']
                Add-CtsPilotRehearsalEvent $State 'ExitConfirmed' $role
                if ($role -ceq 'Server' -and -not $State.Client.Consumed) {
                    Stop-CtsPilotRehearsalAdmission $State 'ServerExitedBeforeClient'
                }
            }
            elseif ($kind -ceq 'StopReceipt' -and $endpoint.StopRequested -and -not $endpoint.StopReceipt) {
                $endpoint.StopReceipt = $true
                Add-CtsPilotRehearsalEvent $State 'StopReceipt' $role
            }
        }
        'Abort' {
            $reason = if ([string]::IsNullOrWhiteSpace($Event['Reason'])) { 'ControlLost' } else { $Event['Reason'] }
            Stop-CtsPilotRehearsalAdmission $State $reason
        }
    }
}
