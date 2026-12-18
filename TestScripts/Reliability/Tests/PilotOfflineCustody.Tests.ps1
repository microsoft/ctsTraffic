# Opt in with existing, dedicated, direct fixed-drive CTS_PILOT_CUSTODY_SCRATCH.
Describe 'Offline pilot custody without dispatch' -Tag 'OfflineCustody' -Skip:(-not $env:CTS_PILOT_CUSTODY_SCRATCH) {
    BeforeAll {
        $scratch = Get-Item -LiteralPath $env:CTS_PILOT_CUSTODY_SCRATCH -ErrorAction Stop
        if ($scratch -isnot [IO.DirectoryInfo] -or $scratch.FullName -cnotmatch '\A[A-Za-z]:\\.+\z' -or
            [IO.DriveInfo]::new($scratch.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) { throw 'Invalid custody scratch.' }
        for ($dir = $scratch; $dir; $dir = $dir.Parent) {
            if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point in scratch: $dir" }
        }
        $offline = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline'
        $fixtureScript = Join-Path $offline 'Invoke-PilotOfflineCustodyFixture.ps1'
        . (Join-Path $offline 'PilotOfflineStore.ps1')
        $self = [Diagnostics.Process]::GetCurrentProcess()
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Requires an unelevated runner.' }
            $sid = $identity.User
            $image = $self.MainModule.FileName
            $session = $self.SessionId
        }
        finally { $identity.Dispose(); $self.Dispose() }
        $storeId = 'c1556aa344314ab8bfc5def1d0f62526'
        $emptyId = '00000000000000000000000000000000'
        $state = @{ Uncertain = $false }

        function New-CustodyExpectedFrame([string]$Payload) {
            $frame = [byte[]]::new(512)
            [Text.Encoding]::ASCII.GetBytes($Payload).CopyTo($frame, 0)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $sha.ComputeHash($frame, 0, 480).CopyTo($frame, 480) }
            finally { $sha.Dispose() }
            return ,$frame
        }

        function Set-CustodyTestAcl([string]$Path, [switch]$Directory) {
            $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() }
                else { [Security.AccessControl.FileSecurity]::new() }
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        }

        function Assert-CustodyBytes([byte[]]$Expected) {
            $actual = [IO.File]::ReadAllBytes($case.Leaf)
            $actual.Length | Should -Be $Expected.Length
            [Convert]::ToBase64String($actual) | Should -BeExactly ([Convert]::ToBase64String($Expected))
        }

        function Assert-CustodyAttemptBytes($Report) {
            foreach ($value in $Report.RunId, $Report.AttemptId, $Report.RecordId) {
                $value | Should -MatchExactly '\A[0-9a-f]{32}\z'
                $value | Should -Not -Be $emptyId
            }
            $attempt = New-CustodyExpectedFrame (
                "CTS-OFFLINE/1|1|PersistAttempt|$($case.Id)|$storeId|$($Report.RunId)|$($Report.AttemptId)|1|None|$($Report.RecordId)|$emptyId")
            Assert-CustodyBytes ($case.Genesis + $attempt)
        }

        function Assert-CustodyActorExited([string]$Pin) {
            if ($Pin -cnotmatch '\A([1-9][0-9]*)\|([1-9][0-9]*)\z') { throw "Invalid actor pin: $Pin" }
            $id, $created = [int]$Matches[1], [long]$Matches[2]
            try { $actor = [Diagnostics.Process]::GetProcessById($id) }
            catch [ArgumentException] { return }
            try {
                if (-not $actor.HasExited -and $actor.StartTime.ToUniversalTime().ToFileTimeUtc() -eq $created) {
                    throw "Pinned custody actor remains live: $Pin"
                }
            }
            finally { $actor.Dispose() }
        }

        function Invoke-CustodyCase([string]$Scenario) {
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = $image
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}"' -f $case.Probe
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.WorkingDirectory = $case.Work
            $start.EnvironmentVariables['TEMP'] = $start.EnvironmentVariables['TMP'] = $case.Work
            $start.EnvironmentVariables['CTS_CUSTODY_TEST_FIXTURE'] = $fixtureScript
            $start.EnvironmentVariables['CTS_CUSTODY_TEST_ROOT'] = $case.Enrollment.Root
            $start.EnvironmentVariables['CTS_CUSTODY_TEST_DIGEST'] = $case.Enrollment.EnrollmentDigest
            $start.EnvironmentVariables['CTS_CUSTODY_TEST_CASE'] = $Scenario
            $process = [Diagnostics.Process]::new()
            $process.StartInfo = $start
            $case.SafeToRemove = $false
            try {
                Write-Host "`"$image`" $($start.Arguments); scenario=$Scenario; scratch=$($case.Work); root=$($case.Enrollment.Root); digest=$($case.Enrollment.EnrollmentDigest)"
                $clock = [Diagnostics.Stopwatch]::StartNew()
                if (-not $process.Start()) { throw 'Custody provisioner did not start.' }
                $childId = $process.Id
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                $observed = @{}
                if ($Scenario -ceq 'HoldClaim') {
                    # The 12-second hold gives time to corroborate both actor images and pins independently.
                    while ($observed.Count -lt 2 -and -not $process.HasExited -and $clock.ElapsedMilliseconds -lt 15000) {
                        foreach ($entry in Get-CimInstance Win32_Process -Filter "ParentProcessId = $childId" -ErrorAction Stop) {
                            if ($entry.CommandLine -cnotmatch ' -Actor (Supervisor|Writer)$' -or
                                $entry.CommandLine.IndexOf($fixtureScript, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                            $role = $Matches[1]
                            if ($observed.ContainsKey($role)) { continue }
                            $owner = Invoke-CimMethod -InputObject $entry -MethodName GetOwnerSid -ErrorAction Stop
                            if ($owner.ReturnValue -ne 0) { continue }
                            try { $actor = [Diagnostics.Process]::GetProcessById($entry.ProcessId) }
                            catch [ArgumentException] { continue }
                            try {
                                $observed[$role] = [ordered]@{
                                    Pin = '{0}|{1}' -f $actor.Id, $actor.StartTime.ToUniversalTime().ToFileTimeUtc()
                                    Image = $entry.ExecutablePath; Session = $entry.SessionId; SID = $owner.Sid
                                    Command = $entry.CommandLine
                                }
                            }
                            finally { $actor.Dispose() }
                        }
                        if ($observed.Count -lt 2) { Start-Sleep -Milliseconds 100 }
                    }
                }
                $remaining = [int][Math]::Max(0, 45000 - $clock.ElapsedMilliseconds)
                if (-not $process.WaitForExit($remaining) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                    throw "Custody provisioner $childId exit or output drain unverified."
                }
                Write-Host ("exit={0}; elapsedMs={1}; stdout={2}; stderr={3}; actors={4}" -f $process.ExitCode,
                    $clock.ElapsedMilliseconds, $stdout.Result.Trim(), $stderr.Result.Trim(),
                    (ConvertTo-Json -InputObject $observed -Compress))
                $process.ExitCode | Should -Be 0
                $stderr.Result | Should -BeNullOrEmpty
                $child = ConvertFrom-Json -InputObject $stdout.Result -ErrorAction Stop
                $report = $child.Report
                Assert-CustodyActorExited $report.WriterPin
                if ($Scenario -cne 'RestartWriter') {
                    $report.OwnerPin | Should -Not -Be $report.WriterPin
                    Assert-CustodyActorExited $report.OwnerPin
                }
                # RestartWriter returns only after the provisioner verifies both writer exits.
                $case.SafeToRemove = $true
                $child.PID | Should -Be $childId
                $child.Edition | Should -BeExactly $PSVersionTable.PSEdition
                $child.Version | Should -BeExactly $PSVersionTable.PSVersion.ToString()
                $child.SID | Should -BeExactly $sid.Value
                $child.Session | Should -Be $session
                $report.MockActions | Should -Be 0
                $report.PSObject.Properties.Name | Should -Not -Contain 'DispatchAnchor'
                if ($Scenario -ceq 'HoldClaim') {
                    $observed.Count | Should -Be 2
                    $observed.Writer.Pin | Should -BeExactly $report.WriterPin
                    $observed.Supervisor.Pin | Should -BeExactly $report.OwnerPin
                    foreach ($actor in $observed.Values) {
                        $actor.Image | Should -Be $image
                        $actor.Session | Should -Be $session
                        $actor.SID | Should -BeExactly $sid.Value
                    }
                }
                $report
            }
            finally {
                $process.Dispose()
                # Never kill the provisioner or use PIDs from reports to terminate anything.
                if (-not $case.SafeToRemove) { $state.Uncertain = $true }
            }
        }

        function Assert-CustodyWatchdog($Report) {
            # Samples share the owner's post-setup stopwatch. The ack limit is absolute on it,
            # with a 1,500 ms budget from intent; neither limit is relative to dispatch.
            $Report.PreviousSampleMilliseconds | Should -BeLessThan $Report.LimitMilliseconds
            $Report.InputMilliseconds | Should -BeGreaterOrEqual $Report.LimitMilliseconds
            $Report.CompletionMilliseconds | Should -BeGreaterOrEqual $Report.InputMilliseconds
            $Report.CompletionMilliseconds | Should -BeLessOrEqual ($Report.LimitMilliseconds + 250)
        }
    }

    BeforeEach {
        if ($state.Uncertain -or $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier custody is unconfirmed; no further fixture started.' }
        $id = [guid]::NewGuid().ToString('N')
        $work = Join-Path $scratch.FullName ('custody-' + $id.Substring(0, 12))
        $root = Join-Path $work "cts-pilot-offline-store-$id"
        $case = @{
            Id = $id; Work = $work; Leaf = Join-Path $root 'admission.pilot-journal'
            Probe = Join-Path $work 'invoke.ps1'; SafeToRemove = $true; Owned = $false
            Genesis = New-CustodyExpectedFrame "CTS-OFFLINE/1|0|Genesis|$id|$storeId"
        }
        $null = New-Item -ItemType Directory -Path $work -ErrorAction Stop
        $case.Owned = $true
        $null = [IO.Directory]::CreateDirectory($root)
        Set-CustodyTestAcl $root -Directory
        [IO.File]::WriteAllBytes($case.Leaf, $case.Genesis)
        Set-CustodyTestAcl $case.Leaf
        $case.Enrollment = Register-CtsPilotOfflineStore -ScratchRoot $root
        $case.Enrollment.Disposition | Should -BeExactly 'Enrolled'
        [IO.File]::WriteAllText($case.Probe, @'
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $report = & $env:CTS_CUSTODY_TEST_FIXTURE -ScratchDirectory $PWD.ProviderPath `
        -EnrolledRoot $env:CTS_CUSTODY_TEST_ROOT -EnrollmentDigest $env:CTS_CUSTODY_TEST_DIGEST `
        -FixtureCase $env:CTS_CUSTODY_TEST_CASE
    ConvertTo-Json -Compress -Depth 4 -InputObject @{
        PID = $PID; Edition = $PSVersionTable.PSEdition; Version = $PSVersionTable.PSVersion.ToString()
        SID = $identity.User.Value; Session = (Get-Process -Id $PID).SessionId; Report = $report
    }
}
finally { $identity.Dispose() }
'@)
    }

    AfterEach {
        if ($case -and $case.Owned) {
            if ($case.SafeToRemove) {
                Remove-Item -LiteralPath $case.Work -Recurse -Force -ErrorAction Stop
                Write-Host "Removed settled case scratch: $($case.Work)"
            }
            else { Write-Warning "Custody unverified; retaining exact scratch: $($case.Work)" }
        }
        $case = $null
    }

    It 'observes the original pinned writer receipt and preserves the exact genesis plus attempt' {
        $report = Invoke-CustodyCase AttemptOnly
        $report.Disposition | Should -BeExactly 'AttemptObserved'
        $report.AttemptIntent | Should -BeTrue
        $report.WriterClaimObserved | Should -BeTrue
        $report.WriterAckRelayed | Should -BeTrue
        $report.Loss | Should -Be 0
        $report.InputMilliseconds | Should -BeLessThan $report.LimitMilliseconds
        Assert-CustodyAttemptBytes $report
    }

    It 'refuses a replacement writer with the pristine original enrollment and preserves genesis' {
        $report = Invoke-CustodyCase RestartWriter
        $report.Disposition | Should -BeExactly 'OriginalPinRefused'
        $report.AttemptIntent | Should -BeFalse
        Assert-CustodyBytes $case.Genesis
    }

    It 'refuses an inexact creation pin without an attempt' {
        $report = Invoke-CustodyCase WrongWriterPin
        $report.Disposition | Should -BeExactly 'SupervisorRejected'
        $report.AttemptIntent | Should -BeFalse
        $report.WriterAckRelayed | Should -BeFalse
        Assert-CustodyBytes $case.Genesis
    }

    It 'crosses the post-setup 12-second claim watchdog with both actors independently pinned' {
        $report = Invoke-CustodyCase HoldClaim
        $report.Disposition | Should -BeExactly 'ClaimDeadline'
        $report.Barrier | Should -BeExactly 'BARRIER|Claim'
        $report.Loss | Should -Be 0
        $report.LimitMilliseconds | Should -Be 12000
        $report.AttemptIntent | Should -BeFalse
        $report.WriterClaimObserved | Should -BeFalse
        $report.WriterAckRelayed | Should -BeFalse
        Assert-CustodyWatchdog $report
        Assert-CustodyBytes $case.Genesis
    }

    It 'crosses the intent-relative acknowledgment watchdog despite exact committed bytes' {
        $report = Invoke-CustodyCase HoldAck
        $report.Disposition | Should -BeExactly 'AckDeadline'
        $report.Barrier | Should -BeExactly 'BARRIER|Ack'
        $report.Loss | Should -Be 0
        $report.AttemptIntent | Should -BeTrue
        $report.WriterClaimObserved | Should -BeTrue
        $report.WriterAckRelayed | Should -BeFalse
        # The report does not expose a separate intent timestamp; do not infer one from the last sample.
        $report.LimitMilliseconds | Should -BeGreaterOrEqual 1500
        $report.LimitMilliseconds | Should -BeLessThan 13500
        Assert-CustodyWatchdog $report
        Assert-CustodyAttemptBytes $report
    }

    It 'does not observe an attempt on <Scenario> despite a relayed message and exact bytes' -ForEach @(
        @{ Scenario = 'WrongAck'; Disposition = 'ReceiptMismatch'; Loss = 32 }
        @{ Scenario = 'SaturateAck'; Disposition = 'ControlLost'; Loss = 8 }
    ) {
        $report = Invoke-CustodyCase $Scenario
        $report.Disposition | Should -BeExactly $Disposition
        $report.AttemptIntent | Should -BeTrue
        $report.WriterClaimObserved | Should -BeTrue
        $report.WriterAckRelayed | Should -BeTrue
        $report.Loss | Should -Be $Loss
        $report.InputMilliseconds | Should -BeLessThan $report.LimitMilliseconds
        Assert-CustodyAttemptBytes $report
    }

    It 'fails closed on <Scenario> with distinct process/EOF evidence and no write' -ForEach @(
        @{ Scenario = 'WriterExit'; Intent = $true; Loss = 4 }
        @{ Scenario = 'ProvisionerInputLost'; Intent = $false; Loss = 1 }
    ) {
        $report = Invoke-CustodyCase $Scenario
        $report.Disposition | Should -BeExactly 'ControlLost'
        $report.AttemptIntent | Should -Be $Intent
        $report.WriterClaimObserved | Should -BeTrue
        $report.WriterAckRelayed | Should -BeFalse
        $report.Loss | Should -Be $Loss
        $report.InputMilliseconds | Should -BeLessThan $report.LimitMilliseconds
        Assert-CustodyBytes $case.Genesis
    }

    It 'rejects a torn tail under the original enrollment without repairing it' {
        [byte[]]$dirty = $case.Genesis + [byte[]](0x43, 0x54, 0x53)
        [IO.File]::WriteAllBytes($case.Leaf, $dirty)
        $report = Invoke-CustodyCase AttemptOnly
        $report.Disposition | Should -BeExactly 'ClaimRejected'
        $report.Barrier | Should -BeExactly 'REJECT|NonPristine'
        $report.AttemptIntent | Should -BeFalse
        $report.WriterClaimObserved | Should -BeFalse
        $report.WriterAckRelayed | Should -BeFalse
        Assert-CustodyBytes $dirty
    }

    It 'rejects a new leaf with exact genesis and the same ACL under the original enrollment' {
        $originalLeaf = Join-Path $case.Work 'original-journal'
        [IO.File]::Move($case.Leaf, $originalLeaf)
        [IO.File]::WriteAllBytes($case.Leaf, $case.Genesis)
        Set-CustodyTestAcl $case.Leaf
        $report = Invoke-CustodyCase AttemptOnly
        $report.Disposition | Should -BeExactly 'ClaimRejected'
        $report.Barrier | Should -BeExactly 'REJECT|CustodyMismatch'
        $report.AttemptIntent | Should -BeFalse
        $report.WriterClaimObserved | Should -BeFalse
        $report.WriterAckRelayed | Should -BeFalse
        Assert-CustodyBytes $case.Genesis
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($originalLeaf)) |
            Should -BeExactly ([Convert]::ToBase64String($case.Genesis))
    }
}
