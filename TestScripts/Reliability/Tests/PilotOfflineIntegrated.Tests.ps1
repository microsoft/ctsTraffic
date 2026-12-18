# Opt in with an owned, existing fixed-drive scratch directory.
Describe 'Integrated offline supervision' -Tag 'OfflineIntegrated' -Skip:(-not $env:CTS_PILOT_INTEGRATED_SCRATCH) {
    BeforeAll {
        $scratch = Get-Item -LiteralPath $env:CTS_PILOT_INTEGRATED_SCRATCH -ErrorAction Stop
        if ($scratch -isnot [IO.DirectoryInfo] -or
            $scratch.FullName -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}(?:\\[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62})*\z' -or
            [IO.DriveInfo]::new($scratch.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) { throw 'Unsafe fixture scratch.' }
        for ($dir = $scratch; $dir; $dir = $dir.Parent) {
            if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in fixture scratch.' }
        }
        $offline = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline'
        $fixture = Join-Path $offline 'Invoke-PilotOfflineIntegratedFixture.ps1'
        . (Join-Path $offline 'PilotOfflineStore.ps1')
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $self = [Diagnostics.Process]::GetCurrentProcess()
        try {
            if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Requires an unelevated runner.' }
            $sid = $identity.User
            $image = $self.MainModule.FileName
            $sessionId = $self.SessionId
        } finally { $self.Dispose(); $identity.Dispose() }
        $store = 'c1556aa344314ab8bfc5def1d0f62526'
        $empty = '0' * 32
        $safety = @{ Uncertain = $false }

        function New-ExpectedFrame([string]$Payload) {
            $frame = [byte[]]::new(512)
            [Text.Encoding]::ASCII.GetBytes($Payload).CopyTo($frame, 0)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $sha.ComputeHash($frame, 0, 480).CopyTo($frame, 480) }
            finally { $sha.Dispose() }
            return ,$frame
        }

        function Set-FixtureAcl([string]$Path, [switch]$Directory) {
            $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() }
                else { [Security.AccessControl.FileSecurity]::new() }
            $acl.SetOwner($sid)
            $acl.SetAccessRuleProtection($true, $false)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'Allow'))
            Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
        }

        function Assert-FileBytes([string]$Path, [byte[]]$Expected) {
            [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path)) |
                Should -BeExactly ([Convert]::ToBase64String($Expected))
        }

        function Assert-IntegratedJournal($Report, [int]$Records) {
            [byte[]]$expected = $case.Genesis
            if ($Records) {
                foreach ($id in @($Report.Run, $Report.Attempt, $Report.Session, $Report.AttemptRecord) +
                    @($Report.Reservations) + @($Report.Identities)) {
                    $id | Should -MatchExactly '\A[0-9a-f]{32}\z'
                    $id | Should -Not -Be $empty
                }
                @(@($Report.Run, $Report.Attempt, $Report.Session, $Report.AttemptRecord) +
                    @($Report.Reservations) + @($Report.Identities) | Select-Object -Unique).Count | Should -Be 12
                $base = "$($case.Id)|$store|$($Report.Run)|$($Report.Attempt)|1"
                $expected += New-ExpectedFrame "CTS-OFFLINE/1|1|PersistAttempt|$base|None|$($Report.AttemptRecord)|$empty"
                for ($i = 2; $i -le $Records; $i++) {
                    $offset = $i - 2
                    $server = $i -lt 4
                    $role = if ($server) { 'Server' } else { 'Client' }
                    $binding = if ($server) { 0 } else { 2 }
                    $spec = if ($server) { '1' * 64 } else { '2' * 64 }
                    $kind = if ($i % 2) { 'PersistFinalStart' } else { 'PersistDispatch' }
                    $parent = if ($i % 2) { $Report.Reservations[$offset - 1] } else { $empty }
                    $expected += New-ExpectedFrame ("CTS-OFFLINE/1|$i|$kind|$base|$role|" +
                        "$($Report.Reservations[$offset])|$parent|$($Report.Identities[$binding])|" +
                        "$($Report.Identities[$binding + 1])|$spec")
                }
            }
            Assert-FileBytes $case.Leaf $expected
        }

        function Assert-ActorExited([string]$Pin) {
            if ($Pin -cnotmatch '\A[1-9]\d*\|[1-9]\d*\z') { throw "Invalid actor pin: $Pin" }
            $fields = $Pin.Split('|')
            try { $actor = [Diagnostics.Process]::GetProcessById([int]$fields[0]) }
            catch [ArgumentException] { return }
            try {
                if (-not $actor.HasExited -and $actor.StartTime.ToUniversalTime().ToFileTimeUtc() -eq [long]$fields[1]) {
                    throw "Original actor remains live: $Pin"
                }
            } finally { $actor.Dispose() }
        }

        function New-IntegratedStart([string]$Scenario) {
            $start = [Diagnostics.ProcessStartInfo]::new()
            $start.FileName = $image
            $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}"' -f $case.Probe
            $start.UseShellExecute = $false
            $start.CreateNoWindow = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $start.WorkingDirectory = $case.Work
            $start.EnvironmentVariables['TEMP'] = $start.EnvironmentVariables['TMP'] = $case.Work
            $start.EnvironmentVariables['CTS_INTEGRATED_FIXTURE'] = $fixture
            $start.EnvironmentVariables['CTS_INTEGRATED_ROOT'] = $case.Enrollment.Root
            $start.EnvironmentVariables['CTS_INTEGRATED_DIGEST'] = $case.Enrollment.EnrollmentDigest
            $start.EnvironmentVariables['CTS_INTEGRATED_CASE'] = $Scenario
            $start
        }

        function Invoke-IntegratedCase([string]$Scenario, [switch]$FaultLiveReadiness) {
            $start = New-IntegratedStart $Scenario
            if ($FaultLiveReadiness) { $start.EnvironmentVariables['CTS_INTEGRATED_READY_LIVE_FAULT'] = '1' }
            $process = [Diagnostics.Process]::new()
            $process.StartInfo = $start
            $case.Settled = $false
            try {
                Write-Host "`"$image`" $($start.Arguments); scenario=$Scenario; root=$($case.Enrollment.Root); digest=$($case.Enrollment.EnrollmentDigest)"
                $timer = [Diagnostics.Stopwatch]::StartNew()
                if (-not $process.Start()) { throw 'Fixture did not start.' }
                $pin = '{0}|{1}' -f $process.Id, $process.StartTime.ToUniversalTime().ToFileTimeUtc()
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                $observed = @{}
                if ($Scenario -ceq 'HoldWriter') {
                    while ($observed.Count -lt 6 -and -not $process.HasExited -and $timer.ElapsedMilliseconds -lt 16000) {
                        foreach ($entry in Get-CimInstance Win32_Process -Filter "ParentProcessId = $($process.Id)" -ErrorAction Stop) {
                            if ($entry.CommandLine -cnotmatch ' -Actor (Supervisor|Writer|Receiver|Requester|ServerChild|ClientChild)$' -or
                                $entry.CommandLine.IndexOf($fixture, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                            $role = $Matches[1]
                            if ($observed.ContainsKey($role)) { continue }
                            $owner = Invoke-CimMethod -InputObject $entry -MethodName GetOwnerSid -ErrorAction Stop
                            if ($owner.ReturnValue -ne 0) { continue }
                            try { $actor = [Diagnostics.Process]::GetProcessById($entry.ProcessId) }
                            catch [ArgumentException] { continue }
                            try {
                                $observed[$role] = @{ Pin = '{0}|{1}' -f $actor.Id, $actor.StartTime.ToUniversalTime().ToFileTimeUtc()
                                    Image = $entry.ExecutablePath; SID = $owner.Sid; Session = $entry.SessionId }
                            } finally { $actor.Dispose() }
                        }
                        if ($observed.Count -lt 6) { Start-Sleep -Milliseconds 100 }
                    }
                }
                if (-not $process.WaitForExit([int][Math]::Max(0, 60000 - $timer.ElapsedMilliseconds)) -or
                    -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) { throw "Unconfirmed fixture exit or drain: $pin" }
                Write-Host "$Scenario actual ms=$($timer.ElapsedMilliseconds); exit=$($process.ExitCode); stdout=$($stdout.Result); stderr=$($stderr.Result)"
                $process.ExitCode | Should -Be 0
                $stderr.Result | Should -BeNullOrEmpty
                if ($env:CTS_PILOT_INTEGRATED_EVIDENCE) {
                    $retained = Join-Path $env:CTS_PILOT_INTEGRATED_EVIDENCE "$($case.Id)-$Scenario.journal"
                    [IO.File]::Copy($case.Leaf, $retained, $false)
                }
                @($stdout.Result.Trim() -split '\r?\n').Count | Should -Be 1
                $envelope = ConvertFrom-Json -InputObject $stdout.Result -ErrorAction Stop
                $envelope.PID | Should -Be $process.Id
                $envelope.Edition | Should -BeExactly $PSVersionTable.PSEdition
                $envelope.Version | Should -BeExactly $PSVersionTable.PSVersion.ToString()
                $envelope.SID | Should -BeExactly $sid.Value
                $envelope.Session | Should -Be $sessionId
                $report = $envelope.Report
                if ($Scenario -ceq 'RestartWriter') {
                    $report.OriginalWriter | Should -Not -Be $report.Replacement
                    Assert-ActorExited $report.OriginalWriter
                    Assert-ActorExited $report.Replacement
                } else {
                    $report.ProvisionerPin | Should -BeExactly $pin
                    $roles = 'Supervisor','Writer','Receiver','Requester','ServerChild','ClientChild'
                    @($report.OriginalPins.PSObject.Properties.Name | Sort-Object) -join ',' |
                        Should -BeExactly (($roles | Sort-Object) -join ',')
                    @($roles | ForEach-Object { $report.OriginalPins.$_ } | Select-Object -Unique).Count | Should -Be 6
                    foreach ($role in $roles) {
                        $report.OriginalPins.$role | Should -Not -Be $pin
                        Assert-ActorExited $report.OriginalPins.$role
                    }
                    if ($Scenario -ceq 'HoldWriter') {
                        Write-Host ('Direct child identity observations: ' + (ConvertTo-Json $observed -Compress))
                        $observed.Count | Should -Be 6
                        foreach ($role in $roles) {
                            $observed[$role].Pin | Should -BeExactly $report.OriginalPins.$role
                            $observed[$role].Image | Should -Be $image
                            $observed[$role].SID | Should -BeExactly $sid.Value
                            $observed[$role].Session | Should -Be $sessionId
                        }
                    }
                }
                $case.Settled = $true
                $report
            } finally {
                $process.Dispose()
                if (-not $case.Settled) { $safety.Uncertain = $true }
            }
        }

        function Assert-AnchoredWindow($Report, [switch]$Witness) {
            $Report.ClockScale | Should -Be 100
            $Report.Anchor | Should -BeGreaterOrEqual 0
            $Report.DecisionBefore | Should -BeGreaterOrEqual $Report.Anchor
            foreach ($edge in @(
                @{ Before = $Report.DecisionBefore; At = $Report.DecisionAt; Delta = 900000 }
                @{ Before = $Report.CloseBefore; At = $Report.CloseAt; Delta = 1500000 }
            )) {
                $limit = $Report.Anchor + $edge.Delta
                $edge.Before | Should -BeLessThan $limit
                $edge.At | Should -BeGreaterOrEqual $limit
                # Bound observed scheduling slack to 500 ms elapsed, not hard real time.
                ($edge.At - $limit) | Should -BeLessOrEqual 50000
            }
            $Report.CloseBefore | Should -BeGreaterThan $Report.DecisionAt
            if (-not $Witness) { $Report.RelayMilliseconds | Should -BeLessThan 32000 }
        }

        function Assert-StopRoles($Report, [string[]]$Roles) {
            foreach ($property in 'Stops', 'Delivery') {
                @($Report.$property.PSObject.Properties.Name | Sort-Object) -join ',' |
                    Should -BeExactly (($Roles | Sort-Object) -join ',')
            }
            foreach ($role in $Roles) { $Report.Stops.$role | Should -BeTrue }
        }

        function Assert-ObservedExit($Report, [string]$Role, [switch]$AfterDecision) {
            $Report.Exits.$Role.ExitCode | Should -Be 0
            $Report.Exits.$Role.At | Should -BeLessThan ($Report.Anchor + 1500000)
            if ($AfterDecision) { $Report.Exits.$Role.At | Should -BeGreaterOrEqual $Report.DecisionAt }
            else { $Report.Exits.$Role.At | Should -BeGreaterOrEqual $Report.Anchor }
        }

        function Invoke-TerminalProbe([string]$Scenario) {
            Initialize-TestInterop
            if (-not ('IntegratedTesterNative' -as [type])) {
                Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class IntegratedTesterNative {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool TerminateProcess(SafeHandle process, uint exitCode);
}
'@
            }
            $id = [guid]::NewGuid()
            $witness = [CtsReliability.PilotOfflineIntegratedProbe]::Create($id)
            $start = New-IntegratedStart $Scenario
            $start.RedirectStandardInput = $true
            $start.EnvironmentVariables['CTS_INTEGRATED_PROBE'] = $id.ToString('N')
            if ($start.PSObject.Properties['StandardInputEncoding']) { $start.StandardInputEncoding = [Text.Encoding]::ASCII }
            $roles = 'Provisioner','Supervisor','Writer','Receiver','Requester','Server','Client'
            $held = @{}
            $identities = @{}
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $job = $null
            $launched = $bound = $false
            $process = [Diagnostics.Process]::new()
            $process.StartInfo = $start
            $case.Settled = $false
            function Read-WitnessSample {
                $sample = [ordered]@{ ControllerMilliseconds = $clock.ElapsedMilliseconds; ClockScale = 100
                    SupervisorLive = -not $held.Supervisor.HasExited }
                foreach ($field in 'StartBoundary','ProvisionerHandleExited','Anchor','DecisionBefore','DecisionAt',
                    'CloseBefore','CloseAt','Decision','Loss','Writes','StartedMask','ExitMask','WriteEntered',
                    'WriteReturned','Report','PipePending') { $sample[$field] = $witness.Read($field) }
                [pscustomobject]$sample
            }
            try {
                $job = [CtsReliability.PilotOfflineCustody]::OpenWriterJob()
                Write-Host "`"$image`" $($start.Arguments); scenario=$Scenario; probe=$($id.ToString('N')); root=$($case.Enrollment.Root); digest=$($case.Enrollment.EnrollmentDigest)"
                $launched = $process.Start()
                if (-not $launched) { throw 'Terminal provisioner did not start.' }
                $held.Provisioner = $process
                $handle = $process.SafeHandle
                [CtsReliability.PilotOfflineCustody]::BindWriter($job, $handle)
                $bound = [CtsReliability.PilotOfflineIntegratedProbe]::IsMember($handle, $job)
                $bound | Should -BeTrue
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                $pipe = $process.StandardInput.BaseStream
                $bytes = [Text.Encoding]::ASCII.GetBytes("BOUND|$($id.ToString('N'))`n")
                if (-not $pipe.WriteAsync($bytes, 0, $bytes.Length).Wait(2000) -or
                    -not $pipe.FlushAsync().Wait(2000)) { throw 'Outer-job handshake stalled.' }
                while ($witness.Read('ActorsReady') -ne 1 -and $clock.ElapsedMilliseconds -lt 10000 -and
                    -not $process.HasExited) { [Threading.Thread]::Sleep(10) }
                if ($witness.Read('ActorsReady') -ne 1 -and $process.HasExited) {
                    if ($stderr.Wait(1000)) { Write-Host $stderr.Result }
                    throw "Terminal provisioner exited $($process.ExitCode) before ActorsReady."
                }
                $witness.Read('ActorsReady') | Should -Be 1
                foreach ($role in $roles) {
                    $actorId = [int]$witness.Read("${role}Pid")
                    $created = $witness.Read("${role}Created")
                    if ($role -ceq 'Provisioner') { $actorId | Should -Be $process.Id }
                    else {
                        $actorId | Should -Not -Be $process.Id
                        $held[$role] = [Diagnostics.Process]::GetProcessById($actorId)
                    }
                    $actor = $held[$role]
                    $pin = [CtsReliability.PilotOfflinePipe]::Pin($actor.Handle, $actorId, $sid.Value)
                    $pin | Should -BeExactly "$actorId|$created"
                    $actor.StartTime.ToUniversalTime().ToFileTimeUtc() | Should -Be $created
                    $actor.MainModule.FileName | Should -Be $image
                    $actor.SessionId | Should -Be $sessionId
                    [CtsReliability.PilotOfflineIntegratedProbe]::IsMember($actor.SafeHandle, $job) | Should -BeTrue
                    $identities[$role] = @{ Pin = $pin; Image = $actor.MainModule.FileName
                        Session = $actor.SessionId; SID = $sid.Value; Member = $true }
                }
                @($held.Values.Id | Select-Object -Unique).Count | Should -Be 7
                Write-Host ('Original job members: ' + (ConvertTo-Json $identities -Compress -Depth 4))
                $witness.Write('Permit', 1)
                while ($witness.Read('StartBoundary') -ne 1 -and $clock.ElapsedMilliseconds -lt 12000 -and
                    -not $process.HasExited) { [Threading.Thread]::Sleep(10) }
                $before = Read-WitnessSample
                $before.StartBoundary | Should -Be 1
                $before.SupervisorLive | Should -BeTrue
                $process.HasExited | Should -BeFalse
                if ($Scenario -ceq 'ProvisionerDeath') {
                    [IntegratedTesterNative]::TerminateProcess($handle, 47) | Should -BeTrue
                    $process.WaitForExit(2000) | Should -BeTrue
                    $process.ExitCode | Should -Be 47
                    $held.Supervisor.HasExited | Should -BeFalse
                    Write-Host "Original provisioner exited 47 at $($clock.ElapsedMilliseconds) ms; original supervisor remains live."
                }
                $blocked = $stable = $decision = $close = $null
                while ($clock.ElapsedMilliseconds -lt 30000 -and -not $held.Supervisor.HasExited) {
                    $sample = Read-WitnessSample
                    if ($sample.PipePending -gt 0 -and $sample.WriteEntered -gt $sample.WriteReturned) {
                        if (-not $blocked -or $sample.WriteEntered -ne $blocked.WriteEntered -or
                            $sample.WriteReturned -ne $blocked.WriteReturned) { $blocked = $sample }
                        if (-not $stable -and $sample.ControllerMilliseconds - $blocked.ControllerMilliseconds -ge 250) {
                            $stable = $sample
                        }
                    }
                    if (-not $decision -and $sample.DecisionAt -gt 0) { $decision = $sample }
                    if (-not $close -and $sample.CloseAt -gt 0) { $close = $sample }
                    [Threading.Thread]::Sleep(5)
                }
                $held.Supervisor.WaitForExit(2000) | Should -BeTrue
                $held.Supervisor.ExitCode | Should -Be 23
                $terminal = Read-WitnessSample
                Write-Host ('Terminal witness snapshots: ' + (ConvertTo-Json -Compress -Depth 6 -InputObject @{
                    Scenario = $Scenario; Before = $before; Blocked = $blocked; Stable = $stable
                    Decision = $decision; Close = $close; Terminal = $terminal
                }))
                $decision.SupervisorLive | Should -BeTrue
                $close.SupervisorLive | Should -BeTrue
                $decision.Anchor | Should -Be $terminal.Anchor
                $close.Anchor | Should -Be $terminal.Anchor
                $decision.DecisionAt | Should -Be $terminal.DecisionAt
                $close.CloseAt | Should -Be $terminal.CloseAt
                $terminal.Report | Should -Be 2
                $terminal.Decision | Should -Be 3
                $terminal.StartedMask | Should -Be 1
                $terminal.ExitMask | Should -Be 0
                $terminal.Writes | Should -Be 3
                Assert-AnchoredWindow $terminal -Witness
                if (-not $process.WaitForExit(5000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                    throw 'Terminal provisioner or its redirected output did not settle.'
                }
                Write-Host "Terminal provisioner exit=$($process.ExitCode); stdout=$($stdout.Result); stderr=$($stderr.Result)"
                $stderr.Result | Should -BeNullOrEmpty
                if ($Scenario -ceq 'ProvisionerDeath') {
                    $decision.ProvisionerHandleExited | Should -Be 1
                    $terminal.ProvisionerHandleExited | Should -Be 1
                    ($terminal.Loss -band 1) | Should -Be 1
                    $stdout.Result | Should -BeNullOrEmpty
                } else {
                    $terminal.ProvisionerHandleExited | Should -Be 0
                    ($terminal.Loss -band 1) | Should -Be 0
                    $stable.ControllerMilliseconds | Should -BeLessThan $decision.ControllerMilliseconds
                    ($stable.ControllerMilliseconds - $blocked.ControllerMilliseconds) | Should -BeGreaterOrEqual 250
                    foreach ($point in $stable, $decision, $close) {
                        $point.PipePending | Should -BeGreaterThan 0
                        $point.WriteEntered | Should -BeGreaterThan $point.WriteReturned
                        $point.WriteEntered | Should -Be $blocked.WriteEntered
                        $point.WriteReturned | Should -Be $blocked.WriteReturned
                    }
                    $process.ExitCode | Should -Be 0
                    $result = ConvertFrom-Json -InputObject $stdout.Result -ErrorAction Stop
                    $result.PID | Should -Be $process.Id
                    $result.SID | Should -BeExactly $sid.Value
                    $result.Session | Should -Be $sessionId
                    $result.Edition | Should -BeExactly $PSVersionTable.PSEdition
                    $result.Version | Should -BeExactly $PSVersionTable.PSVersion.ToString()
                    $result.Report.Outcome | Should -BeExactly 'ReportUnavailable'
                    $result.Report.SupervisorExit | Should -Be 23
                    $result.Report.PSObject.Properties['Decision'] | Should -BeNullOrEmpty
                    $result.Report
                }
            } finally {
                try {
                    if ($launched -and -not $bound -and -not $process.HasExited) {
                        $null = [IntegratedTesterNative]::TerminateProcess($process.SafeHandle, 48)
                    }
                    if ($job) { $job.Dispose() }
                    $teardown = [ordered]@{}
                    foreach ($role in $held.Keys) { $teardown[$role] = $held[$role].WaitForExit(3000) }
                    Write-Host ('Original handles signalled after outer job closure: ' + (ConvertTo-Json $teardown -Compress))
                    $case.Settled = (-not $launched) -or ($held.Count -eq 7 -and $false -notin $teardown.Values)
                } finally {
                    foreach ($actor in $held.Values) { $actor.Dispose() }
                    if (-not $held.ContainsKey('Provisioner')) { $process.Dispose() }
                    $witness.Dispose()
                    if (-not $case.Settled) { $safety.Uncertain = $true }
                }
                if (-not $case.Settled) { throw 'Terminal probe custody is incomplete; retain scratch and do not retry.' }
            }
        }

        function Initialize-TestInterop {
            if ('CtsReliability.PilotOfflineIntegratedWindow' -as [type]) { return }
            $oldTemp, $oldTmp = $env:TEMP, $env:TMP
            try {
                $env:TEMP = $env:TMP = $case.Work
                $sources = 'PilotOfflinePipe.cs','PilotOfflineSession.cs','PilotOfflineCustody.cs','PilotOfflineIntegrated.cs'
                Add-Type -LiteralPath @($sources | ForEach-Object { Join-Path $offline $_ })
            } finally { $env:TEMP, $env:TMP = $oldTemp, $oldTmp }
        }
    }

    BeforeEach {
        if ($safety.Uncertain -or $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) {
            throw 'Earlier actor custody is unconfirmed; no further fixture started.'
        }
        $id = [guid]::NewGuid().ToString('N')
        $work = Join-Path $scratch.FullName ('int-' + $id.Substring(0, 12))
        $root = Join-Path $work "cts-pilot-offline-store-$id"
        $case = @{ Id = $id; Work = $work; Leaf = Join-Path $root 'admission.pilot-journal'
            Probe = Join-Path $work 'invoke.ps1'; Settled = $true; Owned = $false
            Genesis = New-ExpectedFrame "CTS-OFFLINE/1|0|Genesis|$id|$store" }
        $null = New-Item -ItemType Directory -Path $work -ErrorAction Stop
        $case.Owned = $true
        $null = [IO.Directory]::CreateDirectory($root)
        Set-FixtureAcl $root -Directory
        [IO.File]::WriteAllBytes($case.Leaf, $case.Genesis)
        Set-FixtureAcl $case.Leaf
        $case.Enrollment = Register-CtsPilotOfflineStore -ScratchRoot $root
        $case.Enrollment.Disposition | Should -BeExactly 'Enrolled' -Because "enrollment reason: $($case.Enrollment.Reason)"
        [IO.File]::WriteAllText($case.Probe, @'
$ErrorActionPreference = 'Stop'
function Find-FixtureProbeLine([string]$Pattern) {
    $hits = @(for ($i = 0; $i -lt $source.Length; $i++) {
        if ($source[$i] -cmatch $Pattern) { $i + 1 }
    })
    if ($hits.Count -ne 1) { throw "Fixture probe anchor is ambiguous or missing: $Pattern" }
    $hits[0]
}
if ($env:CTS_INTEGRATED_READY_CLOSE -or $env:CTS_INTEGRATED_READY_LIVE_FAULT) {
    $target = $env:CTS_INTEGRATED_FIXTURE
    $source = [IO.File]::ReadAllLines($target)
    $stopWrite = Find-FixtureProbeLine '^\s*(?:else \{\s*)?\$stopTasks\[\$endpointRole\] = \$slot\.BeginStop'
    $nativeWrite = Find-FixtureProbeLine '^\s*if \(\$Watch.ElapsedMilliseconds -ge 32000\) \{ \$Evidence.Fault'
}
if ($env:CTS_INTEGRATED_READY_LIVE_FAULT) {
    $global:ctsLiveReady = @{ Forwards = @(); Stops = @() }
    $ordinaryWrite = Find-FixtureProbeLine '^\s*\$bytes = \[CtsReliability.PilotOfflineCustody\]::Frame\(\$Line\)'
    $closeout = Find-FixtureProbeLine '^\s*\$report \| Add-Member -NotePropertyMembers @\{ Run = \$run; Attempt = \$attempt;'
    $null = Set-PSBreakpoint -Script $target -Line $nativeWrite -Action {
        $trace = $global:ctsLiveReady
        $line = Get-Variable -Scope 1 -Name Line -ValueOnly
        $trace.Forwards += $line
        if ($trace.ContainsKey('Ready')) { return }
        $evidence = Get-Variable -Scope 1 -Name Evidence -ValueOnly
        $adapter = Get-Variable -Scope 1 -Name Supervisor
        if ($evidence.Kind -cne 'Readiness' -or $evidence.Role -cne 'Server' -or $adapter.Value.HasExited) { return }
        $trace.Ready = $line
        $trace.LiveAtFault = $true
        # Fail only the local adapter input before the native write; leave the real supervisor and role pipes intact.
        $adapter.Value = $null
    }
    $null = Set-PSBreakpoint -Script $target -Line $ordinaryWrite -Action {
        if ($global:ctsLiveReady.ContainsKey('Ready')) {
            $global:ctsLiveReady.Forwards += Get-Variable -Scope 1 -Name Line -ValueOnly
        }
    }
    $null = Set-PSBreakpoint -Script $target -Line $stopWrite -Action {
        $actors = Get-Variable -Scope 1 -Name actors -ValueOnly
        $global:ctsLiveReady.Stops += @{
            Frame = Get-Variable -Scope 1 -Name line -ValueOnly
            OwnerLive = -not $actors.Supervisor.HasExited
            Failure = (Get-Variable -Scope 1 -Name evidenceForwardingFailure -ValueOnly).Fault
        }
    }
    $null = Set-PSBreakpoint -Script $target -Line $closeout -Action {
        $actors = Get-Variable -Scope 1 -Name actors -ValueOnly
        $slots = Get-Variable -Scope 1 -Name slots -ValueOnly
        $task = (Get-Variable -Scope 1 -Name stopTasks -ValueOnly).Server
        $global:ctsLiveReady.ServerReply = if ($task -and $task.Status -eq 'RanToCompletion') { $task.Result }
        $global:ctsLiveReady.ServerLive = -not $actors.ServerChild.HasExited
        $global:ctsLiveReady.ClientStopSent = $slots.Client.Sent
    }
}
if ($env:CTS_INTEGRATED_READY_CLOSE) {
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

public sealed class CtsReadyCloseProbe {
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool PeekNamedPipe(SafeHandle pipe, byte[] buffer, int capacity,
        out int read, IntPtr available, IntPtr remaining);

    public static string Peek(SafeHandle pipe) {
        var buffer = new byte[2048];
        int read;
        if (!PeekNamedPipe(pipe, buffer, buffer.Length, out read, IntPtr.Zero, IntPtr.Zero))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return Encoding.ASCII.GetString(buffer, 0, read);
    }

    private readonly Stream input;
    public bool Controlled { get; private set; }
    public CtsReadyCloseProbe(Stream input) { this.input = input; }
    public Task WriteAsync(byte[] bytes, int offset, int count) {
        return input.WriteAsync(bytes, offset, count);
    }
    public async Task FlushAsync() {
        await input.FlushAsync().ConfigureAwait(false);
        Controlled = true;
        throw new IOException("BH04 controlled closed readiness flush");
    }
}
"@
    $global:ctsReady = @{ Attempts = 0; Forwards = @() }
    $readyLine = 1 + (Find-FixtureProbeLine '^\s*if \(\$probe\.Status -eq ''RanToCompletion'' -and \$probe\.Result\) \{')
    $legacyWrite = Find-FixtureProbeLine '^\s*if \(-not \$stream\.WriteAsync\(\$bytes, 0, \$bytes\.Length\)\.Wait'
    $null = Set-PSBreakpoint -Script $target -Line $readyLine -Action {
        if ($global:ctsReady.ContainsKey('Result')) { return }
        try {
            $probeTask = Get-Variable -Scope 1 -Name probe -ValueOnly
            if ($null -eq $probeTask -or -not $probeTask.IsCompleted -or -not $probeTask.Result) {
                throw 'No exact positive result from the original readiness probe.'
            }
            $owner = (Get-Variable -Scope 1 -Name actors -ValueOnly).Supervisor
            $read = (Get-Variable -Scope 1 -Name reads -ValueOnly).Supervisor
            $stopKey = (Get-Variable -Scope 1 -Name slots -ValueOnly).Server.Key
            $watch = Get-Variable -Scope 1 -Name watch -ValueOnly
            if ($owner.HasExited -or $null -eq $read -or $read.IsCompleted) { throw 'Original stdout read was not pending with owner live.' }
            $global:ctsReady.Line = "READY|$stopKey"
            $global:ctsReady.Pins = Get-Variable -Scope 1 -Name pins -ValueOnly
            foreach ($name in 'ids', 'identities') {
                $global:ctsReady[$name] = @(foreach ($id in (Get-Variable -Scope 1 -Name $name).Value) { [string]$id })
            }
            foreach ($name in 'run', 'attempt', 'session') {
                $global:ctsReady[$name] = [string](Get-Variable -Scope 1 -Name $name -ValueOnly)
            }
            $global:ctsReady.Pending = $true
            # Let the posted reader consume the server STOP only, while the original owner is live.
            if (-not $read.Wait([int][Math]::Max(0, 32000 - $watch.ElapsedMilliseconds)) -or
                $read.Result -cne "STOP|$stopKey" -or $owner.HasExited) { throw 'Original STOP read did not settle before close.' }
            if (-not $owner.WaitForExit([int][Math]::Max(0, 32000 - $watch.ElapsedMilliseconds)) -or
                $owner.ExitCode -ne 0) { throw 'Original owner did not exit naturally with code zero.' }
            $sink = $owner.StandardOutput.BaseStream
            $handle = if ($sink.PSObject.Properties['SafePipeHandle']) { $sink.SafePipeHandle } else { $sink.SafeFileHandle }
            $raw = [CtsReadyCloseProbe]::Peek($handle)
            if ($raw -cnotmatch '\ARESULT\|(\{[ -~]+\})\n\z') { throw 'Exact original RESULT not buffered after exit.' }
            $global:ctsReady.Result = $Matches[1]
            $global:ctsReady.Exit = $owner.ExitCode
        } catch { $global:ctsReady.ProbeError = "$($_.ToString())`n$($_.ScriptStackTrace)" }
    }
    $null = Set-PSBreakpoint -Script $target -Line $stopWrite -Action {
        if ($global:ctsReady.ContainsKey('Result')) { $global:ctsReady.Forwards += 'BeginStop' }
    }
    $null = Set-PSBreakpoint -Script $target -Line $legacyWrite,$nativeWrite -Action {
        if (-not $global:ctsReady.ContainsKey('Result')) { return }
        try {
            $line = Get-Variable -Scope 1 -Name Line -ValueOnly
            $global:ctsReady.Forwards += $line
            if ($line -cne $global:ctsReady.Line) { return }
            $global:ctsReady.Attempts++
            $stream = Get-Variable -Scope 1 -Name stream -ErrorAction Ignore
            if ($stream -and $PSVersionTable.PSEdition -eq 'Desktop') {
                # Preserve the real write and flush. Desktop may acknowledge a closed pipe;
                # surface that as a controlled flush fault at the real await boundary instead.
                $global:ctsReady.Adapter = [CtsReadyCloseProbe]::new($stream.Value)
                $stream.Value = $global:ctsReady.Adapter
            }
        } catch { $global:ctsReady.ProbeError = $_.ToString() }
    }
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$process = [Diagnostics.Process]::GetCurrentProcess()
try {
    $probe = @{}
    if ($env:CTS_INTEGRATED_PROBE) { $probe.ProbeId = [guid]$env:CTS_INTEGRATED_PROBE }
    $report = & $env:CTS_INTEGRATED_FIXTURE -ScratchDirectory $PWD.ProviderPath `
        -EnrolledRoot $env:CTS_INTEGRATED_ROOT -EnrollmentDigest $env:CTS_INTEGRATED_DIGEST `
        -FixtureCase $env:CTS_INTEGRATED_CASE @probe
    ConvertTo-Json -Compress -Depth 8 -InputObject @{
        PID = $PID; Edition = $PSVersionTable.PSEdition; Version = $PSVersionTable.PSVersion.ToString()
        SID = $identity.User.Value; Session = $process.SessionId; Report = $report
    }
}
catch {
    if ($env:CTS_INTEGRATED_READY_CLOSE) {
        $cause = $_.Exception.GetBaseException()
        $global:ctsReady.Fault = @{
            Type = $cause.GetType().FullName; Code = $cause.HResult -band 65535
            Message = $cause.Message; Stack = $_.ScriptStackTrace
        }
    }
    throw
}
finally {
    if ($env:CTS_INTEGRATED_READY_LIVE_FAULT) {
        [IO.File]::WriteAllText((Join-Path $PWD.ProviderPath 'ready-live-fault.json'),
            (ConvertTo-Json -Compress -Depth 7 -InputObject $global:ctsLiveReady))
    }
    if ($env:CTS_INTEGRATED_READY_CLOSE) {
        [IO.File]::WriteAllText((Join-Path $PWD.ProviderPath 'ready-close.json'),
            (ConvertTo-Json -Compress -Depth 7 -InputObject $global:ctsReady))
    }
    $identity.Dispose()
    $process.Dispose()
}
'@)
    }

    AfterEach {
        if ($case -and $case.Owned) {
            if ($case.Settled) { Remove-Item -LiteralPath $case.Work -Recurse -Force -ErrorAction Stop }
            else {
                $safety.Uncertain = $true
                $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK = $case.Work
                Write-Warning "Unconfirmed custody: preserving $($case.Work)"
            }
        }
        $case = $null
    }

    It 'records both starts and exact stops, but late matching exits cannot revise StopUnknown' {
        $r = Invoke-IntegratedCase BothRoles
        $r.Decision | Should -BeExactly 'StopUnknown'
        $r.Barriers.Ready | Should -BeTrue
        $r.EvidenceForwardingFailure | Should -BeNullOrEmpty
        # A real, matching role exit also signals its independent liveness watcher.
        ($r.Loss -band 255) | Should -Be 0
        $r.Writes | Should -Be 5
        foreach ($fact in 'ServerDispatch','ServerStart','ClientDispatch','ClientStart') { $r.$fact | Should -BeTrue }
        Assert-StopRoles $r @('Server','Client')
        foreach ($role in 'Server','Client') {
            $r.Delivery.$role | Should -BeExactly 'Delivered'
            Assert-ObservedExit $r $role -AfterDecision
        }
        Assert-AnchoredWindow $r
        Assert-IntegratedJournal $r 5
    }

    It 'does not refresh readiness at receipt when the original exact reply arrives after the listener lease' {
        $r = Invoke-IntegratedCase DelayedReady
        # Set only after the original probe accepts the exact reply and the relay forwards it.
        $r.Barriers.Ready | Should -BeTrue
        $r.Abort | Should -BeExactly 'DecisionDeadline'
        $r.Decision | Should -BeExactly 'StopUnknown'
        $r.ServerDispatch | Should -BeTrue
        $r.ServerStart | Should -BeTrue
        $r.ClientDispatch | Should -BeFalse
        $r.ClientStart | Should -BeFalse
        $r.Writes | Should -Be 3
        $r.EvidenceForwardingFailure | Should -BeNullOrEmpty
        Assert-StopRoles $r @('Server')
        $r.Delivery.Server | Should -BeExactly 'Delivered'
        Assert-ObservedExit $r Server -AfterDecision
        $r.Exits.Client | Should -BeNullOrEmpty
        Assert-AnchoredWindow $r
        Assert-IntegratedJournal $r 3
    }

    It 'retains the original frozen report when exact readiness forwarding hits closed input' {
        $start = New-IntegratedStart BothRoles
        $start.EnvironmentVariables['CTS_INTEGRATED_READY_CLOSE'] = '1'
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw 'Readiness close fixture did not start.' }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Unconfirmed readiness close fixture exit or drain.'
            }
            Write-Host "Readiness close launcher exit=$($process.ExitCode); stdout=$($stdout.Result); stderr=$($stderr.Result)"
            $w = Get-Content -LiteralPath (Join-Path $case.Work 'ready-close.json') -Raw -ErrorAction Stop |
                ConvertFrom-Json -ErrorAction Stop
            $w.ProbeError | Should -BeNullOrEmpty
            $w.Pending | Should -BeTrue
            $w.Exit | Should -Be 0
            $w.Attempts | Should -Be 1
            @($w.Forwards).Count | Should -Be 1
            $w.Forwards[0] | Should -BeExactly $w.Line
            $frozen = $w.Result | ConvertFrom-Json
            $frozen.Decision | Should -BeExactly 'StopUnknown'
            $frozen.Abort | Should -BeExactly 'DecisionDeadline'
            $frozen.Writes | Should -Be 3
            $frozen.ServerDispatch | Should -BeTrue
            $frozen.ServerStart | Should -BeTrue
            $frozen.ClientDispatch | Should -BeFalse
            $frozen.ClientStart | Should -BeFalse
            Assert-StopRoles $frozen @('Server')
            $frozen.Delivery.Server | Should -BeExactly 'Unknown'
            @($frozen.Exits.PSObject.Properties).Count | Should -Be 0
            $frozen | Add-Member -NotePropertyMembers @{
                Run = $w.Run; Attempt = $w.Attempt; Session = $w.Session
                Reservations = $w.Ids; Identities = $w.Identities
            }
            Assert-IntegratedJournal $frozen 3
            $roles = 'Supervisor','Writer','Receiver','Requester','ServerChild','ClientChild'
            if ((@($w.Pins.PSObject.Properties.Name | Sort-Object) -join ',') -cne
                (($roles | Sort-Object) -join ',') -or
                @($roles | ForEach-Object { $w.Pins.$_ } | Select-Object -Unique).Count -ne $roles.Count) {
                throw 'Incomplete or duplicate readiness close actor pins.'
            }
            foreach ($role in $roles) { Assert-ActorExited $w.Pins.$role }
            if ($env:CTS_PILOT_INTEGRATED_EVIDENCE) {
                foreach ($name in 'ready-close.json', 'admission.pilot-journal') {
                    $from = if ($name -eq 'ready-close.json') { Join-Path $case.Work $name } else { $case.Leaf }
                    [IO.File]::Copy($from, (Join-Path $env:CTS_PILOT_INTEGRATED_EVIDENCE "$($case.Id)-$name"), $false)
                }
            }
            $case.Settled = $true
            if ($process.ExitCode -ne 0) {
                $stdout.Result | Should -BeNullOrEmpty
                $w.Fault.Stack | Should -Match 'at Send-CtsIntegratedActor,'
                $w.Fault.Type | Should -BeExactly 'System.IO.IOException'
                if ($w.Adapter.Controlled) {
                    $w.Fault.Message | Should -BeExactly 'BH04 controlled closed readiness flush'
                } else {
                    @(109, 232, 233) | Should -Contain $w.Fault.Code
                }
            }
            $process.ExitCode | Should -Be 0 -Because "the exact READY send must not discard the original RESULT; stderr: $($stderr.Result)"
            $stderr.Result | Should -BeNullOrEmpty
            $returned = ($stdout.Result | ConvertFrom-Json).Report
            $returned.Barriers.Ready | Should -Not -BeTrue
            $failure = $returned.EvidenceForwardingFailure
            $failure.Role | Should -BeExactly 'Server'
            $failure.Kind | Should -BeExactly 'Readiness'
            $failure.NativeError | Should -Be 232
            $failure.PSObject.Properties['Fault'] | Should -BeNullOrEmpty
            $expected = $w.Result | ConvertFrom-Json
            foreach ($field in $expected.PSObject.Properties) {
                ConvertTo-Json -Compress -Depth 6 -InputObject $returned.($field.Name) |
                    Should -BeExactly (ConvertTo-Json -Compress -Depth 6 -InputObject $field.Value)
            }
            Assert-IntegratedJournal $returned 3
        } finally {
            if (-not $case.Settled) {
                $safety.Uncertain = $true
                $env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK = $case.Work
            }
            $process.Dispose()
        }
    }

    It 'routes only the exact server stop after readiness forwarding fails with the owner live (BH-01)' {
        $r = Invoke-IntegratedCase HoldStop -FaultLiveReadiness
        $tracePath = Join-Path $case.Work 'ready-live-fault.json'
        if ($env:CTS_PILOT_INTEGRATED_EVIDENCE) {
            [IO.File]::Copy($tracePath, (Join-Path $env:CTS_PILOT_INTEGRATED_EVIDENCE "$($case.Id)-ready-live-fault.json"), $false)
        }
        $trace = Get-Content -LiteralPath $tracePath -Raw | ConvertFrom-Json
        $key = "$($r.Run)|$($r.Attempt)|Server|$($r.Reservations[1])|$($r.Identities[0])|$($r.Identities[1])|$($r.OriginalPins.ServerChild)"
        $trace.LiveAtFault | Should -BeTrue
        $trace.Ready | Should -BeExactly "READY|$key"
        @($trace.Forwards) | Should -HaveCount 1
        $trace.Forwards[0] | Should -BeExactly "READY|$key"
        $r.EvidenceForwardingFailure.Role | Should -BeExactly 'Server'
        $r.EvidenceForwardingFailure.Kind | Should -BeExactly 'Readiness'
        $r.EvidenceForwardingFailure.Fault | Should -BeExactly 'Adapter'
        $r.Barriers.Ready | Should -Not -BeTrue
        $r.Decision | Should -BeExactly 'StopUnknown'
        $r.ServerStart | Should -BeTrue
        $r.ClientDispatch | Should -BeFalse
        $r.ClientStart | Should -BeFalse
        Assert-StopRoles $r @('Server')
        $r.Delivery.Server | Should -BeExactly 'Unknown'
        @($r.Exits.PSObject.Properties).Count | Should -Be 0
        Assert-IntegratedJournal $r 3
        Assert-AnchoredWindow $r
        @($trace.Stops) | Should -HaveCount 1
        $trace.Stops[0].Frame | Should -BeExactly "STOP|$key"
        $trace.Stops[0].OwnerLive | Should -BeTrue
        $trace.Stops[0].Failure | Should -BeExactly 'Adapter'
        $trace.ServerReply | Should -BeExactly 'HELD'
        $trace.ServerLive | Should -BeTrue
        $trace.ClientStopSent | Should -BeFalse
    }

    It 'keeps unacknowledged stop delivery Unknown despite a positive matching original exit' {
        $r = Invoke-IntegratedCase StopReplyMissing
        $r.Barriers.Ready | Should -BeTrue
        $r.Decision | Should -BeExactly 'StopUnknown'
        $r.ServerStart | Should -BeTrue
        $r.ClientStart | Should -BeTrue
        $r.Writes | Should -Be 5
        Assert-StopRoles $r @('Server','Client')
        $r.Delivery.Server | Should -BeExactly 'Unknown'
        $r.Delivery.Client | Should -BeExactly 'Delivered'
        Assert-ObservedExit $r Server -AfterDecision
        Assert-ObservedExit $r Client -AfterDecision
        $r.EvidenceForwardingFailure | Should -BeNullOrEmpty
        Assert-AnchoredWindow $r
        Assert-IntegratedJournal $r 5
    }

    It 'retains the original successful frozen report after the client evidence send fails on closure' {
        $r = Invoke-IntegratedCase CloseDuringEvidence
        $r.Barriers.Ready | Should -BeTrue
        # The relay saw the sender engage while the original owner was live; native dispatch waits for that handle to signal.
        $r.Barriers.EvidenceSendEngagedWhileOpen | Should -BeTrue
        $r.Decision | Should -BeExactly 'StopUnknown'
        $r.Abort | Should -BeExactly 'DecisionDeadline'
        foreach ($fact in 'ServerDispatch','ServerStart','ClientDispatch','ClientStart') { $r.$fact | Should -BeTrue }
        $r.Writes | Should -Be 5
        Assert-StopRoles $r @('Server','Client')
        $r.Delivery.Server | Should -BeExactly 'Delivered'
        Assert-ObservedExit $r Server -AfterDecision
        $r.Delivery.Client | Should -BeExactly 'Unknown'
        $r.Exits.Client | Should -BeNullOrEmpty
        Assert-AnchoredWindow $r
        Assert-IntegratedJournal $r 5
        $r.EvidenceForwardingFailure.Role | Should -BeExactly 'Client'
        $r.EvidenceForwardingFailure.Kind | Should -BeExactly 'StopDelivery'
        $r.EvidenceForwardingFailure.ObservedStatus | Should -BeExactly 'DELIVERED'
        $r.EvidenceForwardingFailure.NativeError | Should -Be 232
        $r.EvidenceForwardingFailure.PSObject.Properties['Fault'] | Should -BeNullOrEmpty
    }

    It 'witnesses both cutoffs without a delivered report during <Scenario>' -ForEach @(
        @{ Scenario = 'ProvisionerDeath' }
        @{ Scenario = 'WedgedReport' }
    ) {
        $terminal = Invoke-TerminalProbe $Scenario
        [byte[]]$bytes = [IO.File]::ReadAllBytes($case.Leaf)
        $bytes.Length | Should -Be 2048
        [byte[]]$expected = $case.Genesis
        $fields = @(1..3 | ForEach-Object {
            $payload = [Text.Encoding]::ASCII.GetString($bytes, ($_ * 512), 480).TrimEnd([char]0)
            ,($payload.Split('|'))
        })
        $run = $fields[0][5]
        $attempt = $fields[0][6]
        if ($terminal) {
            $terminal.Run | Should -BeExactly $run
            $terminal.Attempt | Should -BeExactly $attempt
        }
        foreach ($id in $run, $attempt, $fields[0][9], $fields[1][9], $fields[2][9], $fields[1][11], $fields[1][12]) {
            $id | Should -MatchExactly '\A[0-9a-f]{32}\z'
            $id | Should -Not -Be $empty
        }
        $base = "$($case.Id)|$store|$run|$attempt|1"
        $binding = "$($fields[1][11])|$($fields[1][12])|$('1' * 64)"
        $expected += New-ExpectedFrame "CTS-OFFLINE/1|1|PersistAttempt|$base|None|$($fields[0][9])|$empty"
        $expected += New-ExpectedFrame "CTS-OFFLINE/1|2|PersistDispatch|$base|Server|$($fields[1][9])|$empty|$binding"
        $expected += New-ExpectedFrame "CTS-OFFLINE/1|3|PersistFinalStart|$base|Server|$($fields[2][9])|$($fields[1][9])|$binding"
        Assert-FileBytes $case.Leaf $expected
        if ($env:CTS_PILOT_INTEGRATED_EVIDENCE) {
            [IO.File]::Copy($case.Leaf, (Join-Path $env:CTS_PILOT_INTEGRATED_EVIDENCE "$($case.Id)-$Scenario.journal"), $false)
        }
    }

    It 'rejects exact late evidence on the closed original input and never reopens admission' {
        $r = Invoke-IntegratedCase LateEvidence
        $r.Decision | Should -BeExactly 'StopUnknown'
        $r.Abort | Should -BeExactly 'DecisionDeadline'
        $r.Writes | Should -Be 5
        foreach ($fact in 'ServerDispatch','ServerStart','ClientDispatch','ClientStart') { $r.$fact | Should -BeTrue }
        Assert-AnchoredWindow $r
        Assert-StopRoles $r @('Server','Client')
        $r.Delivery.Server | Should -BeExactly 'Unknown'
        $r.Delivery.Client | Should -BeExactly 'Delivered'
        $r.Exits.Server | Should -BeNullOrEmpty
        Assert-ObservedExit $r Client -AfterDecision
        $r.LateProbe.OwnerAlreadyExited | Should -BeTrue
        $r.LateProbe.OriginalChildExitCode | Should -Be 0
        $r.LateProbe.ClosedInputRejected | Should -BeTrue
        @(109, 232, 233) | Should -Contain $r.LateProbe.ClosedInputError
        $r.LateProbe.FrozenCloseAt | Should -Be $r.CloseAt
        $r.LateProbe.ObserverMilliseconds | Should -BeGreaterOrEqual 15000
        $r.LateProbe.ObserverMilliseconds | Should -BeLessOrEqual $r.RelayMilliseconds
        $hash = (Get-FileHash -LiteralPath $case.Leaf -Algorithm SHA256).Hash
        $r.LateProbe.JournalBefore | Should -BeExactly $hash
        $r.LateProbe.JournalAfter | Should -BeExactly $hash
        Assert-IntegratedJournal $r 5
        $blocked = Invoke-IntegratedCase BothRoles
        $blocked.Run | Should -Not -Be $r.Run
        $blocked.Decision | Should -BeExactly 'Blocked'
        $blocked.Anchor | Should -Be -1
        $blocked.Writes | Should -Be 0
        $blocked.ServerStart | Should -BeFalse
        $blocked.ClientStart | Should -BeFalse
        Assert-StopRoles $blocked @()
        Assert-IntegratedJournal $r 5
    }

    It 'does not establish an anchor or reserve any stop in the attempt-only session' {
        $r = Invoke-IntegratedCase NoDispatch
        $r.Decision | Should -BeExactly 'Blocked'
        $r.Abort | Should -BeExactly 'ArmingDeadline'
        $r.Anchor | Should -Be -1
        $r.CloseAt | Should -Be -1
        $r.Loss | Should -Be 0
        $r.Writes | Should -Be 1
        $r.ServerDispatch | Should -BeFalse
        $r.ClientDispatch | Should -BeFalse
        $r.ServerStart | Should -BeFalse
        $r.ClientStart | Should -BeFalse
        Assert-StopRoles $r @()
        Assert-IntegratedJournal $r 1
    }

    It 'denies the pre-start path for <Scenario> with only its precise retained prefix' -ForEach @(
        @{ Scenario = 'HoldWriter'; Records = 3; Barrier = 'Writer'; Fault = 0 }
        @{ Scenario = 'HoldWire'; Records = 2; Barrier = 'Wire'; Fault = 0 }
        @{ Scenario = 'WrongReceipt'; Records = 3; Barrier = ''; Fault = 64 }
        @{ Scenario = 'SaturateAck'; Records = 3; Barrier = ''; Fault = 16 }
    ) {
        $r = Invoke-IntegratedCase $Scenario
        $r.Writes | Should -Be $Records
        if ($Barrier) { $r.Barriers.$Barrier | Should -BeTrue }
        if ($Fault) { ($r.Loss -band $Fault) | Should -Be $Fault }
        $r.Decision | Should -BeExactly 'Unknown'
        $r.ServerDispatch | Should -BeTrue
        $r.ServerStart | Should -BeFalse
        $r.ClientDispatch | Should -BeFalse
        $r.ClientStart | Should -BeFalse
        Assert-StopRoles $r @()
        Assert-AnchoredWindow $r
        Assert-IntegratedJournal $r $Records
    }

    It 'retains the recorded start with <Scenario> and stops only the started role' -ForEach @(
        @{ Scenario = 'SaturateAfterStart'; Fault = 16 }
        @{ Scenario = 'LossAfterStart'; Fault = 8 }
    ) {
        $r = Invoke-IntegratedCase $Scenario
        $r.Writes | Should -Be 3
        ($r.Loss -band $Fault) | Should -Be $Fault
        $r.Decision | Should -BeExactly 'ExitConfirmed'
        $r.ServerDispatch | Should -BeTrue
        $r.ServerStart | Should -BeTrue
        $r.ClientDispatch | Should -BeFalse
        $r.ClientStart | Should -BeFalse
        Assert-StopRoles $r @('Server')
        $r.Delivery.Server | Should -BeExactly 'Delivered'
        Assert-ObservedExit $r Server
        $r.Exits.Server.At | Should -BeLessThan $r.DecisionAt
        $r.Exits.Client | Should -BeNullOrEmpty
        Assert-AnchoredWindow $r
        Assert-IntegratedJournal $r 3
    }

    It 'does not mistake <Scenario> for server exit or suppress the exact client stop' -ForEach @(
        @{ Scenario = 'WrongExit'; Barrier = 'WrongExit'; Delivery = 'Delivered'; Fault = 64 }
        @{ Scenario = 'HoldStop'; Barrier = 'Stop'; Delivery = 'Unknown'; Fault = 0 }
    ) {
        $r = Invoke-IntegratedCase $Scenario
        $r.Decision | Should -BeExactly 'StopUnknown'
        $r.Writes | Should -Be 5
        $r.ServerStart | Should -BeTrue
        $r.ClientStart | Should -BeTrue
        $r.Barriers.$Barrier | Should -BeTrue
        if ($Fault) { ($r.Loss -band $Fault) | Should -Be $Fault }
        Assert-StopRoles $r @('Server','Client')
        $r.Delivery.Server | Should -BeExactly $Delivery
        $r.Exits.Server | Should -BeNullOrEmpty
        $r.Delivery.Client | Should -BeExactly 'Delivered'
        Assert-ObservedExit $r Client -AfterDecision
        Assert-AnchoredWindow $r
        Assert-IntegratedJournal $r 5
    }

    It 'refuses <Scenario> before any write even with pristine enrolled bytes' -ForEach @(
        @{ Scenario = 'RestartWriter'; Decision = 'OriginalPinRefused' }
        @{ Scenario = 'WrongWriterPin'; Decision = 'StartupRejected' }
    ) {
        $r = Invoke-IntegratedCase $Scenario
        $r.Decision | Should -BeExactly $Decision
        if ($Scenario -ceq 'WrongWriterPin') {
            $r.Abort | Should -BeExactly 'Writer'
            $r.Anchor | Should -Be -1
        }
        $r.Writes | Should -Be 0
        $r.ServerStart | Should -BeFalse
        $r.ClientStart | Should -BeFalse
        Assert-IntegratedJournal $r 0
    }

    It 'refuses a byte-identical journal replacement under the original enrollment digest' {
        $original = Join-Path $case.Enrollment.Root 'original-retained.bin'
        [IO.File]::Move($case.Leaf, $original)
        [IO.File]::WriteAllBytes($case.Leaf, $case.Genesis)
        Set-FixtureAcl $case.Leaf
        $r = Invoke-IntegratedCase BothRoles
        $r.Decision | Should -BeExactly 'Blocked'
        $r.Anchor | Should -Be -1
        $r.Writes | Should -Be 0
        $r.ServerStart | Should -BeFalse
        $r.ClientStart | Should -BeFalse
        Assert-StopRoles $r @()
        Assert-FileBytes $original $case.Genesis
        Assert-IntegratedJournal $r 0
    }

    It 'refuses a new session over retained dirty evidence without appending or clearing' {
        $first = Invoke-IntegratedCase NoDispatch
        Assert-IntegratedJournal $first 1
        $second = Invoke-IntegratedCase BothRoles
        $second.Run | Should -Not -Be $first.Run
        $second.Decision | Should -BeExactly 'Blocked'
        $second.Anchor | Should -Be -1
        $second.Writes | Should -Be 0
        $second.ServerStart | Should -BeFalse
        $second.ClientStart | Should -BeFalse
        Assert-StopRoles $second @()
        Assert-IntegratedJournal $first 1
    }

    It 'rejects time regression, keeps the first anchor, and freezes exactly at the unscaled boundaries' {
        Initialize-TestInterop
        $window = [CtsReliability.PilotOfflineIntegratedWindow]::new()
        $anchor = 123456L
        $window.TrySample($anchor) | Should -BeTrue
        $window.TryAnchor() | Should -BeTrue
        $window.TrySample($anchor + 899999) | Should -BeTrue
        $window.TryAnchor() | Should -BeFalse
        $window.TryFreeze($true, $true, $true) | Should -BeFalse
        $window.TrySample($anchor + 900000) | Should -BeTrue
        $window.TrySample($anchor + 899999) | Should -BeFalse
        $window.TryFreeze($true, $true, $true) | Should -BeTrue
        $window.TryFreeze($true, $false, $false) | Should -BeFalse
        $window.Decision | Should -BeExactly 'StopUnknown'
        $window.TrySample($anchor + 1499999) | Should -BeTrue
        $window.TryClose() | Should -BeFalse
        $window.TrySample($anchor + 1500000) | Should -BeTrue
        $window.TryClose() | Should -BeTrue
        $window.TryClose() | Should -BeFalse
        $window.TryFreeze($true, $false, $false) | Should -BeFalse
        $window.Anchor | Should -Be $anchor
        $window.Decision | Should -BeExactly 'StopUnknown'
    }

    # The explicit pre-fix comparison runs BH-01 without treating absent private interfaces as failures.
    It 'uses the cutoff loss, not an earlier decision sample or later transport loss (BH-02)' `
        -Skip:($env:CTS_PILOT_INTEGRATED_LEGACY_BASELINE -ceq '1') {
        Initialize-TestInterop
        $window = [CtsReliability.PilotOfflineIntegratedWindow]::new()
        $gate = [CtsReliability.PilotOfflineIntegratedGate]::new()
        $anchor = 123456L
        $writer = [CtsReliability.PilotOfflineIntegratedLoss]::Writer
        $requester = [CtsReliability.PilotOfflineIntegratedLoss]::Requester
        $provisioner = [CtsReliability.PilotOfflineIntegratedLoss]::Provisioner
        $window.TrySample($anchor) | Should -BeTrue
        $window.TryAnchor() | Should -BeTrue
        $gate.PublishLoss($writer)
        $window.TrySample($anchor + 900000) | Should -BeTrue
        $window.TryFreeze($true, $true, $true) | Should -BeTrue
        $window.TrySample($anchor + 1499999) | Should -BeTrue
        $window.TryClose($gate) | Should -BeFalse
        $gate.PublishLoss($requester)
        $window.TrySample($anchor + 1500000) | Should -BeTrue
        $window.TryClose($gate) | Should -BeTrue
        $gate.PublishLoss($provisioner)
        $window.TryClose($gate) | Should -BeFalse
        [int]$gate.Loss | Should -Be (([int]$writer) -bor ([int]$requester) -bor ([int]$provisioner))
        [int]$window.CloseLoss | Should -Be (([int]$writer) -bor ([int]$requester))
    }

    It 'uses accepted server exit rather than watcher loss at client <Site> (exact: <Exact>) (VLT-01)' `
        -Skip:($env:CTS_PILOT_INTEGRATED_LEGACY_BASELINE -ceq '1') -ForEach @(
        @{ Site = 'Dispatch'; Exact = $true }
        @{ Site = 'Dispatch'; Exact = $false }
        @{ Site = 'FinalStart'; Exact = $true }
        @{ Site = 'FinalStart'; Exact = $false }
    ) {
        Initialize-TestInterop
        . (Join-Path $offline 'PilotOfflineSupervisor.ps1')
        . $fixture
        $server = New-CtsPilotIntegratedBinding ([guid]::NewGuid()) ([guid]::NewGuid()) $false
        $client = New-CtsPilotIntegratedBinding ([guid]::NewGuid()) ([guid]::NewGuid()) $true
        $owner = New-CtsPilotOfflineOwner -RunId ([guid]::NewGuid()) -OwnerFencedMock -LeaseMilliseconds 899999 `
            -ListenerLeaseMilliseconds 600000 -Server $server -Client $client
        $gate = $owner.IntegratedGate = [CtsReliability.PilotOfflineIntegratedGate]::new()
        $owner.IntegratedIds = [guid[]]@(1..4 | ForEach-Object { [guid]::NewGuid() })
        $owner.IntegratedClock = [Diagnostics.Stopwatch]::new()
        $owner.IntegratedClockScale = 100
        $owner.Server.GuardianId = [guid]::NewGuid()
        $owner.Server.ChildId = [guid]::NewGuid()

        function Step-FenceInput([hashtable]$Fields) {
            $envelope = @{ StoreId = $owner.StoreId; RunId = $owner.RunId; AttemptId = $owner.AttemptId; Epoch = 1 }
            foreach ($name in $Fields.Keys) { $envelope[$name] = $Fields[$name] }
            Send-CtsPilotOfflineMessage $owner ([CtsPilotOfflineMessage]$envelope) | Should -BeTrue
            Step-CtsPilotOfflineOwner $owner 0L
        }

        function Confirm-FenceWrite($Intent, [string]$Kind = 'FlushReadBack') {
            Step-FenceInput @{ Kind = $Kind; Record = $Intent.Kind; Role = $Intent.Role; Binding = $Intent.Binding
                Id = $Intent.Id; ParentId = $Intent.ParentId }
        }

        function Request-FenceWrite($Role, $Binding, $Stage, [guid]$Parent = [guid]::Empty) {
            Step-FenceInput @{ Kind = "Request$Stage"; Role = $Role; Binding = $Binding; ParentId = $Parent }
            $intent = Receive-CtsPilotOfflineEffect $owner
            $intent.Kind | Should -Be "Persist$Stage"
            $intent.Role | Should -Be $Role
            $intent
        }

        Step-CtsPilotOfflineOwner $owner 0L
        Confirm-FenceWrite (Receive-CtsPilotOfflineEffect $owner) PristineClaimed
        Confirm-FenceWrite (Receive-CtsPilotOfflineEffect $owner)
        (Receive-CtsPilotOfflineEffect $owner).Kind | Should -Be 'JournalAcknowledged'
        foreach ($stage in 'Dispatch','FinalStart') {
            $parent = if ($stage -eq 'Dispatch') { [guid]::Empty } else { $owner.Server.DispatchId }
            Confirm-FenceWrite (Request-FenceWrite Server $server $stage $parent)
            (Receive-CtsPilotOfflineEffect $owner).Kind | Should -Be 'JournalAcknowledged'
            Step-CtsPilotOfflineOwner $owner 0L
            $started = Receive-CtsPilotOfflineEffect $owner
            $started.Role | Should -Be 'Server'
        }
        $started.Kind | Should -Be 'MockStartRecorded'
        Step-FenceInput @{ Kind = 'ListenerReady'; Role = 'Server'; Binding = $server; Id = $owner.Server.FinalId
            ParentId = $owner.Server.DispatchId; GuardianId = $owner.Server.GuardianId; ChildId = $owner.Server.ChildId
            Sequence = 1; HasObservationTime = $true; ObservedAtMilliseconds = 0L }
        Test-CtsPilotOfflineListener $owner | Should -BeTrue

        $dispatch = Request-FenceWrite Client $client Dispatch
        $atFinalStart = $Site -eq 'FinalStart'
        if ($atFinalStart) {
            Confirm-FenceWrite $dispatch
            (Receive-CtsPilotOfflineEffect $owner).Kind | Should -Be 'JournalAcknowledged'
            Step-CtsPilotOfflineOwner $owner 0L
            (Receive-CtsPilotOfflineEffect $owner).Kind | Should -Be 'MockDispatchRecorded'
            $pending = Request-FenceWrite Client $client FinalStart $dispatch.Id
        } else { $pending = $dispatch }
        Confirm-FenceWrite $pending
        (Receive-CtsPilotOfflineEffect $owner).Kind | Should -Be 'JournalAcknowledged'
        $gate.HasRecorded($true, $atFinalStart) | Should -BeFalse

        $key = Get-CtsPilotIntegratedChildKey $owner.RunId $owner.AttemptId Server $owner.Server.FinalId `
            $owner.Server.GuardianId $owner.Server.ChildId '1001|2001'
        $frame = if ($Exact) { "EXIT|$key|37" } else { 'EXIT|' + ($key -creplace '\|2001$', '|2002') + '|37' }
        $exits = @{}
        Confirm-CtsPilotIntegratedExit $owner $exits Server $key $frame 0L $owner.IntegratedAnchor | Should -Be $Exact
        if ($Exact) { $exits.Server.ExitCode | Should -Be 37 }
        else { $exits.Count | Should -Be 0 }
        Step-CtsPilotOfflineOwner $owner 0L
        [int]$gate.Loss | Should -Be 0
        $gate.HasRecorded($true, $false) | Should -Be ($atFinalStart -or -not $Exact)
        $gate.HasRecorded($true, $true) | Should -Be ($atFinalStart -and -not $Exact)

        if ($atFinalStart -and -not $Exact) {
            Confirm-CtsPilotIntegratedExit $owner $exits Server $key "EXIT|$key|37" `
                ($owner.IntegratedAnchor + 1500000) $owner.IntegratedAnchor | Out-Null
            $exits.Count | Should -Be 0
            $owner.Server.Exited | Should -BeFalse
        }
    }

    It 'anchors at the dispatch intent and rejects its exact receipt stalled until T+15' {
        Initialize-TestInterop
        . (Join-Path $offline 'PilotOfflineSupervisor.ps1')
        $binding = @{ VmId = [guid]::NewGuid(); BootId = [guid]::NewGuid(); SpecSha256 = 'a' * 64 }
        $client = @{ VmId = [guid]::NewGuid(); BootId = [guid]::NewGuid(); SpecSha256 = 'b' * 64 }
        $owner = New-CtsPilotOfflineOwner -RunId ([guid]::NewGuid()) -OwnerFencedMock -LeaseMilliseconds 899999 `
            -ListenerLeaseMilliseconds 600000 -Server $binding -Client $client
        $owner.IntegratedGate = [CtsReliability.PilotOfflineIntegratedGate]::new()
        $owner.IntegratedIds = [guid[]]@(1..4 | ForEach-Object { [guid]::NewGuid() })
        function Send-OwnerInput($Kind, $Intent, $Role = $Intent.Role, $Binding = $Intent.Binding) {
            $message = [CtsPilotOfflineMessage]@{ Kind = $Kind; Record = $Intent.Kind; StoreId = $Intent.StoreId
                RunId = $Intent.RunId; AttemptId = $Intent.AttemptId; Epoch = $Intent.Epoch; Id = $Intent.Id
                ParentId = $Intent.ParentId; Role = $Role; Binding = $Binding }
            Send-CtsPilotOfflineMessage $owner $message | Should -BeTrue
        }
        Step-CtsPilotOfflineOwner $owner 100L
        $claim = Receive-CtsPilotOfflineEffect $owner
        Send-OwnerInput PristineClaimed $claim
        Step-CtsPilotOfflineOwner $owner 200L
        $attempt = Receive-CtsPilotOfflineEffect $owner
        Send-OwnerInput FlushReadBack $attempt
        Step-CtsPilotOfflineOwner $owner 300L
        (Receive-CtsPilotOfflineEffect $owner).Kind | Should -Be 'JournalAcknowledged'
        Send-OwnerInput RequestDispatch $claim Server $binding
        $intentAt = 1200L
        Step-CtsPilotOfflineOwner $owner $intentAt
        $dispatch = Receive-CtsPilotOfflineEffect $owner
        $dispatch.Kind | Should -Be 'PersistDispatch'
        $owner.IntegratedAnchor | Should -Be $intentAt
        $owner.IntegratedGate.HasRecorded($false, $false) | Should -BeFalse
        # Sample before the separate arming lease, then deliver only at the decision boundary.
        Step-CtsPilotOfflineOwner $owner ($intentAt + 898000)
        $owner.AbortReason | Should -BeNullOrEmpty
        $owner.IntegratedAnchor | Should -Be $intentAt
        Send-OwnerInput FlushReadBack $dispatch
        Step-CtsPilotOfflineOwner $owner ($intentAt + 900000)
        $owner.AbortReason | Should -BeExactly 'DecisionDeadline'
        $owner.IntegratedAnchor | Should -Be $intentAt
        $owner.IntegratedGate.HasRecorded($false, $false) | Should -BeFalse
        Receive-CtsPilotOfflineEffect $owner | Should -BeNullOrEmpty
    }

    It 'writes one exact stop per original live pin, never retries a failed write, and observes only a signalled handle' {
        Initialize-TestInterop
        $start = [Diagnostics.ProcessStartInfo]::new($image,
            '-NoLogo -NoProfile -NonInteractive -Command "[Console]::ReadLine() | Out-Null; exit 37"')
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardInput = $true
        $start.WorkingDirectory = $case.Work
        $child = [Diagnostics.Process]::Start($start)
        $outgoing = [IO.MemoryStream]::new()
        $badOutput = [IO.MemoryStream]::new()
        $incoming = [IO.MemoryStream]::new()
        $slot = $blocked = $null
        $case.Settled = $false
        try {
            $created = $child.StartTime.ToUniversalTime().ToFileTimeUtc()
            $run, $attempt, $started, $guardian, $id = 1..5 | ForEach-Object { [guid]::NewGuid() }
            $slot = [CtsReliability.PilotOfflineIntegratedStopSlot]::new($run, $attempt, $false, $started, $guardian,
                $id, $child.Id, $created, $sid.Value, $outgoing, $incoming)
            $exact = '{0:N}|{1:N}|Server|{2:N}|{3:N}|{4:N}|{5}|{6}' -f $run, $attempt, $started, $guardian, $id, $child.Id, $created
            $slot.TrySend(($exact -replace '\|\d+$', "|$($created - 1)")) | Should -BeFalse
            $outgoing.Length | Should -Be 0
            $slot.TrySend($exact) | Should -BeTrue
            $slot.TrySend($exact) | Should -BeFalse
            [Text.Encoding]::ASCII.GetString($outgoing.ToArray()) | Should -BeExactly "STOP|$exact`n"
            [uint32]$code = 0
            $slot.TryObserveExit([ref]$code) | Should -BeFalse
            $blocked = [CtsReliability.PilotOfflineIntegratedStopSlot]::new($run, $attempt, $false, $started, $guardian,
                $id, $child.Id, $created, $sid.Value, $badOutput, $incoming)
            $badOutput.Dispose()
            $blocked.BeginStop($exact).GetAwaiter().GetResult() | Should -BeExactly 'UNKNOWN'
            $blocked.BeginStop($exact).GetAwaiter().GetResult() | Should -BeExactly 'UNAVAILABLE'
            $blocked.Reserved | Should -BeTrue
            $blocked.Sent | Should -BeFalse
            $child.StandardInput.Close()
            $child.WaitForExit(5000) | Should -BeTrue
            $slot.TryObserveExit([ref]$code) | Should -BeTrue
            $code | Should -Be 37
        } finally {
            try {
                if (-not $child.HasExited) { $child.Kill() }
                $case.Settled = $child.WaitForExit(5000)
            } finally {
                foreach ($item in $slot, $blocked, $child, $outgoing, $badOutput, $incoming) {
                    if ($item) { $item.Dispose() }
                }
                if (-not $case.Settled) { $safety.Uncertain = $true }
            }
        }
    }
}
