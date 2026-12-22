<#
Purpose:
    Pester 5 opt-in offline regression suite (`-Tag OfflineIntegrated`) for the
    integrated supervision fixture (`..\offline\Invoke-PilotOfflineIntegratedFixture.ps1`),
    covering actor pin custody, journal admission, stop-slot delivery, readiness
    and startup-refusal closeout, white-box fault probes, and `Send-CtsIntegratedActor`
    stall/broken-pipe teardown behavior.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows with Pester 5+.
    - Unelevated runner; `CTS_PILOT_INTEGRATED_SCRATCH` set to an existing,
      owned fixed-drive directory without reparse points in its ancestry.
    - Sibling offline fixture and C# interop sources exist under `..\offline`.

Post-conditions:
    - Skips cleanly when `CTS_PILOT_INTEGRATED_SCRATCH` is unset.
    - Removes each per-test scratch folder after confirmed actor exit; sets
      `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK` and preserves scratch if any actor
      custody teardown is unconfirmed.
#>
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
                $stream = $process.StandardInput.BaseStream
                $pipe = if ($stream.PSObject.Properties['SafePipeHandle']) { $stream.SafePipeHandle } else { $stream.SafeFileHandle }
                $handshakeWrite = [CtsReliability.PilotOfflineIntegratedProbe]::BeginEvidenceWrite(
                    $pipe, "BOUND|$($id.ToString('N'))", $null, 0, $null)
                if (-not $handshakeWrite.Wait(2000) -or $handshakeWrite.GetAwaiter().GetResult() -ne 0) {
                    throw 'Outer-job handshake stalled.'
                }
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
if ($env:CTS_INTEGRATED_READY_CLOSE -or $env:CTS_INTEGRATED_READY_LIVE_FAULT -or
    $env:CTS_INTEGRATED_BH01_MODE -or $env:CTS_INTEGRATED_BH03_MODE -or
    $env:CTS_INTEGRATED_ACTOR_WRITE_MODE) {
    $target = $env:CTS_INTEGRATED_FIXTURE
    $source = [IO.File]::ReadAllLines($target)
    $stopWrite = Find-FixtureProbeLine '^\s*(?:else \{\s*)?\$stopTasks\[\$endpointRole\] = \$slot\.BeginStop'
    $nativeWrite = Find-FixtureProbeLine '^\s*if \(\$Watch.ElapsedMilliseconds -ge 32000\) \{ \$Evidence.Fault'
}
if ($env:CTS_INTEGRATED_BH01_MODE) {
    $global:ctsBh01 = @{ Mode = $env:CTS_INTEGRATED_BH01_MODE; ForwardsAfterFault = @(); ClientStops = @(); FaultInjected = $false }
    $afterReadLine = 1 + (Find-FixtureProbeLine '^\s*\$line = \$read\.GetAwaiter\(\)\.GetResult\(\)')
    $ordinaryWrite = Find-FixtureProbeLine '^\s*\$write = \[CtsReliability\.PilotOfflineIntegratedProbe\]::BeginEvidenceWrite\(\$pipe, \$Line, \$null, 0, \$null\)'
    $closeout = Find-FixtureProbeLine '^\s*\$report \| Add-Member -NotePropertyMembers @\{ Run = \$run; Attempt = \$attempt;'
    $afterRolesLoop = Find-FixtureProbeLine '^\s*if \(\$null -ne \$report\) \{ break \}'
    $null = Set-PSBreakpoint -Script $target -Line $nativeWrite -Action {
        try {
            $trace = $global:ctsBh01
            if (-not $trace.FaultInjected) { return }
            $line = Get-Variable -Scope 1 -Name Line -ValueOnly
            $trace.ForwardsAfterFault += $line
            if ($trace.ContainsKey('FaultedLine')) { return }
            $evidence = Get-Variable -Scope 1 -Name Evidence -ValueOnly
            $adapter = Get-Variable -Scope 1 -Name Supervisor
            if ($evidence.Role -cne 'Server' -or $evidence.Kind -cne 'Exit') { return }
            $trace.FaultedLine = $line
            $trace.SupervisorLiveAtFault = -not $adapter.Value.HasExited
            $adapter.Value = $null
        } catch { $global:ctsBh01.ProbeError = $_.ToString() }
    }
    $null = Set-PSBreakpoint -Script $target -Line $ordinaryWrite -Action {
        if ($global:ctsBh01.ContainsKey('FaultedLine')) {
            $global:ctsBh01.ForwardsAfterFault += Get-Variable -Scope 1 -Name Line -ValueOnly
        }
    }
    $null = Set-PSBreakpoint -Script $target -Line $afterReadLine -Action {
        try {
            $trace = $global:ctsBh01
            $role = Get-Variable -Scope 1 -Name role -ValueOnly
            if ($role -cne 'Supervisor') { return }
            $lineVar = Get-Variable -Scope 1 -Name line
            $val = $lineVar.Value
            if ($null -eq $val) { return }
            if (-not $trace.FaultInjected) {
                $slots = Get-Variable -Scope 1 -Name slots -ValueOnly
                $clientKey = $slots.Client.Key
                if ($val -cne "STARTRECORDED|$clientKey") { return }
                $actors = Get-Variable -Scope 1 -Name actors -ValueOnly
                $started = Get-Variable -Scope 1 -Name started -ValueOnly
                $trace.ClientKey = $clientKey
                $trace.ClientStartedBeforeFault = $started.ContainsKey('Client')
                $trace.SupervisorLiveBeforeFault = -not $actors.Supervisor.HasExited
                $actors.ServerChild.Kill()
                $null = $actors.ServerChild.WaitForExit(2000)
                $trace.FaultInjected = $true
                $trace.DeferredStart = $val
                # Defer processing STARTRECORDED|<clientKey> until after Server Exit evidence forwarding fails.
                $lineVar.Value = $null
                return
            }
            if (-not $trace.ContainsKey('FaultedLine')) { return }
            $clientKey = $trace.ClientKey
            if ($trace.Mode -ceq 'WrongStartIdentity' -and $val -ceq "STARTRECORDED|$clientKey") {
                $parts = $clientKey.Split('|')
                $parts[$parts.Length - 1] = [string]([long]$parts[$parts.Length - 1] - 1)
                $lineVar.Value = 'STARTRECORDED|' + ($parts -join '|')
                $trace.TamperedStart = $lineVar.Value
            }
            elseif ($trace.Mode -ceq 'WrongStopIdentity' -and $val -ceq "STOP|$clientKey") {
                $parts = $clientKey.Split('|')
                $parts[$parts.Length - 1] = [string]([long]$parts[$parts.Length - 1] - 1)
                $lineVar.Value = 'STOP|' + ($parts -join '|')
                $trace.TamperedStop = $lineVar.Value
            }
            elseif ($trace.Mode -ceq 'ExpiredCutoff' -and $val -ceq "STOP|$clientKey") {
                $watch = Get-Variable -Scope 1 -Name watch -ValueOnly
                $budgetVar = Get-Variable -Scope 1 -Name relayBudget
                $trace.SavedBudget = $budgetVar.Value
                $budgetVar.Value = $watch.ElapsedMilliseconds
                $trace.ExpiredAtStop = $true
            }
        } catch { $global:ctsBh01.ProbeError = $_.ToString() }
    }
    $null = Set-PSBreakpoint -Script $target -Line $afterRolesLoop -Action {
        $trace = $global:ctsBh01
        if ($trace.ContainsKey('DeferredStart')) {
            $reads = Get-Variable -Scope 1 -Name reads -ValueOnly
            $reads['Supervisor'] = [Threading.Tasks.Task]::FromResult([string]$trace.DeferredStart)
            $trace.Remove('DeferredStart')
        }
        if ($trace.Mode -ceq 'ExpiredCutoff' -and $trace.ContainsKey('SavedBudget')) {
            (Get-Variable -Scope 1 -Name relayBudget).Value = $trace.SavedBudget
            $trace.Remove('SavedBudget')
        }
    }
    $null = Set-PSBreakpoint -Script $target -Line $stopWrite -Action {
        try {
            $endpointRole = Get-Variable -Scope 1 -Name endpointRole -ValueOnly
            if ($endpointRole -cne 'Client') { return }
            $actors = Get-Variable -Scope 1 -Name actors -ValueOnly
            $fail = Get-Variable -Scope 1 -Name evidenceForwardingFailure -ValueOnly
            $global:ctsBh01.ClientStops += @{
                Frame = Get-Variable -Scope 1 -Name line -ValueOnly
                OwnerLive = -not $actors.Supervisor.HasExited
                Failure = if ($fail) { $fail.Fault } else { '' }
            }
        } catch { $global:ctsBh01.ProbeError = $_.ToString() }
    }
    $null = Set-PSBreakpoint -Script $target -Line $closeout -Action {
        try {
            $actors = Get-Variable -Scope 1 -Name actors -ValueOnly
            $slots = Get-Variable -Scope 1 -Name slots -ValueOnly
            $started = Get-Variable -Scope 1 -Name started -ValueOnly
            $tasks = Get-Variable -Scope 1 -Name stopTasks -ValueOnly
            $task = $tasks['Client']
            if ($task -and -not $task.IsCompleted) { $null = $task.Wait(2000) }
            $global:ctsBh01.ClientStartedAtCloseout = $started.ContainsKey('Client')
            $global:ctsBh01.ClientStopTaskPresent = $tasks.ContainsKey('Client')
            $global:ctsBh01.ClientReply = if ($task -and $task.Status -eq 'RanToCompletion') { $task.Result } else { '' }
            $global:ctsBh01.ClientStopSent = $slots.Client.Sent
            $global:ctsBh01.ClientLiveAtCloseout = -not $actors.ClientChild.HasExited
        } catch { $global:ctsBh01.ProbeError = $_.ToString() }
    }
}
if ($env:CTS_INTEGRATED_BH03_MODE) {
    $global:ctsBh03 = @{ Mode = $env:CTS_INTEGRATED_BH03_MODE; ClaimAttempted = $false; HelloAttempted = $false; RejectForwarded = $false }
    $readCheck = Find-FixtureProbeLine '^\s*if \(\$null -eq \$read -or -not \$read\.IsCompleted\) \{ continue \}'
    $legacyWrite = Find-FixtureProbeLine '^\s*\$write = \[CtsReliability\.PilotOfflineIntegratedProbe\]::BeginEvidenceWrite\(\$pipe, \$Line, \$null, 0, \$null\)'
    $closeout = Find-FixtureProbeLine '^\s*\$report \| Add-Member -NotePropertyMembers @\{ Run = \$run; Attempt = \$attempt;'
    $null = Set-PSBreakpoint -Script $target -Line $readCheck -Action {
        try {
            $trace = $global:ctsBh03
            $role = Get-Variable -Scope 1 -Name role -ValueOnly
            $readVar = Get-Variable -Scope 1 -Name read
            $actors = Get-Variable -Scope 1 -Name actors -ValueOnly
            if ($trace.Mode -ceq 'HelloBlockedRace') {
                if ($role -ceq 'Requester' -and -not $trace.ContainsKey('SupervisorExitedBeforeHello')) {
                    # Defer Requester OBSERVED until Writer REJECT has closed Supervisor with RESULT|Blocked.
                    $readVar.Value = $null
                    return
                }
                if ($role -cne 'Supervisor') { return }
                if (-not $trace.HelloAttempted) {
                    if ($trace.RejectForwarded -and -not $trace.ContainsKey('SupervisorExitedBeforeHello')) {
                        $null = $actors.Supervisor.WaitForExit(10000)
                        if ($null -ne $readVar.Value) { $null = $readVar.Value.Wait(5000) }
                        $trace.SupervisorExitedBeforeHello = $actors.Supervisor.HasExited
                        $trace.SupervisorExitCode = if ($actors.Supervisor.HasExited) { $actors.Supervisor.ExitCode } else { -1 }
                        $trace.PendingSupervisorLine = if ($null -ne $readVar.Value -and $readVar.Value.IsCompleted) { $readVar.Value.Result } else { '' }
                    }
                    # Defer consuming RESULT|Blocked so HELLO runs against the closed supervisor stdin first.
                    $readVar.Value = $null
                }
                return
            }
            if ($trace.Mode -in 'HelloRefusalPending', 'HelloEofWithoutRefusal') {
                if ($role -ceq 'Writer' -and -not $trace.HelloAttempted) {
                    # Defer Writer CLAIM so Receiver+Requester wire step 1 sends HELLO first.
                    $readVar.Value = $null
                    return
                }
                if ($role -cne 'Supervisor') { return }
                if ($trace.Mode -ceq 'HelloRefusalPending' -and -not $trace.HelloAttempted) {
                    if (-not $trace.ContainsKey('SupervisorExitedBeforeHello')) {
                        $null = $actors.Supervisor.WaitForExit(10000)
                        if ($null -ne $readVar.Value) { $null = $readVar.Value.Wait(5000) }
                        $trace.SupervisorExitedBeforeHello = $actors.Supervisor.HasExited
                        $trace.SupervisorExitCode = if ($actors.Supervisor.HasExited) { $actors.Supervisor.ExitCode } else { -1 }
                        $trace.PendingSupervisorLine = if ($null -ne $readVar.Value -and $readVar.Value.IsCompleted) { $readVar.Value.Result } else { '' }
                    }
                    # Defer consuming STARTUPREJECT so HELLO runs against the closed supervisor stdin first.
                    $readVar.Value = $null
                }
                return
            }
            if ($trace.Mode -ceq 'RefusalPending' -and -not $trace.ClaimAttempted) {
                if ($role -in 'Receiver', 'Requester') {
                    # Defer Receiver/Requester so OBSERVED|...|1 cannot send HELLO before Writer CLAIM runs.
                    $readVar.Value = $null
                    return
                }
                $reads = Get-Variable -Scope 1 -Name reads -ValueOnly
                $writerProc = $actors['Writer']
                $writerRead = $reads['Writer']
                if ($null -ne $writerProc -and $writerProc.HasExited) {
                    $trace.WriterExitedBeforeClaim = $true
                    $trace.WriterExitCode = $writerProc.ExitCode
                }
                elseif (-not $trace.ContainsKey('WriterExitedBeforeClaim')) {
                    $trace.WriterExitedBeforeClaim = $false
                }
                if ($null -ne $writerRead -and $writerRead.IsCompleted) {
                    $wLine = $writerRead.Result
                    $trace.WriterPendingLine = if ($null -ne $wLine) { $wLine } else { '<EOF>' }
                }
                elseif ($null -ne $writerProc -and $writerProc.HasExited -and $null -eq $writerRead -and -not $trace.ContainsKey('WriterPendingLine')) {
                    $trace.WriterPendingLine = '<null-read>'
                }
                $startupFail = Get-Variable -Scope 1 -Name startupForwardFailure -ErrorAction Ignore
                if ($null -ne $startupFail -and $null -ne $startupFail.Value -and -not $trace.ContainsKey('StartupForwardFailureBeforeClaim')) {
                    $trace.StartupForwardFailureBeforeClaim = $startupFail.Value.Exception.Message
                }
            }
            if ($role -cne 'Supervisor') { return }
            if ($trace.Mode -ceq 'RefusalPending' -and -not $trace.ClaimAttempted) {
                if (-not $trace.ContainsKey('SupervisorExitedBeforeClaim')) {
                    $null = $actors.Supervisor.WaitForExit(10000)
                    if ($null -ne $readVar.Value) { $null = $readVar.Value.Wait(5000) }
                    $trace.SupervisorExitedBeforeClaim = $actors.Supervisor.HasExited
                    $trace.SupervisorExitCode = if ($actors.Supervisor.HasExited) { $actors.Supervisor.ExitCode } else { -1 }
                    $trace.PendingSupervisorLine = if ($null -ne $readVar.Value -and $readVar.Value.IsCompleted) { $readVar.Value.Result } else { '' }
                }
                $writerDeadNonClaim = ($null -ne $writerProc -and $writerProc.HasExited) -and (
                    $null -eq $writerRead -or (
                        $writerRead.IsCompleted -and (
                            $null -eq $writerRead.Result -or
                            -not $writerRead.Result.StartsWith('CLAIM|', [StringComparison]::Ordinal)
                        )
                    )
                )
                $startupForwardFailureLatched = ($null -ne $startupFail -and $null -ne $startupFail.Value)
                if ($writerDeadNonClaim -or $startupForwardFailureLatched) { return }
                # Defer consuming STARTUPREJECT so Writer's CLAIM send runs against the closed supervisor stdin first.
                $readVar.Value = $null
            }
            elseif ($trace.Mode -ceq 'BudgetExpired' -and $trace.ClaimAttempted) {
                # Model a live supervisor that emits no STARTUPREJECT before the relay budget expires.
                $readVar.Value = $null
            }
            elseif ($trace.Mode -ceq 'UnexpectedOutput' -and $trace.ClaimAttempted -and -not $trace.ContainsKey('InjectedUnexpected')) {
                $trace.InjectedUnexpected = $true
                $readVar.Value = [Threading.Tasks.Task]::FromResult('UNEXPECTED|FRAME')
            }
        } catch { $global:ctsBh03.ProbeError = $_.ToString() }
    }
    $null = Set-PSBreakpoint -Script $target -Line $legacyWrite -Action {
        try {
            $trace = $global:ctsBh03
            $line = Get-Variable -Scope 1 -Name Line -ValueOnly
            if ($trace.Mode -ceq 'HelloBlockedRace') {
                if ($line.StartsWith('REJECT|', [StringComparison]::Ordinal)) {
                    $trace.RejectForwarded = $true
                    $trace.RejectLine = $line
                    return
                }
                if (-not $line.StartsWith('HELLO|', [StringComparison]::Ordinal)) { return }
                $trace.HelloAttempted = $true
                $trace.HelloLine = $line
                return
            }
            if ($trace.Mode -in 'HelloRefusalPending', 'HelloEofWithoutRefusal') {
                if (-not $line.StartsWith('HELLO|', [StringComparison]::Ordinal)) { return }
                $trace.HelloAttempted = $true
                $trace.HelloLine = $line
                $proc = Get-Variable -Scope 1 -Name Process -ValueOnly
                if ($trace.Mode -ceq 'HelloEofWithoutRefusal' -and -not $proc.HasExited) {
                    $proc.Kill()
                    $null = $proc.WaitForExit(2000)
                }
                return
            }
            if ($trace.Mode -ceq 'RefusalPending' -and $line.StartsWith('HELLO|', [StringComparison]::Ordinal)) {
                $trace.HelloAttempted = $true
                $trace.HelloLine = $line
            }
            if (-not $line.StartsWith('CLAIM|', [StringComparison]::Ordinal)) { return }
            $trace.ClaimAttempted = $true
            $trace.ClaimLine = $line
            $proc = Get-Variable -Scope 1 -Name Process -ValueOnly
            if ($trace.Mode -ceq 'EofWithoutRefusal' -and -not $proc.HasExited) {
                $proc.Kill()
                $null = $proc.WaitForExit(2000)
            }
            elseif ($trace.Mode -in 'BudgetExpired', 'UnexpectedOutput') {
                # Force a non-zero Win32 write failure without closing or delivering CLAIM to the live supervisor.
                (Get-Variable -Scope 1 -Name pipe).Value = [Microsoft.Win32.SafeHandles.SafeFileHandle]::new([IntPtr]::new(-1), $false)
                if ($trace.Mode -ceq 'BudgetExpired') {
                    $watch = Get-Variable -Scope 2 -Name watch -ValueOnly
                    (Get-Variable -Scope 2 -Name relayBudget).Value = $watch.ElapsedMilliseconds + 150L
                }
            }
        } catch { $global:ctsBh03.ProbeError = $_.ToString() }
    }
    $null = Set-PSBreakpoint -Script $target -Line $closeout -Action {
        $fail = Get-Variable -Scope 1 -Name claimForwardFailure -ErrorAction Ignore
        $global:ctsBh03.ClaimForwardFailureCaught = ($null -ne $fail -and $null -ne $fail.Value)
        $startupFail = Get-Variable -Scope 1 -Name startupForwardFailure -ErrorAction Ignore
        $global:ctsBh03.StartupForwardFailureCaught = ($null -ne $startupFail -and $null -ne $startupFail.Value)
    }
}
if ($env:CTS_INTEGRATED_READY_LIVE_FAULT) {
    $global:ctsLiveReady = @{ Forwards = @(); Stops = @() }
    $ordinaryWrite = Find-FixtureProbeLine '^\s*\$write = \[CtsReliability\.PilotOfflineIntegratedProbe\]::BeginEvidenceWrite\(\$pipe, \$Line, \$null, 0, \$null\)'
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
using System.Runtime.InteropServices;
using System.Text;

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
}
"@
    $global:ctsReady = @{ Attempts = 0; Forwards = @() }
    $readyLine = 1 + (Find-FixtureProbeLine '^\s*if \(\$probe\.Status -eq ''RanToCompletion'' -and \$probe\.Result\) \{')
    $legacyWrite = Find-FixtureProbeLine '^\s*\$write = \[CtsReliability\.PilotOfflineIntegratedProbe\]::BeginEvidenceWrite\(\$pipe, \$Line, \$null, 0, \$null\)'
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
        } catch { $global:ctsReady.ProbeError = $_.ToString() }
    }
}
if ($env:CTS_INTEGRATED_ACTOR_WRITE_MODE) {
    $global:ctsActorWrite = @{ Mode = $env:CTS_INTEGRATED_ACTOR_WRITE_MODE; Triggered = $false }
    $actorEntry = Find-FixtureProbeLine '^\s*\$stream = \$Process\.StandardInput\.BaseStream'
    $teardownCheck = Find-FixtureProbeLine '^\s*if \(\$cleanupUnconfirmed\) \{ throw ''Owned actor exit unconfirmed\.'
    $null = Set-PSBreakpoint -Script $target -Line $actorEntry -Action {
        try {
            $trace = $global:ctsActorWrite
            if ($trace.Triggered) { return }
            $trace.Triggered = $true
            $trace.Pins = @{}
            $pinsVar = Get-Variable -Name pins -ErrorAction Ignore
            if ($pinsVar) { foreach ($k in $pinsVar.Value.Keys) { $trace.Pins[$k] = [string]$pinsVar.Value[$k] } }
            $procVar = Get-Variable -Scope 1 -Name Process
            $budgetVar = Get-Variable -Scope 1 -Name BudgetMilliseconds
            if ($trace.Mode -ceq 'BrokenPipe') {
                $procVar.Value.Kill()
                $null = $procVar.Value.WaitForExit(2000)
                $trace.Watch = [Diagnostics.Stopwatch]::StartNew()
                return
            }
            if ($trace.Mode -ceq 'Stalled') {
                $probeExe = Get-Variable -Name image -ValueOnly
                $job = Get-Variable -Name job -ValueOnly
                $sid = Get-Variable -Name sid -ValueOnly
                $actors = Get-Variable -Name actors -ValueOnly
                $attempted = Get-Variable -Name attempted -ValueOnly
                $owned = Get-Variable -Name owned -ValueOnly
                $stallStart = [Diagnostics.ProcessStartInfo]::new($probeExe,
                    '-NoLogo -NoProfile -NonInteractive -Command "Start-Sleep -Seconds 30"')
                $stallStart.UseShellExecute = $false
                $stallStart.CreateNoWindow = $true
                $stallStart.RedirectStandardInput = $true
                $stallStart.WorkingDirectory = $PWD.ProviderPath
                $stallProc = [Diagnostics.Process]::Start($stallStart)
                $actors['StallProbe'] = $stallProc
                $attempted['StallProbe'] = $true
                $owned['StallProbe'] = $true
                $null = $stallProc.Handle
                [CtsReliability.PilotOfflineCustody]::BindWriter($job, $stallProc.SafeHandle)
                $trace.Pins['StallProbe'] = [CtsReliability.PilotOfflinePipe]::Pin($stallProc.Handle, [uint32]$stallProc.Id, $sid)
                $stallStream = $stallProc.StandardInput.BaseStream
                $stallPipe = if ($stallStream.PSObject.Properties['SafePipeHandle']) { $stallStream.SafePipeHandle } else { $stallStream.SafeFileHandle }
                # Fill the 4096-byte kernel anonymous pipe buffer (16 * 256 bytes) so the next WriteFile blocks.
                $chunk = 'X' * 255
                for ($n = 0; $n -lt 16; $n++) {
                    $fill = [CtsReliability.PilotOfflineIntegratedProbe]::BeginEvidenceWrite($stallPipe, $chunk, $null, 0, $null)
                    if (-not $fill.Wait(1000) -or $fill.GetAwaiter().GetResult() -ne 0) {
                        throw "Failed to fill stall probe pipe at chunk $n."
                    }
                }
                $procVar.Value = $stallProc
                $budgetVar.Value = 150
                $trace.Watch = [Diagnostics.Stopwatch]::StartNew()
            }
        } catch { $global:ctsActorWrite.ProbeError = $_.ToString() }
    }
    $null = Set-PSBreakpoint -Script $target -Line $teardownCheck -Action {
        try {
            $trace = $global:ctsActorWrite
            if ($trace.ContainsKey('Watch')) {
                $trace.ElapsedMilliseconds = $trace.Watch.ElapsedMilliseconds
                $trace.Remove('Watch')
            }
            $pending = Get-Variable -Scope 1 -Name pendingActorWrites -ValueOnly
            $trace.PendingCount = $pending.Count
            $trace.PendingAllCompleted = (@($pending | Where-Object { -not $_.IsCompleted }).Count -eq 0)
            $trace.CleanupUnconfirmed = [bool](Get-Variable -Scope 1 -Name cleanupUnconfirmed -ValueOnly)
        } catch { $global:ctsActorWrite.ProbeError = $_.ToString() }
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
    if ($env:CTS_INTEGRATED_BH03_MODE) {
        $cause = $_.Exception.GetBaseException()
        $global:ctsBh03.FixtureError = @{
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
    if ($env:CTS_INTEGRATED_BH01_MODE) {
        [IO.File]::WriteAllText((Join-Path $PWD.ProviderPath 'bh01-trace.json'),
            (ConvertTo-Json -Compress -Depth 7 -InputObject $global:ctsBh01))
    }
    if ($env:CTS_INTEGRATED_BH03_MODE) {
        [IO.File]::WriteAllText((Join-Path $PWD.ProviderPath 'bh03-trace.json'),
            (ConvertTo-Json -Compress -Depth 7 -InputObject $global:ctsBh03))
    }
    if ($env:CTS_INTEGRATED_ACTOR_WRITE_MODE) {
        if ($global:ctsActorWrite.ContainsKey('Watch')) { $global:ctsActorWrite.Remove('Watch') }
        [IO.File]::WriteAllText((Join-Path $PWD.ProviderPath 'actor-write-trace.json'),
            (ConvertTo-Json -Compress -Depth 7 -InputObject $global:ctsActorWrite))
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
                $w.Fault.Message | Should -Match 'Actor input write failed \(Win32 (109|232|233)\)\.'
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

    It 'routes the committed client one-shot stop after a forwarding fault without resuming ordinary forwarding or admitting a new start (BH-01)' {
        $start = New-IntegratedStart BothRoles
        $start.EnvironmentVariables['CTS_INTEGRATED_BH01_MODE'] = 'NormalPostFault'
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw 'BH-01 fixture did not start.' }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Unconfirmed BH-01 fixture exit or drain.'
            }
            $process.ExitCode | Should -Be 0 -Because "BH-01 fixture should complete cleanly; stderr: $($stderr.Result)"
            $stderr.Result | Should -BeNullOrEmpty
            $r = (ConvertFrom-Json -InputObject $stdout.Result -ErrorAction Stop).Report
            foreach ($role in 'Supervisor','Writer','Receiver','Requester','ServerChild','ClientChild') {
                Assert-ActorExited $r.OriginalPins.$role
            }
            $case.Settled = $true
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'bh01-trace.json') -Raw | ConvertFrom-Json
            $trace.ProbeError | Should -BeNullOrEmpty
            $trace.FaultInjected | Should -BeTrue
            $trace.ClientStartedBeforeFault | Should -BeFalse -Because 'the forwarding fault must precede relay recording of STARTRECORDED for Client'
            $trace.SupervisorLiveBeforeFault | Should -BeTrue
            $trace.SupervisorLiveAtFault | Should -BeTrue
            $r.EvidenceForwardingFailure.Role | Should -BeExactly 'Server'
            $r.EvidenceForwardingFailure.Kind | Should -BeExactly 'Exit'
            $r.EvidenceForwardingFailure.Fault | Should -BeExactly 'Adapter'
            @($trace.ForwardsAfterFault) | Should -HaveCount 1 -Because 'ordinary forwarding must not resume after the forwarding fault'
            $trace.ForwardsAfterFault[0] | Should -BeExactly $trace.FaultedLine
            $trace.ClientStartedAtCloseout | Should -BeTrue
            $trace.ClientStopSent | Should -BeTrue -Because 'the committed client role must receive its matching one-shot STOP'
            $trace.ClientReply | Should -BeExactly 'DELIVERED'
            $trace.ClientLiveAtCloseout | Should -BeFalse -Because 'the inert client child must exit upon receiving its exact STOP'
            @($trace.ClientStops) | Should -HaveCount 1
            $trace.ClientStops[0].Frame | Should -BeExactly "STOP|$($trace.ClientKey)"
            $trace.ClientStops[0].OwnerLive | Should -BeTrue
            $trace.ClientStops[0].Failure | Should -BeExactly 'Adapter'
            $r.Writes | Should -Be 5
            $r.ServerStart | Should -BeTrue
            $r.ClientStart | Should -BeTrue
            Assert-StopRoles $r @('Server', 'Client')
            Assert-AnchoredWindow $r
            Assert-IntegratedJournal $r 5
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }

    It 'preserves identity and cutoff checks during post-fault stop routing (<Mode>) (BH-01)' -ForEach @(
        @{ Mode = 'WrongStartIdentity' }
        @{ Mode = 'WrongStopIdentity' }
        @{ Mode = 'ExpiredCutoff' }
    ) {
        $start = New-IntegratedStart BothRoles
        $start.EnvironmentVariables['CTS_INTEGRATED_BH01_MODE'] = $Mode
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw "BH-01 $Mode fixture did not start." }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw "Unconfirmed BH-01 $Mode fixture exit or drain."
            }
            $process.ExitCode | Should -Be 0 -Because "BH-01 $Mode should close out cleanly; stderr: $($stderr.Result)"
            $stderr.Result | Should -BeNullOrEmpty
            $r = (ConvertFrom-Json -InputObject $stdout.Result -ErrorAction Stop).Report
            foreach ($role in 'Supervisor','Writer','Receiver','Requester','ServerChild','ClientChild') {
                Assert-ActorExited $r.OriginalPins.$role
            }
            $case.Settled = $true
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'bh01-trace.json') -Raw | ConvertFrom-Json
            $trace.ProbeError | Should -BeNullOrEmpty
            $trace.FaultInjected | Should -BeTrue
            $trace.ClientStartedBeforeFault | Should -BeFalse
            $trace.ClientStopSent | Should -BeFalse -Because "$Mode must never dispatch STOP to the client slot"
            @($trace.ClientStops) | Should -HaveCount 0
            @($trace.ForwardsAfterFault) | Should -HaveCount 1
            if ($Mode -eq 'WrongStartIdentity') {
                $trace.TamperedStart | Should -Not -BeNullOrEmpty
                $trace.ClientStartedAtCloseout | Should -BeFalse
                $trace.ClientStopTaskPresent | Should -BeFalse
            }
            elseif ($Mode -eq 'WrongStopIdentity') {
                $trace.TamperedStop | Should -Not -BeNullOrEmpty
                $trace.ClientStartedAtCloseout | Should -BeTrue
                $trace.ClientStopTaskPresent | Should -BeFalse
            }
            else {
                $trace.ExpiredAtStop | Should -BeTrue
                $trace.ClientStartedAtCloseout | Should -BeTrue
                $trace.ClientStopTaskPresent | Should -BeTrue
                $trace.ClientReply | Should -BeExactly 'UNAVAILABLE'
            }
            Assert-IntegratedJournal $r 5
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }

    It 'retains the exact StartupRejected refusal when Writer CLAIM send fails against closed supervisor stdin (BH-03)' {
        $start = New-IntegratedStart WrongWriterPin
        $start.EnvironmentVariables['CTS_INTEGRATED_BH03_MODE'] = 'RefusalPending'
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw 'BH-03 refusal fixture did not start.' }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Unconfirmed BH-03 refusal fixture exit or drain.'
            }
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'bh03-trace.json') -Raw | ConvertFrom-Json
            $exitCode = $process.ExitCode
            $outText = $stdout.Result
            $errText = $stderr.Result
            $r = $null
            $reportParseError = $null
            $actorErrors = [Collections.Generic.List[string]]::new()
            if (-not [string]::IsNullOrWhiteSpace($outText)) {
                try {
                    $parsed = ConvertFrom-Json -InputObject $outText -ErrorAction Stop
                    $r = $parsed.Report
                }
                catch {
                    $reportParseError = $_.Exception.Message
                }
            }
            if ($null -ne $r -and $null -ne $r.OriginalPins) {
                foreach ($role in 'Supervisor','Writer','Receiver','Requester','ServerChild','ClientChild') {
                    try { Assert-ActorExited $r.OriginalPins.$role }
                    catch { $actorErrors.Add("${role}: $($_.Exception.Message)") }
                }
                if ($actorErrors.Count -eq 0) {
                    $case.Settled = $true
                }
            }
            $actorErrors.Count | Should -Be 0 -Because "all 6 original actors must have exited before closeout: $($actorErrors -join '; ')"
            $reportParseError | Should -BeNullOrEmpty -Because "stdout must be valid JSON when present; raw stdout: $outText"
            $trace.ProbeError | Should -BeNullOrEmpty
            $exitCode | Should -Be 0 -Because "relay must retain pending STARTUPREJECT after CLAIM send failure; stderr: $errText; trace: $(ConvertTo-Json $trace -Compress)"
            $errText | Should -BeNullOrEmpty
            $r | Should -Not -BeNullOrEmpty -Because 'fixture exit 0 must return a closeout Report'
            $r.OriginalPins | Should -Not -BeNullOrEmpty -Because 'closeout Report must include OriginalPins'
            $trace.ClaimAttempted | Should -BeTrue -Because "Writer CLAIM send must execute against closed supervisor stdin; trace: $(ConvertTo-Json $trace -Compress)"
            $trace.SupervisorExitedBeforeClaim | Should -BeTrue
            $trace.SupervisorExitCode | Should -Be 0
            $trace.PendingSupervisorLine | Should -BeExactly 'STARTUPREJECT|Writer'
            $trace.ClaimForwardFailureCaught | Should -BeTrue
            $r.Decision | Should -BeExactly 'StartupRejected'
            $r.Abort | Should -BeExactly 'Writer'
            $r.Anchor | Should -Be -1
            $r.Writes | Should -Be 0
            $r.ServerStart | Should -BeFalse
            $r.ClientStart | Should -BeFalse
            Assert-IntegratedJournal $r 0
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }

    It 'fails closed without admission or journal append when Writer CLAIM send fails and refusal is not proven (<Mode>) (BH-03)' -ForEach @(
        @{ Mode = 'EofWithoutRefusal'; ExpectedError = 'Writer claim send failed and no supervisor startup refusal was proven within the relay budget' }
        @{ Mode = 'BudgetExpired'; ExpectedError = 'Writer claim send failed and no supervisor startup refusal was proven within the relay budget' }
        @{ Mode = 'UnexpectedOutput'; ExpectedError = 'Unexpected integrated supervisor output after writer claim send failed' }
    ) {
        $start = New-IntegratedStart BothRoles
        $start.EnvironmentVariables['CTS_INTEGRATED_BH03_MODE'] = $Mode
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw "BH-03 $Mode fixture did not start." }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw "Unconfirmed BH-03 $Mode fixture exit or drain."
            }
            $case.Settled = $true
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'bh03-trace.json') -Raw | ConvertFrom-Json
            $trace.ProbeError | Should -BeNullOrEmpty
            $trace.ClaimAttempted | Should -BeTrue
            $process.ExitCode | Should -Not -Be 0 -Because "$Mode must fail closed without admission"
            $stdout.Result | Should -BeNullOrEmpty
            $stderr.Result | Should -Match ([regex]::Escape($ExpectedError))
            Assert-FileBytes $case.Leaf $case.Genesis
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }

    It 'retains the exact StartupRejected refusal when HELLO send fails against closed supervisor stdin (BH-R1-01)' {
        $start = New-IntegratedStart WrongWriterPin
        $start.EnvironmentVariables['CTS_INTEGRATED_BH03_MODE'] = 'HelloRefusalPending'
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw 'BH-R1-01 HELLO refusal fixture did not start.' }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Unconfirmed BH-R1-01 HELLO refusal fixture exit or drain.'
            }
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'bh03-trace.json') -Raw | ConvertFrom-Json
            $exitCode = $process.ExitCode
            $outText = $stdout.Result
            $errText = $stderr.Result
            $r = $null
            $reportParseError = $null
            $actorErrors = [Collections.Generic.List[string]]::new()
            if (-not [string]::IsNullOrWhiteSpace($outText)) {
                try {
                    $parsed = ConvertFrom-Json -InputObject $outText -ErrorAction Stop
                    $r = $parsed.Report
                }
                catch {
                    $reportParseError = $_.Exception.Message
                }
            }
            if ($null -ne $r -and $null -ne $r.OriginalPins) {
                foreach ($role in 'Supervisor','Writer','Receiver','Requester','ServerChild','ClientChild') {
                    try { Assert-ActorExited $r.OriginalPins.$role }
                    catch { $actorErrors.Add("${role}: $($_.Exception.Message)") }
                }
                if ($actorErrors.Count -eq 0) {
                    $case.Settled = $true
                }
            }
            $actorErrors.Count | Should -Be 0 -Because "all 6 original actors must have exited before closeout: $($actorErrors -join '; ')"
            $reportParseError | Should -BeNullOrEmpty -Because "stdout must be valid JSON when present; raw stdout: $outText"
            $trace.ProbeError | Should -BeNullOrEmpty
            $exitCode | Should -Be 0 -Because "relay must retain pending STARTUPREJECT after HELLO send failure; stderr: $errText; trace: $(ConvertTo-Json $trace -Compress)"
            $errText | Should -BeNullOrEmpty
            $r | Should -Not -BeNullOrEmpty -Because 'fixture exit 0 must return a closeout Report'
            $r.OriginalPins | Should -Not -BeNullOrEmpty -Because 'closeout Report must include OriginalPins'
            $trace.HelloAttempted | Should -BeTrue -Because 'HELLO send must execute against closed supervisor stdin'
            $trace.ClaimAttempted | Should -BeFalse -Because 'Writer CLAIM must be deferred so HELLO triggers the closed-stdin failure'
            $trace.SupervisorExitedBeforeHello | Should -BeTrue
            $trace.SupervisorExitCode | Should -Be 0
            $trace.PendingSupervisorLine | Should -BeExactly 'STARTUPREJECT|Writer'
            $trace.StartupForwardFailureCaught | Should -BeTrue
            $trace.ClaimForwardFailureCaught | Should -BeFalse
            $r.Decision | Should -BeExactly 'StartupRejected'
            $r.Abort | Should -BeExactly 'Writer'
            $r.Anchor | Should -Be -1
            $r.Writes | Should -Be 0
            $r.ServerStart | Should -BeFalse
            $r.ClientStart | Should -BeFalse
            Assert-IntegratedJournal $r 0
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }

    It 'fails closed without admission or journal append when HELLO send fails and supervisor closes stdout without STARTUPREJECT (BH-R1-01)' {
        $start = New-IntegratedStart BothRoles
        $start.EnvironmentVariables['CTS_INTEGRATED_BH03_MODE'] = 'HelloEofWithoutRefusal'
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw 'BH-R1-01 HELLO EOF fixture did not start.' }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Unconfirmed BH-R1-01 HELLO EOF fixture exit or drain.'
            }
            $case.Settled = $true
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'bh03-trace.json') -Raw | ConvertFrom-Json
            $trace.ProbeError | Should -BeNullOrEmpty
            $trace.HelloAttempted | Should -BeTrue
            $trace.ClaimAttempted | Should -BeFalse
            $process.ExitCode | Should -Not -Be 0 -Because 'HELLO broken pipe without STARTUPREJECT must fail closed without admission'
            $stdout.Result | Should -BeNullOrEmpty
            $stderr.Result | Should -Match ([regex]::Escape('Startup forward send failed and no supervisor startup refusal was proven within the relay budget'))
            Assert-FileBytes $case.Leaf $case.Genesis
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }

    It 'retains the frozen Blocked report when dirty-store REJECT closes supervisor before HELLO send (BH-R2-01)' {
        $dirtyBytes = [byte[]]($case.Genesis + [byte]0xFF)
        [IO.File]::WriteAllBytes($case.Leaf, $dirtyBytes)
        $start = New-IntegratedStart BothRoles
        $start.EnvironmentVariables['CTS_INTEGRATED_BH03_MODE'] = 'HelloBlockedRace'
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw 'BH-R2-01 HELLO blocked race fixture did not start.' }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Unconfirmed BH-R2-01 HELLO blocked race fixture exit or drain.'
            }
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'bh03-trace.json') -Raw | ConvertFrom-Json
            $exitCode = $process.ExitCode
            $outText = $stdout.Result
            $errText = $stderr.Result
            $r = $null
            $reportParseError = $null
            $actorErrors = [Collections.Generic.List[string]]::new()
            if (-not [string]::IsNullOrWhiteSpace($outText)) {
                try {
                    $parsed = ConvertFrom-Json -InputObject $outText -ErrorAction Stop
                    $r = $parsed.Report
                }
                catch {
                    $reportParseError = $_.Exception.Message
                }
            }
            if ($null -ne $r -and $null -ne $r.OriginalPins) {
                foreach ($role in 'Supervisor','Writer','Receiver','Requester','ServerChild','ClientChild') {
                    try { Assert-ActorExited $r.OriginalPins.$role }
                    catch { $actorErrors.Add("${role}: $($_.Exception.Message)") }
                }
                if ($actorErrors.Count -eq 0) {
                    $case.Settled = $true
                }
            }
            $actorErrors.Count | Should -Be 0 -Because "all 6 original actors must have exited before closeout: $($actorErrors -join '; ')"
            $reportParseError | Should -BeNullOrEmpty -Because "stdout must be valid JSON when present; raw stdout: $outText"
            $trace.ProbeError | Should -BeNullOrEmpty
            $exitCode | Should -Be 0 -Because "relay must retain frozen Blocked RESULT after HELLO send failure; stderr: $errText; trace: $(ConvertTo-Json $trace -Compress)"
            $errText | Should -BeNullOrEmpty
            $r | Should -Not -BeNullOrEmpty -Because 'fixture exit 0 must return a closeout Report'
            $r.OriginalPins | Should -Not -BeNullOrEmpty -Because 'closeout Report must include OriginalPins'
            $trace.RejectForwarded | Should -BeTrue -Because "dirty store must forward REJECT to supervisor before HELLO; stderr: $errText"
            $trace.RejectLine | Should -Match '\AREJECT\|[A-Za-z]+\z'
            $trace.HelloAttempted | Should -BeTrue -Because 'HELLO send must execute against closed supervisor stdin'
            $trace.ClaimAttempted | Should -BeFalse -Because 'dirty store must emit REJECT rather than CLAIM'
            $trace.SupervisorExitedBeforeHello | Should -BeTrue
            $trace.SupervisorExitCode | Should -Be 0
            $trace.PendingSupervisorLine | Should -Match '\ARESULT\|\{'
            $trace.StartupForwardFailureCaught | Should -BeTrue
            $trace.ClaimForwardFailureCaught | Should -BeFalse
            $r.Decision | Should -BeExactly 'Blocked'
            $r.Anchor | Should -Be -1
            $r.Writes | Should -Be 0
            $r.ServerDispatch | Should -BeFalse
            $r.ServerStart | Should -BeFalse
            $r.ClientDispatch | Should -BeFalse
            $r.ClientStart | Should -BeFalse
            Assert-StopRoles $r @()
            Assert-FileBytes $case.Leaf $dirtyBytes
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }

    It 'tracks a stalled Send-CtsIntegratedActor write in pendingActorWrites and drains it cleanly in teardown' {
        $start = New-IntegratedStart BothRoles
        $start.EnvironmentVariables['CTS_INTEGRATED_ACTOR_WRITE_MODE'] = 'Stalled'
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw 'Stalled actor write fixture did not start.' }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Unconfirmed stalled actor write fixture exit or drain.'
            }
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'actor-write-trace.json') -Raw | ConvertFrom-Json
            $trace.ProbeError | Should -BeNullOrEmpty
            $trace.Triggered | Should -BeTrue
            $trace.PendingCount | Should -Be 1
            $trace.PendingAllCompleted | Should -BeTrue
            $trace.CleanupUnconfirmed | Should -BeFalse
            foreach ($role in @($trace.Pins.PSObject.Properties.Name)) {
                Assert-ActorExited $trace.Pins.$role
            }
            $case.Settled = $true
            $process.ExitCode | Should -Not -Be 0
            $stdout.Result | Should -BeNullOrEmpty
            $stderr.Result | Should -Match 'Actor input stalled\.'
            $stderr.Result | Should -Not -Match 'Owned actor exit unconfirmed'
            Assert-FileBytes $case.Leaf $case.Genesis
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }

    It 'surfaces a non-zero Win32 error without hanging when Send-CtsIntegratedActor hits a broken pipe' {
        $start = New-IntegratedStart BothRoles
        $start.EnvironmentVariables['CTS_INTEGRATED_ACTOR_WRITE_MODE'] = 'BrokenPipe'
        $process = [Diagnostics.Process]::new()
        $process.StartInfo = $start
        $case.Settled = $false
        try {
            if (-not $process.Start()) { throw 'Broken-pipe actor write fixture did not start.' }
            $stdout = $process.StandardOutput.ReadToEndAsync()
            $stderr = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(60000) -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000)) {
                throw 'Unconfirmed broken-pipe actor write fixture exit or drain.'
            }
            $trace = Get-Content -LiteralPath (Join-Path $case.Work 'actor-write-trace.json') -Raw | ConvertFrom-Json
            $trace.ProbeError | Should -BeNullOrEmpty
            $trace.Triggered | Should -BeTrue
            $trace.PendingCount | Should -Be 0
            $trace.CleanupUnconfirmed | Should -BeFalse
            $trace.ElapsedMilliseconds | Should -BeLessThan 1500
            foreach ($role in @($trace.Pins.PSObject.Properties.Name)) {
                Assert-ActorExited $trace.Pins.$role
            }
            $case.Settled = $true
            $process.ExitCode | Should -Not -Be 0
            $stdout.Result | Should -BeNullOrEmpty
            $stderr.Result | Should -Match 'Actor input write failed \(Win32 (?:109|232|233)\)\.'
            $stderr.Result | Should -Not -Match 'Actor input stalled'
            Assert-FileBytes $case.Leaf $case.Genesis
        }
        finally {
            $process.Dispose()
            if (-not $case.Settled) { $safety.Uncertain = $true }
        }
    }
}
