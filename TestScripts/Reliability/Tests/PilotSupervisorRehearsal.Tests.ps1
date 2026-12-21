#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
    $script:PilotHarnessScratchOptIn = Test-PilotHarnessScratchOptIn
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'PilotHarnessFixture.ps1')
    Initialize-PilotHarnessProcessInterop
    $script:RehearsalSource = Join-Path $PSScriptRoot '..\src\PilotSupervisorRehearsal.ps1'
    . $script:RehearsalSource
    $script:RehearsalAttemptId = 'a' * 32
    $script:RehearsalHarness = Join-Path $PSScriptRoot '..\support\Invoke-PilotSupervisorRehearsal.ps1'

    function Receive-RehearsalEffects($State) {
        $effects = $State.Effects.ToArray()
        $State.Effects.Clear()
        $effects
    }

    function Send-RehearsalEvent($State, [long]$At, $Event) {
        Update-CtsPilotRehearsal -State $State -NowMilliseconds $At -Event $Event
        Receive-RehearsalEffects $State
    }

    function Confirm-RehearsalWrite($State, [long]$At, $Write) {
        Send-RehearsalEvent $State $At @{ Kind = 'Persisted'; Id = $Write.Id; Epoch = $Write.Epoch; AttemptId = $Write.AttemptId }
    }

    function Request-RehearsalIntent($State, [long]$At, [string]$Role) {
        Send-RehearsalEvent $State $At @{ Kind = 'Intent'; Role = $Role }
    }

    function New-RehearsalTestState {
        New-CtsPilotRehearsalState -AttemptId $script:RehearsalAttemptId
    }

    function Start-RehearsalAttempt($State) {
        $write = @(Send-RehearsalEvent $State 0 @{ Kind = 'Start' })
        $write.Count | Should -Be 1
        $write[0].Kind | Should -BeExactly 'Write'
        $write[0]
    }

    function Grant-RehearsalServer($State) {
        $attempt = Start-RehearsalAttempt $State
        $null = Confirm-RehearsalWrite $State 1 $attempt
        $write = @(Request-RehearsalIntent $State 2 Server)
        $write.Count | Should -Be 1
        $write[0].Kind | Should -BeExactly 'Write'
        $permit = @(Confirm-RehearsalWrite $State 3 $write[0])
        $permit.Count | Should -Be 1
        $permit[0].Kind | Should -BeExactly 'Permit'
        $permit[0]
    }

    function Use-RehearsalPermit($State, [long]$At, $Permit) {
        Send-RehearsalEvent $State $At @{
            Kind = 'Consume'; Role = $Permit.Role; Id = $Permit.Id; Epoch = $Permit.Epoch; AttemptId = $Permit.AttemptId
        }
    }

    function Invoke-RehearsalFixtureWrite([string]$Path, $Write) {
        $requests = [Collections.Concurrent.BlockingCollection[object]]::new()
        $receipts = [Collections.Concurrent.ConcurrentQueue[object]]::new()
        try {
            $requests.Add($Write)
            $requests.CompleteAdding()
            Invoke-CtsPilotRehearsalWriter -Requests $requests -Receipts $receipts -JournalPath $Path
            $receipts.ToArray()
        }
        finally { $requests.Dispose() }
    }

    function Invoke-BoundedRehearsalHarness([string]$Path, [switch]$SuppressWriteHoldSignal,
        [int]$MillisecondsPerPilotSecond = 12, [string]$HarnessPath = $script:RehearsalHarness) {
        Assert-PilotHarnessCustody
        $evidence = New-PilotHarnessCaseDirectory
        $arguments = '-NoProfile -NonInteractive -File "{0}" -JournalPath "{1}" -MillisecondsPerPilotSecond {2} -HoldWriteKind Client' -f
            $HarnessPath, $Path, $MillisecondsPerPilotSecond
        if ($SuppressWriteHoldSignal) { $arguments += ' -SuppressWriteHoldSignal' }
        $image = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Desktop') { 'powershell.exe' } else { 'pwsh.exe' })
        $start = [Diagnostics.ProcessStartInfo]::new($image, $arguments)
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $child = [Diagnostics.Process]::Start($start)
        $handle = $null
        try {
            $handle = $child.SafeHandle
            $stdout = $child.StandardOutput.ReadToEndAsync()
            $stderr = $child.StandardError.ReadToEndAsync()
            [IO.File]::WriteAllText((Join-Path $evidence 'original-created.txt'),
                [string][CtsPilotHarnessProcess]::Created($handle))
            if (-not $child.WaitForExit(40000)) { throw 'Offline rehearsal failed to exit before its 40-second test bound.' }
            if (-not $stdout.Wait(1000) -or -not $stderr.Wait(1000)) { throw 'Offline rehearsal output did not settle.' }
            [IO.File]::WriteAllText((Join-Path $evidence 'stdout.json'), $stdout.Result)
            [IO.File]::WriteAllText((Join-Path $evidence 'stderr.txt'), $stderr.Result)
            if ($child.ExitCode -ne 0) { throw "Offline rehearsal failed: $($stderr.GetAwaiter().GetResult())" }
            $stdout.GetAwaiter().GetResult() | ConvertFrom-Json -ErrorAction Stop
        }
        finally {
            Complete-PilotHarnessProcess $child $handle $evidence
        }
    }

    function New-DelayedDecisionHarness([string]$FixtureRoot) {
        Assert-PilotHarnessCustody
        $sourceDirectory = Join-Path $FixtureRoot 'src'
        $supportDirectory = Join-Path $FixtureRoot 'support'
        $source = Join-Path $sourceDirectory 'PilotSupervisorRehearsal.ps1'
        $harness = Join-Path $supportDirectory 'Invoke-PilotSupervisorRehearsal.ps1'
        Assert-PilotHarnessScratch $FixtureRoot $source
        Assert-PilotHarnessScratch $FixtureRoot $harness
        $null = [IO.Directory]::CreateDirectory($sourceDirectory)
        $null = [IO.Directory]::CreateDirectory($supportDirectory)
        Copy-PilotHarnessWritableFile $script:RehearsalSource $source $FixtureRoot
        Copy-PilotHarnessWritableFile $script:RehearsalHarness $harness $FixtureRoot
        [IO.File]::AppendAllText($source, [Environment]::NewLine + @'
$script:OriginalRehearsalUpdate = (Get-Command Update-CtsPilotRehearsal -CommandType Function).ScriptBlock
$script:DecisionDelayReceipt = Join-Path $PSScriptRoot 'decision-delay-ms.txt'
function Update-CtsPilotRehearsal {
    param([hashtable]$State, [long]$NowMilliseconds, [hashtable]$Event)
    $before = $State.Outcome
    & $script:OriginalRehearsalUpdate @PSBoundParameters
    if ($before -ceq 'Pending' -and $State.Outcome -ceq 'Unknown') {
        $delay = [Diagnostics.Stopwatch]::StartNew()
        Start-Sleep -Milliseconds 800
        [IO.File]::WriteAllText($script:DecisionDelayReceipt, [string]$delay.ElapsedMilliseconds)
    }
}
'@)
        $harness
    }

    function Test-RehearsalJunctionRefusal([ValidateSet('writer', 'harness')][string]$EntryPoint, [string]$Root) {
        $Root | Should -Match '\A[A-Za-z]:\\'
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Root)).DriveType | Should -Be ([IO.DriveType]::Fixed)
        for ($directory = [IO.DirectoryInfo]::new($Root); $null -ne $directory; $directory = $directory.Parent) {
            [bool]($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) | Should -BeFalse
        }
        $target = Join-Path $Root "$EntryPoint-journal-target"
        $junction = Join-Path $Root "$EntryPoint-journal-junction"
        $null = [IO.Directory]::CreateDirectory($target)
        $actualJournal = Join-Path $target 'redirected.pilot-journal'
        $genesis = New-CtsPilotRehearsalFrame -Kind Genesis
        [IO.File]::WriteAllBytes($actualJournal, $genesis)
        $receipts = @()
        $result = $null
        try {
            $null = New-Item -ItemType Junction -Path $junction -Target $target -ErrorAction Stop
            $presentedJournal = Join-Path $junction 'redirected.pilot-journal'
            if ($EntryPoint -eq 'writer') {
                $state = New-RehearsalTestState
                $receipts = @(Invoke-RehearsalFixtureWrite $presentedJournal (Start-RehearsalAttempt $state))
            }
            else { $result = Invoke-BoundedRehearsalHarness $presentedJournal }
        }
        finally {
            if ([IO.Directory]::Exists($junction) -and
                ([IO.File]::GetAttributes($junction) -band [IO.FileAttributes]::ReparsePoint)) {
                [IO.Directory]::Delete($junction, $false)
            }
        }

        [Convert]::ToBase64String([IO.File]::ReadAllBytes($actualJournal)) | Should -BeExactly ([Convert]::ToBase64String($genesis))
        if ($EntryPoint -eq 'writer') {
            $receipts.Count | Should -Be 1
            $receipts[0].Kind | Should -BeExactly 'PersistFailed'
            $receipts[0].Reason | Should -Match 'reparse point'
            $null = Send-RehearsalEvent $state 1 $receipts[0]
            $state.Outcome | Should -BeExactly 'Blocked'
        }
        else {
            $result.Outcome | Should -BeExactly 'Blocked'
            $result.AbortReason | Should -BeExactly 'PersistenceFailed'
            $result.Server.Consumed | Should -BeFalse
            $result.Client.Consumed | Should -BeFalse
            $failure = @($result.Timeline | Where-Object Kind -eq 'PersistenceFailed')
            $failure.Count | Should -Be 1
            $failure[0].Detail | Should -Match 'reparse point'
        }
    }
}

Describe 'offline pilot supervisor admission' {
    It 'requires a persisted Attempt, then a persisted Server intent before issuing a permit' {
        $state = New-RehearsalTestState
        @(Request-RehearsalIntent $state 0 Server).Count | Should -Be 0
        $attempt = Start-RehearsalAttempt $state
        @(Request-RehearsalIntent $state 1 Server).Count | Should -Be 0
        $attempt.Record | Should -BeExactly 'Attempt'
        @(Confirm-RehearsalWrite $state 2 $attempt | Where-Object Kind -eq 'Permit').Count | Should -Be 0

        $server = @(Request-RehearsalIntent $state 3 Server)
        $server.Count | Should -Be 1
        $server[0].Kind | Should -BeExactly 'Write'
        $server[0].Record | Should -BeExactly 'Server'
        $server[0].Id | Should -Not -Be $attempt.Id
        $permit = @(Confirm-RehearsalWrite $state 4 $server[0])
        $permit.Count | Should -Be 1
        $permit[0].Kind | Should -BeExactly 'Permit'
        $permit[0].Role | Should -BeExactly 'Server'
    }

    It 'does not issue a permit for a stale epoch, wrong receipt or attempt ID, or replayed receipt' {
        $state = New-RehearsalTestState
        $attempt = Start-RehearsalAttempt $state
        $null = Confirm-RehearsalWrite $state 1 $attempt
        $write = @(Request-RehearsalIntent $state 2 Server)[0]
        foreach ($receipt in @(
            @{ Kind = 'Persisted'; Id = $write.Id; Epoch = ([long]$write.Epoch - 1); AttemptId = $write.AttemptId }
            @{ Kind = 'Persisted'; Id = $attempt.Id; Epoch = $write.Epoch; AttemptId = $write.AttemptId }
            @{ Kind = 'Persisted'; Id = $write.Id; Epoch = $write.Epoch; AttemptId = ('b' * 32) }
        )) {
            @(Send-RehearsalEvent $state 3 $receipt | Where-Object Kind -eq 'Permit').Count | Should -Be 0
        }
        @(Confirm-RehearsalWrite $state 4 $write | Where-Object Kind -eq 'Permit').Count | Should -Be 1
        @(Confirm-RehearsalWrite $state 5 $write | Where-Object Kind -eq 'Permit').Count | Should -Be 0
        @(Request-RehearsalIntent $state 6 Server | Where-Object Kind -in @('Write', 'Permit')).Count | Should -Be 0
    }

    It 'suppresses client admission until the consumed server permit reports listener-ready progress' {
        $state = New-RehearsalTestState
        $server = Grant-RehearsalServer $state
        @(Request-RehearsalIntent $state 4 Client).Count | Should -Be 0
        $progress = @{
            Kind = 'Progress'; Role = 'Server'; Id = $server.Id; Epoch = $server.Epoch; AttemptId = $server.AttemptId; Sequence = 1
        }
        $progress.ListenerReady = $true
        $null = Send-RehearsalEvent $state 5 $progress
        @(Request-RehearsalIntent $state 6 Client).Count | Should -Be 0
        $null = Use-RehearsalPermit $state 7 $server
        $progress.ListenerReady = $false
        $null = Send-RehearsalEvent $state 8 $progress
        @(Request-RehearsalIntent $state 9 Client).Count | Should -Be 0
        $progress.Sequence = 2
        $progress.ListenerReady = $true
        $null = Send-RehearsalEvent $state 10 $progress

        $write = @(Request-RehearsalIntent $state 11 Client)
        $write.Count | Should -Be 1
        $write[0].Kind | Should -BeExactly 'Write'
        $write[0].Record | Should -BeExactly 'Client'
        $permit = @(Confirm-RehearsalWrite $state 12 $write[0])
        $permit.Count | Should -Be 1
        $permit[0].Kind | Should -BeExactly 'Permit'
        $permit[0].Role | Should -BeExactly 'Client'

        $progress.Sequence = 3
        $progress.ListenerReady = $false
        $null = Send-RehearsalEvent $state 13 $progress
        $null = Use-RehearsalPermit $state 14 $permit[0]
        $state.Client.Consumed | Should -BeFalse
    }

    It 'rejects wrong-role, wrong-epoch, wrong-attempt and repeated consumption of a valid permit' {
        $state = New-RehearsalTestState
        $permit = Grant-RehearsalServer $state
        foreach ($candidate in @(
            @{ Role = 'Server'; Epoch = ($permit.Epoch + 1); AttemptId = $permit.AttemptId }
            @{ Role = 'Client'; Epoch = $permit.Epoch; AttemptId = $permit.AttemptId }
            @{ Role = 'Server'; Epoch = $permit.Epoch; AttemptId = ('b' * 32) }
        )) {
            $candidate.Kind = 'Consume'
            $candidate.Id = $permit.Id
            $null = Send-RehearsalEvent $state 4 $candidate
        }
        $state.Server.Consumed | Should -BeFalse
        $state.Client.Consumed | Should -BeFalse
        $null = Use-RehearsalPermit $state 6 $permit
        $state.Server.Consumed | Should -BeTrue
        $null = Use-RehearsalPermit $state 7 $permit
        @($state.Timeline | Where-Object Kind -eq 'Consumed').Count | Should -Be 1
        $state.DispatchAt | Should -Be 6
    }

    It 'fences the late receipt for a pending <PendingRecord> write on abort' -ForEach @(
        @{ PendingRecord = 'Attempt' }
        @{ PendingRecord = 'Server' }
        @{ PendingRecord = 'Client' }
    ) {
        $state = New-RehearsalTestState
        if ($PendingRecord -eq 'Client') {
            $server = Grant-RehearsalServer $state
            $null = Use-RehearsalPermit $state 4 $server
            $null = Send-RehearsalEvent $state 5 @{
                Kind = 'Progress'; Role = 'Server'; Id = $server.Id; Epoch = $server.Epoch; AttemptId = $server.AttemptId
                Sequence = 1; ListenerReady = $true
            }
            $write = @(Request-RehearsalIntent $state 6 Client)[0]
        }
        else {
            $write = Start-RehearsalAttempt $state
            if ($PendingRecord -eq 'Server') {
                $null = Confirm-RehearsalWrite $state 1 $write
                $write = @(Request-RehearsalIntent $state 2 Server)[0]
            }
        }
        $write.Record | Should -BeExactly $PendingRecord
        $null = Send-RehearsalEvent $state 7 @{ Kind = 'Abort'; Reason = 'Fixture abort' }
        $state.Epoch | Should -Be ($write.Epoch + 1)
        $state.Status | Should -BeExactly 'Aborted'
        @(Confirm-RehearsalWrite $state 8 $write).Count | Should -Be 0
        @(Send-RehearsalEvent $state 9 @{ Kind = 'Start' }).Count | Should -Be 0
        @(Request-RehearsalIntent $state 10 Server).Count | Should -Be 0
        @(Request-RehearsalIntent $state 11 Client).Count | Should -Be 0
        $state.Client.Permit | Should -BeNullOrEmpty
        if ($PendingRecord -ne 'Client') {
            $state.Server.Permit | Should -BeNullOrEmpty
            $state.Outcome | Should -BeExactly 'Blocked'
        }
    }

    It 'expires arming before accepting a receipt that arrives on the deadline' {
        $state = New-CtsPilotRehearsalState -AttemptId $script:RehearsalAttemptId -LeaseMilliseconds 20
        $attempt = Start-RehearsalAttempt $state
        Update-CtsPilotRehearsal -State $state -NowMilliseconds 19
        $state.Outcome | Should -BeExactly 'Pending'
        @(Confirm-RehearsalWrite $state 20 $attempt).Count | Should -Be 0
        $state.Outcome | Should -BeExactly 'Blocked'
        $state.AbortReason | Should -BeExactly 'ArmingDeadline'
        @(Request-RehearsalIntent $state 21 Server).Count | Should -Be 0
    }
}

Describe 'offline pilot supervisor fixture journal' {
    It 'refuses a journal under a local directory junction through the writer without changing its target' {
        Test-RehearsalJunctionRefusal 'writer' $TestDrive
    }

    It 'refuses a journal under a local directory junction through the harness without changing its target' -Skip:(-not $script:PilotHarnessScratchOptIn) {
        Assert-PilotHarnessCustody
        $caseDir = New-PilotHarnessCaseDirectory
        Test-RehearsalJunctionRefusal 'harness' $caseDir
    }

    It 'fails admission without creating or changing a <Damage> journal' -ForEach @(
        @{ Damage = 'missing' }
        @{ Damage = 'torn Genesis' }
        @{ Damage = 'torn append' }
        @{ Damage = 'corrupt Genesis' }
    ) {
        $path = Join-Path $TestDrive "$Damage.pilot-journal"
        $genesis = New-CtsPilotRehearsalFrame -Kind Genesis
        $bytes = switch ($Damage) {
            'torn Genesis' { $genesis[0..254] }
            'torn append' { $genesis + [byte]1 }
            'corrupt Genesis' { $genesis[255] = $genesis[255] -bxor 1; $genesis }
        }
        if ($Damage -ne 'missing') { [IO.File]::WriteAllBytes($path, [byte[]]$bytes) }
        $state = New-RehearsalTestState
        $write = Start-RehearsalAttempt $state
        $receipts = @(Invoke-RehearsalFixtureWrite $path $write)
        $receipts.Count | Should -Be 1
        $receipts[0].Kind | Should -BeExactly 'PersistFailed'
        $null = Send-RehearsalEvent $state 1 $receipts[0]
        $state.Outcome | Should -BeExactly 'Blocked'
        @(Request-RehearsalIntent $state 2 Server).Count | Should -Be 0
        if ($Damage -eq 'missing') { [IO.File]::Exists($path) | Should -BeFalse }
        else { [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) | Should -BeExactly ([Convert]::ToBase64String([byte[]]$bytes)) }
    }

    It 'fails closed under real exclusive file contention without claiming the fixture' {
        $path = Join-Path $TestDrive 'contended.pilot-journal'
        $genesis = New-CtsPilotRehearsalFrame -Kind Genesis
        [IO.File]::WriteAllBytes($path, $genesis)
        $owner = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        try {
            $state = New-RehearsalTestState
            $receipts = @(Invoke-RehearsalFixtureWrite $path (Start-RehearsalAttempt $state))
            $receipts.Count | Should -Be 1
            $receipts[0].Kind | Should -BeExactly 'PersistFailed'
            @(Send-RehearsalEvent $state 1 $receipts[0]).Count | Should -Be 0
            $state.Outcome | Should -BeExactly 'Blocked'
        }
        finally { $owner.Dispose() }
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) | Should -BeExactly ([Convert]::ToBase64String($genesis))
    }

    It 'blocks a fresh writer and state after a real Attempt claim even under a different attempt ID' {
        $path = Join-Path $TestDrive 'claimed.pilot-journal'
        [IO.File]::WriteAllBytes($path, (New-CtsPilotRehearsalFrame -Kind Genesis))
        $first = New-RehearsalTestState
        $receipts = @(Invoke-RehearsalFixtureWrite $path (Start-RehearsalAttempt $first))
        $receipts.Count | Should -Be 1
        $receipts[0].Kind | Should -BeExactly 'Persisted'
        $null = Send-RehearsalEvent $first 1 $receipts[0]
        @(Request-RehearsalIntent $first 2 Server | Where-Object Record -eq 'Server').Count | Should -Be 1
        $claimed = [IO.File]::ReadAllBytes($path)
        $claimed.Length | Should -Be 512

        $restart = New-CtsPilotRehearsalState -AttemptId ('b' * 32)
        $receipts = @(Invoke-RehearsalFixtureWrite $path (Start-RehearsalAttempt $restart))
        $receipts.Count | Should -Be 1
        $receipts[0].Kind | Should -BeExactly 'PersistFailed'
        $null = Send-RehearsalEvent $restart 1 $receipts[0]
        $restart.Outcome | Should -BeExactly 'Blocked'
        @(Request-RehearsalIntent $restart 2 Server).Count | Should -Be 0
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) | Should -BeExactly ([Convert]::ToBase64String($claimed))
    }
}

Describe 'offline pilot supervisor decision and closeout' {
    It 'does not refresh the progress lease from replayed evidence' {
        $state = New-CtsPilotRehearsalState -AttemptId $script:RehearsalAttemptId -LeaseMilliseconds 20
        $server = Grant-RehearsalServer $state
        $null = Use-RehearsalPermit $state 4 $server
        $progress = @{
            Kind = 'Progress'; Role = 'Server'; Id = $server.Id; Epoch = $server.Epoch; AttemptId = $server.AttemptId; Sequence = 1
        }

        $null = Send-RehearsalEvent $state 5 $progress
        $null = Send-RehearsalEvent $state 24 $progress
        $state.Status | Should -BeExactly 'Active'
        Update-CtsPilotRehearsal -State $state -NowMilliseconds 25
        $state.Status | Should -BeExactly 'Aborted'
        $state.AbortReason | Should -BeExactly 'ServerProgressLost'
    }

    It 'reports Unknown by T+15 and bounds closeout separately at T+25 with <Control> control' -ForEach @(
        @{ Control = 'unavailable'; CanStop = $false }
        @{ Control = 'verified'; CanStop = $true }
    ) {
        $state = New-RehearsalTestState
        $server = Grant-RehearsalServer $state
        $dispatch = 4
        $null = Use-RehearsalPermit $state $dispatch $server
        $progress = @{
            Kind = 'Progress'; Role = 'Server'; Id = $server.Id; Epoch = $server.Epoch; AttemptId = $server.AttemptId; Sequence = 1
        }
        if ($CanStop) { $progress.ControlAvailable = $true }
        $null = Send-RehearsalEvent $state 5 $progress
        $stop = @(Send-RehearsalEvent $state 6 @{ Kind = 'Abort'; Reason = 'Coordinator stalled' } | Where-Object Kind -eq 'StopIntent')
        if ($CanStop) {
            $stop.Count | Should -Be 1
            $stop[0].Role | Should -BeExactly 'Server'
            $null = Send-RehearsalEvent $state 7 @{
                Kind = 'StopReceipt'; Role = 'Server'; Id = $stop[0].Id; Epoch = $stop[0].Epoch; AttemptId = $stop[0].AttemptId
            }
            $state.Server.StopReceipt | Should -BeTrue
        }
        else {
            $stop.Count | Should -Be 0
            $null = Send-RehearsalEvent $state 7 @{
                Kind = 'StopReceipt'; Role = 'Server'; Id = $server.Id; Epoch = $server.Epoch; AttemptId = $server.AttemptId
            }
            $state.Server.StopReceipt | Should -BeFalse
        }
        $state.Server.ExitCode | Should -BeNullOrEmpty
        $wrongExit = @{
            Kind = 'ExitConfirmed'; Role = 'Server'; Id = $server.Id; Epoch = $state.Epoch; AttemptId = $server.AttemptId; ExitCode = 0
        }
        $null = Send-RehearsalEvent $state 8 $wrongExit
        $state.Server.ExitCode | Should -BeNullOrEmpty

        Update-CtsPilotRehearsal -State $state -NowMilliseconds ($dispatch + 15 * 60 * 1000 - 1)
        $state.Outcome | Should -BeExactly 'Pending'
        Update-CtsPilotRehearsal -State $state -NowMilliseconds ($dispatch + 15 * 60 * 1000)
        $state.Outcome | Should -BeExactly 'Unknown'
        $state.CloseoutEnded | Should -BeFalse
        Update-CtsPilotRehearsal -State $state -NowMilliseconds ($dispatch + 25 * 60 * 1000 - 1)
        $state.CloseoutEnded | Should -BeFalse
        Update-CtsPilotRehearsal -State $state -NowMilliseconds ($dispatch + 25 * 60 * 1000)
        $state.CloseoutEnded | Should -BeTrue
        $wrongExit.Epoch = $server.Epoch
        $null = Send-RehearsalEvent $state ($dispatch + 25 * 60 * 1000 + 1) $wrongExit
        $state.Server.ExitCode | Should -BeNullOrEmpty
        $state.Outcome | Should -BeExactly 'Unknown'
    }

    It 'records a matched exit <Timing> without rewriting the settled decision' -ForEach @(
        @{ Timing = 'before the decision'; ExitAt = 6; ExpectedOutcome = 'ExitObserved' }
        @{ Timing = 'during closeout'; ExitAt = (4 + 15 * 60 * 1000 + 1); ExpectedOutcome = 'Unknown' }
    ) {
        $state = New-RehearsalTestState
        $server = Grant-RehearsalServer $state
        $null = Use-RehearsalPermit $state 4 $server
        $null = Send-RehearsalEvent $state 5 @{ Kind = 'Abort'; Reason = 'Coordinator stalled' }
        $decisionAt = 4 + 15 * 60 * 1000
        if ($ExitAt -gt $decisionAt) {
            Update-CtsPilotRehearsal -State $state -NowMilliseconds $decisionAt
            $state.Outcome | Should -BeExactly 'Unknown'
        }
        $null = Send-RehearsalEvent $state $ExitAt @{
            Kind = 'ExitConfirmed'; Role = 'Server'; Id = $server.Id; Epoch = $server.Epoch; AttemptId = $server.AttemptId; ExitCode = 0
        }
        $state.Server.ExitCode | Should -Be 0
        if ($ExitAt -lt $decisionAt) { Update-CtsPilotRehearsal -State $state -NowMilliseconds $decisionAt }
        $state.Outcome | Should -BeExactly $ExpectedOutcome
        $state.CloseoutEnded | Should -BeFalse
    }
}

Describe 'offline pilot supervisor local harness' -Skip:(-not $script:PilotHarnessScratchOptIn) {
    BeforeEach {
        if ($env:CTS_PILOT_INTEGRATED_CUSTODY_BLOCK) { throw 'Earlier integrated actor custody is unconfirmed; no further fixture started.' }
    }

    It 'reaches decision and closeout with <Scenario>' -ForEach @(
        @{ Scenario = 'both holds observed'; SuppressSignal = $false }
        @{ Scenario = 'the writer hold unobserved'; SuppressSignal = $true }
    ) {
        $caseDir = New-PilotHarnessCaseDirectory
        $path = Join-Path $caseDir 'rehearsal.pilot-journal'
        [IO.File]::WriteAllBytes($path, (New-CtsPilotRehearsalFrame -Kind Genesis))

        $scale = 12
        $result = Invoke-BoundedRehearsalHarness $path -SuppressWriteHoldSignal:$SuppressSignal -MillisecondsPerPilotSecond $scale
        $result.Outcome | Should -BeExactly 'Unknown'
        $result.CloseoutEnded | Should -BeTrue
        $result.Server.Consumed | Should -BeTrue
        $result.Server.ExitCode | Should -BeNullOrEmpty
        $result.Client.Consumed | Should -BeFalse
        @($result.Timeline | Where-Object { $_.Kind -eq 'WriteConfirmed' }).Role | Should -Be @('Attempt', 'Server')
        @($result.Timeline | Where-Object { $_.Kind -eq 'WritePending' -and $_.Role -eq 'Client' }).Count | Should -Be 1
        @($result.Timeline | Where-Object { $_.Kind -eq 'Permit' -and $_.Role -eq 'Client' }).Count | Should -Be 0
        ([IO.FileInfo]::new($path)).Length | Should -Be (3 * 256)

        $dispatch = @($result.Timeline | Where-Object Kind -eq 'Consumed')[0].At
        $decision = @($result.Timeline | Where-Object Kind -eq 'Unknown')[0].At
        $closeout = @($result.Timeline | Where-Object Kind -eq 'CloseoutEnded')[0].At
        $result.DispatchAt | Should -Be $dispatch
        $result.ClockFrequency | Should -BeGreaterThan 0
        $result.DispatchMonotonicTicks | Should -BeGreaterThan 0
        $result.DecisionObservation | Should -Not -BeNullOrEmpty
        $result.CloseoutObservation | Should -Not -BeNullOrEmpty
        $wallTolerance = 250
        $roundingSlack = 2
        $tolerance = [Math]::Ceiling($wallTolerance * 1000.0 / $scale)
        $result.DeadlineObservationToleranceMilliseconds | Should -Be $tolerance
        foreach ($checkpoint in @(
            @{ Snapshot = $result.DecisionObservation; Threshold = (15 * 60 * 1000); TimelineAt = $decision }
            @{ Snapshot = $result.CloseoutObservation; Threshold = (25 * 60 * 1000); TimelineAt = $closeout }
        )) {
            $sample = $checkpoint.Snapshot
            $sample.PreviousElapsedMilliseconds | Should -BeLessThan $checkpoint.Threshold
            $sample.ElapsedMilliseconds | Should -BeGreaterOrEqual $checkpoint.Threshold
            $sample.ElapsedMilliseconds | Should -BeLessOrEqual ($checkpoint.Threshold + $tolerance)
            $sample.ElapsedMilliseconds | Should -Be ($checkpoint.TimelineAt - $dispatch)
            $sample.CompletionMonotonicTicks | Should -BeGreaterOrEqual $sample.MonotonicTicks
            $sample.CompletionElapsedMilliseconds | Should -BeGreaterOrEqual $sample.ElapsedMilliseconds
            $sample.CompletionElapsedMilliseconds | Should -BeLessOrEqual ($checkpoint.Threshold + $tolerance)
            $sample.WithinBounds | Should -BeTrue
            $sample.CoordinatorHeld | Should -BeTrue
            $sample.WriteHeld | Should -Be (-not $SuppressSignal)
            $wallMilliseconds = ($sample.MonotonicTicks - $result.DispatchMonotonicTicks) * 1000.0 / $result.ClockFrequency
            $expectedWall = 1000 + ($checkpoint.Threshold - 1000) * $scale / 1000.0
            $wallMilliseconds | Should -BeGreaterOrEqual ($expectedWall - $roundingSlack)
            $wallMilliseconds | Should -BeLessOrEqual ($expectedWall + $wallTolerance + $roundingSlack)
        }
        $result.CloseoutObservation.MonotonicTicks | Should -BeGreaterThan $result.DecisionObservation.MonotonicTicks
        $result.CoordinatorHoldEnteredTicks | Should -BeGreaterThan 0
        $result.CoordinatorHoldEnteredTicks | Should -BeLessOrEqual $result.DecisionObservation.MonotonicTicks
        if ($SuppressSignal) {
            $result.WriteHoldEnteredTicks | Should -BeNullOrEmpty
            $result.BothStalledAtDeadlines | Should -BeFalse
        }
        else {
            $result.WriteHoldEnteredTicks | Should -BeGreaterThan 0
            $result.WriteHoldEnteredTicks | Should -BeLessOrEqual $result.DecisionObservation.MonotonicTicks
            $result.BothStalledAtDeadlines | Should -BeTrue
        }
    }

    It 'rejects an on-time decision sample when reducer completion is late' {
        $fixture = New-PilotHarnessCaseDirectory
        $harness = New-DelayedDecisionHarness $fixture
        $journal = Join-Path $fixture 'late-decision.pilot-journal'
        [IO.File]::WriteAllBytes($journal, (New-CtsPilotRehearsalFrame -Kind Genesis))

        $result = Invoke-BoundedRehearsalHarness $journal -HarnessPath $harness -MillisecondsPerPilotSecond 6
        $decision = $result.DecisionObservation
        $decisionDeadline = 15 * 60 * 1000
        $upperBound = $decisionDeadline + $result.DeadlineObservationToleranceMilliseconds
        $delayMilliseconds = [long][IO.File]::ReadAllText((Join-Path $fixture 'src\decision-delay-ms.txt'))
        $delayMilliseconds | Should -BeGreaterOrEqual 750
        $result.Outcome | Should -BeExactly 'Unknown'
        $decision.PreviousElapsedMilliseconds | Should -BeLessThan $decisionDeadline
        $decision.ElapsedMilliseconds | Should -BeGreaterOrEqual $decisionDeadline
        $decision.ElapsedMilliseconds | Should -BeLessOrEqual $upperBound
        $decision.CoordinatorHeld | Should -BeTrue
        $decision.WriteHeld | Should -BeTrue
        $decision.WithinBounds | Should -BeFalse -Because "the sample was on time but the reducer return was delayed by $delayMilliseconds ms"
        $result.BothStalledAtDeadlines | Should -BeFalse
        $decision.CompletionElapsedMilliseconds | Should -BeGreaterThan $upperBound
        $completionDelay = ($decision.CompletionMonotonicTicks - $decision.MonotonicTicks) * 1000.0 / $result.ClockFrequency
        $completionDelay | Should -BeGreaterOrEqual $delayMilliseconds
        $result.CloseoutObservation.WithinBounds | Should -BeTrue
    }
}
