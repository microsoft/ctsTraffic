#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

Describe 'private offline pilot admission' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '..\offline\PilotOfflineSupervisor.ps1')

        function New-FakeJournal($State = 'Pristine') {
            [pscustomobject]@{
                State = $State
                Claim = $null
                Records = [Collections.Generic.List[object]]::new()
            }
        }

        function New-FakeCoordinator($Journal = (New-FakeJournal), $RunId = [guid]::NewGuid(),
            $Lease = 30000, $ListenerLease = 1000, [switch]$OwnerFencedMock) {
            $bindings = @{}
            foreach ($role in 'Server', 'Client') {
                $bindings[$role] = [CtsPilotOfflineBinding]@{
                    VmId = [guid]::NewGuid(); BootId = [guid]::NewGuid()
                    SpecSha256 = if ($role -eq 'Server') { 'a' * 64 } else { 'b' * 64 }
                }
            }
            [pscustomobject]@{
                Now = 10000
                Journal = $Journal
                Bindings = $bindings
                Owner = New-CtsPilotOfflineOwner -RunId $RunId -Server $bindings.Server -Client $bindings.Client `
                    -LeaseMilliseconds $Lease -ListenerLeaseMilliseconds $ListenerLease -OwnerFencedMock:$OwnerFencedMock
            }
        }

        function Invoke-FakeStep($Fake, [long]$Advance = 0) {
            $Fake.Now += $Advance
            Step-CtsPilotOfflineOwner $Fake.Owner $Fake.Now
            while ($effect = Receive-CtsPilotOfflineEffect $Fake.Owner) { $effect }
        }

        function Get-OneEffect($Effects, $Kind, $Role = 'None') {
            $matches = @($Effects | Where-Object { $_.Kind -eq $Kind -and $_.Role -eq $Role })
            $matches.Count | Should -Be 1 -Because "the coordinator must see one $Kind for $Role"
            $matches[0]
        }

        function New-FakeMessage($Kind, $Envelope, $Overrides = @{}) {
            $record = @{
                Kind = $Kind; Record = $Envelope.Kind
                StoreId = $Envelope.StoreId; RunId = $Envelope.RunId; AttemptId = $Envelope.AttemptId
                Epoch = $Envelope.Epoch; Role = $Envelope.Role; Binding = $Envelope.Binding
                Id = $Envelope.Id; ParentId = $Envelope.ParentId
            }
            foreach ($key in $Overrides.Keys) {
                if ($key -ne 'ObservedAtMilliseconds') { $record[$key] = $Overrides[$key] }
            }
            $message = [CtsPilotOfflineMessage]$record
            if ($Kind -in 'ConsumeDispatch', 'ConsumeFinalStart' -and
                $message.PSObject.Properties['ReadyToken'] -and $Envelope.PSObject.Properties['ReadyToken']) {
                $message.ReadyToken = $Envelope.ReadyToken
            }
            $message
        }

        function Send-FakeMessage($Fake, $Kind, $Envelope, $Overrides = @{}) {
            $message = New-FakeMessage $Kind $Envelope $Overrides
            if ($Kind -in 'Progress', 'ListenerReady' -and $message.PSObject.Properties['HasObservationTime']) {
                $message.HasObservationTime = $true
                $message.ObservedAtMilliseconds = if ($Overrides.ContainsKey('ObservedAtMilliseconds')) {
                    $Overrides.ObservedAtMilliseconds
                }
                else { $Fake.Now }
            }
            Send-CtsPilotOfflineMessage $Fake.Owner $message | Should -BeTrue
        }

        function Complete-FakeWrite($Fake, $Request) {
            $journal = $Fake.Journal
            if ($Request.Kind -eq 'ClaimPristine') {
                if ($journal.State -eq 'Pristine' -and !$journal.Claim -and !$journal.Records.Count) {
                    $journal.Claim = $Request
                    Send-FakeMessage $Fake PristineClaimed $Request
                }
                else { Send-FakeMessage $Fake JournalRejected $Request }
                return
            }
            $Request.AttemptId | Should -Be $journal.Claim.AttemptId
            $Request.StoreId | Should -Be $journal.Claim.StoreId
            $journal.Records.Add($Request)
            Send-FakeMessage $Fake FlushReadBack $Request
        }

        function Initialize-FakeRun($Fake) {
            $claim = Get-OneEffect @(Invoke-FakeStep $Fake) ClaimPristine
            Complete-FakeWrite $Fake $claim
            $write = Get-OneEffect @(Invoke-FakeStep $Fake) PersistAttempt
            Complete-FakeWrite $Fake $write
            @(Invoke-FakeStep $Fake).Count | Should -Be 0
            $claim
        }

        function Submit-FakeRole($Fake, $Claim, $Role) {
            Send-FakeMessage $Fake RequestDispatch $Claim @{ Role = $Role; Binding = $Fake.Bindings[$Role] }
            $write = Get-OneEffect @(Invoke-FakeStep $Fake) PersistDispatch $Role
            Complete-FakeWrite $Fake $write
            $ready = Get-OneEffect @(Invoke-FakeStep $Fake) DispatchReady $Role
            Send-FakeMessage $Fake ConsumeDispatch $ready
            Get-OneEffect @(Invoke-FakeStep $Fake) SubmitMock $Role
        }

        function Start-FakeRole($Fake, $Submit) {
            $role = [string]$Submit.Role
            Send-FakeMessage $Fake RequestFinalStart $Submit @{ ParentId = $Submit.Id }
            $write = Get-OneEffect @(Invoke-FakeStep $Fake) PersistFinalStart $role
            Complete-FakeWrite $Fake $write
            $ready = Get-OneEffect @(Invoke-FakeStep $Fake) FinalStartReady $role
            Send-FakeMessage $Fake ConsumeFinalStart $ready
            Get-OneEffect @(Invoke-FakeStep $Fake) StartMockChild $role
        }

        function New-FakeProcessObservation($Sequence = 1) {
            @{
                Sequence = $Sequence; GuardianId = [guid]::NewGuid(); ChildId = [guid]::NewGuid()
            }
        }
    }

    Context 'deterministic owner-side fence' {
        BeforeAll {
            function Invoke-FenceStep($Fake, [long]$Advance = 1) {
                $Fake.Now += $Advance
                @(Step-CtsPilotOfflineOwner $Fake.Owner $Fake.Now).Count | Should -Be 0
                while ($effect = Receive-CtsPilotOfflineEffect $Fake.Owner) {
                    $effect.ReadyToken | Should -Be ([guid]::Empty)
                    @('DispatchReady', 'FinalStartReady', 'SubmitMock', 'StartMockChild') | Should -Not -Contain ([string]$effect.Kind)
                    $effect
                }
            }

            function Assert-FenceEvidence($Effects, $Kind, $Intent) {
                @($Effects).Count | Should -Be 1
                $effect = Get-OneEffect $Effects $Kind $Intent.Role
                foreach ($field in 'StoreId', 'RunId', 'AttemptId', 'Epoch', 'Id', 'ParentId') {
                    $effect.$field | Should -Be $Intent.$field -Because "the evidence must identify the same reservation ($field)"
                }
                if ($null -ne $Intent.Binding) {
                    $effect.Binding.VmId | Should -Be $Intent.Binding.VmId
                    $effect.Binding.BootId | Should -Be $Intent.Binding.BootId
                    $effect.Binding.SpecSha256 | Should -BeExactly $Intent.Binding.SpecSha256
                }
                if ($Kind -eq 'JournalAcknowledged') { $effect.Detail | Should -BeExactly ([string]$Intent.Kind) }
                $effect
            }

            function Initialize-FencedRun($Fake) {
                $claim = Get-OneEffect @(Invoke-FenceStep $Fake) ClaimPristine
                Complete-FakeWrite $Fake $claim
                $attempt = Get-OneEffect @(Invoke-FenceStep $Fake) PersistAttempt
                Complete-FakeWrite $Fake $attempt
                $null = Assert-FenceEvidence @(Invoke-FenceStep $Fake) JournalAcknowledged $attempt
                $claim
            }

            function Request-FencedDispatch($Fake, $Claim, $Role) {
                Send-FakeMessage $Fake RequestDispatch $Claim @{ Role = $Role; Binding = $Fake.Bindings[$Role] }
                Get-OneEffect @(Invoke-FenceStep $Fake) PersistDispatch $Role
            }

            function Request-FencedStart($Fake, $Dispatch) {
                Send-FakeMessage $Fake RequestFinalStart $Dispatch @{ ParentId = $Dispatch.Id }
                Get-OneEffect @(Invoke-FenceStep $Fake) PersistFinalStart $Dispatch.Role
            }

            function Acknowledge-FencedIntent($Fake, $Intent) {
                # The adapter is in-memory: the receipt is not a storage durability measurement.
                Complete-FakeWrite $Fake $Intent
                $record = Assert-FenceEvidence @(Invoke-FenceStep $Fake) JournalAcknowledged $Intent
                $record.ChildId | Should -Be ([guid]::Empty)
                $record.GuardianId | Should -Be ([guid]::Empty)
                $record
            }

            function Complete-FencedAction($Fake, $Intent, $Action) {
                $null = Acknowledge-FencedIntent $Fake $Intent
                Assert-FenceEvidence @(Invoke-FenceStep $Fake) $Action $Intent
            }

            function New-FencedObservation($Start, $Sequence = 1) {
                @{ GuardianId = $Start.GuardianId; ChildId = $Start.ChildId; Sequence = $Sequence }
            }

            function Assert-NoFencedStart($Fake, $Role) {
                $Fake.Owner.$Role.FinalReleased | Should -BeFalse
                $Fake.Owner.$Role.GuardianId | Should -Be ([guid]::Empty)
                $Fake.Owner.$Role.ChildId | Should -Be ([guid]::Empty)
                $Fake.Owner.$Role.Exited | Should -BeFalse
            }
        }

        It 'records intent, exact receipt, one later local action and independently observed exit for both roles' {
            $fake = New-FakeCoordinator -OwnerFencedMock
            $claim = Initialize-FencedRun $fake
            foreach ($role in 'Server', 'Client') {
                $dispatch = Request-FencedDispatch $fake $claim $role
                Send-FakeMessage $fake ConsumeDispatch $dispatch
                @(Invoke-FenceStep $fake).Count | Should -Be 0
                $null = Acknowledge-FencedIntent $fake $dispatch
                $fake.Owner.$role.Submitted | Should -BeFalse
                Send-FakeMessage $fake FlushReadBack $dispatch
                Send-FakeMessage $fake ConsumeDispatch $dispatch
                $submitted = Assert-FenceEvidence @(Invoke-FenceStep $fake) MockDispatchRecorded $dispatch
                $fake.Owner.$role.Submitted | Should -BeTrue
                if ($role -eq 'Server') { $fake.Owner.DispatchAt | Should -Be $submitted.NowMilliseconds }

                $intent = Request-FencedStart $fake $submitted
                $intent.ParentId | Should -Be $dispatch.Id
                $intent.Id | Should -Not -Be $dispatch.Id
                Send-FakeMessage $fake ConsumeFinalStart $intent
                @(Invoke-FenceStep $fake).Count | Should -Be 0
                Assert-NoFencedStart $fake $role
                $ack = Acknowledge-FencedIntent $fake $intent
                Assert-NoFencedStart $fake $role

                Send-FakeMessage $fake FlushReadBack $intent
                Send-FakeMessage $fake ConsumeFinalStart $intent
                $start = Assert-FenceEvidence @(Invoke-FenceStep $fake) MockStartRecorded $intent
                $start.NowMilliseconds | Should -BeGreaterThan $ack.NowMilliseconds
                $start.GuardianId | Should -Not -Be ([guid]::Empty)
                $start.ChildId | Should -Not -Be ([guid]::Empty)
                $fake.Owner.$role.FinalReleased | Should -BeTrue
                $fake.Owner.$role.Exited | Should -BeFalse
                $start.ExitCode | Should -BeNullOrEmpty

                $wrongExit = New-FencedObservation $start
                $wrongExit.ExitCode = 7
                $wrongExit.ChildId = [guid]::NewGuid()
                Send-FakeMessage $fake ExitConfirmed $start $wrongExit
                Send-FakeMessage $fake FlushReadBack $intent
                Send-FakeMessage $fake ConsumeFinalStart $intent
                Send-FakeMessage $fake RequestFinalStart $intent
                @(Invoke-FenceStep $fake).Count | Should -Be 0
                $fake.Owner.$role.Exited | Should -BeFalse

                if ($role -eq 'Server') {
                    Send-FakeMessage $fake ListenerReady $start (New-FencedObservation $start)
                    @(Invoke-FenceStep $fake).Count | Should -Be 0
                    $server = $start
                }
                else {
                    $client = $start
                }
            }

            foreach ($start in $client, $server) {
                $exit = New-FencedObservation $start 2
                $exit.ExitCode = 7
                Send-FakeMessage $fake ExitConfirmed $start $exit
                $observed = Assert-FenceEvidence @(Invoke-FenceStep $fake) ExitObserved $start
                $observed.ExitCode | Should -Be 7
                $observed.GuardianId | Should -Be $start.GuardianId
                $observed.ChildId | Should -Be $start.ChildId
                Send-FakeMessage $fake ExitConfirmed $start $exit
                @(Invoke-FenceStep $fake).Count | Should -Be 0
            }
        }

        It 'rejects each uncorrelated final-start receipt without spending the valid reservation' {
            $fake = New-FakeCoordinator -OwnerFencedMock
            $claim = Initialize-FencedRun $fake
            $submit = Complete-FencedAction $fake (Request-FencedDispatch $fake $claim Server) MockDispatchRecorded
            $intent = Request-FencedStart $fake $submit
            $wrongBinding = [CtsPilotOfflineBinding]@{
                VmId = $intent.Binding.VmId; BootId = [guid]::NewGuid(); SpecSha256 = $intent.Binding.SpecSha256
            }

            foreach ($change in @(
                @{ Id = [guid]::NewGuid() }
                @{ ParentId = [guid]::NewGuid() }
                @{ Binding = $wrongBinding }
                @{ Epoch = $intent.Epoch + 1 }
            )) {
                Send-FakeMessage $fake FlushReadBack $intent $change
                @(Invoke-FenceStep $fake).Count | Should -Be 0 -Because "only $($change.Keys) differs from the valid receipt"
                @(Invoke-FenceStep $fake).Count | Should -Be 0
                Assert-NoFencedStart $fake Server
            }

            $null = Complete-FencedAction $fake $intent MockStartRecorded
        }

        It 'cannot spend an acknowledged server final-start after <Scenario>' -ForEach @(
            @{ Scenario = 'latched loss'; Reason = 'RequiredControlLost' }
            @{ Scenario = 'progress lease equality'; Reason = 'ProgressDeadline' }
            @{ Scenario = 'regressing clock'; Reason = 'InvalidMonotonicTime' }
            @{ Scenario = 'changed reservation epoch'; Reason = 'ReservationEpochChanged' }
        ) {
            $fake = New-FakeCoordinator -OwnerFencedMock -Lease 20
            $claim = Initialize-FencedRun $fake
            $submit = Complete-FencedAction $fake (Request-FencedDispatch $fake $claim Server) MockDispatchRecorded
            $intent = Request-FencedStart $fake $submit
            $null = Acknowledge-FencedIntent $fake $intent
            Assert-NoFencedStart $fake Server

            $advance = 1
            switch ($Scenario) {
                'latched loss' { Send-FakeMessage $fake Loss $claim }
                'progress lease equality' {
                    # The pending write is newer, so its journal lease has not expired.
                    $advance = ($submit.NowMilliseconds + 20) - $fake.Now
                }
                'regressing clock' { $advance = -1 }
                'changed reservation epoch' { $fake.Owner.Epoch++ }
            }
            $effects = @(Invoke-FenceStep $fake $advance)
            (Get-OneEffect $effects PreserveEvidence Server).Detail | Should -BeExactly $Reason
            $effects.Kind | Should -Not -Contain 'MockStartRecorded'
            Assert-NoFencedStart $fake Server

            Send-FakeMessage $fake FlushReadBack $intent
            Send-FakeMessage $fake ConsumeFinalStart $intent
            Send-FakeMessage $fake RequestFinalStart $intent
            @(Invoke-FenceStep $fake 2).Count | Should -Be 0
            Assert-NoFencedStart $fake Server
        }

        It 'cannot spend acknowledged client <Boundary> with <Scenario> at the later fence' -ForEach @(
            @{ Boundary = 'dispatch'; Scenario = 'stale listener'; Reason = 'ListenerUnavailableAtFence' }
            @{ Boundary = 'final-start'; Scenario = 'stale listener'; Reason = 'ListenerUnavailableAtFence' }
            @{ Boundary = 'final-start'; Scenario = 'wrong server child identity'; Reason = 'ServerControlLost' }
        ) {
            $fake = New-FakeCoordinator -OwnerFencedMock -ListenerLease 10
            $claim = Initialize-FencedRun $fake
            $serverSubmit = Complete-FencedAction $fake (Request-FencedDispatch $fake $claim Server) MockDispatchRecorded
            $server = Complete-FencedAction $fake (Request-FencedStart $fake $serverSubmit) MockStartRecorded
            $listenerAt = $fake.Now
            Send-FakeMessage $fake ListenerReady $server (New-FencedObservation $server)
            @(Invoke-FenceStep $fake).Count | Should -Be 0

            $intent = Request-FencedDispatch $fake $claim Client
            $consume = 'ConsumeDispatch'
            $request = 'RequestDispatch'
            if ($Boundary -eq 'final-start') {
                $submit = Complete-FencedAction $fake $intent MockDispatchRecorded
                $intent = Request-FencedStart $fake $submit
                $consume = 'ConsumeFinalStart'
                $request = 'RequestFinalStart'
            }
            $null = Acknowledge-FencedIntent $fake $intent
            Assert-NoFencedStart $fake Client
            $advance = ($listenerAt + 10) - $fake.Now
            if ($Scenario -eq 'wrong server child identity') {
                $observation = New-FencedObservation $server 2
                $observation.ChildId = [guid]::NewGuid()
                Send-FakeMessage $fake ListenerReady $server $observation
                $advance = 1
            }
            $effects = @(Invoke-FenceStep $fake $advance)
            (Get-OneEffect $effects PreserveEvidence Server).Detail | Should -BeExactly $Reason
            $effects.Kind | Should -Not -Contain 'MockDispatchRecorded'
            $effects.Kind | Should -Not -Contain 'MockStartRecorded'
            $fake.Owner.Client.Submitted | Should -Be ($Boundary -eq 'final-start')
            Assert-NoFencedStart $fake Client

            Send-FakeMessage $fake ListenerReady $server (New-FencedObservation $server 2)
            Send-FakeMessage $fake FlushReadBack $intent
            Send-FakeMessage $fake $consume $intent
            Send-FakeMessage $fake $request $intent
            @(Invoke-FenceStep $fake).Count | Should -Be 0
            Assert-NoFencedStart $fake Client
        }

        It 'retains only intent and receipt evidence when the owner is discarded before its next step' {
            $fake = New-FakeCoordinator -OwnerFencedMock
            $claim = Initialize-FencedRun $fake
            $submit = Complete-FencedAction $fake (Request-FencedDispatch $fake $claim Server) MockDispatchRecorded
            $intent = Request-FencedStart $fake $submit
            $journal = $fake.Journal
            $receipt = Acknowledge-FencedIntent $fake $intent
            Assert-NoFencedStart $fake Server
            $fake.Owner.Effects.Count | Should -Be 0

            # Model pre-action interruption by never stepping this owner again.
            $fake.Owner = $null
            $journal.Records.Count | Should -Be 3
            $journal.Records[2].Kind | Should -Be 'PersistFinalStart'
            $journal.Records[2].Id | Should -Be $receipt.Id
            $receipt.Kind | Should -Be 'JournalAcknowledged'
            $receipt.ExitCode | Should -BeNullOrEmpty
        }
    }

    It 'does not dispatch when the journal never answers the initial claim' {
        $fake = New-FakeCoordinator -Lease 30
        $claim = Get-OneEffect @(Invoke-FakeStep $fake) ClaimPristine
        Send-FakeMessage $fake RequestDispatch $claim @{ Role = 'Server'; Binding = $fake.Bindings.Server }
        @(Invoke-FakeStep $fake 29).Count | Should -Be 0
        @(Invoke-FakeStep $fake 1).Count | Should -Be 0
        Send-CtsPilotOfflineMessage $fake.Owner (New-FakeMessage PristineClaimed $claim) | Should -BeFalse
    }

    It 'does not release on an uncorrelated readback or a matching readback at the journal deadline' {
        $fake = New-FakeCoordinator -Lease 30
        $claim = Initialize-FakeRun $fake
        Send-FakeMessage $fake RequestDispatch $claim @{ Role = 'Server'; Binding = $fake.Bindings.Server }
        $write = Get-OneEffect @(Invoke-FakeStep $fake) PersistDispatch Server
        Send-FakeMessage $fake FlushReadBack $write @{ Id = [guid]::NewGuid() }
        @(Invoke-FakeStep $fake 29).Count | Should -Be 0
        Complete-FakeWrite $fake $write
        Send-FakeMessage $fake ConsumeDispatch $write
        @(Invoke-FakeStep $fake 1).Count | Should -Be 0
        Send-CtsPilotOfflineMessage $fake.Owner (New-FakeMessage FlushReadBack $write) | Should -BeFalse
    }

    It 'honors control loss ahead of queued matching readback and consume' {
        $fake = New-FakeCoordinator
        $claim = Initialize-FakeRun $fake
        $submit = Submit-FakeRole $fake $claim Server
        Send-FakeMessage $fake RequestFinalStart $submit @{ ParentId = $submit.Id }
        $write = Get-OneEffect @(Invoke-FakeStep $fake) PersistFinalStart Server
        Complete-FakeWrite $fake $write
        Send-FakeMessage $fake ConsumeFinalStart $write
        Send-FakeMessage $fake Loss $submit
        $effects = @(Invoke-FakeStep $fake)
        $effects.Kind | Should -Not -Contain 'FinalStartReady'
        $effects.Kind | Should -Not -Contain 'StartMockChild'
        (Get-OneEffect $effects StopUnavailable Server).Detail | Should -Be 'ServerControlLost'
        (Get-OneEffect $effects PreserveEvidence Server).Id | Should -Be $submit.Id
        @(Invoke-FakeStep $fake 1).Count | Should -Be 0
    }

    It 'rejects a second owner sharing the same journal (<Situation>)' -ForEach @(
        @{ Situation = 'outstanding exclusive claim'; Initial = 'Pristine'; Persist = $false }
        @{ Situation = 'persisted admission after restart'; Initial = 'Pristine'; Persist = $true }
        @{ Situation = 'corrupt/unproven pristine state'; Initial = 'Corrupt'; Persist = $false }
    ) {
        $journal = New-FakeJournal $Initial
        $first = New-FakeCoordinator -Journal $journal
        $firstClaim = Get-OneEffect @(Invoke-FakeStep $first) ClaimPristine
        Complete-FakeWrite $first $firstClaim
        if ($Persist) {
            $attempt = Get-OneEffect @(Invoke-FakeStep $first) PersistAttempt
            Complete-FakeWrite $first $attempt
            $null = Invoke-FakeStep $first
            $null = Submit-FakeRole $first $firstClaim Server
            # Simulate the volatile adapter claim disappearing without erasing the persisted records.
            $journal.Claim = $null
        }
        else { $null = Invoke-FakeStep $first }
        $recordCount = $journal.Records.Count
        $next = New-FakeCoordinator -Journal $journal
        $nextClaim = Get-OneEffect @(Invoke-FakeStep $next) ClaimPristine
        $nextClaim.StoreId | Should -Be $firstClaim.StoreId
        $nextClaim.AttemptId | Should -Not -Be $firstClaim.AttemptId
        # A previous claim reply must not qualify even if relayed with this run and request ID.
        Send-FakeMessage $next PristineClaimed $nextClaim @{ AttemptId = $firstClaim.AttemptId }
        @(Invoke-FakeStep $next).Count | Should -Be 0
        Complete-FakeWrite $next $nextClaim
        Send-FakeMessage $next RequestDispatch $nextClaim @{ Role = 'Server'; Binding = $next.Bindings.Server }
        @(Invoke-FakeStep $next).Count | Should -Be 0
        $journal.Records.Count | Should -Be $recordCount
        Send-CtsPilotOfflineMessage $next.Owner (New-FakeMessage PristineClaimed $nextClaim) | Should -BeFalse
    }

    It 'requires independent durable and one-shot release boundaries for both roles' {
        $fake = New-FakeCoordinator
        $claim = Initialize-FakeRun $fake
        Send-FakeMessage $fake RequestDispatch $claim @{ Role = 'Client'; Binding = $fake.Bindings.Client }
        @(Invoke-FakeStep $fake).Count | Should -Be 0
        foreach ($role in 'Server', 'Client') {
            Send-FakeMessage $fake RequestDispatch $claim @{ Role = $role; Binding = $fake.Bindings[$role] }
            $dispatch = Get-OneEffect @(Invoke-FakeStep $fake) PersistDispatch $role
            Send-FakeMessage $fake ConsumeDispatch $dispatch
            @(Invoke-FakeStep $fake).Count | Should -Be 0
            Complete-FakeWrite $fake $dispatch
            $effects = @(Invoke-FakeStep $fake)
            $effects.Count | Should -Be 1
            $ready = Get-OneEffect $effects DispatchReady $role
            Send-FakeMessage $fake RequestFinalStart $ready @{ ParentId = $ready.Id }
            @(Invoke-FakeStep $fake).Count | Should -Be 0
            1..2 | ForEach-Object { Send-FakeMessage $fake ConsumeDispatch $ready }
            $effects = @(Invoke-FakeStep $fake)
            $effects.Count | Should -Be 1
            $submit = Get-OneEffect $effects SubmitMock $role
            Send-FakeMessage $fake RequestFinalStart $submit @{ ParentId = [guid]::NewGuid() }
            @(Invoke-FakeStep $fake).Count | Should -Be 0
            Send-FakeMessage $fake RequestFinalStart $submit @{ ParentId = $submit.Id }
            $start = Get-OneEffect @(Invoke-FakeStep $fake) PersistFinalStart $role
            Send-FakeMessage $fake ConsumeFinalStart $start
            @(Invoke-FakeStep $fake).Count | Should -Be 0
            Complete-FakeWrite $fake $start
            $effects = @(Invoke-FakeStep $fake)
            $effects.Count | Should -Be 1
            $armed = Get-OneEffect $effects FinalStartReady $role
            Send-FakeMessage $fake ConsumeFinalStart $armed @{ ParentId = [guid]::NewGuid() }
            @(Invoke-FakeStep $fake).Count | Should -Be 0
            1..2 | ForEach-Object { Send-FakeMessage $fake ConsumeFinalStart $armed }
            $effects = @(Invoke-FakeStep $fake)
            $effects.Count | Should -Be 1
            $child = Get-OneEffect $effects StartMockChild $role
            $child.ParentId | Should -Be $submit.Id
            Send-FakeMessage $fake RequestDispatch $claim @{ Role = $role; Binding = $fake.Bindings[$role] }
            Send-FakeMessage $fake RequestFinalStart $submit @{ ParentId = $submit.Id }
            Send-FakeMessage $fake FlushReadBack $dispatch
            Send-FakeMessage $fake FlushReadBack $start
            @(Invoke-FakeStep $fake).Count | Should -Be 0
            if ($role -eq 'Server') {
                Send-FakeMessage $fake ListenerReady $child (New-FakeProcessObservation)
                @(Invoke-FakeStep $fake).Count | Should -Be 0
            }
        }
    }

    It 'requires fresh server listener evidence to release either client reservation' {
        $fake = New-FakeCoordinator -ListenerLease 100
        $claim = Initialize-FakeRun $fake
        $server = Start-FakeRole $fake (Submit-FakeRole $fake $claim Server)
        $listener = New-FakeProcessObservation
        Send-FakeMessage $fake ListenerReady $server $listener
        Send-FakeMessage $fake RequestDispatch $claim @{ Role = 'Client'; Binding = $fake.Bindings.Client }
        $write = Get-OneEffect @(Invoke-FakeStep $fake) PersistDispatch Client
        Complete-FakeWrite $fake $write
        $dispatch = Get-OneEffect @(Invoke-FakeStep $fake 99) DispatchReady Client
        Send-FakeMessage $fake ConsumeDispatch $dispatch
        @(Invoke-FakeStep $fake 1).Count | Should -Be 0
        Send-FakeMessage $fake ListenerReady $server $listener
        Send-FakeMessage $fake ConsumeDispatch $dispatch
        @(Invoke-FakeStep $fake).Count | Should -Be 0
        $listener.Sequence++
        Send-FakeMessage $fake ListenerReady $server $listener
        Send-FakeMessage $fake ConsumeDispatch $dispatch
        $submit = Get-OneEffect @(Invoke-FakeStep $fake) SubmitMock Client
        Send-FakeMessage $fake RequestFinalStart $submit @{ ParentId = $submit.Id }
        $write = Get-OneEffect @(Invoke-FakeStep $fake) PersistFinalStart Client
        Complete-FakeWrite $fake $write
        $ready = Get-OneEffect @(Invoke-FakeStep $fake 99) FinalStartReady Client
        Send-FakeMessage $fake ConsumeFinalStart $ready
        @(Invoke-FakeStep $fake 1).Count | Should -Be 0
        $listener.Sequence++
        Send-FakeMessage $fake ListenerReady $server $listener
        Send-FakeMessage $fake ConsumeFinalStart $ready
        $null = Get-OneEffect @(Invoke-FakeStep $fake) StartMockChild Client
    }

    It 'decides at minute 15 and ends at minute 25 while the external journal is silent' {
        $fake = New-FakeCoordinator -Lease 899999
        $claim = Initialize-FakeRun $fake
        $null = Invoke-FakeStep $fake 17000
        $submit = Submit-FakeRole $fake $claim Server
        $origin = $fake.Now
        Send-FakeMessage $fake RequestFinalStart $submit @{ ParentId = $submit.Id }
        $write = Get-OneEffect @(Invoke-FakeStep $fake) PersistFinalStart Server
        $effects = @(Invoke-FakeStep $fake 899999)
        $effects.Kind | Should -Not -Contain 'Decision'
        (Get-OneEffect $effects StopUnavailable Server).Detail | Should -Be 'JournalDeadline'
        (Get-OneEffect $effects PreserveEvidence Server).Id | Should -Be $submit.Id
        Complete-FakeWrite $fake $write
        $effects = @(Invoke-FakeStep $fake 1)
        $effects.Count | Should -Be 1
        $decision = Get-OneEffect $effects Decision
        $decision.Detail | Should -Be 'Unknown'
        $decision.NowMilliseconds | Should -Be ($origin + 900000)
        @(Invoke-FakeStep $fake 599999).Count | Should -Be 0
        $closeout = Get-OneEffect @(Invoke-FakeStep $fake 1) CloseoutEnded
        $closeout.NowMilliseconds | Should -Be ($origin + 1500000)
        $closeout.Detail | Should -Be 'Unknown'
    }

    It 'preserves stop uncertainty and records late positive exit without rewriting the decision' {
        $fake = New-FakeCoordinator -Lease 899999
        $claim = Initialize-FakeRun $fake
        $server = Start-FakeRole $fake (Submit-FakeRole $fake $claim Server)
        $identity = New-FakeProcessObservation
        $identity.ExitCode = 0
        Send-FakeMessage $fake ExitConfirmed $server $identity
        @(Invoke-FakeStep $fake 1).Count | Should -Be 0
        $null = Invoke-FakeStep $fake 1
        Send-FakeMessage $fake Progress $server $identity
        @(Invoke-FakeStep $fake).Count | Should -Be 0
        $identity.Sequence++
        $wrongChild = $identity.Clone()
        $wrongChild.ChildId = [guid]::NewGuid()
        Send-FakeMessage $fake ExitConfirmed $server $wrongChild
        $noExitCode = $identity.Clone()
        $noExitCode.Remove('ExitCode')
        Send-FakeMessage $fake ExitConfirmed $server $noExitCode
        @(Invoke-FakeStep $fake 899997).Count | Should -Be 0
        $effects = @(Invoke-FakeStep $fake 1)
        (Get-OneEffect $effects StopIntent Server).GuardianId | Should -Be $identity.GuardianId
        (Get-OneEffect $effects PreserveEvidence Server).Id | Should -Be $server.ParentId
        (Get-OneEffect $effects Decision).Detail | Should -Be 'StopUnknown'
        $effects.Kind | Should -Not -Contain 'ExitObserved'
        Send-FakeMessage $fake ExitConfirmed $server $identity
        $effects = @(Invoke-FakeStep $fake 1)
        $effects.Count | Should -Be 1
        (Get-OneEffect $effects ExitObserved Server).ExitCode | Should -Be 0
        (Get-OneEffect @(Invoke-FakeStep $fake 599999) CloseoutEnded).Detail | Should -Be 'StopUnknown'
    }

    It 'does not refresh an expired listener observation just because it has been dequeued [BH-01/V-01]' {
        $fake = New-FakeCoordinator -ListenerLease 100
        $claim = Initialize-FakeRun $fake
        $server = Start-FakeRole $fake (Submit-FakeRole $fake $claim Server)
        $listener = New-FakeProcessObservation
        $client = @{ Role = 'Client'; Binding = $fake.Bindings.Client }
        Send-FakeMessage $fake ListenerReady $server $listener
        Send-FakeMessage $fake RequestDispatch $claim $client
        @(Invoke-FakeStep $fake 100).Count | Should -Be 0 -Because 'the listener is already 100 ms old'

        $listener.Sequence++
        Send-FakeMessage $fake ListenerReady $server $listener
        Send-FakeMessage $fake RequestDispatch $claim $client
        $null = Get-OneEffect @(Invoke-FakeStep $fake 1) PersistDispatch Client
    }

    It 'expires delayed progress at the observed time plus the lease and cannot revive at the tie [BH-01/V-01]' {
        $fake = New-FakeCoordinator -Lease 100
        $claim = Initialize-FakeRun $fake
        $server = Start-FakeRole $fake (Submit-FakeRole $fake $claim Server)
        $observed = New-FakeProcessObservation
        $observed.ObservedAtMilliseconds = $fake.Now + 40
        $null = Invoke-FakeStep $fake 40
        Send-FakeMessage $fake Progress $server $observed
        @(Invoke-FakeStep $fake 40).Count | Should -Be 0
        @(Invoke-FakeStep $fake 59).Count | Should -Be 0 -Because 'delayed progress still extends the original lease'

        $observed.Sequence++
        $observed.ObservedAtMilliseconds = $fake.Now + 1
        Send-FakeMessage $fake Progress $server $observed
        $expired = Get-OneEffect @(Invoke-FakeStep $fake 1) StopUnavailable Server
        $expired.Detail | Should -Be 'ProgressDeadline'
        $expired.NowMilliseconds | Should -Be ($observed.ObservedAtMilliseconds)
        $client = @{ Role = 'Client'; Binding = $fake.Bindings.Client }
        $observed.Sequence++
        Send-FakeMessage $fake ListenerReady $server $observed
        Send-FakeMessage $fake RequestDispatch $claim $client
        @(Invoke-FakeStep $fake 1).Count | Should -Be 0
    }

    It 'rejects a consume made from a persistence request before the coordinator sees <Ready> [BH-02]' -ForEach @(
        @{ Persist = 'PersistDispatch'; Ready = 'DispatchReady'; Consume = 'ConsumeDispatch'; Release = 'SubmitMock' }
        @{ Persist = 'PersistFinalStart'; Ready = 'FinalStartReady'; Consume = 'ConsumeFinalStart'; Release = 'StartMockChild' }
    ) {
        $fake = New-FakeCoordinator
        $claim = Initialize-FakeRun $fake
        if ($Persist -eq 'PersistDispatch') {
            Send-FakeMessage $fake RequestDispatch $claim @{ Role = 'Server'; Binding = $fake.Bindings.Server }
        }
        else {
            $submit = Submit-FakeRole $fake $claim Server
            Send-FakeMessage $fake RequestFinalStart $submit @{ ParentId = $submit.Id }
        }
        $write = Get-OneEffect @(Invoke-FakeStep $fake) $Persist Server
        Complete-FakeWrite $fake $write
        Send-FakeMessage $fake $Consume $write
        $effects = @(Invoke-FakeStep $fake)
        $readyEffect = Get-OneEffect $effects $Ready Server
        $effects.Kind | Should -Not -Contain $Release -Because 'the queued consume never observed the Ready reply'

        Send-FakeMessage $fake $Consume $readyEffect
        $null = Get-OneEffect @(Invoke-FakeStep $fake) $Release Server
        Send-FakeMessage $fake $Consume $readyEffect
        @(Invoke-FakeStep $fake).Count | Should -Be 0
    }

    It 'fences a queued release and classifies server stop availability after <Scenario> [BH-03/V-02]' -ForEach @(
        @{ Scenario = 'client loss alone'; SecondLoss = 'None'; ExpectedStop = 'StopIntent' }
        @{ Scenario = 'client then server loss'; SecondLoss = 'Server'; ExpectedStop = 'StopUnavailable' }
        @{ Scenario = 'client then global loss'; SecondLoss = 'Global'; ExpectedStop = 'StopUnavailable' }
    ) {
        $fake = New-FakeCoordinator
        $claim = Initialize-FakeRun $fake
        $server = Start-FakeRole $fake (Submit-FakeRole $fake $claim Server)
        $listener = New-FakeProcessObservation
        Send-FakeMessage $fake ListenerReady $server $listener
        @(Invoke-FakeStep $fake).Count | Should -Be 0
        $client = Submit-FakeRole $fake $claim Client
        Send-FakeMessage $fake RequestFinalStart $client @{ ParentId = $client.Id }
        $write = Get-OneEffect @(Invoke-FakeStep $fake) PersistFinalStart Client
        Complete-FakeWrite $fake $write
        $readyEffect = Get-OneEffect @(Invoke-FakeStep $fake) FinalStartReady Client
        Send-FakeMessage $fake ConsumeFinalStart $readyEffect
        Send-FakeMessage $fake Loss $client
        if ($SecondLoss -ne 'None') {
            $lossEnvelope = if ($SecondLoss -eq 'Server') { $server } else { $claim }
            # Assert the resulting stop classification, not the mailbox's enqueue return value.
            $null = Send-CtsPilotOfflineMessage $fake.Owner (New-FakeMessage Loss $lossEnvelope)
        }
        $effects = @(Invoke-FakeStep $fake)
        $effects.Kind | Should -Not -Contain 'StartMockChild'
        $null = Get-OneEffect $effects StopUnavailable Client
        $serverStops = @($effects | Where-Object { $_.Role -eq 'Server' -and $_.Kind -in 'StopIntent', 'StopUnavailable' })
        $serverStops.Count | Should -Be 1
        $serverStops[0].Kind | Should -Be $ExpectedStop
        Send-FakeMessage $fake ConsumeFinalStart $readyEffect
        @(Invoke-FakeStep $fake 1).Count | Should -Be 0
    }

    It 'classifies stop evidence from a coherent loss snapshot (<Schedule>) [BH-04]' -ForEach @(
        @{ Schedule = 'global posted before server during the old split read'; GlobalFirst = $true }
        @{ Schedule = 'global posted after the server-only abort'; GlobalFirst = $false }
    ) {
        $fake = New-FakeCoordinator
        $claim = Initialize-FakeRun $fake
        $server = Start-FakeRole $fake (Submit-FakeRole $fake $claim Server)
        Send-FakeMessage $fake ListenerReady $server (New-FakeProcessObservation)
        @(Invoke-FakeStep $fake).Count | Should -Be 0
        $client = Start-FakeRole $fake (Submit-FakeRole $fake $claim Client)
        Send-FakeMessage $fake Progress $client (New-FakeProcessObservation)
        @(Invoke-FakeStep $fake).Count | Should -Be 0

        $oldControl = $fake.Owner.PSObject.Properties['Control']
        $latch = $null
        if ($GlobalFirst -and $oldControl -and $oldControl.Value -is [hashtable]) {
            # Only the split-read fixture has a boundary between global and server reads.
            $latch = [pscustomobject]@{
                Inner = $oldControl.Value.RequiredControlLost
                Owner = $fake.Owner
                Global = New-FakeMessage Loss $claim
                Server = New-FakeMessage Loss $server
                Sample = $null
                Accepted = @()
            }
            $latch | Add-Member -MemberType ScriptMethod -Name TryAdd -Value {
                param($Value, $Timeout)
                $this.Inner.TryAdd([byte]$Value, [int]$Timeout)
            }
            $latch | Add-Member -MemberType ScriptProperty -Name Count -Value {
                $sample = $this.Inner.Count
                if ($null -eq $this.Sample) {
                    $this.Sample = $sample
                    $this.Accepted = @(Send-CtsPilotOfflineMessage $this.Owner $this.Global
                        Send-CtsPilotOfflineMessage $this.Owner $this.Server)
                }
                $sample
            }
            $oldControl.Value.RequiredControlLost = $latch
        }
        else {
            if ($GlobalFirst) { Send-FakeMessage $fake Loss $claim }
            Send-FakeMessage $fake Loss $server
        }

        $effects = @(Invoke-FakeStep $fake)
        if ($null -ne $latch) {
            $latch.Sample | Should -Be 0
            @($latch.Accepted | Where-Object { $_ -eq $true }).Count | Should -Be 2
        }
        $clientStops = @($effects | Where-Object { $_.Role -eq 'Client' -and $_.Kind -in 'StopIntent', 'StopUnavailable' })
        $clientStops.Count | Should -Be 1
        if ($GlobalFirst) {
            $clientStops[0].Kind | Should -Be 'StopUnavailable' -Because 'server loss cannot be visible without the earlier global loss'
            (Get-OneEffect $effects StopUnavailable Server).Detail | Should -Be 'RequiredControlLost'
        }
        else {
            $clientStops[0].Kind | Should -Be 'StopIntent' -Because 'the client was addressable at the server-only abort'
            (Get-OneEffect $effects StopUnavailable Server).Detail | Should -Be 'ServerControlLost'
            Send-FakeMessage $fake Loss $claim
            @(Invoke-FakeStep $fake 1).Count | Should -Be 0
            (Get-OneEffect @(Invoke-FakeStep $fake 899999) Decision).Detail | Should -Be 'StopUnknown'
        }
    }
}
