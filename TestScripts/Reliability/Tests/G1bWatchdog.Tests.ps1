#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\CtsReliability.psm1') -Force

    function New-G1bTestStopState {
        InModuleScope CtsReliability { New-CtsG1bStopState -AttemptId 'attempt-1' -EndpointId 'server-A' }
    }

    function Send-G1bStopEvent($State, [string]$Kind, [int]$ElapsedMs, [hashtable]$Fields = @{}) {
        $event = @{
            attemptId = 'attempt-1'; endpointId = 'server-A'; sequence = $State.sequence + 1
            kind = $Kind; elapsedMs = $ElapsedMs
        }
        foreach ($key in $Fields.Keys) { $event[$key] = $Fields[$key] }
        InModuleScope CtsReliability -Parameters @{ S = $State; E = $event } {
            param($S, $E)
            Update-CtsG1bStopState -State $S -Event $E
        }
    }

    function Get-G1bAckFields($Intent) {
        @{
            requestKind = $Intent.kind
            intentId = $Intent.id
            requestSequence = $Intent.requestSequence
        }
    }
}

Describe 'G1B watchdog budget' {
    It 'derives the approved work, stop reserve and margin from the approved timing declaration' {
        $timing = [pscustomobject]@{
            watchdogMs = 6000000; listenerStartupMs = 30000
            noiseSnapshotCount = 3; noiseIntervalMs = 60000
            clientCount = 6; clientTimeLimitMs = 300000; clientStartupMs = 30000; clientExitMs = 30000
            quiescenceMs = 300000; snapshotDeviceCount = 2; snapshotMsPerDevice = 60000
            gracefulStopMs = 30000; forcedStopMs = 30000
        }
        InModuleScope CtsReliability -Parameters @{ Timing = $timing } {
            param($Timing)
            $budget = Get-CtsG1bWatchdogBudget -Timing $Timing
            $budget.watchdogMs | Should -Be 6000000
            $budget.timingSubtotalMs | Should -Be 3720000
            $budget.workMs | Should -Be 5190000
            $budget.stopReserveMs | Should -Be 60000
            $budget.marginMs | Should -Be 750000
            $Timing.snapshotMsPerDevice = 90000
            { Get-CtsG1bWatchdogBudget -Timing $Timing } | Should -Throw '*watchdog.snapshotMsPerDevice*'
        }
    }

    It 'admits <phase> through the full remaining-work and stop-reserve boundary only' -ForEach @(
        @{ phase = 'ListenerReady'; boundary = 750000; deadline = 780000 }
        @{ phase = 'Client4'; boundary = 4380000; deadline = 4740000 }
        @{ phase = 'S5'; boundary = 5820000; deadline = 5940000 }
    ) {
        InModuleScope CtsReliability -Parameters @{ Phase = $phase; Boundary = $boundary; Deadline = $deadline } {
            param($Phase, $Boundary, $Deadline)
            $earlier = Get-CtsG1bBudgetDecision -Phase $Phase -ElapsedMs ($Boundary - 1)
            $earlier.admitted | Should -BeTrue
            $earlier.phaseDeadlineMs | Should -Be ($Deadline - 1)
            $last = Get-CtsG1bBudgetDecision -Phase $Phase -ElapsedMs $Boundary
            $last.admitted | Should -BeTrue
            $last.phaseDeadlineMs | Should -Be $Deadline
            $denied = Get-CtsG1bBudgetDecision -Phase $Phase -ElapsedMs ($Boundary + 1)
            $denied.admitted | Should -BeFalse
            $denied.outcome | Should -BeExactly 'BudgetExhausted'
            ($null -eq $denied.phaseDeadlineMs) | Should -BeTrue
            $expired = Get-CtsG1bBudgetDecision -Phase $Phase -ElapsedMs 6000000
            $expired.admitted | Should -BeFalse
            $expired.outcome | Should -BeExactly 'WatchdogExpired'
            ($null -eq $expired.phaseDeadlineMs) | Should -BeTrue
        }
    }
}

Describe 'G1B stop state' {
    BeforeEach {
        $initial = New-G1bTestStopState
        $started = Send-G1bStopEvent $initial StartConfirmed 10000
        $running = $started.state
        $normal = @{ clientExitConfirmed = $true; s5Quiescent = $true; s5CaptureComplete = $true }
    }

    It 'requires client exit, S5 quiescence and completed S5 capture for normal stop' {
        $initial.phase | Should -BeExactly 'AwaitingStart'
        $initial.sequence | Should -Be 0
        $running.phase | Should -BeExactly 'Running'
        $started.intent | Should -BeNullOrEmpty
        foreach ($field in 'clientExitConfirmed', 's5Quiescent', 's5CaptureComplete') {
            $invalid = $normal.Clone()
            $invalid[$field] = $false
            { Send-G1bStopEvent $running NormalStop 100000 $invalid } | Should -Throw
        }
        $invalid = $normal.Clone()
        $invalid['s5CaptureComplete'] = 'true'
        { Send-G1bStopEvent $running NormalStop 100000 $invalid } | Should -Throw
        $invalid.Remove('s5CaptureComplete')
        { Send-G1bStopEvent $running NormalStop 100000 $invalid } | Should -Throw
        $grace = Send-G1bStopEvent $running NormalStop 100000 $normal
        $grace.intent.kind | Should -BeExactly 'GracefulStop'
    }

    It 'waits 30 seconds for each stop request; neither acknowledgment proves exit' {
        $grace = Send-G1bStopEvent $running NormalStop 100000 $normal
        $grace.intent.kind | Should -BeExactly 'GracefulStop'
        $received = Send-G1bStopEvent $grace.state RequestAcknowledged 101000 (Get-G1bAckFields $grace.intent)
        $received.intent | Should -BeNullOrEmpty
        $received.state.exitProven | Should -BeFalse
        $received.state.terminal | Should -BeFalse
        $beforeForce = Send-G1bStopEvent $received.state Tick 129999
        $beforeForce.intent | Should -BeNullOrEmpty
        $force = Send-G1bStopEvent $beforeForce.state Tick 130000
        $force.intent.kind | Should -BeExactly 'ForcedStop'
        $received = Send-G1bStopEvent $force.state RequestAcknowledged 131000 (Get-G1bAckFields $force.intent)
        $received.intent | Should -BeNullOrEmpty
        $received.state.exitProven | Should -BeFalse
        $beforeUnknown = Send-G1bStopEvent $received.state Tick 159999
        $beforeUnknown.intent | Should -BeNullOrEmpty
        $beforeUnknown.state.terminal | Should -BeFalse
        $unknown = Send-G1bStopEvent $beforeUnknown.state Tick 160000
        $unknown.intent | Should -BeNullOrEmpty
        $unknown.state.stopOutcome | Should -BeExactly 'StopUnknown'
        $unknown.state.exitProven | Should -BeFalse
        $unknown.state.terminal | Should -BeTrue
        { Send-G1bStopEvent $unknown.state Tick 160001 } | Should -Throw '*G1B stop event*'
    }

    It 'records a proven graceful exit as <expected> without inventing a missing summary' -ForEach @(
        @{ summary = 'Synthetic historic summary'; expected = 'StoppedClean'; status = 'Present' }
        @{ summary = $null; expected = 'StoppedGraceful-NoSummary'; status = 'Missing' }
    ) {
        $grace = Send-G1bStopEvent $running NormalStop 100000 $normal
        $received = Send-G1bStopEvent $grace.state RequestAcknowledged 101000 (Get-G1bAckFields $grace.intent)
        $exited = Send-G1bStopEvent $received.state ExitProven 129999 @{ exitCode = 0; summary = $summary }
        $exited.intent | Should -BeNullOrEmpty
        $exited.state.stopOutcome | Should -BeExactly $expected
        $exited.state.exitProven | Should -BeTrue
        ($null -ne $exited.state.exitCode) | Should -BeTrue
        $exited.state.exitCode | Should -Be 0
        $exited.state.summaryStatus | Should -BeExactly $status
        if ($null -eq $summary) { ($null -eq $exited.state.summary) | Should -BeTrue }
        else { $exited.state.summary | Should -BeExactly $summary }
        $exited.state.terminal | Should -BeTrue
    }

    It 'correlates an acknowledgment to the issued intent and rejects mismatched event envelopes' {
        $grace = Send-G1bStopEvent $running NormalStop 100000 $normal
        $grace.intent.id | Should -Not -BeNullOrEmpty
        $grace.intent.requestSequence | Should -Be $grace.state.sequence
        $ack = Get-G1bAckFields $grace.intent
        foreach ($override in @(
            @{ attemptId = 'attempt-2' }
            @{ endpointId = 'server-B' }
            @{ sequence = $grace.state.sequence }
            @{ sequence = $grace.state.sequence + 2 }
            @{ elapsedMs = 99999 }
            @{ intentId = "$($grace.intent.id)-other" }
            @{ requestSequence = $grace.state.sequence + 1 }
            @{ requestKind = 'ForcedStop' }
        )) {
            $invalidAck = $ack.Clone()
            foreach ($key in $override.Keys) { $invalidAck[$key] = $override[$key] }
            { Send-G1bStopEvent $grace.state RequestAcknowledged 100001 $invalidAck } | Should -Throw
        }
        { Send-G1bStopEvent $grace.state RequestAcknowledged 100001 @{ requestKind = 'GracefulStop' } } | Should -Throw
        $received = Send-G1bStopEvent $grace.state RequestAcknowledged 100001 $ack
        $received.state.gracefulAcknowledged | Should -BeTrue
        $received.state.exitProven | Should -BeFalse
        $received.state.terminal | Should -BeFalse
        $force = Send-G1bStopEvent $received.state Tick 130000
        $force.intent.kind | Should -BeExactly 'ForcedStop'
        $force.intent.id | Should -Not -BeExactly $grace.intent.id
        $force.intent.requestSequence | Should -Be $force.state.sequence
        $next = Send-G1bStopEvent $force.state Tick 130000
        $next.intent | Should -BeNullOrEmpty
    }

    It 'keeps proven exit evidence without attributing it to an unacknowledged <request>' -ForEach @(
        @{ request = 'graceful request'; afterForce = $false; exitAt = 129999; summary = 'Synthetic historic summary' }
        @{ request = 'forced request'; afterForce = $true; exitAt = 159999; summary = $null }
    ) {
        $grace = Send-G1bStopEvent $running NormalStop 100000 $normal
        $state = $grace.state
        if ($afterForce) {
            $force = Send-G1bStopEvent $state Tick 130000
            $force.intent.kind | Should -BeExactly 'ForcedStop'
            $force.intent.id | Should -Not -BeExactly $grace.intent.id
            $state = $force.state
        }
        $exited = Send-G1bStopEvent $state ExitProven $exitAt @{ exitCode = 7; summary = $summary }
        $exited.intent | Should -BeNullOrEmpty
        $exited.state.stopOutcome | Should -BeExactly 'StoppedUnattributed'
        $exited.state.exitProven | Should -BeTrue
        $exited.state.exitCode | Should -Be 7
        if ($null -eq $summary) {
            ($null -eq $exited.state.summary) | Should -BeTrue
            $exited.state.summaryStatus | Should -BeExactly 'Missing'
        } else {
            $exited.state.summary | Should -BeExactly $summary
            $exited.state.summaryStatus | Should -BeExactly 'Present'
        }
        $exited.state.terminal | Should -BeTrue
    }

    It 'terminates stop as unknown on tracked identity loss, not on a bare StopUnknown report' {
        $grace = Send-G1bStopEvent $running NormalStop 100000 $normal
        { Send-G1bStopEvent $grace.state StopUnknown 101000 } | Should -Throw
        $lost = Send-G1bStopEvent $grace.state TrackedIdentityLost 101000
        $lost.state.stopOutcome | Should -BeExactly 'StopUnknown'
        $lost.state.terminal | Should -BeTrue
        $lost.state.exitProven | Should -BeFalse
        $lost.intent | Should -BeNullOrEmpty
        { Send-G1bStopEvent $lost.state Tick 130000 } | Should -Throw '*G1B stop event*'
    }

    It 'does not retry or issue a stop intent after startup was reported unknown' {
        $unknown = Send-G1bStopEvent $initial StartUnknown 10000
        $unknown.intent | Should -BeNullOrEmpty
        $unknown.state.runOutcome | Should -BeExactly 'StartUnknown'
        $unknown.state.terminal | Should -BeTrue
        { Send-G1bStopEvent $unknown.state StartConfirmed 10001 } | Should -Throw '*G1B stop event*'
    }

    It 'starts the stop ladder on a refused work phase but not when the phase still fits' {
        { Send-G1bStopEvent $running BudgetExhausted 4380000 @{ workPhase = 'Client4' } } |
            Should -Throw '*still fits*'
        $refused = Send-G1bStopEvent $running BudgetExhausted 4380001 @{ workPhase = 'Client4' }
        $refused.intent.kind | Should -BeExactly 'GracefulStop'
        $refused.state.runOutcome | Should -BeExactly 'BudgetExhausted'
    }

    It 'latches expiry, then forces once at W plus 30 seconds and marks unknown at W plus 60 seconds' {
        $before = Send-G1bStopEvent $running Tick 5999999
        $before.state.watchdogExpired | Should -BeFalse
        $before.intent | Should -BeNullOrEmpty
        $expired = Send-G1bStopEvent $before.state NormalStop 6000000 $normal
        $expired.state.runOutcome | Should -BeExactly 'WatchdogExpired'
        $expired.state.watchdogExpired | Should -BeTrue
        $expired.intent | Should -BeNullOrEmpty
        $beforeForce = Send-G1bStopEvent $expired.state Tick 6029999
        $beforeForce.intent | Should -BeNullOrEmpty
        $force = Send-G1bStopEvent $beforeForce.state Tick 6030000
        $force.intent.kind | Should -BeExactly 'ForcedStop'
        $beforeUnknown = Send-G1bStopEvent $force.state Tick 6059999
        $beforeUnknown.intent | Should -BeNullOrEmpty
        $beforeUnknown.state.terminal | Should -BeFalse
        $unknown = Send-G1bStopEvent $beforeUnknown.state Tick 6060000
        $unknown.intent | Should -BeNullOrEmpty
        $unknown.state.stopOutcome | Should -BeExactly 'StopUnknown'
        $unknown.state.runOutcome | Should -BeExactly 'WatchdogExpired'
        $unknown.state.terminal | Should -BeTrue
        { Send-G1bStopEvent $unknown.state ExitProven 6060001 @{ exitCode = 0; summary = 'Late summary' } } |
            Should -Throw '*G1B stop event*'
    }

    It 'preserves an active <kind> ladder across W without postponing or skipping force' -ForEach @(
        @{ kind = 'NormalStop'; startAt = 5970000; forceAt = 6000000; unknownAt = 6030000 }
        @{ kind = 'BudgetExhausted'; startAt = 5980000; forceAt = 6010000; unknownAt = 6040000 }
    ) {
        $fields = if ($kind -eq 'NormalStop') { $normal } else { @{ workPhase = 'S5' } }
        $grace = Send-G1bStopEvent $running $kind $startAt $fields
        $grace.intent.kind | Should -BeExactly 'GracefulStop'
        $beforeForce = Send-G1bStopEvent $grace.state Tick ($forceAt - 1)
        $beforeForce.intent | Should -BeNullOrEmpty
        $beforeForce.state.terminal | Should -BeFalse
        $force = Send-G1bStopEvent $beforeForce.state Tick $forceAt
        $force.intent.kind | Should -BeExactly 'ForcedStop'
        $force.state.runOutcome | Should -BeExactly 'WatchdogExpired'
        $lastWait = Send-G1bStopEvent $force.state Tick ($unknownAt - 1)
        $lastWait.intent | Should -BeNullOrEmpty
        $lastWait.state.terminal | Should -BeFalse
        $unknown = Send-G1bStopEvent $lastWait.state Tick $unknownAt
        $unknown.intent | Should -BeNullOrEmpty
        $unknown.state.stopOutcome | Should -BeExactly 'StopUnknown'
        $unknown.state.terminal | Should -BeTrue
    }

    It 'forces once without crediting a graceful acknowledgment first observed at the inclusive force deadline (<forceAt>)' -ForEach @(
        @{ startAt = 100000; forceAt = 130000; unknownAt = 160000; expired = $false }
        @{ startAt = 5970000; forceAt = 6000000; unknownAt = 6030000; expired = $true }
    ) {
        $grace = Send-G1bStopEvent $running NormalStop $startAt $normal
        $force = Send-G1bStopEvent $grace.state RequestAcknowledged $forceAt (Get-G1bAckFields $grace.intent)
        $force.intent.kind | Should -BeExactly 'ForcedStop'
        $force.intent.id | Should -Not -BeExactly $grace.intent.id
        $force.state.gracefulAcknowledged | Should -BeFalse
        $force.state.watchdogExpired | Should -Be $expired
        $force.state.forceAtMs | Should -Be $forceAt
        $force.state.stopUnknownAtMs | Should -Be $unknownAt
        $next = Send-G1bStopEvent $force.state Tick $forceAt
        $next.intent | Should -BeNullOrEmpty
        $next.state.terminal | Should -BeFalse
        $unknown = Send-G1bStopEvent $next.state Tick $unknownAt
        $unknown.intent | Should -BeNullOrEmpty
        $unknown.state.stopOutcome | Should -BeExactly 'StopUnknown'
        $unknown.state.terminal | Should -BeTrue
    }

    It 'rejects <field> at the inclusive watchdog unknown cutoff without consuming the next event' -ForEach @(
        @{ kind = 'RequestAcknowledged'; field = 'intentId'; invalidValue = 'unrelated-intent' }
        @{ kind = 'RequestAcknowledged'; field = 'requestSequence'; invalidValue = 999 }
        @{ kind = 'ExitProven'; field = 'exitCode'; invalidValue = '0' }
        @{ kind = 'ExitProven'; field = 'summary'; invalidValue = 42 }
    ) {
        $expiry = Send-G1bStopEvent $running Tick 6000000
        $force = Send-G1bStopEvent $expiry.state Tick 6030000
        $force.intent.kind | Should -BeExactly 'ForcedStop'
        $sequence = $force.state.sequence
        $fields = if ($kind -eq 'RequestAcknowledged') { Get-G1bAckFields $force.intent }
            else { @{ exitCode = 0; summary = 'Synthetic historic summary' } }
        $fields[$field] = $invalidValue
        { Send-G1bStopEvent $force.state $kind 6060000 $fields } | Should -Throw
        $force.state.sequence | Should -Be $sequence
        $force.state.elapsedMs | Should -Be 6030000
        $force.state.terminal | Should -BeFalse
        $unknown = Send-G1bStopEvent $force.state Tick 6060000
        $unknown.intent | Should -BeNullOrEmpty
        $unknown.state.sequence | Should -Be ($sequence + 1)
        $unknown.state.stopOutcome | Should -BeExactly 'StopUnknown'
        $unknown.state.terminal | Should -BeTrue
    }

    It 'lets the inclusive stop-unknown cutoff win over a valid <kind> after force' -ForEach @(
        @{ kind = 'RequestAcknowledged' }
        @{ kind = 'ExitProven' }
    ) {
        $grace = Send-G1bStopEvent $running NormalStop 100000 $normal
        $force = Send-G1bStopEvent $grace.state Tick 130000
        $force.intent.kind | Should -BeExactly 'ForcedStop'
        $fields = if ($kind -eq 'RequestAcknowledged') { Get-G1bAckFields $force.intent }
            else { @{ exitCode = 0; summary = 'Synthetic historic summary' } }
        $unknown = Send-G1bStopEvent $force.state $kind 160000 $fields
        $unknown.intent | Should -BeNullOrEmpty
        $unknown.state.stopOutcome | Should -BeExactly 'StopUnknown'
        $unknown.state.exitProven | Should -BeFalse
        $unknown.state.terminal | Should -BeTrue
    }

    It 'marks the first watchdog observation <kind> at <at> unknown without emitting an overdue force' -ForEach @(
        @{ at = 6060000; kind = 'Tick'; fields = @{} }
        @{ at = 6060001; kind = 'Tick'; fields = @{} }
        @{ at = 6060000; kind = 'ExitProven'; fields = @{ exitCode = 0; summary = 'Late summary' } }
    ) {
        $unknown = Send-G1bStopEvent $running $kind $at $fields
        $unknown.intent | Should -BeNullOrEmpty
        $unknown.state.runOutcome | Should -BeExactly 'WatchdogExpired'
        $unknown.state.stopOutcome | Should -BeExactly 'StopUnknown'
        $unknown.state.exitProven | Should -BeFalse
        $unknown.state.terminal | Should -BeTrue
    }

    It 'retains WatchdogExpired even with verified exit and summary <when>' -ForEach @(
        @{ when = 'during the in-process grace'; exitAt = 6029999; afterForce = $false; expected = 'StoppedBeforeForce' }
        @{ when = 'after acknowledged force'; exitAt = 6059999; afterForce = $true; expected = 'StoppedForced' }
    ) {
        $expired = Send-G1bStopEvent $running Tick 6000000
        $state = $expired.state
        $expired.intent | Should -BeNullOrEmpty
        if ($afterForce) {
            $force = Send-G1bStopEvent $state Tick 6030000
            $force.intent.kind | Should -BeExactly 'ForcedStop'
            $received = Send-G1bStopEvent $force.state RequestAcknowledged 6030001 (Get-G1bAckFields $force.intent)
            $received.state.exitProven | Should -BeFalse
            $received.state.terminal | Should -BeFalse
            $state = $received.state
        }
        $exited = Send-G1bStopEvent $state ExitProven $exitAt @{ exitCode = 0; summary = 'Synthetic historic summary' }
        $exited.intent | Should -BeNullOrEmpty
        $exited.state.exitProven | Should -BeTrue
        $exited.state.summary | Should -BeExactly 'Synthetic historic summary'
        $exited.state.runOutcome | Should -BeExactly 'WatchdogExpired'
        $exited.state.watchdogExpired | Should -BeTrue
        $exited.state.acceptanceEligible | Should -BeFalse
        $exited.state.terminal | Should -BeTrue
        $exited.state.stopOutcome | Should -BeExactly $expected
    }

    Context 'AbortStop' {
        It 'transitions Running to GracefulWait for <reason> and escalates at +30s and +60s' -ForEach @(
            @{ reason = 'S5NotQuiescent' }
            @{ reason = 'EndpointCrash' }
            @{ reason = 'RebootDetected' }
            @{ reason = 'ClientOverrun' }
            @{ reason = 'ListenerLost' }
            @{ reason = 'CaptureFailed' }
            @{ reason = 'CaptureOverrun' }
            @{ reason = 'IntervalOverrun' }
            @{ reason = 'AdapterException' }
        ) {
            $grace = Send-G1bStopEvent $running AbortStop 200000 @{ abortReason = $reason }
            $grace.intent | Should -Not -BeNullOrEmpty
            $grace.intent.kind | Should -BeExactly 'GracefulStop'
            $grace.state.phase | Should -BeExactly 'GracefulWait'
            $grace.state.runOutcome | Should -BeExactly $reason
            $grace.state.acceptanceEligible | Should -BeFalse
            $grace.state.gracefulRequested | Should -BeTrue
            $grace.state.forceAtMs | Should -Be 230000
            $grace.state.stopUnknownAtMs | Should -Be 260000
            $grace.state.terminal | Should -BeFalse

            $beforeForce = Send-G1bStopEvent $grace.state Tick 229999
            $beforeForce.intent | Should -BeNullOrEmpty
            $beforeForce.state.phase | Should -BeExactly 'GracefulWait'

            $force = Send-G1bStopEvent $beforeForce.state Tick 230000
            $force.intent | Should -Not -BeNullOrEmpty
            $force.intent.kind | Should -BeExactly 'ForcedStop'
            $force.state.phase | Should -BeExactly 'ForcedWait'
            $force.state.forcedRequested | Should -BeTrue
            $force.state.runOutcome | Should -BeExactly $reason
            $force.state.acceptanceEligible | Should -BeFalse

            $beforeUnknown = Send-G1bStopEvent $force.state Tick 259999
            $beforeUnknown.intent | Should -BeNullOrEmpty
            $beforeUnknown.state.terminal | Should -BeFalse

            $unknown = Send-G1bStopEvent $beforeUnknown.state Tick 260000
            $unknown.intent | Should -BeNullOrEmpty
            $unknown.state.phase | Should -BeExactly 'Terminal'
            $unknown.state.stopOutcome | Should -BeExactly 'StopUnknown'
            $unknown.state.stopUnknownReason | Should -BeExactly 'DeadlineElapsed'
            $unknown.state.runOutcome | Should -BeExactly $reason
            $unknown.state.acceptanceEligible | Should -BeFalse
            $unknown.state.terminal | Should -BeTrue
        }

        It 'rejects missing or invalid abortReason (<label>)' -ForEach @(
            @{ label = 'missing'; fields = @{} }
            @{ label = 'null'; fields = @{ abortReason = $null } }
            @{ label = 'empty'; fields = @{ abortReason = '' } }
            @{ label = 'unknown'; fields = @{ abortReason = 'NotARealAbortReason' } }
            @{ label = 'wrong-case'; fields = @{ abortReason = 's5notquiescent' } }
            @{ label = 'non-string'; fields = @{ abortReason = 42 } }
        ) {
            { Send-G1bStopEvent $running AbortStop 200000 $fields } | Should -Throw '*abort stop reason*'
        }

        It 'rejects AbortStop in AwaitingStart, GracefulWait, and after Terminal' {
            { Send-G1bStopEvent $initial AbortStop 5000 @{ abortReason = 'EndpointCrash' } } |
                Should -Throw '*not valid in the current phase*'

            $grace = Send-G1bStopEvent $running AbortStop 200000 @{ abortReason = 'EndpointCrash' }
            { Send-G1bStopEvent $grace.state AbortStop 201000 @{ abortReason = 'RebootDetected' } } |
                Should -Throw '*not valid in the current phase*'

            $ack = Send-G1bStopEvent $grace.state RequestAcknowledged 201000 (Get-G1bAckFields $grace.intent)
            $done = Send-G1bStopEvent $ack.state ExitProven 205000 @{ exitCode = 0; summary = 'Aborted cleanly' }
            $done.state.terminal | Should -BeTrue
            { Send-G1bStopEvent $done.state AbortStop 206000 @{ abortReason = 'ClientOverrun' } } |
                Should -Throw '*G1B stop event*'
        }

        It 'lets WatchdogExpired win when AbortStop arrives at elapsedMs = 6000000' {
            $expired = Send-G1bStopEvent $running AbortStop 6000000 @{ abortReason = 'ClientOverrun' }
            $expired.intent | Should -BeNullOrEmpty
            $expired.state.watchdogExpired | Should -BeTrue
            $expired.state.runOutcome | Should -BeExactly 'WatchdogExpired'
            $expired.state.phase | Should -BeExactly 'WatchdogWait'
            $expired.state.acceptanceEligible | Should -BeFalse
            $expired.state.forceAtMs | Should -Be 6030000
            $expired.state.stopUnknownAtMs | Should -Be 6060000
            $expired.state.terminal | Should -BeFalse
        }
    }
}
