function Get-CtsG1bWatchdogBudget {
    param($Timing)

    $approved = [ordered]@{
        watchdogMs = 6000000; listenerStartupMs = 30000
        noiseSnapshotCount = 3; noiseIntervalMs = 60000
        clientCount = 6; clientTimeLimitMs = 300000; clientStartupMs = 30000; clientExitMs = 30000
        quiescenceMs = 300000; snapshotDeviceCount = 2; snapshotMsPerDevice = 60000
        gracefulStopMs = 30000; forcedStopMs = 30000
    }
    if ($PSBoundParameters.ContainsKey('Timing')) {
        if (-not (Test-CtsEvidenceMap $Timing)) { throw 'watchdog must be an object.' }
        foreach ($name in $approved.Keys) {
            $value = Get-CtsPropValue $Timing $name
            if (($value -isnot [int] -and $value -isnot [long]) -or $value -ne $approved[$name]) {
                throw "watchdog.$name does not match the approved G1B timing."
            }
        }
    }
    $clientSlotMs = $approved.clientStartupMs + $approved.clientTimeLimitMs + $approved.clientExitMs
    $captureMs = $approved.snapshotDeviceCount * $approved.snapshotMsPerDevice
    $costs = [ordered]@{ ListenerReady = $approved.listenerStartupMs }
    for ($i = 0; $i -lt $approved.noiseSnapshotCount; $i++) {
        if ($i -gt 0) { $costs["NoiseWait$i"] = $approved.noiseIntervalMs }
        $costs["NoiseSnapshot$i"] = $captureMs
    }
    for ($i = 0; $i -lt $approved.clientCount; $i++) {
        $costs["Client$i"] = $clientSlotMs
        $costs["Quiescence$i"] = $approved.quiescenceMs
        $costs["S$i"] = $captureMs
    }
    $keys = @($costs.Keys)
    $suffixes = [long[]]::new($keys.Count)
    [long]$workMs = 0
    for ($i = $keys.Count - 1; $i -ge 0; $i--) {
        $workMs += $costs[$keys[$i]]
        $suffixes[$i] = $workMs
    }
    $subtotalMs = ($approved.noiseSnapshotCount - 1) * $approved.noiseIntervalMs +
        $approved.clientCount * ($approved.clientTimeLimitMs + $approved.quiescenceMs)
    $stopReserveMs = $approved.gracefulStopMs + $approved.forcedStopMs
    $marginMs = $approved.watchdogMs - $workMs - $stopReserveMs
    if ($marginMs -lt [Math]::Ceiling($workMs * 0.125)) { throw 'The G1B watchdog lacks the required work and stop reserve.' }

    [pscustomobject][ordered]@{
        watchdogMs = $approved.watchdogMs; timingSubtotalMs = $subtotalMs; workMs = $workMs
        stopReserveMs = $stopReserveMs; marginMs = $marginMs; timingProvisional = $true
        listenerStartupMs = $approved.listenerStartupMs; clientSlotMs = $clientSlotMs
        gracefulStopMs = $approved.gracefulStopMs; forcedStopMs = $approved.forcedStopMs
        watchdogForceAtMs = $approved.watchdogMs + $approved.gracefulStopMs
        watchdogStopUnknownAtMs = $approved.watchdogMs + $stopReserveMs
        phases = @(for ($i = 0; $i -lt $keys.Count; $i++) {
            [pscustomobject][ordered]@{
                name = $keys[$i]; maxMs = $costs[$keys[$i]]; remainingWorkMs = $suffixes[$i]
            }
        })
    }
}

function Test-CtsG1bNonnegativeInteger($Value) {
    ($Value -is [int] -or $Value -is [long]) -and $Value -ge 0
}

function Get-CtsG1bBudgetDecision {
    param($Phase, $ElapsedMs)

    if ($Phase -isnot [string] -or -not (Test-CtsG1bNonnegativeInteger $ElapsedMs)) {
        throw 'G1B budget requires a phase and nonnegative integral elapsed milliseconds.'
    }
    $budget = Get-CtsG1bWatchdogBudget
    $phaseBudget = @($budget.phases | Where-Object name -CEQ $Phase)
    if ($phaseBudget.Count -ne 1) { throw 'Unknown G1B work phase.' }
    $remainingMs = [Math]::Max(0L, $budget.watchdogMs - [long]$ElapsedMs)
    $requiredMs = $phaseBudget[0].remainingWorkMs + $budget.stopReserveMs
    $admitted = $remainingMs -ge $requiredMs
    [pscustomobject][ordered]@{
        phase = $Phase; elapsedMs = $ElapsedMs; remainingMs = $remainingMs
        remainingWorkMs = $phaseBudget[0].remainingWorkMs; requiredMs = $requiredMs
        admitted = $admitted
        outcome = if ($admitted) { 'Admitted' } elseif ($remainingMs -eq 0) { 'WatchdogExpired' } else { 'BudgetExhausted' }
        phaseDeadlineMs = if ($admitted) { $ElapsedMs + $phaseBudget[0].maxMs } else { $null }
    }
}

function New-CtsG1bStopState {
    param($AttemptId, $EndpointId)

    foreach ($id in $AttemptId, $EndpointId) {
        if ($id -isnot [string] -or $id -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\z') {
            throw 'G1B stop state requires stable attempt and endpoint identifiers.'
        }
    }
    [pscustomobject][ordered]@{
        attemptId = $AttemptId; endpointId = $EndpointId; sequence = 0L; elapsedMs = 0L
        phase = 'AwaitingStart'; runOutcome = $null; stopOutcome = $null; stopUnknownReason = $null; watchdogExpired = $false
        gracefulRequested = $false; forcedRequested = $false; forceAtMs = $null; stopUnknownAtMs = $null
        gracefulAcknowledged = $false; forcedAcknowledged = $false
        pendingIntentId = $null; pendingRequestSequence = $null
        exitProven = $false; exitCode = $null; summaryStatus = 'Missing'; summary = $null
        acceptanceEligible = $false; terminal = $false
    }
}

function Update-CtsG1bStopState {
    param($State, $Event)

    # Events are observations, not effects. The caller must commit the returned state
    # before consuming an intent. Replaying a prior state is not protected here.
    $kind = Get-CtsPropValue $Event 'kind'
    $sequence = Get-CtsPropValue $Event 'sequence'
    $now = Get-CtsPropValue $Event 'elapsedMs'
    $attempt = Get-CtsPropValue $Event 'attemptId'
    $endpoint = Get-CtsPropValue $Event 'endpointId'
    if ($State.terminal -or $attempt -isnot [string] -or $endpoint -isnot [string] -or
        $attempt -cne $State.attemptId -or $endpoint -cne $State.endpointId -or
        -not (Test-CtsG1bNonnegativeInteger $sequence) -or $sequence -ne ($State.sequence + 1) -or
        -not (Test-CtsG1bNonnegativeInteger $now) -or $now -lt $State.elapsedMs -or
        $kind -isnot [string] -or $kind -cnotin @(
            'Tick', 'StartConfirmed', 'StartUnknown', 'NormalStop', 'BudgetExhausted', 'AbortStop', 'RequestAcknowledged', 'TrackedIdentityLost', 'ExitProven')) {
        throw 'Invalid, stale, or mismatched G1B stop event.'
    }
    $waiting = $State.phase -ceq 'AwaitingStart'
    if (($kind -cin @('StartConfirmed', 'StartUnknown') -and -not $waiting) -or
        ($kind -cin @('NormalStop', 'BudgetExhausted', 'AbortStop') -and $State.phase -cne 'Running') -or
        ($kind -cin @('ExitProven', 'TrackedIdentityLost', 'RequestAcknowledged') -and $waiting)) {
        throw 'G1B event is not valid in the current phase.'
    }
    if ($kind -ceq 'NormalStop') {
        foreach ($name in 'clientExitConfirmed', 's5Quiescent', 's5CaptureComplete') {
            $value = Get-CtsPropValue $Event $name
            if ($value -isnot [bool] -or -not $value) {
                throw 'Normal G1B stop requires confirmed client exit, completed S5 quiescence, and completed S5 capture.'
            }
        }
    }
    $abortReason = $null
    if ($kind -ceq 'AbortStop') {
        $abortReason = Get-CtsPropValue $Event 'abortReason'
        if ($abortReason -isnot [string] -or $abortReason -cnotin @(
                'S5NotQuiescent', 'EndpointCrash', 'RebootDetected', 'ClientOverrun',
                'ListenerLost', 'CaptureFailed', 'CaptureOverrun', 'IntervalOverrun', 'AdapterException')) {
            throw 'Invalid G1B abort stop reason.'
        }
    }
    $budget = Get-CtsG1bWatchdogBudget
    if ($kind -ceq 'BudgetExhausted') {
        $decision = Get-CtsG1bBudgetDecision (Get-CtsPropValue $Event 'workPhase') $now
        if ($decision.admitted) { throw 'G1B phase still fits the approved budget.' }
    }
    if ($kind -ceq 'RequestAcknowledged') {
        $requestKind = Get-CtsPropValue $Event 'requestKind'
        $intentId = Get-CtsPropValue $Event 'intentId'
        $requestSequence = Get-CtsPropValue $Event 'requestSequence'
        $expectedKind = if ($State.phase -ceq 'GracefulWait') { 'GracefulStop' }
            elseif ($State.phase -ceq 'ForcedWait') { 'ForcedStop' }
        if ($null -eq $State.pendingIntentId -or $null -eq $expectedKind -or
            $requestKind -isnot [string] -or $requestKind -cne $expectedKind -or
            $intentId -isnot [string] -or $intentId -cne $State.pendingIntentId -or
            -not (Test-CtsG1bNonnegativeInteger $requestSequence) -or $requestSequence -ne $State.pendingRequestSequence) {
            throw 'G1B stop acknowledgment does not match the outstanding intent.'
        }
    } elseif ($kind -ceq 'ExitProven') {
        $exitCode = Get-CtsPropValue $Event 'exitCode'
        $summary = Get-CtsPropValue $Event 'summary'
        if ($exitCode -isnot [int] -or
            ($null -ne $summary -and ($summary -isnot [string] -or [string]::IsNullOrWhiteSpace($summary)))) {
            throw 'G1B exit proof requires an exit code and a nonempty or null summary.'
        }
    }

    $next = [ordered]@{}
    foreach ($property in $State.PSObject.Properties) { $next[$property.Name] = $property.Value }
    $next.sequence = $sequence
    $next.elapsedMs = $now
    $intentKind = $null
    if (-not $next.watchdogExpired -and $now -ge $budget.watchdogMs) {
        $next.watchdogExpired = $true
        $next.runOutcome = 'WatchdogExpired'
        if (-not $waiting -and ($null -eq $next.forceAtMs -or $null -eq $next.stopUnknownAtMs)) {
            $next.phase = 'WatchdogWait'
            $next.forceAtMs = $budget.watchdogForceAtMs
            $next.stopUnknownAtMs = $budget.watchdogStopUnknownAtMs
        }
    }

    if ($waiting) {
        if ($kind -ceq 'StartUnknown' -or ($now -ge $budget.listenerStartupMs -and $kind -cne 'StartConfirmed') -or
            $now -gt $budget.listenerStartupMs) {
            if (-not $next.watchdogExpired) { $next.runOutcome = 'StartUnknown' }
            $next.phase = 'StartUnknown'
            $next.terminal = $true
        } elseif ($kind -ceq 'StartConfirmed') {
            $next.phase = 'Running'
        }
    } else {
        if ($kind -ceq 'TrackedIdentityLost') {
            $next.stopOutcome = 'StopUnknown'
            $next.stopUnknownReason = 'TrackedIdentityLost'
        } elseif ($null -ne $next.stopUnknownAtMs -and $now -ge $next.stopUnknownAtMs) {
            $next.stopOutcome = 'StopUnknown'
            $next.stopUnknownReason = 'DeadlineElapsed'
        } elseif ($kind -ceq 'ExitProven') {
            $next.exitProven = $true
            $next.exitCode = $exitCode
            $next.summary = $summary
            if ($null -ne $summary) { $next.summaryStatus = 'Present' }
            $next.stopOutcome = if ($next.forcedAcknowledged) { 'StoppedForced' }
                elseif (-not $next.forcedRequested -and $next.gracefulAcknowledged -and $now -le $next.forceAtMs) {
                    if ($null -eq $summary) { 'StoppedGraceful-NoSummary' } else { 'StoppedClean' }
                } elseif ($next.gracefulRequested -or $next.forcedRequested) {
                    'StoppedUnattributed'
                } else { 'StoppedBeforeForce' }
            if ($null -eq $next.runOutcome -and -not $next.gracefulRequested) { $next.runOutcome = 'UnexpectedServerExit' }
        } elseif ($null -ne $next.forceAtMs -and $now -ge $next.forceAtMs -and -not $next.forcedRequested) {
            $next.phase = 'ForcedWait'
            $next.forcedRequested = $true
            $intentKind = 'ForcedStop'
        } elseif ($kind -ceq 'RequestAcknowledged') {
            if ($requestKind -ceq 'GracefulStop') { $next.gracefulAcknowledged = $true }
            else { $next.forcedAcknowledged = $true }
            $next.pendingIntentId = $null
            $next.pendingRequestSequence = $null
        } elseif ($kind -cin @('NormalStop', 'BudgetExhausted', 'AbortStop') -and -not $next.watchdogExpired) {
            $next.phase = 'GracefulWait'
            $next.gracefulRequested = $true
            $next.forceAtMs = $now + $budget.gracefulStopMs
            $next.stopUnknownAtMs = $now + $budget.stopReserveMs
            if ($kind -ceq 'BudgetExhausted') { $next.runOutcome = 'BudgetExhausted' }
            elseif ($kind -ceq 'AbortStop' -and $null -eq $next.runOutcome) { $next.runOutcome = $abortReason }
            $intentKind = 'GracefulStop'
        }
        if ($null -ne $next.stopOutcome) {
            $next.phase = 'Terminal'
            $next.terminal = $true
            $next.pendingIntentId = $null
            $next.pendingRequestSequence = $null
        }
    }
    if ($null -ne $intentKind) {
        $next.pendingIntentId = '{0}:{1}:{2}' -f $next.attemptId, $next.endpointId, $intentKind
        $next.pendingRequestSequence = $sequence
    }
    [pscustomobject][ordered]@{
        state = [pscustomobject]$next
        intent = if ($null -ne $intentKind) {
            [pscustomobject][ordered]@{
                id = $next.pendingIntentId
                kind = $intentKind
                requestSequence = $next.pendingRequestSequence
            }
        } else { $null }
    }
}
