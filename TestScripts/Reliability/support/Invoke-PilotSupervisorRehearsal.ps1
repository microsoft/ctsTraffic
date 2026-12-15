[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$JournalPath,
    [ValidateRange(1, 50)][int]$MillisecondsPerPilotSecond = 4,
    [ValidateSet('', 'Attempt', 'Server', 'Client')][string]$HoldWriteKind = '',
    [switch]$SuppressWriteHoldSignal
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($SuppressWriteHoldSignal -and $HoldWriteKind -cne 'Client') {
    throw 'SuppressWriteHoldSignal requires HoldWriteKind Client.'
}
$source = Join-Path (Split-Path -Parent $PSScriptRoot) 'src\PilotSupervisorRehearsal.ps1'
. $source

function New-RehearsalDeadlineObservation {
    param([long]$Deadline, [long]$Previous, [long]$Current, [long]$Ticks,
        [long]$CompletionElapsed, [long]$CompletionTicks,
        [bool]$CoordinatorHeld, [bool]$WriteHeld, [long]$Tolerance)

    [ordered]@{
        PreviousElapsedMilliseconds = $Previous; ElapsedMilliseconds = $Current; MonotonicTicks = $Ticks
        CompletionElapsedMilliseconds = $CompletionElapsed; CompletionMonotonicTicks = $CompletionTicks
        CoordinatorHeld = $CoordinatorHeld; WriteHeld = $WriteHeld
        WithinBounds = $Previous -lt $Deadline -and $Current -ge $Deadline -and
            $CompletionElapsed -le ($Deadline + $Tolerance)
    }
}

$requests = [Collections.Concurrent.BlockingCollection[object]]::new()
$events = [Collections.Concurrent.ConcurrentQueue[object]]::new()
$work = [Collections.Concurrent.BlockingCollection[object]]::new()
$release = [Threading.ManualResetEventSlim]::new($false)
$holdEntries = [Collections.Concurrent.ConcurrentDictionary[string, long]]::new()
$clock = [Diagnostics.Stopwatch]::StartNew()
$writer = [PowerShell]::Create()
$coordinator = [PowerShell]::Create()
try {
    $null = $writer.AddScript({
        param($Source, $Requests, $Events, $JournalPath, $HoldWriteKind, $Release, $Clock, $HoldEntries, $SuppressSignal)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        . $Source
        Invoke-CtsPilotRehearsalWriter $Requests $Events $JournalPath $HoldWriteKind $Release $Clock $HoldEntries `
            -SuppressWriteHoldSignal:$SuppressSignal
    }.ToString()).AddArgument($source).AddArgument($requests).AddArgument($events).AddArgument($JournalPath).
        AddArgument($HoldWriteKind).AddArgument($release).AddArgument($clock).AddArgument($holdEntries).
        AddArgument($SuppressWriteHoldSignal.IsPresent)
    $writeRun = $writer.BeginInvoke()
    $null = $coordinator.AddScript({
        param($Work, $Events, $Release, $Clock, $HoldEntries)
        foreach ($permit in $Work.GetConsumingEnumerable()) {
            # Finish one benign work unit, then block; there is no heartbeat responder.
            $workUnit = [Array]::IndexOf([int[]]@(7, 9), 9)
            $Events.Enqueue(@{ Kind = 'Progress'; Role = $permit.Role; Id = $permit.Id; Epoch = $permit.Epoch
                AttemptId = $permit.AttemptId; Sequence = $workUnit; ListenerReady = $true; ControlAvailable = $true })
            $null = $HoldEntries.TryAdd('Coordinator', $Clock.ElapsedTicks)
            $Release.Wait()
            return
        }
    }.ToString()).AddArgument($work).AddArgument($events).AddArgument($release).AddArgument($clock).AddArgument($holdEntries)
    $coordinatorRun = $coordinator.BeginInvoke()

    $state = New-CtsPilotRehearsalState -AttemptId ([guid]::NewGuid().ToString('N'))
    $dispatchWall = $null
    $dispatchTicks = $null
    $decisionObservation = $null
    $closeoutObservation = $null
    $frequency = [Diagnostics.Stopwatch]::Frequency
    $tolerance = [long][Math]::Ceiling(250000.0 / $MillisecondsPerPilotSecond)
    $serverRequested = $false
    $clientRequested = $false
    Update-CtsPilotRehearsal $state 0 @{ Kind = 'Start' }
    while (-not $state.CloseoutEnded) {
        # Snapshot published holds before taking the timer sample; late publication cannot count for this sample.
        [long]$coordinatorEntry = 0
        [long]$writeEntry = 0
        $coordinatorEntered = $holdEntries.TryGetValue('Coordinator', [ref]$coordinatorEntry)
        $writerEntered = $holdEntries.TryGetValue('Writer', [ref]$writeEntry)
        $ticks = $clock.ElapsedTicks
        $wall = [long][Math]::Floor(1000.0 * $ticks / $frequency)
        $now = $wall
        if ($null -ne $dispatchWall) {
            # A fixed one-second unscaled interval lets benign work start; neither worker controls the clock.
            $unscaled = [Math]::Min(1000L, $wall - $dispatchWall)
            $now = $state.DispatchAt + $unscaled +
                [long][Math]::Floor(($wall - $dispatchWall - $unscaled) * 1000.0 / $MillisecondsPerPilotSecond)
        }
        $previous = $state.Now
        $outcomeBefore = $state.Outcome
        Update-CtsPilotRehearsal $state $now
        $completionTicks = $clock.ElapsedTicks
        if ($null -ne $state.DispatchAt -and ($outcomeBefore -cne $state.Outcome -or $state.CloseoutEnded)) {
            $coordinatorHeld = $coordinatorEntered -and $coordinatorEntry -le $ticks -and -not $coordinatorRun.IsCompleted
            $writeHeld = $writerEntered -and $writeEntry -le $ticks -and -not $writeRun.IsCompleted
            $completionWall = [long][Math]::Floor(1000.0 * $completionTicks / $frequency)
            $completionUnscaled = [Math]::Min(1000L, $completionWall - $dispatchWall)
            $completionElapsed = $completionUnscaled +
                [long][Math]::Floor(($completionWall - $dispatchWall - $completionUnscaled) * 1000.0 / $MillisecondsPerPilotSecond)
            if ($outcomeBefore -cne $state.Outcome) {
                $decisionObservation = New-RehearsalDeadlineObservation 900000 ($previous - $state.DispatchAt) `
                    ($now - $state.DispatchAt) $ticks $completionElapsed $completionTicks $coordinatorHeld $writeHeld $tolerance
            }
            if ($state.CloseoutEnded) {
                $closeoutObservation = New-RehearsalDeadlineObservation 1500000 ($previous - $state.DispatchAt) `
                    ($now - $state.DispatchAt) $ticks $completionElapsed $completionTicks $coordinatorHeld $writeHeld $tolerance
            }
        }
        $event = $null
        while (-not $state.CloseoutEnded -and $events.TryDequeue([ref]$event)) {
            Update-CtsPilotRehearsal $state $now $event
        }
        if ($state.Status -ceq 'Active' -and -not $serverRequested) {
            $serverRequested = $true
            Update-CtsPilotRehearsal $state $now @{ Kind = 'Intent'; Role = 'Server' }
        }
        if ($HoldWriteKind -ceq 'Client' -and $state.Status -ceq 'Active' -and
            $state.Server.ListenerReady -and -not $clientRequested) {
            $clientRequested = $true
            Update-CtsPilotRehearsal $state $now @{ Kind = 'Intent'; Role = 'Client' }
        }
        while ($state.Effects.Count -gt 0) {
            $effect = $state.Effects.Dequeue()
            if ($effect.Kind -ceq 'Write' -and $effect.Epoch -eq $state.Epoch) {
                $requests.Add($effect)
            }
            elseif ($effect.Kind -ceq 'Permit' -and $effect.Role -ceq 'Server') {
                Update-CtsPilotRehearsal $state $now @{
                    Kind = 'Consume'; Role = $effect.Role; Id = $effect.Id; Epoch = $effect.Epoch
                    AttemptId = $effect.AttemptId
                }
                if ($state.Server.Consumed) {
                    $dispatchWall = $wall
                    $dispatchTicks = $ticks
                    $work.Add($effect)
                }
            }
        }
        if (-not $state.CloseoutEnded) { Start-Sleep -Milliseconds 5 }
    }

    [ordered]@{
        Outcome = $state.Outcome; Epoch = $state.Epoch; CloseoutEnded = $state.CloseoutEnded
        AttemptId = $state.AttemptId; AbortReason = $state.AbortReason
        Server = $state.Server; Client = $state.Client; Timeline = $state.Timeline.ToArray()
        CoordinatorStillStalled = $holdEntries.ContainsKey('Coordinator') -and -not $coordinatorRun.IsCompleted
        WriteStillStalled = $holdEntries.ContainsKey('Writer') -and -not $writeRun.IsCompleted
        ClockFrequency = $frequency; DispatchAt = $state.DispatchAt; DispatchMonotonicTicks = $dispatchTicks
        CoordinatorHoldEnteredTicks = $(if ($holdEntries.ContainsKey('Coordinator')) { $holdEntries['Coordinator'] })
        WriteHoldEnteredTicks = $(if ($holdEntries.ContainsKey('Writer')) { $holdEntries['Writer'] })
        DecisionObservation = $decisionObservation; CloseoutObservation = $closeoutObservation
        DeadlineObservationToleranceMilliseconds = $tolerance
        BothStalledAtDeadlines = $null -ne $decisionObservation -and $null -ne $closeoutObservation -and
            $decisionObservation.CoordinatorHeld -and $decisionObservation.WriteHeld -and $decisionObservation.WithinBounds -and
            $closeoutObservation.CoordinatorHeld -and $closeoutObservation.WriteHeld -and $closeoutObservation.WithinBounds
    } | ConvertTo-Json -Depth 8 -Compress
}
finally {
    $requests.CompleteAdding()
    $work.CompleteAdding()
    $release.Set()
    # Do not stop or join a pipeline that may still be in I/O.
}
