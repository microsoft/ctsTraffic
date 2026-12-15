[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$JournalPath,
    [Parameter(Mandatory)][guid]$FixtureId,
    [Parameter(Mandatory)][guid]$RunId,
    [Parameter(Mandatory)][string]$Volume,
    [Parameter(Mandatory)][string]$FileId,
    [Parameter(Mandatory)][string]$ExpectedSid,
    [Parameter(Mandatory)][string]$ParentAcl,
    [Parameter(Mandatory)][string]$FileAcl,
    [ValidateRange(1, 50)][int]$FixtureClockScale = 1,
    [ValidateRange(1, 899999)][int]$LeaseMilliseconds = 30000,
    [ValidateRange(1, 899999)][int]$ListenerLeaseMilliseconds = 15000,
    [ValidateSet('', 'ClaimPristine', 'PersistAttempt', 'PersistDispatch', 'PersistFinalStart', 'ClientDispatch')]
    [string]$HoldWriterAt = '',
    [ValidateSet('', 'DispatchReady', 'FinalStartReady', 'StartMockChild', 'ClientFinalStartReady', 'AfterListener')]
    [string]$HoldCoordinatorAt = '',
    [ValidateSet('', 'DispatchReady', 'FinalStartReady', 'StartMockChild', 'ClientFinalStartReady')]
    [string]$LoseCoordinatorAt = '',
    [ValidateSet('', 'BeforeAttempt', 'TornAttempt', 'AfterAttemptReadBack')]
    [string]$CrashWriterAt = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($FixtureId -eq [guid]::Empty -or $RunId -eq [guid]::Empty -or -not [Console]::IsInputRedirected) { exit 3 }
$bootstrap = [PowerShell]::Create()
$null = $bootstrap.AddScript({
    $text = [Text.StringBuilder]::new(32)
    for ($i = 0; $i -lt 32; $i++) {
        $character = [Console]::In.Read()
        if ($character -eq 10 -or $character -eq -1) { break }
        $null = $text.Append([char]$character)
    }
    if ($i -eq 32 -or $text.ToString() -cnotmatch '\A([1-9][0-9]{0,9})\|([1-9][0-9]{0,18})\r?\z') {
        return $false
    }
    $process = [Diagnostics.Process]::GetCurrentProcess()
    try { return $Matches[1] -ceq [string]$process.Id -and
        $Matches[2] -ceq [string]$process.StartTime.ToUniversalTime().ToFileTimeUtc() }
    finally { $process.Dispose() }
}.ToString())
$pinRead = $bootstrap.BeginInvoke()
if (-not $pinRead.AsyncWaitHandle.WaitOne(5000)) { [Environment]::Exit(3) }
$firstHost = $bootstrap.EndInvoke($pinRead)
if ($firstHost.Count -ne 1 -or $firstHost[0] -ne $true) { exit 3 }

try {
    $bootstrap.Dispose()
    . (Join-Path $PSScriptRoot 'PilotOfflineSupervisor.ps1')
    $journalScript = Join-Path $PSScriptRoot 'PilotOfflineJournal.ps1'
    $pathHelpers = Join-Path (Split-Path -Parent $PSScriptRoot) 'src\PilotSupervisorRehearsal.ps1'
    . $journalScript
    Initialize-CtsPilotOfflineJournalInterop

    $pin = @{
        Path = $JournalPath; FixtureId = $FixtureId; Volume = $Volume; FileId = $FileId
        Sid = $ExpectedSid; ParentAcl = $ParentAcl; FileAcl = $FileAcl
    }
    $server = [CtsPilotOfflineBinding]@{
        VmId = 'c1556aa3-4431-4ab8-bfc5-def1d0f62527'
        BootId = 'c1556aa3-4431-4ab8-bfc5-def1d0f62528'
        SpecSha256 = 'a' * 64
    }
    $client = [CtsPilotOfflineBinding]@{
        VmId = 'c1556aa3-4431-4ab8-bfc5-def1d0f62529'
        BootId = 'c1556aa3-4431-4ab8-bfc5-def1d0f6252a'
        SpecSha256 = 'b' * 64
    }
    $owner = New-CtsPilotOfflineOwner $RunId $server $client $LeaseMilliseconds $ListenerLeaseMilliseconds -DeferMockRelease
    $identity = @{
        StoreId = $owner.StoreId; RunId = $owner.RunId; AttemptId = $owner.AttemptId
        Bindings = @{ Server = $server; Client = $client }
    }
    $requests = [Collections.Concurrent.BlockingCollection[object]]::new(8)
    $coordinatorEffects = [Collections.Concurrent.BlockingCollection[object]]::new(8)
    $ingress = [Collections.Concurrent.BlockingCollection[object]]::new(16)
    $faults = [Collections.Concurrent.ConcurrentDictionary[string,int]]::new()
    $holds = [Collections.Concurrent.ConcurrentDictionary[string,long]]::new()
    $clock = [Diagnostics.Stopwatch]::new()
    $frequency = [Diagnostics.Stopwatch]::Frequency
    $writer = [PowerShell]::Create()
    $coordinator = [PowerShell]::Create()
    $trace = [Collections.Generic.List[object]]::new(64)

    $null = $writer.AddScript({
        param($Journal, $Helpers, $Identity, $Requests, $Ingress, $Faults, $Pin, $Hold, $Crash, $Holds, $Clock)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        try {
            . $Journal
            . $Helpers
            Invoke-CtsPilotOfflineJournalWriter $Identity $Requests $Ingress $Faults $Pin $Hold $Crash $Holds $Clock
        }
        catch { $null = $Faults.TryAdd('RequiredControlLost', 1) }
    }.ToString()).AddArgument($journalScript).AddArgument($pathHelpers).AddArgument($identity).
        AddArgument($requests).AddArgument($ingress).AddArgument($faults).AddArgument($pin).
        AddArgument($HoldWriterAt).AddArgument($CrashWriterAt).AddArgument($holds).AddArgument($clock)
    $null = $coordinator.AddScript({
        param($Effects, $Ingress, $Faults, $Hold, $Lose, $Holds, $Clock, $Frequency, $Scale)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        try {
            $guardian = [guid]::NewGuid()
            $child = [guid]::NewGuid()
            :coordinatorLoop foreach ($effect in $Effects.GetConsumingEnumerable()) {
                if ($Lose -ceq [string]$effect.Kind -or
                    ($Lose -ceq 'ClientFinalStartReady' -and $effect.Kind -eq 'FinalStartReady' -and $effect.Role -eq 'Client')) {
                    $null = $Faults.TryAdd('RequiredControlLost', 1)
                    return
                }
                if ($Hold -ceq [string]$effect.Kind -or
                    ($Hold -ceq 'ClientFinalStartReady' -and $effect.Kind -eq 'FinalStartReady' -and $effect.Role -eq 'Client')) {
                    $Holds['Coordinator'] = $Clock.ElapsedTicks
                    [Threading.Thread]::Sleep([Threading.Timeout]::Infinite)
                }
                $message = @{
                    StoreId = $effect.StoreId; RunId = $effect.RunId; AttemptId = $effect.AttemptId
                    Epoch = $effect.Epoch; Role = $effect.Role; Binding = $effect.Binding
                    Id = $effect.Id; ParentId = $effect.ParentId
                }
                switch ([string]$effect.Kind) {
                    DispatchReady { $message.Kind = 'ConsumeDispatch'; $message.ReadyToken = $effect.ReadyToken }
                    SubmitMock { $message.Kind = 'RequestFinalStart'; $message.ParentId = $effect.Id }
                    FinalStartReady { $message.Kind = 'ConsumeFinalStart'; $message.ReadyToken = $effect.ReadyToken }
                    StartMockChild {
                        if ($effect.Role -ne 'Server') { continue coordinatorLoop }
                        # Finish one local data-only observation; queue time cannot refresh it.
                        $message.Kind = 'ListenerReady'
                        $message.GuardianId = $guardian
                        $message.ChildId = $child
                        $message.Sequence = 1
                        $message.HasObservationTime = $true
                        $message.ObservedAtMilliseconds = [long][Math]::Floor(1000.0 * $Clock.ElapsedTicks * $Scale / $Frequency)
                    }
                    default { throw 'Unexpected coordinator effect.' }
                }
                if (-not $Ingress.TryAdd($message, 0)) { $null = $Faults.TryAdd('IngressCapacity', 1); return }
                if ($Hold -ceq 'AfterListener' -and $message.Kind -eq 'ListenerReady') {
                    $Holds['Coordinator'] = $Clock.ElapsedTicks
                    [Threading.Thread]::Sleep([Threading.Timeout]::Infinite)
                }
            }
        }
        catch { $null = $Faults.TryAdd('RequiredControlLost', 1) }
    }.ToString()).AddArgument($coordinatorEffects).AddArgument($ingress).AddArgument($faults).
        AddArgument($HoldCoordinatorAt).AddArgument($LoseCoordinatorAt).AddArgument($holds).AddArgument($clock).
        AddArgument($frequency).AddArgument($FixtureClockScale)
    $null = $writer.BeginInvoke()
    $null = $coordinator.BeginInvoke()
    $serverRequested = $false
    $clientRequested = $false
    $previousStepInput = -1L
    $decisionSample = $null
    $closeoutSample = $null
    $clock.Start()
    while (-not $owner.Ended) {
        foreach ($fact in 'RequiredControlLost', 'IngressCapacity') {
            if ($faults.ContainsKey($fact)) { Add-CtsPilotOfflineControlFact $owner $fact }
        }
        for ($i = 0; $i -lt 16; $i++) {
            [object]$message = $null
            if (-not $ingress.TryTake([ref]$message, 0)) { break }
            $null = Send-CtsPilotOfflineMessage $owner ([CtsPilotOfflineMessage]$message)
        }
        if ($owner.Armed -and -not $owner.AbortReason) {
            $role = if (-not $serverRequested) { 'Server' }
                elseif (-not $clientRequested -and (Test-CtsPilotOfflineListener $owner)) { 'Client' }
            if ($role) {
                if ($role -eq 'Server') { $serverRequested = $true } else { $clientRequested = $true }
                $null = Send-CtsPilotOfflineMessage $owner ([CtsPilotOfflineMessage]@{
                    Kind = 'RequestDispatch'; StoreId = $owner.StoreId; RunId = $owner.RunId
                    AttemptId = $owner.AttemptId; Epoch = $owner.Epoch; Role = $role; Binding = $owner.$role.Binding
                })
            }
        }

        $previous = $previousStepInput
        $previousOutcome = $owner.Outcome
        $inputTicks = $clock.ElapsedTicks
        $now = [long][Math]::Floor(1000.0 * $inputTicks * $FixtureClockScale / $frequency)
        Step-CtsPilotOfflineOwner $owner $now
        $completionTicks = $clock.ElapsedTicks
        $previousStepInput = $now
        if ($owner.DispatchAt -ge 0 -and ($previousOutcome -cne $owner.Outcome -or $owner.Ended)) {
            $sample = @{
                PreviousMilliseconds = $previous - $owner.DispatchAt; InputMilliseconds = $now - $owner.DispatchAt
                InputTicks = $inputTicks; CompletionTicks = $completionTicks
                CompletionMilliseconds = [long][Math]::Floor(1000.0 * $completionTicks * $FixtureClockScale / $frequency) - $owner.DispatchAt
            }
            if ($previousOutcome -cne $owner.Outcome) { $decisionSample = $sample }
            if ($owner.Ended) { $closeoutSample = $sample }
        }

        for ($i = 0; $i -lt 64; $i++) {
            $effect = Receive-CtsPilotOfflineEffect $owner
            if ($null -eq $effect) { break }
            if ($trace.Count -ge 64) { Add-CtsPilotOfflineControlFact $owner EffectCapacity; break }
            if (-not $owner.AbortReason -and -not $faults.IsEmpty) {
                foreach ($fact in 'RequiredControlLost', 'IngressCapacity') {
                    if ($faults.ContainsKey($fact)) { Add-CtsPilotOfflineControlFact $owner $fact }
                }
                Read-CtsPilotOfflineControl $owner
            }
            $kind = [string]$effect.Kind
            $route = $null
            switch -Regex ($kind) {
                '^(ClaimPristine|PersistAttempt|PersistDispatch|PersistFinalStart)$' { $route = $requests }
                '^(DispatchReady|SubmitMock|FinalStartReady|StartMockChild)$' { $route = $coordinatorEffects }
            }
            if ($null -ne $route -and ($owner.AbortReason -or $effect.Epoch -ne $owner.Epoch)) { continue }
            $releaseEndpoint = $null
            if ($kind -in 'SubmitMock', 'StartMockChild') {
                $releaseEndpoint = $owner.([string]$effect.Role)
                if (-not [object]::ReferenceEquals($releaseEndpoint.MockReleaseProposal, $effect)) { continue }
                $firstSubmit = $kind -eq 'SubmitMock' -and $effect.Role -eq 'Server'
                $handoffNow = [long][Math]::Floor(1000.0 * $clock.ElapsedTicks * $FixtureClockScale / $frequency)
                $reason = $null
                if ($firstSubmit) {
                    if (-not (Test-CtsPilotOfflineFresh $handoffNow $owner.ArmedAt $owner.Lease)) {
                        $reason = 'ArmingDeadline'
                    }
                }
                else {
                    foreach ($endpoint in $owner.Server, $owner.Client) {
                        if ($endpoint.Submitted -and -not $endpoint.Exited -and
                            -not (Test-CtsPilotOfflineFresh $handoffNow ([Math]::Max($endpoint.SubmittedAt, $endpoint.LastProgress)) $owner.Lease)) {
                            $reason = 'ProgressDeadline'
                            break
                        }
                    }
                    if (-not $reason -and -not (Test-CtsPilotOfflineFresh $handoffNow $owner.DispatchAt 900000)) {
                        $reason = 'DecisionDeadline'
                    }
                    if (-not $reason -and $effect.Role -eq 'Client' -and ($owner.Server.Exited -or
                        -not (Test-CtsPilotOfflineFresh $handoffNow $owner.Server.ListenerAt $owner.ListenerLease))) {
                        $reason = 'ListenerExpiredBeforeHandoff'
                    }
                }
                if ($reason) {
                    $owner.Now = $handoffNow
                    Stop-CtsPilotOfflineAdmission $owner $reason
                    continue
                }
            }
            if ($null -ne $route -and -not $route.TryAdd($effect, 0)) {
                Add-CtsPilotOfflineControlFact $owner EffectCapacity
                Read-CtsPilotOfflineControl $owner
                continue
            }
            if ($null -ne $releaseEndpoint) { $owner.CommitMockRelease($releaseEndpoint, $effect) }
            $trace.Add(@{
                Kind = $kind; Role = [string]$effect.Role; Epoch = $effect.Epoch
                Id = $effect.Id; ParentId = $effect.ParentId; AtMilliseconds = $effect.NowMilliseconds
            })
        }
        if (-not $owner.Ended) { [Threading.Thread]::Sleep(5) }
    }

    $report = @{
        Outcome = $owner.Outcome; AbortReason = $owner.AbortReason; RunId = $owner.RunId
        AttemptId = $owner.AttemptId; FixtureId = $FixtureId; DispatchAtMilliseconds = $owner.DispatchAt
        ClockFrequency = $frequency; ClockScale = $FixtureClockScale
        Decision = $decisionSample; Closeout = $closeoutSample; HoldEnteredTicks = $holds.ToArray()
        Effects = $trace.ToArray(); Authentication = 'NotImplemented'
    }
    # Reporting is best effort outside the deadline owner. Do not join stalled
    # actors or rely on stdout being drained for process termination.
    $egress = [PowerShell]::Create()
    $null = $egress.AddScript({
        param($Report)
        [Console]::Out.WriteLine(($Report | ConvertTo-Json -Compress -Depth 7))
        [Console]::Out.Flush()
    }.ToString()).AddArgument($report)
    $pending = $egress.BeginInvoke()
    $budget = [Diagnostics.Stopwatch]::StartNew()
    while (-not $pending.IsCompleted -and $budget.ElapsedMilliseconds -lt 500) { [Threading.Thread]::Sleep(5) }
    if (-not $pending.IsCompleted -or $egress.HadErrors) { [Environment]::Exit(5) }
    if ($owner.DispatchAt -lt 0) { [Environment]::Exit(4) }
    [Environment]::Exit(0)
}
catch {
    [Environment]::Exit(6)
}
