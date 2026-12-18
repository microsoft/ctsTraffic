# Definition-only private offline seam. The module does not load this directory.

enum CtsPilotOfflineRole { None; Server; Client }

enum CtsPilotOfflineInput {
    None; PristineClaimed; FlushReadBack; JournalRejected; Loss
    RequestDispatch; ConsumeDispatch; RequestFinalStart; ConsumeFinalStart
    Progress; ListenerReady; ExitConfirmed
}

enum CtsPilotOfflineOutput {
    None; ClaimPristine; PersistAttempt; PersistDispatch; PersistFinalStart
    DispatchReady; FinalStartReady; SubmitMock; StartMockChild
    StopIntent; StopUnavailable; PreserveEvidence; ExitObserved; Decision; CloseoutEnded
    JournalAcknowledged; MockDispatchRecorded; MockStartRecorded
}

enum CtsPilotOfflineControlFact {
    RequiredControlLost = 1
    ServerControlLost = 2
    ClientControlLost = 4
    IngressCapacity = 8
    EffectCapacity = 16
}

class CtsPilotOfflineBinding {
    [guid]$VmId
    [guid]$BootId
    [string]$SpecSha256
}

class CtsPilotOfflineEnvelope {
    [guid]$StoreId
    [guid]$RunId
    [guid]$AttemptId
    [int]$Epoch
    [CtsPilotOfflineRole]$Role
    [CtsPilotOfflineBinding]$Binding
    [guid]$Id
    [guid]$ParentId
    [guid]$GuardianId
    [guid]$ChildId
    [Nullable[int]]$ExitCode
}

class CtsPilotOfflineMessage : CtsPilotOfflineEnvelope {
    [CtsPilotOfflineInput]$Kind
    [CtsPilotOfflineOutput]$Record
    [guid]$ReadyToken
    [bool]$HasObservationTime
    [long]$ObservedAtMilliseconds
    [long]$Sequence
}

class CtsPilotOfflineEffect : CtsPilotOfflineEnvelope {
    [CtsPilotOfflineOutput]$Kind
    [guid]$ReadyToken
    [long]$NowMilliseconds
    [long]$LastProgressMilliseconds = -1
    [long]$Sequence
    [string]$Detail
}

class CtsPilotOfflineEndpoint {
    [CtsPilotOfflineBinding]$Binding
    [guid]$DispatchId
    [guid]$FinalId
    [guid]$DispatchReadyToken
    [guid]$FinalReadyToken
    [CtsPilotOfflineEffect]$MockReleaseProposal
    [bool]$Submitted
    [bool]$FinalReleased
    [long]$SubmittedAt = -1
    [long]$FinalReleasedAt = -1
    [long]$LastProgress = -1
    [long]$ListenerAt = -1
    [CtsPilotOfflineBinding]$ListenerBinding
    [long]$Sequence
    [guid]$GuardianId
    [guid]$ChildId
    [bool]$Exited
    [bool]$StopIntended
}

class CtsPilotOfflineOwner {
    [object]$IntegratedGate
    [guid[]]$IntegratedIds
    [long]$IntegratedAnchor = -1
    [Diagnostics.Stopwatch]$IntegratedClock
    [long]$IntegratedClockScale
    [guid]$StoreId = 'c1556aa3-4431-4ab8-bfc5-def1d0f62526'
    [guid]$RunId
    [guid]$AttemptId = [guid]::NewGuid()
    [int]$Epoch = 1
    [long]$Lease
    [long]$ListenerLease
    [long]$Now = -1
    [long]$ArmedAt = -1
    [long]$DispatchAt = -1
    [long]$PendingAt = -1
    [CtsPilotOfflineEffect]$Pending
    [bool]$Armed
    [bool]$Ended
    [bool]$DeferMockRelease
    [bool]$OwnerFencedMock
    [bool]$PendingAcknowledged
    [string]$AbortReason
    [string]$Outcome = 'Pending'
    [CtsPilotOfflineEndpoint]$Server = [CtsPilotOfflineEndpoint]::new()
    [CtsPilotOfflineEndpoint]$Client = [CtsPilotOfflineEndpoint]::new()
    [System.Collections.Concurrent.BlockingCollection[CtsPilotOfflineMessage]]$Ingress =
        [System.Collections.Concurrent.BlockingCollection[CtsPilotOfflineMessage]]::new(32)
    [System.Collections.Concurrent.ConcurrentDictionary[int,int]]$Control =
        [System.Collections.Concurrent.ConcurrentDictionary[int,int]]::new()
    [System.Collections.Concurrent.BlockingCollection[CtsPilotOfflineEffect]]$Effects =
        [System.Collections.Concurrent.BlockingCollection[CtsPilotOfflineEffect]]::new(64)

    CtsPilotOfflineOwner() {
        $null = $this.Control.TryAdd(0, 0)
    }

    # The sole owner calls this after accepting the release, without a second gate.
    [void] CommitMockRelease([CtsPilotOfflineEndpoint]$Endpoint, [CtsPilotOfflineEffect]$Effect) {
        if ($this.OwnerFencedMock) { throw 'Fenced mock actions are recorded only by the owner step.' }
        if ($Effect.Kind -eq [CtsPilotOfflineOutput]::SubmitMock) {
            $Endpoint.SubmittedAt = $Effect.NowMilliseconds
            $Endpoint.Submitted = $true
            if ($Effect.Role -eq [CtsPilotOfflineRole]::Server) { $this.DispatchAt = $Effect.NowMilliseconds }
        }
        else {
            $Endpoint.FinalReleasedAt = $Effect.NowMilliseconds
            $Endpoint.FinalReleased = $true
        }
        $Endpoint.MockReleaseProposal = $null
    }
}

function Copy-CtsPilotOfflineBinding([CtsPilotOfflineBinding]$Binding) {
    if ($null -eq $Binding) { return }
    return [CtsPilotOfflineBinding]@{
        VmId = $Binding.VmId; BootId = $Binding.BootId; SpecSha256 = $Binding.SpecSha256
    }
}

function Test-CtsPilotOfflineBinding([CtsPilotOfflineBinding]$First, [CtsPilotOfflineBinding]$Second) {
    if ($null -eq $First -or $null -eq $Second) { return ($null -eq $First -and $null -eq $Second) }
    return ($First.VmId -eq $Second.VmId -and $First.BootId -eq $Second.BootId -and
        $First.SpecSha256 -ceq $Second.SpecSha256)
}

function New-CtsPilotOfflineOwner {
    param(
        [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][CtsPilotOfflineBinding]$Server,
        [Parameter(Mandatory)][CtsPilotOfflineBinding]$Client,
        [Parameter(Mandatory)][ValidateRange(1, 899999)][long]$LeaseMilliseconds,
        [Parameter(Mandatory)][ValidateRange(1, 899999)][long]$ListenerLeaseMilliseconds,
        [switch]$DeferMockRelease,
        [switch]$OwnerFencedMock
    )
    if ($DeferMockRelease -and $OwnerFencedMock) { throw 'Fenced mock actions cannot be handed off.' }
    foreach ($binding in $Server, $Client) {
        if ($binding.VmId -eq [guid]::Empty -or $binding.BootId -eq [guid]::Empty -or
            $binding.SpecSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid mock endpoint binding.' }
    }
    if ($RunId -eq [guid]::Empty -or $Server.VmId -eq $Client.VmId) { throw 'Invalid mock run binding.' }
    $owner = [CtsPilotOfflineOwner]::new()
    $owner.RunId = $RunId
    $owner.Lease = $LeaseMilliseconds
    $owner.ListenerLease = $ListenerLeaseMilliseconds
    $owner.DeferMockRelease = $DeferMockRelease.IsPresent
    $owner.OwnerFencedMock = $OwnerFencedMock.IsPresent
    $owner.Server.Binding = Copy-CtsPilotOfflineBinding $Server
    $owner.Client.Binding = Copy-CtsPilotOfflineBinding $Client
    return $owner
}

function Add-CtsPilotOfflineControlFact([CtsPilotOfflineOwner]$Owner, [CtsPilotOfflineControlFact]$Fact) {
    [int]$current = 0
    # A failed comparison means another writer added at least one of the five sticky bits.
    do {
        $null = $Owner.Control.TryGetValue(0, [ref]$current)
        $updated = $current -bor $Fact
        if ($updated -eq $current) { return }
    } while (-not $Owner.Control.TryUpdate(0, $updated, $current))
}

function Send-CtsPilotOfflineMessage([CtsPilotOfflineOwner]$Owner, [CtsPilotOfflineMessage]$Message) {
    if ($null -eq $Message -or $Owner.Ended) { return $false }
    if ($Message.Kind -eq 'Loss') {
        if ($Message.StoreId -ne $Owner.StoreId -or $Message.RunId -ne $Owner.RunId -or
            $Message.AttemptId -ne $Owner.AttemptId -or $Message.Epoch -ne 1) { return $false }
        if ($Message.Role -eq 'None') {
            Add-CtsPilotOfflineControlFact $Owner RequiredControlLost
            return $true
        }
        if ($Message.Role -notin 'Server', 'Client' -or
            -not (Test-CtsPilotOfflineBinding $Owner.([string]$Message.Role).Binding $Message.Binding)) { return $false }
        Add-CtsPilotOfflineControlFact $Owner "$($Message.Role)ControlLost"
        return $true
    }
    $copy = [CtsPilotOfflineMessage]@{
        Kind = $Message.Kind; Record = $Message.Record; StoreId = $Message.StoreId
        RunId = $Message.RunId; AttemptId = $Message.AttemptId; Epoch = $Message.Epoch
        Role = $Message.Role
        Id = $Message.Id; ParentId = $Message.ParentId; GuardianId = $Message.GuardianId
        ChildId = $Message.ChildId; Sequence = $Message.Sequence
        ReadyToken = $Message.ReadyToken; HasObservationTime = $Message.HasObservationTime
        ObservedAtMilliseconds = $Message.ObservedAtMilliseconds
    }
    if ($null -ne $Message.Binding) { $copy.Binding = Copy-CtsPilotOfflineBinding $Message.Binding }
    if ($null -ne $Message.ExitCode) { $copy.ExitCode = $Message.ExitCode }
    if ($Owner.Ingress.TryAdd($copy, 0)) { return $true }
    Add-CtsPilotOfflineControlFact $Owner IngressCapacity
    return $false
}

function Receive-CtsPilotOfflineEffect([CtsPilotOfflineOwner]$Owner) {
    [CtsPilotOfflineEffect]$effect = $null
    if ($Owner.Effects.TryTake([ref]$effect, 0)) { return $effect }
}

function New-CtsPilotOfflineEffect($Owner, [CtsPilotOfflineOutput]$Kind, [CtsPilotOfflineRole]$Role,
    [guid]$Id = [guid]::Empty, [guid]$ParentId = [guid]::Empty, [string]$Detail = '') {
    $effect = [CtsPilotOfflineEffect]@{
        Kind = $Kind; StoreId = $Owner.StoreId; RunId = $Owner.RunId; AttemptId = $Owner.AttemptId
        Epoch = $Owner.Epoch; Role = $Role; Id = $Id; ParentId = $ParentId; Detail = $Detail
        NowMilliseconds = $Owner.Now
    }
    if ($Role -ne 'None') {
        $endpoint = $Owner.([string]$Role)
        $effect.Binding = Copy-CtsPilotOfflineBinding $endpoint.Binding
        $effect.GuardianId = $endpoint.GuardianId
        $effect.ChildId = $endpoint.ChildId
        $effect.LastProgressMilliseconds = $endpoint.LastProgress
        $effect.Sequence = $endpoint.Sequence
    }
    return $effect
}

function Publish-CtsPilotOfflineEffect($Owner, [CtsPilotOfflineEffect]$Effect) {
    if (-not $Owner.Effects.TryAdd($Effect, 0)) { Add-CtsPilotOfflineControlFact $Owner EffectCapacity }
}

function Publish-CtsPilotOfflineMockRelease($Owner, $Endpoint, [CtsPilotOfflineEffect]$Effect) {
    if ($Owner.DeferMockRelease) {
        $Endpoint.MockReleaseProposal = $Effect
    }
    else {
        $Owner.CommitMockRelease($Endpoint, $Effect)
    }
    Publish-CtsPilotOfflineEffect $Owner $Effect
}

function Request-CtsPilotOfflineWrite($Owner, $Kind, $Role, [guid]$ParentId = [guid]::Empty) {
    $id = [guid]::NewGuid()
    if ($null -ne $Owner.IntegratedGate -and $Role -ne 'None') {
        $index = if ($Role -eq 'Server') { 0 } else { 2 }
        if ($Kind -eq 'PersistFinalStart') { $index++ }
        $id = $Owner.IntegratedIds[$index]
    }
    $Owner.Pending = New-CtsPilotOfflineEffect $Owner $Kind $Role $id $ParentId
    $Owner.PendingAt = $Owner.Now
    if ($Owner.OwnerFencedMock) {
        # Reserve once before publishing the write-ahead intent. Abort never restores an ID.
        if ($Kind -eq 'PersistDispatch') { $Owner.([string]$Role).DispatchId = $id }
        if ($Kind -eq 'PersistFinalStart') { $Owner.([string]$Role).FinalId = $id }
    }
    # Keep the comparison record distinct from the adapter's copy.
    Publish-CtsPilotOfflineEffect $Owner (New-CtsPilotOfflineEffect $Owner $Kind $Role $id $ParentId)
}

function Test-CtsPilotOfflineFresh([long]$Now, [long]$At, [long]$Lease) {
    return ($At -ge 0 -and $At -le $Now -and ($Now - $At) -lt $Lease)
}

function Test-CtsPilotOfflineListener($Owner) {
    $server = $Owner.Server
    return (-not $server.Exited -and
        (Test-CtsPilotOfflineFresh $Owner.Now $server.ListenerAt $Owner.ListenerLease) -and
        (-not $Owner.OwnerFencedMock -or ($server.FinalReleased -and
            $server.GuardianId -ne [guid]::Empty -and $server.ChildId -ne [guid]::Empty -and
            (Test-CtsPilotOfflineBinding $server.Binding $server.ListenerBinding))))
}

function Stop-CtsPilotOfflineAdmission($Owner, [string]$Reason = '') {
    if ($Owner.AbortReason) { return }
    [int]$facts = 0
    # Use one snapshot for both the reason and the endpoint classifications.
    $null = $Owner.Control.TryGetValue(0, [ref]$facts)
    foreach ($fact in 'RequiredControlLost', 'ServerControlLost', 'ClientControlLost', 'IngressCapacity', 'EffectCapacity') {
        if ($facts -band [CtsPilotOfflineControlFact]$fact) {
            $Reason = $fact
            break
        }
    }
    if (-not $Reason) { return }
    $Owner.AbortReason = $Reason
    $Owner.Epoch++
    $Owner.Pending = $null
    $Owner.PendingAcknowledged = $false
    foreach ($role in 'Server', 'Client') {
        $endpoint = $Owner.$role
        $endpoint.DispatchReadyToken = [guid]::Empty
        $endpoint.FinalReadyToken = [guid]::Empty
        $endpoint.MockReleaseProposal = $null
        if (-not $endpoint.Submitted -or $endpoint.Exited) { continue }
        if ($null -ne $Owner.IntegratedGate) { continue } # Dedicated one-shot custody lane owns mock stop.
        $endpoint.StopIntended = -not ($facts -band [CtsPilotOfflineControlFact]::RequiredControlLost) -and
            -not ($facts -band [CtsPilotOfflineControlFact]"${role}ControlLost") -and
            $endpoint.GuardianId -ne [guid]::Empty -and
            (Test-CtsPilotOfflineFresh $Owner.Now $endpoint.LastProgress $Owner.Lease)
        $kind = if ($endpoint.StopIntended) { 'StopIntent' } else { 'StopUnavailable' }
        Publish-CtsPilotOfflineEffect $Owner (New-CtsPilotOfflineEffect $Owner $kind $role `
            $endpoint.DispatchId $endpoint.FinalId $Reason)
    }
    if ($Owner.DispatchAt -lt 0 -and $Owner.IntegratedAnchor -lt 0) {
        $Owner.Outcome = 'Blocked'
        $Owner.Ended = $true
        return
    }
    foreach ($role in 'Server', 'Client') {
        $endpoint = $Owner.$role
        if ($endpoint.Submitted) {
            Publish-CtsPilotOfflineEffect $Owner (New-CtsPilotOfflineEffect $Owner PreserveEvidence $role `
                $endpoint.DispatchId $endpoint.FinalId $Reason)
        }
    }
}

function Read-CtsPilotOfflineControl($Owner) {
    if ($null -ne $Owner.IntegratedGate -and [int]$Owner.IntegratedGate.Loss) {
        Stop-CtsPilotOfflineAdmission $Owner 'IntegratedControlLost'
    }
    else { Stop-CtsPilotOfflineAdmission $Owner }
}

function Update-CtsPilotOfflineDeadlines($Owner) {
    Read-CtsPilotOfflineControl $Owner
    if ($null -ne $Owner.IntegratedGate -and $Owner.IntegratedAnchor -ge 0 -and
        $Owner.Now - $Owner.IntegratedAnchor -ge 900000) {
        Stop-CtsPilotOfflineAdmission $Owner 'DecisionDeadline'
    }
    if (-not $Owner.AbortReason) {
        if ($null -ne $Owner.Pending -and $Owner.Now - $Owner.PendingAt -ge $Owner.Lease) {
            Stop-CtsPilotOfflineAdmission $Owner 'JournalDeadline'
        }
        elseif ($Owner.DispatchAt -lt 0 -and $Owner.Now - $Owner.ArmedAt -ge $Owner.Lease) {
            Stop-CtsPilotOfflineAdmission $Owner 'ArmingDeadline'
        }
        else {
            foreach ($endpoint in $Owner.Server, $Owner.Client) {
                $progressAt = [Math]::Max($endpoint.SubmittedAt, $endpoint.LastProgress)
                if ($endpoint.Submitted -and -not $endpoint.Exited -and
                    -not (Test-CtsPilotOfflineFresh $Owner.Now $progressAt $Owner.Lease)) {
                    Stop-CtsPilotOfflineAdmission $Owner 'ProgressDeadline'
                }
            }
        }
    }
    if ($null -ne $Owner.IntegratedGate -or $Owner.DispatchAt -lt 0) { return }
    $elapsed = $Owner.Now - $Owner.DispatchAt
    if ($elapsed -ge 900000 -and $Owner.Outcome -eq 'Pending') {
        Stop-CtsPilotOfflineAdmission $Owner 'DecisionDeadline'
        $Owner.Outcome = 'ExitConfirmed'
        foreach ($endpoint in $Owner.Server, $Owner.Client) {
            if (-not $endpoint.Submitted -or $endpoint.Exited) { continue }
            if ($endpoint.StopIntended) { $Owner.Outcome = 'StopUnknown'; break }
            $Owner.Outcome = 'Unknown'
        }
        Publish-CtsPilotOfflineEffect $Owner (New-CtsPilotOfflineEffect $Owner Decision None -Detail $Owner.Outcome)
    }
    if ($elapsed -ge 1500000 -and -not $Owner.Ended) {
        $Owner.Ended = $true
        Publish-CtsPilotOfflineEffect $Owner (New-CtsPilotOfflineEffect $Owner CloseoutEnded None -Detail $Owner.Outcome)
    }
}

function Complete-CtsPilotOfflineFencedWrite($Owner, [CtsPilotOfflineEffect]$Intent) {
    # This operation is single-owner and uses the current step's monotonic sample.
    # It does not hand off an invocable effect or claim an atomic cross-thread fence.
    Update-CtsPilotOfflineDeadlines $Owner
    if ($Owner.AbortReason -or $Owner.Ended -or -not $Owner.PendingAcknowledged -or
        -not [object]::ReferenceEquals($Intent, $Owner.Pending)) { return }
    if ($Intent.Epoch -ne $Owner.Epoch) {
        Stop-CtsPilotOfflineAdmission $Owner 'ReservationEpochChanged'
        return
    }

    $endpoint = $Owner.([string]$Intent.Role)
    if (-not (Test-CtsPilotOfflineBinding $endpoint.Binding $Intent.Binding)) {
        Stop-CtsPilotOfflineAdmission $Owner 'EndpointBindingChanged'
        return
    }
    if ($Intent.Role -eq 'Client' -and -not (Test-CtsPilotOfflineListener $Owner)) {
        Stop-CtsPilotOfflineAdmission $Owner 'ListenerUnavailableAtFence'
        return
    }
    $dispatch = $Intent.Kind -eq 'PersistDispatch'
    if ($dispatch) {
        if ($endpoint.Submitted -or $endpoint.DispatchId -ne $Intent.Id) {
            Stop-CtsPilotOfflineAdmission $Owner 'DispatchReservationChanged'
            return
        }
    }
    elseif ($Intent.Kind -ne 'PersistFinalStart' -or -not $endpoint.Submitted -or
        $endpoint.FinalReleased -or $endpoint.FinalId -ne $Intent.Id -or $endpoint.DispatchId -ne $Intent.ParentId) {
        Stop-CtsPilotOfflineAdmission $Owner 'FinalStartReservationChanged'
        return
    }

    # Loss and expiry already visible to this step take precedence over the local action.
    Read-CtsPilotOfflineControl $Owner
    if ($Owner.AbortReason -or $Intent.Epoch -ne $Owner.Epoch) { return }
    if ($null -ne $Owner.IntegratedGate) {
        $sample = $Owner.IntegratedClock.ElapsedMilliseconds * $Owner.IntegratedClockScale
        if ($sample -lt $Owner.Now) { Stop-CtsPilotOfflineAdmission $Owner 'InvalidMonotonicTime'; return }
        $Owner.Now = $sample
        Update-CtsPilotOfflineDeadlines $Owner
        if ($Owner.AbortReason -or $Intent.Epoch -ne $Owner.Epoch) { return }
        if ($Intent.Role -eq 'Client' -and -not (Test-CtsPilotOfflineListener $Owner)) {
            Stop-CtsPilotOfflineAdmission $Owner 'ListenerUnavailableAtFence'
            return
        }
        if (-not $Owner.IntegratedGate.TryRecord(($Intent.Role -eq 'Client'), (-not $dispatch))) {
            Stop-CtsPilotOfflineAdmission $Owner 'IntegratedFenceRejected'
            return
        }
    }
    $Owner.PendingAcknowledged = $false
    $Owner.Pending = $null
    if ($dispatch) {
        if ($Intent.Role -eq 'Server') { $Owner.DispatchAt = $Owner.Now }
        $endpoint.SubmittedAt = $Owner.Now
        $endpoint.Submitted = $true
        $kind = 'MockDispatchRecorded'
    }
    else {
        if ($null -eq $Owner.IntegratedGate) {
            $endpoint.GuardianId = [guid]::NewGuid()
            $endpoint.ChildId = [guid]::NewGuid()
        }
        $endpoint.FinalReleasedAt = $Owner.Now
        $endpoint.FinalReleased = $true
        $kind = 'MockStartRecorded'
    }
    Publish-CtsPilotOfflineEffect $Owner (New-CtsPilotOfflineEffect $Owner $kind $Intent.Role $Intent.Id $Intent.ParentId)
}

function Update-CtsPilotOfflineMessage($Owner, [CtsPilotOfflineMessage]$Message) {
    if ($Message.StoreId -ne $Owner.StoreId -or $Message.RunId -ne $Owner.RunId -or
        $Message.AttemptId -ne $Owner.AttemptId -or $Message.Epoch -ne 1) { return }
    $role = $Message.Role
    $endpoint = if ($role -in 'Server', 'Client') { $Owner.([string]$role) }
    $binding = if ($null -ne $endpoint) { $endpoint.Binding }
    if (-not (Test-CtsPilotOfflineBinding $binding $Message.Binding)) { return }

    if ($Message.Kind -eq 'ExitConfirmed') {
        if ($null -ne $endpoint -and $endpoint.FinalReleased -and -not $endpoint.Exited -and
            $Message.Id -eq $endpoint.FinalId -and $Message.ParentId -eq $endpoint.DispatchId -and
            $endpoint.ChildId -ne [guid]::Empty -and $Message.ChildId -eq $endpoint.ChildId -and
            $Message.GuardianId -eq $endpoint.GuardianId -and $Message.Sequence -gt $endpoint.Sequence -and
            $null -ne $Message.ExitCode) {
            $endpoint.Exited = $true
            $endpoint.Sequence = $Message.Sequence
            if ($role -eq 'Server' -and -not $Owner.Client.Submitted) {
                Stop-CtsPilotOfflineAdmission $Owner 'ServerExitedBeforeClient'
            }
            $effect = New-CtsPilotOfflineEffect $Owner ExitObserved $role $Message.Id $Message.ParentId
            $effect.ExitCode = $Message.ExitCode
            Publish-CtsPilotOfflineEffect $Owner $effect
        }
        return
    }
    if ($Owner.AbortReason) { return }

    if ($Message.Kind -in 'PristineClaimed', 'FlushReadBack', 'JournalRejected') {
        $pending = $Owner.Pending
        if ($null -eq $pending -or $Message.Record -ne $pending.Kind -or $role -ne $pending.Role -or
            $Message.Id -ne $pending.Id -or $Message.ParentId -ne $pending.ParentId) { return }
        if ($Message.Kind -eq 'JournalRejected') { Stop-CtsPilotOfflineAdmission $Owner 'JournalRejected'; return }
        if ($pending.Kind -eq 'ClaimPristine') {
            if ($Message.Kind -eq 'PristineClaimed') { Request-CtsPilotOfflineWrite $Owner PersistAttempt None }
            return
        }
        if ($Message.Kind -ne 'FlushReadBack') { return }
        if ($Owner.OwnerFencedMock) {
            if ($Owner.PendingAcknowledged -or $Message.Epoch -ne $pending.Epoch -or $pending.Epoch -ne $Owner.Epoch -or
                -not (Test-CtsPilotOfflineBinding $pending.Binding $Message.Binding) -or
                $Message.ReadyToken -ne [guid]::Empty) { return }
            Publish-CtsPilotOfflineEffect $Owner (New-CtsPilotOfflineEffect $Owner JournalAcknowledged `
                $role $pending.Id $pending.ParentId ([string]$pending.Kind))
            if ($pending.Kind -ne 'PersistAttempt') {
                # Only a later owner step may consume this reservation.
                $Owner.PendingAcknowledged = $true
                return
            }
        }
        $Owner.Pending = $null
        switch ($pending.Kind) {
            PersistAttempt { $Owner.Armed = $true }
            PersistDispatch {
                $endpoint.DispatchReadyToken = [guid]::NewGuid()
                $effect = New-CtsPilotOfflineEffect $Owner DispatchReady $role $Message.Id
                $effect.ReadyToken = $endpoint.DispatchReadyToken
                Publish-CtsPilotOfflineEffect $Owner $effect
            }
            PersistFinalStart {
                $endpoint.FinalReadyToken = [guid]::NewGuid()
                $effect = New-CtsPilotOfflineEffect $Owner FinalStartReady $role $Message.Id $Message.ParentId
                $effect.ReadyToken = $endpoint.FinalReadyToken
                Publish-CtsPilotOfflineEffect $Owner $effect
            }
        }
        return
    }
    if (-not $Owner.Armed -or $null -eq $endpoint) { return }
    if ($Owner.OwnerFencedMock -and $Message.Kind -in 'ConsumeDispatch', 'ConsumeFinalStart') { return }
    switch ($Message.Kind) {
        RequestDispatch {
            if ($null -eq $Owner.Pending -and $endpoint.DispatchId -eq [guid]::Empty -and
                ($role -eq 'Server' -or (Test-CtsPilotOfflineListener $Owner))) {
                if ($null -ne $Owner.IntegratedGate -and $role -eq 'Server') {
                    if ($Owner.IntegratedAnchor -ge 0) { return }
                    $Owner.IntegratedAnchor = $Owner.Now
                }
                Request-CtsPilotOfflineWrite $Owner PersistDispatch $role
                if (-not $Owner.OwnerFencedMock) { $endpoint.DispatchId = $Owner.Pending.Id }
            }
        }
        ConsumeDispatch {
            if ($endpoint.DispatchReadyToken -eq [guid]::Empty -or $Message.ReadyToken -ne $endpoint.DispatchReadyToken -or
                $Message.Id -ne $endpoint.DispatchId -or $Message.ParentId -ne [guid]::Empty) { return }
            Read-CtsPilotOfflineControl $Owner
            if ($Owner.AbortReason -or ($role -eq 'Client' -and -not (Test-CtsPilotOfflineListener $Owner))) { return }
            $endpoint.DispatchReadyToken = [guid]::Empty
            Publish-CtsPilotOfflineMockRelease $Owner $endpoint (New-CtsPilotOfflineEffect $Owner SubmitMock $role $Message.Id)
        }
        RequestFinalStart {
            if ($endpoint.Submitted -and $endpoint.FinalId -eq [guid]::Empty -and $null -eq $Owner.Pending -and
                $Message.ParentId -eq $endpoint.DispatchId -and ($role -eq 'Server' -or (Test-CtsPilotOfflineListener $Owner))) {
                Request-CtsPilotOfflineWrite $Owner PersistFinalStart $role $Message.ParentId
                if (-not $Owner.OwnerFencedMock) { $endpoint.FinalId = $Owner.Pending.Id }
            }
        }
        ConsumeFinalStart {
            if ($endpoint.FinalReadyToken -eq [guid]::Empty -or $Message.ReadyToken -ne $endpoint.FinalReadyToken -or
                $Message.Id -ne $endpoint.FinalId -or $Message.ParentId -ne $endpoint.DispatchId) { return }
            Read-CtsPilotOfflineControl $Owner
            if ($Owner.AbortReason -or ($role -eq 'Client' -and -not (Test-CtsPilotOfflineListener $Owner))) { return }
            $endpoint.FinalReadyToken = [guid]::Empty
            Publish-CtsPilotOfflineMockRelease $Owner $endpoint (New-CtsPilotOfflineEffect $Owner StartMockChild $role `
                $Message.Id $Message.ParentId)
        }
        { $_ -in 'Progress', 'ListenerReady' } {
            if (-not $endpoint.FinalReleased -or $endpoint.Exited -or $Message.Id -ne $endpoint.FinalId -or
                $Message.ParentId -ne $endpoint.DispatchId -or $Message.Sequence -le $endpoint.Sequence -or
                ($Message.Kind -eq 'ListenerReady' -and $role -ne 'Server')) { return }
            $observedAt = $Message.ObservedAtMilliseconds
            if (-not $Message.HasObservationTime -or $observedAt -lt $endpoint.FinalReleasedAt -or
                $observedAt -lt $endpoint.LastProgress -or
                -not (Test-CtsPilotOfflineFresh $Owner.Now $observedAt $Owner.Lease) -or
                ($Message.Kind -eq 'ListenerReady' -and
                    -not (Test-CtsPilotOfflineFresh $Owner.Now $observedAt $Owner.ListenerLease))) { return }
            if ($Message.GuardianId -eq [guid]::Empty -or $Message.ChildId -eq [guid]::Empty -or
                ($endpoint.GuardianId -ne [guid]::Empty -and ($endpoint.GuardianId -ne $Message.GuardianId -or
                    $endpoint.ChildId -ne $Message.ChildId))) {
                Add-CtsPilotOfflineControlFact $Owner "${role}ControlLost"
                Read-CtsPilotOfflineControl $Owner
                return
            }
            $endpoint.GuardianId = $Message.GuardianId
            $endpoint.ChildId = $Message.ChildId
            $endpoint.Sequence = $Message.Sequence
            $endpoint.LastProgress = $observedAt
            if ($role -eq 'Server') {
                $endpoint.ListenerAt = if ($Message.Kind -eq 'ListenerReady') { $observedAt } else { -1 }
                if ($Owner.OwnerFencedMock) {
                    $endpoint.ListenerBinding = if ($Message.Kind -eq 'ListenerReady') {
                        Copy-CtsPilotOfflineBinding $Message.Binding
                    }
                }
            }
        }
    }
}

function Step-CtsPilotOfflineOwner([CtsPilotOfflineOwner]$Owner, $NowMilliseconds) {
    if ($Owner.Ended) { return }
    if ($Owner.OwnerFencedMock -and $NowMilliseconds -isnot [long] -and $NowMilliseconds -isnot [int]) {
        Stop-CtsPilotOfflineAdmission $Owner 'InvalidMonotonicTime'
        return
    }
    $NowMilliseconds = [long]$NowMilliseconds
    if ($NowMilliseconds -lt 0 -or $NowMilliseconds -lt $Owner.Now) {
        Stop-CtsPilotOfflineAdmission $Owner 'InvalidMonotonicTime'
        return
    }
    $Owner.Now = $NowMilliseconds
    if ($Owner.ArmedAt -lt 0) {
        $Owner.ArmedAt = $Owner.Now
        Read-CtsPilotOfflineControl $Owner
        if ($Owner.Ended) { return }
        Request-CtsPilotOfflineWrite $Owner ClaimPristine None
    }
    Update-CtsPilotOfflineDeadlines $Owner
    $acknowledged = if ($Owner.OwnerFencedMock -and $Owner.PendingAcknowledged) { $Owner.Pending }
    for ($i = 0; $i -lt 32 -and -not $Owner.Ended; $i++) {
        Read-CtsPilotOfflineControl $Owner
        if ($Owner.Ended) { break }
        [CtsPilotOfflineMessage]$message = $null
        if (-not $Owner.Ingress.TryTake([ref]$message, 0)) { break }
        Read-CtsPilotOfflineControl $Owner
        if (-not $Owner.Ended) { Update-CtsPilotOfflineMessage $Owner $message }
    }
    if ($null -ne $acknowledged) { Complete-CtsPilotOfflineFencedWrite $Owner $acknowledged }
}
