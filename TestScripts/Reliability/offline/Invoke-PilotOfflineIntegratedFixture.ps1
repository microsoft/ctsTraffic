<#
Purpose:
    Standalone offline integrated supervision fixture runner (`Launch` parameter
    set) and self-invoked actor dispatcher (`Actor` parameter set) exercising
    provisioner, supervisor, writer, authenticated pipe relay, and inert role
    child contracts without Hyper-V, VM, or PowerShell Direct contact.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ on Windows using a console
      executable (`powershell.exe` or `pwsh.exe`).
    - Sibling interop sources (`PilotOfflinePipe.cs`, `PilotOfflineSession.cs`,
      `PilotOfflineCustody.cs`, `PilotOfflineIntegrated.cs`) and
      `PilotOfflineStore.ps1` exist in `$PSScriptRoot`.
    - For `Launch`: existing fixed-drive `-ScratchDirectory` with no reparse
      points in its ancestry, existing enrolled store `-EnrolledRoot` directly
      under scratch, matching 64-hex `-EnrollmentDigest`, and `-ProbeId` set
      exclusively for `ProvisionerDeath` / `WedgedReport`.

Post-conditions:
    - Emits the frozen closeout/outcome object on stdout (or exits with an
      actor status code in `Actor` mode); throws on protocol, custody, write,
      or teardown failure.
    - Terminates owned actor child processes, boundedly drains any timed-out
      actor input writes, disposes process/slot/witness/job handles, and
      restores `TEMP`/`TMP` in `finally`; throws if actor exit or write drain
      is unconfirmed, preserving enrolled scratch evidence.
#>
[CmdletBinding(DefaultParameterSetName = 'Launch')]
param(
    [Parameter(ParameterSetName = 'Launch')][string]$ScratchDirectory,
    [Parameter(ParameterSetName = 'Launch')][string]$EnrolledRoot,
    [Parameter(ParameterSetName = 'Launch')][ValidatePattern('\A[a-f0-9]{64}\z')][string]$EnrollmentDigest,
    [Parameter(ParameterSetName = 'Launch')][ValidateSet('BothRoles', 'NoDispatch', 'HoldWriter', 'HoldWire',
        'SaturateAck', 'SaturateAfterStart', 'LossAfterStart', 'RestartWriter', 'WrongWriterPin', 'WrongReceipt', 'WrongExit',
        'HoldStop', 'ProvisionerDeath', 'WedgedReport', 'LateEvidence', 'DelayedReady', 'StopReplyMissing', 'CloseDuringEvidence')]
    [string]$FixtureCase = 'BothRoles',
    [Parameter(ParameterSetName = 'Launch')][guid]$ProbeId = [guid]::Empty,
    [Parameter(Mandatory, ParameterSetName = 'Actor')][ValidateSet('Supervisor','Writer','Receiver','Requester',
        'ServerChild','ClientChild')][string]$Actor
)

function Initialize-CtsPilotOfflineIntegratedInterop {
    if ('CtsReliability.PilotOfflinePipe' -as [type]) { throw 'Use a fresh PowerShell process for integrated interop.' }
    Add-Type -LiteralPath @((Join-Path $PSScriptRoot 'PilotOfflinePipe.cs'),
        (Join-Path $PSScriptRoot 'PilotOfflineSession.cs'), (Join-Path $PSScriptRoot 'PilotOfflineCustody.cs'),
        (Join-Path $PSScriptRoot 'PilotOfflineIntegrated.cs'))
}

function Confirm-CtsPilotOfflineIntegratedSelfPin([string]$OriginalPin, [string]$Sid) {
    $current = [Diagnostics.Process]::GetCurrentProcess()
    try {
        if ([CtsReliability.PilotOfflinePipe]::Pin($current.Handle, [uint32]$current.Id, $Sid) -cne $OriginalPin) {
            throw 'Not the original provisioned actor.'
        }
    }
    finally { $current.Dispose() }
}

function ConvertTo-CtsPilotOfflineIntegratedJournalLine {
    param([ValidateSet('WRITE', 'RECEIPT')][string]$Direction, [ValidateRange(1, 5)][int]$Sequence, $Envelope)

    $record = if ($Direction -ceq 'WRITE') { $Envelope.Kind } else { $Envelope.Record }
    if ($Direction -ceq 'RECEIPT' -and $Envelope.Kind -cne 'FlushReadBack') { throw 'Not a storage receipt.' }
    $binding = if ($null -eq $Envelope.Binding) { '-' }
        else { '{0:N}|{1:N}|{2}' -f $Envelope.Binding.VmId, $Envelope.Binding.BootId, $Envelope.Binding.SpecSha256 }
    return ('{0}|{1}|{2}|{3:N}|{4:N}|{5:N}|{6}|{7}|{8:N}|{9:N}|{10}' -f $Direction, $Sequence, $record,
        $Envelope.StoreId, $Envelope.RunId, $Envelope.AttemptId, $Envelope.Epoch, $Envelope.Role,
        $Envelope.Id, $Envelope.ParentId, $binding)
}

function Read-CtsPilotOfflineIntegratedJournalIntent {
    param([string]$Line, [ValidateRange(1, 5)][int]$Sequence, [guid]$Run, [guid]$Attempt)

    $id = '[a-f0-9]{32}'
    $store = 'c1556aa344314ab8bfc5def1d0f62526'
    $record = @('PersistAttempt', 'PersistDispatch', 'PersistFinalStart', 'PersistDispatch', 'PersistFinalStart')[$Sequence - 1]
    $role = @('None', 'Server', 'Server', 'Client', 'Client')[$Sequence - 1]
    $binding = if ($Sequence -eq 1) { '-' } else { "(?<node>$id)\|(?<boot>$id)\|(?<spec>[a-f0-9]{64})" }
    if ($Line -cnotmatch "\AWRITE\|$Sequence\|$record\|$store\|$($Run.ToString('N'))\|$($Attempt.ToString('N'))\|1\|$role\|(?<id>$id)\|(?<parent>$id)\|$binding\z") {
        throw 'Unexpected integrated writer intent.'
    }
    $message = @{
        Kind = $record; Role = $role; StoreId = [guid]$store; RunId = $Run; AttemptId = $Attempt
        Epoch = 1; Id = [guid]$Matches['id']; ParentId = [guid]$Matches['parent']; Binding = $null
    }
    if ($Sequence -ne 1) {
        $message.Binding = @{
            VmId = [guid]$Matches['node']; BootId = [guid]$Matches['boot']; SpecSha256 = $Matches['spec']
        }
    }
    return $message
}

function Invoke-CtsPilotOfflineIntegratedWriterActor {
    param([IO.Stream]$ControlIn, [IO.Stream]$ControlOut, [string]$OriginalPin, [string]$Sid,
        [uint32]$ProvisionerPid, [long]$ProvisionerCreated, [guid]$Run, [guid]$Attempt,
        [string]$EnrolledRoot, [ValidatePattern('\A[a-f0-9]{64}\z')][string]$Digest, [string]$Scenario)

    $ErrorActionPreference = 'Stop'
    Confirm-CtsPilotOfflineIntegratedSelfPin $OriginalPin $Sid
    $provisioner = [CtsReliability.PilotOfflineCustody]::HoldProvisioner($ProvisionerPid, $ProvisionerCreated, $Sid)
    $claim = $null
    try {
        if ($Run -eq [guid]::Empty -or $Attempt -eq [guid]::Empty) { throw 'Missing integrated writer identity.' }
        . (Join-Path $PSScriptRoot 'PilotOfflineStore.ps1')
        $opened = Open-CtsPilotOfflineWritableStoreClaim $EnrolledRoot $Digest
        if ($opened.Disposition -cne 'WritablePristineClaimed') {
            [CtsReliability.PilotOfflineCustody]::Write($ControlOut, "REJECT|$($opened.Reason)")
            $null = [CtsReliability.PilotOfflineCustody]::Read($ControlIn)
            return
        }

        $claim = $opened.Claim
        [CtsReliability.PilotOfflineCustody]::Write($ControlOut, ('CLAIM|{0:N}|{1:N}|{2}' -f $Run, $Attempt, $Digest))
        for ($sequence = 1; $sequence -le 6; $sequence++) {
            $line = [CtsReliability.PilotOfflineCustody]::Read($ControlIn)
            if ($line -ceq 'END') { return }
            if ($sequence -eq 6 -or -not [CtsReliability.PilotOfflineCustody]::IsLive($provisioner)) {
                throw 'Integrated writer channel is closed or unsettled.'
            }
            $intent = Read-CtsPilotOfflineIntegratedJournalIntent $line $sequence $Run $Attempt
            $receipt = Write-CtsPilotOfflineEnrolledJournalRecord $claim $sequence $intent
            if ($Scenario -ceq 'HoldWriter' -and $sequence -eq 3) {
                [CtsReliability.PilotOfflineCustody]::Write($ControlOut, 'BARRIER|Writer')
                [Threading.Thread]::Sleep([Threading.Timeout]::Infinite)
            }
            if ($Scenario -ceq 'WrongReceipt' -and $sequence -eq 3) { $receipt.Id = [guid]::NewGuid() }
            [CtsReliability.PilotOfflineCustody]::Write($ControlOut,
                (ConvertTo-CtsPilotOfflineIntegratedJournalLine RECEIPT $sequence $receipt))
        }
    }
    finally {
        if ($claim) { $claim.Dispose() }
        $provisioner.Dispose()
    }
}

function Wait-CtsPilotOfflineIntegratedInertStop {
    param([IO.Stream]$ControlIn, [IO.Stream]$ControlOut, [string]$OriginalPin, [string]$Sid,
        [uint32]$ProvisionerPid, [long]$ProvisionerCreated, [guid]$Run, [guid]$Attempt,
        [ValidateSet('Server', 'Client')][string]$Role, [guid]$Start, [guid]$Guardian, [guid]$Child, [string]$Scenario)

    Confirm-CtsPilotOfflineIntegratedSelfPin $OriginalPin $Sid
    $provisioner = [CtsReliability.PilotOfflineCustody]::HoldProvisioner($ProvisionerPid, $ProvisionerCreated, $Sid)
    try {
        $key = '{0:N}|{1:N}|{2}|{3:N}|{4:N}|{5:N}|{6}' -f $Run, $Attempt, $Role, $Start, $Guardian, $Child, $OriginalPin
        $line = [CtsReliability.PilotOfflineCustody]::Read($ControlIn)
        if ($line -ceq "PROBE|$key" -and [CtsReliability.PilotOfflineCustody]::IsLive($provisioner)) {
            if ($Scenario -ceq 'DelayedReady') { [Threading.Thread]::Sleep(6100) }
            [CtsReliability.PilotOfflineCustody]::Write($ControlOut, "READY|$key")
            $line = [CtsReliability.PilotOfflineCustody]::Read($ControlIn)
        }
        if ($line -cne "STOP|$key" -or -not [CtsReliability.PilotOfflineCustody]::IsLive($provisioner)) {
            throw 'Inert stop did not match original provisioned identity.'
        }
        if ($Scenario -in 'HoldStop','LateEvidence' -and $Role -ceq 'Server') {
            [CtsReliability.PilotOfflineCustody]::Write($ControlOut, "HELD|$key")
            if ($Scenario -ceq 'LateEvidence') {
                if ([CtsReliability.PilotOfflineCustody]::Read($ControlIn) -cne "EXITNOW|$key" -or
                    -not [CtsReliability.PilotOfflineCustody]::IsLive($provisioner)) { throw 'Unexpected late probe release.' }
                return
            }
            [Threading.Thread]::Sleep([Threading.Timeout]::Infinite)
        }
        if ($Scenario -cne 'StopReplyMissing' -or $Role -cne 'Server') {
            [CtsReliability.PilotOfflineCustody]::Write($ControlOut, "DELIVERED|$key")
        }
        # Return only; the actor dispatcher exits this already-running inert process.
    }
    finally { $provisioner.Dispose() }
}

function New-CtsPilotIntegratedBinding([guid]$Node, [guid]$Boot, [bool]$Client) {
    return @{ VmId = $Node; BootId = $Boot; SpecSha256 = $(if ($Client) { '2' * 64 } else { '1' * 64 }) }
}

function Get-CtsPilotIntegratedChildKey($Run, $Attempt, $Role, $Start, $Guardian, $Child, $Pin) {
    return ('{0:N}|{1:N}|{2}|{3:N}|{4:N}|{5:N}|{6}' -f $Run, $Attempt, $Role, $Start, $Guardian, $Child, $Pin)
}

function Confirm-CtsPilotIntegratedExit {
    param($Owner, [hashtable]$Exits, [ValidateSet('Server', 'Client')][string]$Role,
        [string]$Key, [string]$Line, [long]$At, [long]$Anchor)

    $endpoint = $Owner.$Role
    if (-not $endpoint.FinalReleased -or $endpoint.Exited -or $Exits.ContainsKey($Role) -or
        -not ($Line -cmatch ('\AEXIT\|' + [regex]::Escape($Key) + '\|([0-9]{1,10})\z'))) { return $false }
    if ($Anchor -ge 0 -and $At -lt $Anchor + 1500000) {
        # The exact fixture frame has no sequence; the original role key and one-shot exit entry bind it.
        $Exits[$Role] = @{ At = $At; ExitCode = [uint32]$Matches[1] }
        $endpoint.Exited = $true
        if ($Role -eq 'Server' -and -not $Owner.Client.Submitted) {
            Stop-CtsPilotOfflineAdmission $Owner 'ServerExitedBeforeClient'
        }
    }
    return $true
}

function Read-CtsPilotIntegratedFrozenReport([string]$Json) {
    if (-not $Json.StartsWith('{', [StringComparison]::Ordinal)) { throw 'Invalid integrated closeout report.' }
    $result = ConvertFrom-Json -InputObject $Json
    if ($result -isnot [pscustomobject]) { throw 'Invalid integrated closeout report.' }
    foreach ($field in 'Decision','Abort','Anchor','ClockScale','DecisionBefore','DecisionAt','CloseBefore','CloseAt',
        'AttemptRecord','Loss','Writes','ServerDispatch','ServerStart','ClientDispatch','ClientStart','Stops','Delivery','Exits') {
        if (-not $result.PSObject.Properties[$field]) { throw 'Incomplete integrated closeout report.' }
    }
    foreach ($field in 'Anchor','ClockScale','DecisionBefore','DecisionAt','CloseBefore','CloseAt','Loss','Writes') {
        if ($result.$field -isnot [int] -and $result.$field -isnot [long]) { throw 'Invalid integrated closeout sample.' }
    }
    if ($result.ClockScale -ne 100 -or
        ($result.Decision -ceq 'Blocked' -and ($result.CloseBefore -ne -1 -or $result.CloseAt -ne -1)) -or
        ($result.Decision -cne 'Blocked' -and
            ($result.Decision -cnotin 'NotDispatched','Unknown','StopUnknown','ExitConfirmed' -or
                $result.Anchor -lt 0 -or $result.DecisionBefore -ge ($result.Anchor + 900000) -or
                $result.DecisionAt -lt ($result.Anchor + 900000) -or $result.DecisionAt -gt $result.CloseAt -or
                $result.CloseBefore -ge ($result.Anchor + 1500000) -or
                $result.CloseAt -lt ($result.Anchor + 1500000)))) { throw 'Invalid integrated closeout boundary.' }
    return $result
}

function Invoke-CtsPilotOfflineIntegratedSupervisor {
    param($Context, [IO.Stream]$InputStream, [IO.Stream]$OutputStream, [string[]]$Watches, [guid[]]$Identities)

    . (Join-Path $PSScriptRoot 'PilotOfflineSupervisor.ps1')
    $gate = [CtsReliability.PilotOfflineIntegratedGate]::new()
    $probe = if ($Context.Probe -ne [guid]::Empty) {
        [CtsReliability.PilotOfflineIntegratedProbeRelay]::new([CtsReliability.PilotOfflineIntegratedProbe]::Open($Context.Probe))
    }
    $sources = 'Provisioner', 'Writer', 'Receiver', 'Requester', 'ServerEndpoint', 'ClientEndpoint'
    for ($i = 0; $i -lt $sources.Count; $i++) {
        $pin = $Watches[$i].Split('|')
        try {
            [CtsReliability.PilotOfflineIntegratedWatch]::Start($gate, $sources[$i], [uint32]$pin[0], [long]$pin[1], $Context.Sid, $probe)
        }
        catch {
            [CtsReliability.PilotOfflineCustody]::Write($OutputStream, "STARTUPREJECT|$($sources[$i])")
            [CtsReliability.PilotOfflineCustody]::EndSupervisor($true)
        }
    }
    $owner = New-CtsPilotOfflineOwner -RunId $Context.Run -OwnerFencedMock -LeaseMilliseconds 899999 `
        -ListenerLeaseMilliseconds 600000 -Server (New-CtsPilotIntegratedBinding $Identities[0] $Identities[1] $false) `
        -Client (New-CtsPilotIntegratedBinding $Identities[2] $Identities[3] $true)
    $owner.AttemptId = $Context.Attempt
    $owner.IntegratedGate = $gate
    $owner.IntegratedIds = $Context.Ids
    $owner.Server.GuardianId, $owner.Server.ChildId, $owner.Client.GuardianId, $owner.Client.ChildId = $Identities
    $keys = @{
        Server = Get-CtsPilotIntegratedChildKey $Context.Run $Context.Attempt Server $Context.Ids[1] $Identities[0] $Identities[1] $Watches[4]
        Client = Get-CtsPilotIntegratedChildKey $Context.Run $Context.Attempt Client $Context.Ids[3] $Identities[2] $Identities[3] $Watches[5]
    }
    $stops = @{}
    $delivery = @{}
    $exits = @{}
    $ingress = [CtsReliability.PilotOfflineIntegratedIngress]::new($gate, 'Provisioner')
    $egress = [CtsReliability.PilotOfflineIntegratedEgress]::new($gate)
    $null = $ingress.Start($InputStream)
    $drain = $egress.Start($OutputStream)
    $window = [CtsReliability.PilotOfflineIntegratedWindow]::new()
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $owner.IntegratedClock = $clock
    $owner.IntegratedClockScale = 100L
    $seq = 0
    $wireStep = 3
    $offered = $hello = $listener = $false
    $probeOfferedAt = -1L
    $expectedReceipt = $null
    $attemptRecord = [guid]::Empty
    $decisionAt = $closeAt = -1L
    $previous = $decisionBefore = $closeBefore = -1L
    $decision = $null
    $decisionCodes = @{ NotDispatched = 1; Unknown = 2; StopUnknown = 3; ExitConfirmed = 4; Blocked = 5 }
    Step-CtsPilotOfflineOwner $owner 0L
    while ($true) {
        # Fixed test scale: one measured millisecond represents 100 fixture milliseconds.
        $now = $clock.ElapsedMilliseconds * $owner.IntegratedClockScale
        if (-not $window.TrySample($now)) { $gate.PublishLoss('Invalid') }
        if ($window.DecisionDue -and $null -eq $decision) { Stop-CtsPilotOfflineAdmission $owner 'DecisionDeadline' }

        # Reserve one stop for each recorded, still unresolved, exact identity. Sending is a separate operation.
        foreach ($role in 'Server','Client') {
            $endpoint = $owner.$role
            if ($owner.AbortReason -and $endpoint.FinalReleased -and -not $exits.ContainsKey($role) -and
                -not $stops.ContainsKey($role)) {
                $stops[$role] = $egress.SendCritical(($role -eq 'Client'), $true, "STOP|$($keys[$role])")
            }
        }
        if ($window.DecisionDue -and $null -eq $decision) {
            $active = @('Server','Client' | Where-Object {
                $owner.$_.Submitted -and (-not $exits.ContainsKey($_) -or $exits[$_].At -ge $window.Anchor + 900000)
            })
            $queued = @($active | Where-Object { $stops[$_] -eq $true }).Count -gt 0
            $null = $window.TryFreeze($owner.Server.Submitted, ($active.Count -gt 0), $queued)
            $decision = $window.Decision
            $decisionBefore = $previous
            $decisionAt = $now
            if ($probe) {
                $probe.Publish('DecisionBefore', $decisionBefore)
                $probe.Publish('DecisionAt', $decisionAt)
                $probe.Publish('Decision', $decisionCodes[$decision])
            }
        }
        if ($window.TryClose($gate)) {
            $closeBefore = $previous; $closeAt = $now; $closeLoss = $window.CloseLoss
            break
        }
        if ($owner.Ended) {
            $decision = 'Blocked'; $decisionAt = $now; $closeLoss = $gate.Loss
            break
        }

        # One bounded frame per iteration. Hold the ordinary inbox only for the saturation fixture.
        [string]$line = $null
        $wireRequest = $false
        $saturating = -not $owner.AbortReason -and (
            ($Context.Scenario -ceq 'SaturateAck' -and $seq -eq 3) -or
            ($Context.Scenario -ceq 'SaturateAfterStart' -and $owner.Server.FinalReleased))
        if (-not $saturating -and $ingress.TryRead([ref]$line)) {
            $pending = $owner.Pending
            $message = $null
            if ($line -ceq "CLAIM|$($Context.Run.ToString('N'))|$($Context.Attempt.ToString('N'))|$($Context.Digest)" -and
                $null -ne $pending -and $pending.Kind -eq 'ClaimPristine') {
                $message = [CtsPilotOfflineMessage]@{ Kind = 'PristineClaimed'; Record = $pending.Kind
                    StoreId = $owner.StoreId; RunId = $owner.RunId; AttemptId = $owner.AttemptId
                    Epoch = 1; Role = 'None'; Id = $pending.Id }
            }
            elseif ($null -ne $pending -and $null -ne $expectedReceipt -and $line -ceq $expectedReceipt) {
                $message = [CtsPilotOfflineMessage]@{ Kind = 'FlushReadBack'; Record = $pending.Kind
                    StoreId = $owner.StoreId; RunId = $owner.RunId; AttemptId = $owner.AttemptId
                    Epoch = 1; Role = $pending.Role; Id = $pending.Id; ParentId = $pending.ParentId; Binding = $pending.Binding }
                $expectedReceipt = $null
            }
            elseif ($line -ceq "HELLO|$($Context.Session.ToString('N'))" -and -not $hello) { $hello = $true }
            elseif ($line -ceq "WEDGE|$($Context.Session.ToString('N'))" -and $Context.Scenario -ceq 'WedgedReport' -and
                $owner.Server.FinalReleased -and -not $owner.Client.Submitted) { $egress.WedgeForProbe($probe) }
            elseif ($offered -and -not $owner.AbortReason -and $wireStep -le 9 -and
                [CtsReliability.PilotOfflinePipe]::MatchesIntegratedRequest($line, $wireStep, $Context.Session,
                    $owner.StoreId, $owner.RunId, $owner.AttemptId, $Context.Ids)) {
                $wireRequest = $true
                $role = if ($wireStep -lt 7) { 'Server' } else { 'Client' }
                $final = $wireStep -in 5, 9
                $endpoint = $owner.$role
                $kind = if ($final) { 'RequestFinalStart' } else { 'RequestDispatch' }
                $parent = if ($final) { $endpoint.DispatchId } else { [guid]::Empty }
                $message = [CtsPilotOfflineMessage]@{ Kind = $kind
                    StoreId = $owner.StoreId; RunId = $owner.RunId; AttemptId = $owner.AttemptId
                    Epoch = 1; Role = $role; ParentId = $parent; Binding = $endpoint.Binding }
            }
            elseif ($line -ceq "READY|$($keys.Server)" -and $probeOfferedAt -ge 0 -and -not $listener) {
                $listener = $true
                $ep = $owner.Server
                $message = [CtsPilotOfflineMessage]@{ Kind = 'ListenerReady'; Role = 'Server'; Epoch = 1
                    StoreId = $owner.StoreId; RunId = $owner.RunId; AttemptId = $owner.AttemptId
                    Id = $ep.FinalId; ParentId = $ep.DispatchId; Binding = $ep.Binding; GuardianId = $ep.GuardianId
                    ChildId = $ep.ChildId; Sequence = 1; HasObservationTime = $true; ObservedAtMilliseconds = $probeOfferedAt }
            }
            else {
                $matched = $false
                foreach ($role in 'Server','Client') {
                    $beforeEvidenceEnd = $window.Anchor -ge 0 -and
                        $clock.ElapsedMilliseconds * $owner.IntegratedClockScale -lt $window.Anchor + 1500000
                    if ($line -ceq "DELIVERED|$($keys[$role])" -and $stops[$role] -eq $true) {
                        if ($beforeEvidenceEnd) { $delivery[$role] = 'Delivered' }
                        $matched = $true; break
                    }
                    if ($line -ceq "UNAVAILABLE|$($keys[$role])" -and $stops[$role] -eq $true) {
                        if ($beforeEvidenceEnd) { $delivery[$role] = 'Unavailable' }
                        $matched = $true; break
                    }
                    if (($line -ceq "HELD|$($keys[$role])" -or $line -ceq "UNKNOWN|$($keys[$role])") -and
                        $stops[$role] -eq $true) {
                        if ($beforeEvidenceEnd) { $delivery[$role] = 'Unknown' }
                        $matched = $true; break
                    }
                    if ($line.StartsWith('EXIT|', [StringComparison]::Ordinal)) {
                        $at = $clock.ElapsedMilliseconds * $owner.IntegratedClockScale
                        if (Confirm-CtsPilotIntegratedExit $owner $exits $role $keys[$role] $line $at $window.Anchor) {
                            $matched = $true; break
                        }
                    }
                }
                if (-not $matched) { $gate.PublishLoss('Invalid') }
            }
            if ($null -ne $message) { $null = Send-CtsPilotOfflineMessage $owner $message }
        }
        Step-CtsPilotOfflineOwner $owner $now
        if ($owner.IntegratedAnchor -ge 0 -and $window.Anchor -lt 0) {
            $null = $window.TryAnchor()
            if ($probe) { $probe.Publish('Anchor', $window.Anchor) }
        }
        if ($wireRequest) {
            if ($null -ne $owner.Pending -and $owner.Pending.Id -eq $Context.Ids[($wireStep - 3) / 2] -and -not $owner.AbortReason) {
                $null = $egress.Send(('ACCEPT|' + $line.Substring(8)))
                $wireStep += 2
                $offered = $false
            }
            else { $gate.PublishLoss('Invalid') }
        }

        while ($null -ne ($effect = Receive-CtsPilotOfflineEffect $owner)) {
            if ($effect.Kind -in 'PersistAttempt', 'PersistDispatch', 'PersistFinalStart') {
                $seq++
                if ($seq -eq 1) { $attemptRecord = $effect.Id }
                $write = ConvertTo-CtsPilotOfflineIntegratedJournalLine WRITE $seq $effect
                $expectedReceipt = 'RECEIPT' + $write.Substring(5)
                $null = $egress.Send($write)
            }
            elseif ($effect.Kind -eq 'MockStartRecorded') {
                # The exact server start handoff also offers its only readiness probe. Age it
                # from before publication, not from either relay's receipt of the reply.
                $offerAt = $clock.ElapsedMilliseconds * $owner.IntegratedClockScale
                $queued = $egress.SendCritical(($effect.Role -eq 'Client'), $false, "STARTRECORDED|$($keys[[string]$effect.Role])")
                if ($queued -and $effect.Role -eq 'Server' -and
                    $Context.Scenario -notin 'LossAfterStart','ProvisionerDeath','WedgedReport','SaturateAfterStart') {
                    $probeOfferedAt = $offerAt
                }
            }
        }
        if (-not $owner.AbortReason -and -not $offered -and $hello -and $owner.Armed -and $null -eq $owner.Pending -and
            $Context.Scenario -cne 'NoDispatch' -and $wireStep -le 9 -and
            ($wireStep -lt 7 -or (Test-CtsPilotOfflineListener $owner))) {
            $offered = $egress.Send("OFFER|$($Context.Session.ToString('N'))|$wireStep")
        }
        $previous = $now
        [Threading.Thread]::Sleep(2)
    }
    foreach ($role in $stops.Keys) {
        if (-not $delivery.ContainsKey($role)) {
            $delivery[$role] = if ($stops[$role]) { 'Unknown' } else { 'Unavailable' }
        }
    }
    $report = [ordered]@{
        Decision = $decision; Abort = $owner.AbortReason; Anchor = $window.Anchor; ClockScale = 100
        DecisionBefore = $decisionBefore; DecisionAt = $decisionAt; CloseBefore = $closeBefore; CloseAt = $closeAt
        AttemptRecord = $attemptRecord.ToString('N')
        Loss = [int]$closeLoss; Writes = $seq; ServerDispatch = $gate.HasRecorded($false, $false)
        ServerStart = $gate.HasRecorded($false, $true); ClientDispatch = $gate.HasRecorded($true, $false)
        ClientStart = $gate.HasRecorded($true, $true); Stops = $stops; Delivery = $delivery; Exits = $exits
    }
    if ($probe) {
        $probe.Publish('CloseBefore', $closeBefore)
        $probe.Publish('CloseAt', $closeAt)
        $probe.Publish('Decision', $decisionCodes[$decision])
        $probe.Publish('Loss', [int]$closeLoss)
        $probe.Publish('Writes', $seq)
        $probe.Publish('StartedMask', ([int]$owner.Server.FinalReleased + 2 * [int]$owner.Client.FinalReleased))
        $probe.Publish('ExitMask', ([int]$exits.ContainsKey('Server') + 2 * [int]$exits.ContainsKey('Client')))
    }
    $sent = $egress.Send("RESULT|$(ConvertTo-Json -Compress -Depth 4 -InputObject $report)")
    $egress.Finish()
    $ended = $false
    try { $ended = $sent -and $drain.Wait(500) }
    catch { if (-not $probe) { throw } }
    if ($probe) {
        # A local flush cannot prove a report was received by a departed provisioner.
        if ($gate.Loss -band [CtsReliability.PilotOfflineIntegratedLoss]::Provisioner) { $ended = $false }
        $probe.Publish('Report', $(if ($ended) { 1 } else { 2 }))
        try { if (-not $probe.Finish(250)) { $ended = $false } }
        catch { $ended = $false }
    }
    [CtsReliability.PilotOfflineCustody]::EndSupervisor($ended)
}

if ($MyInvocation.InvocationName -eq '.') { return }
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows-only integrated fixture.' }
$token = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($token)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $token.IsSystem -or
        $token.User.IsWellKnown([Security.Principal.WellKnownSidType]::LocalServiceSid) -or
        $token.User.IsWellKnown([Security.Principal.WellKnownSidType]::NetworkServiceSid)) {
        throw 'Integrated fixture requires an unelevated user token.'
    }
    $sid = $token.User.Value
}
finally { $token.Dispose() }

$guidText = '[a-f0-9]{32}'
$pinText = '[1-9][0-9]{0,9}\|[1-9][0-9]{0,18}'
$cases = 'BothRoles|NoDispatch|HoldWriter|HoldWire|SaturateAck|SaturateAfterStart|LossAfterStart|RestartWriter|WrongWriterPin|WrongReceipt|WrongExit|HoldStop|ProvisionerDeath|WedgedReport|LateEvidence|DelayedReady|StopReplyMissing|CloseDuringEvidence'

if ($PSCmdlet.ParameterSetName -eq 'Actor') {
    if (-not [Console]::IsInputRedirected -or -not [Console]::IsOutputRedirected) { exit 21 }
    $inputStream = [Console]::OpenStandardInput()
    $outputStream = [Console]::OpenStandardOutput()
    # Refuse a fresh child using the original pin before any interop compile or journal access.
    $bootstrap = [Text.StringBuilder]::new()
    for ($i = 0; $i -le 700; $i++) {
        $b = $inputStream.ReadByte()
        if ($b -eq 10) { break }
        if ($b -lt 32 -or $b -gt 126 -or $i -eq 700) { exit 21 }
        $null = $bootstrap.Append([char]$b)
    }
    $text = $bootstrap.ToString()
    if ($text -cnotmatch "\AI1\|$Actor\|(?:$cases)\|$pinText\|$pinText\|(?:$guidText\|){8}[a-f0-9]{64}\|$guidText\z") { exit 21 }
    $f = $text.Split('|')
    if ([uint32]$f[3] -ne $PID -or [uint32]$f[5] -eq $PID) { exit 21 }
    Initialize-CtsPilotOfflineIntegratedInterop
    Confirm-CtsPilotOfflineIntegratedSelfPin "$($f[3])|$($f[4])" $sid
    $parent = [CtsReliability.PilotOfflineCustody]::HoldProvisioner([uint32]$f[5], [long]$f[6], $sid)
    try {
        $context = @{ Scenario = $f[2]; Sid = $sid; Run = [guid]$f[7]; Attempt = [guid]$f[8]
            Session = [guid]$f[9]; Locator = [guid]$f[10]; Ids = [guid[]]$f[11..14]; Digest = $f[15]; Probe = [guid]$f[16] }
        if (($context.Scenario -in 'ProvisionerDeath','WedgedReport') -ne ($context.Probe -ne [guid]::Empty)) { exit 21 }
        $extra = [CtsReliability.PilotOfflineCustody]::Read($inputStream)
        if ($Actor -ceq 'Writer' -and $extra -cmatch '\AROOT\|([A-Za-z]:\\[ -~]+)\z') {
            Invoke-CtsPilotOfflineIntegratedWriterActor $inputStream $outputStream "$($f[3])|$($f[4])" $sid `
                ([uint32]$f[5]) ([long]$f[6]) $context.Run $context.Attempt $Matches[1] $context.Digest $context.Scenario
        }
        elseif ($Actor -in 'Receiver','Requester' -and $extra -cmatch "\APEER\|($pinText)\z") {
            $peer = $Matches[1].Split('|')
            try {
                [CtsReliability.PilotOfflinePipe]::RunIntegratedWireActor(($Actor -ceq 'Receiver'), $context.Locator,
                    $context.Session, [uint32]$peer[0], [long]$peer[1], $sid, [guid]'c1556aa344314ab8bfc5def1d0f62526',
                    $context.Run, $context.Attempt, $context.Ids, $inputStream, $outputStream)
            }
            catch { exit 22 }
        }
        elseif ($Actor -ceq 'Supervisor' -and $extra -cmatch "\ASUP(?:\|$pinText){5}(?:\|$guidText){4}\z") {
            $parts = $extra.Split('|')
            $watchPins = @("$($f[5])|$($f[6])") + @(for ($n = 1; $n -le 9; $n += 2) { "$($parts[$n])|$($parts[$n+1])" })
            Invoke-CtsPilotOfflineIntegratedSupervisor $context $inputStream $outputStream $watchPins ([guid[]]$parts[11..14])
        }
        elseif ($Actor -in 'ServerChild','ClientChild' -and $extra -cmatch "\AINERT\|($guidText)\|($guidText)\z") {
            $role = $Actor.Substring(0, 6)
            $start = if ($role -ceq 'Server') { $context.Ids[1] } else { $context.Ids[3] }
            Wait-CtsPilotOfflineIntegratedInertStop $inputStream $outputStream "$($f[3])|$($f[4])" $sid `
                ([uint32]$f[5]) ([long]$f[6]) $context.Run $context.Attempt $role $start ([guid]$Matches[1]) ([guid]$Matches[2]) $context.Scenario
        }
        else { exit 21 }
        exit 0
    }
    finally { $parent.Dispose() }
}

$scratch = Get-Item -LiteralPath $ScratchDirectory
if ($scratch -isnot [IO.DirectoryInfo] -or $scratch.FullName -cnotmatch '\A[A-Za-z]:\\.+\z' -or
    [IO.DriveInfo]::new($scratch.Root.FullName).DriveType -ne [IO.DriveType]::Fixed -or
    $EnrolledRoot -cnotmatch '\A[A-Za-z]:\\(?:[A-Za-z0-9_-][A-Za-z0-9_. -]{0,62}\\)+cts-pilot-offline-store-[a-f0-9]{32}\z' -or
    -not $EnrolledRoot.StartsWith($scratch.FullName.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
    -not $EnrollmentDigest) { throw 'Expected an existing enrollment under dedicated fixture scratch.' }
for ($dir = $scratch; $null -ne $dir; $dir = $dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in fixture scratch.' }
}
if (($FixtureCase -in 'ProvisionerDeath','WedgedReport') -ne ($ProbeId -ne [guid]::Empty)) {
    throw 'External probe cases require exactly one bounded controller witness.'
}
if ($ProbeId -ne [guid]::Empty) {
    # This bootstrap is deliberately before interop compilation or descendant launch. The controller
    # binds and verifies the provisioner in its own kill-on-close job before releasing this line.
    if (-not [Console]::IsInputRedirected) { exit 21 }
    $boundInput = [Console]::OpenStandardInput()
    foreach ($expectedByte in [Text.Encoding]::ASCII.GetBytes("BOUND|$($ProbeId.ToString('N'))`n")) {
        if ($boundInput.ReadByte() -ne $expectedByte) { exit 21 }
    }
}

function Send-CtsIntegratedActor([Diagnostics.Process]$Process, [string]$Line, [int]$BudgetMilliseconds = 2000) {
    $stream = $Process.StandardInput.BaseStream
    $pipe = if ($stream.PSObject.Properties['SafePipeHandle']) { $stream.SafePipeHandle } else { $stream.SafeFileHandle }
    $write = [CtsReliability.PilotOfflineIntegratedProbe]::BeginEvidenceWrite($pipe, $Line, $null, 0, $null)
    if (-not $write.Wait($BudgetMilliseconds)) {
        $pendingActorWrites.Add($write)
        throw 'Actor input stalled.'
    }
    $nativeError = $write.GetAwaiter().GetResult()
    if ($nativeError -ne 0) { throw "Actor input write failed (Win32 $nativeError)." }
}

function Start-CtsIntegratedEvidence([Diagnostics.Process]$Supervisor, [string]$Line,
    [Diagnostics.Stopwatch]$Watch, [Threading.Tasks.TaskCompletionSource[bool]]$Engaged) {
    $stream = $Supervisor.StandardInput.BaseStream
    $pipe = if ($stream.PSObject.Properties['SafePipeHandle']) { $stream.SafePipeHandle } else { $stream.SafeFileHandle }
    $gate = if ($Engaged) { $Supervisor.SafeHandle }
    $gateBudget = if ($Engaged) { [Math]::Max(0L, 32000L - $Watch.ElapsedMilliseconds) } else { 0 }
    return [CtsReliability.PilotOfflineIntegratedProbe]::BeginEvidenceWrite($pipe, $Line, $gate, $gateBudget, $Engaged)
}

function Complete-CtsIntegratedEvidence([Threading.Tasks.Task[int]]$Write, [Diagnostics.Stopwatch]$Watch, $Evidence) {
    $left = [Math]::Min(2000L, 32000L - $Watch.ElapsedMilliseconds)
    try {
        if ($left -le 0 -or -not $Write.Wait([int]$left)) { $Evidence.Fault = 'Timeout'; return $Evidence }
        $nativeError = $Write.GetAwaiter().GetResult()
        if ($nativeError -eq 0) { return }
        $Evidence.NativeError = $nativeError
    }
    catch { $Evidence.Fault = 'Adapter'; }
    return $Evidence
}

function Send-CtsIntegratedEvidence([Diagnostics.Process]$Supervisor, [string]$Line, [Diagnostics.Stopwatch]$Watch, $Evidence) {
    if ($Watch.ElapsedMilliseconds -ge 32000) { $Evidence.Fault = 'Timeout'; return $Evidence }
    try { $write = Start-CtsIntegratedEvidence $Supervisor $Line $Watch }
    catch { $Evidence.Fault = 'Adapter'; return $Evidence }
    return Complete-CtsIntegratedEvidence $write $Watch $Evidence
}

function Start-CtsIntegratedActor([string]$Role, [string]$Key = $Role) {
    $process = [Diagnostics.Process]::new()
    $actors[$Key] = $process
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $image
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -File "{0}" -Actor {1}' -f $PSCommandPath, $Role
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.WorkingDirectory = $scratch.FullName
    if ($start.PSObject.Properties['StandardInputEncoding']) { $start.StandardInputEncoding = [Text.Encoding]::ASCII }
    $process.StartInfo = $start
    $attempted[$Key] = $true
    if (-not $process.Start()) { throw "Integrated actor did not start: $Key" }
    $null = $process.Handle
    $owned[$Key] = $true
    if ($Role -cne 'Supervisor') { [CtsReliability.PilotOfflineCustody]::BindWriter($job, $process.SafeHandle) }
    $pins[$Key] = [CtsReliability.PilotOfflinePipe]::Pin($process.Handle, [uint32]$process.Id, $sid)
}

function Send-CtsIntegratedBootstrap([string]$Role, [string]$Extra, [string]$Key = $Role, [string]$OwnPin = $pins[$Role]) {
    $line = "I1|$Role|$FixtureCase|$OwnPin|$provisionerPin|$run|$attempt|$session|$locator|$($ids -join '|')|$EnrollmentDigest|$($ProbeId.ToString('N'))"
    Send-CtsIntegratedActor $actors[$Key] $line
    if ($Extra) { Send-CtsIntegratedActor $actors[$Key] $Extra }
}

function Confirm-CtsIntegratedRelay([string]$Role) {
    $proc = $actors[$Role]
    try { return [CtsReliability.PilotOfflinePipe]::Pin($proc.Handle, [uint32]$proc.Id, $sid) -ceq $pins[$Role] }
    catch { return $false }
}

$oldTemp, $oldTmp = $env:TEMP, $env:TMP
$actors = @{}; $pins = @{}; $attempted = @{}; $owned = @{}; $slots = @{}
$pendingActorWrites = [Collections.Generic.List[Threading.Tasks.Task[int]]]::new()
$job = $null
$witness = $null
$stopDispatch = $null
$cleanupUnconfirmed = $false
try {
    $env:TEMP = $env:TMP = $scratch.FullName
    Initialize-CtsPilotOfflineIntegratedInterop
    if ($ProbeId -ne [guid]::Empty) { $witness = [CtsReliability.PilotOfflineIntegratedProbe]::Open($ProbeId) }
    $job = [CtsReliability.PilotOfflineCustody]::OpenWriterJob()
    $self = [Diagnostics.Process]::GetCurrentProcess()
    try {
        $image = $self.MainModule.FileName
        $provisionerPin = [CtsReliability.PilotOfflinePipe]::Pin($self.Handle, [uint32]$self.Id, $sid)
    }
    finally { $self.Dispose() }
    if ([IO.Path]::GetFileName($image) -notin 'powershell.exe','pwsh.exe') { throw 'Use a PowerShell console executable.' }
    $run, $attempt, $session, $locator = 1..4 | ForEach-Object { [guid]::NewGuid().ToString('N') }
    $ids = @(1..4 | ForEach-Object { [guid]::NewGuid().ToString('N') })
    $identities = @(1..4 | ForEach-Object { [guid]::NewGuid().ToString('N') })
    $field = $null
    if ($PSVersionTable.PSEdition -eq 'Desktop' -and ($savedEncoding = [Console]::InputEncoding).GetPreamble().Length) {
        $field = [Console].GetField('_inputEncoding', [Reflection.BindingFlags]'Static,NonPublic')
        if ($null -eq $field -or $field.FieldType -ne [Text.Encoding] -or
            -not [object]::ReferenceEquals($field.GetValue($null), $savedEncoding)) { throw 'Cannot configure custody stdin.' }
    }
    try {
        if ($field) { $field.SetValue($null, [Text.Encoding]::ASCII) }
        Start-CtsIntegratedActor Writer
        if ($FixtureCase -ceq 'RestartWriter') {
            $actors.Writer.StandardInput.Close()
            if (-not $actors.Writer.WaitForExit(3000) -or $actors.Writer.ExitCode -ne 21) { throw 'Original writer exit unverified.' }
            Start-CtsIntegratedActor Writer Replacement
        }
        else {
            foreach ($role in 'Receiver','Requester','ServerChild','ClientChild','Supervisor') { Start-CtsIntegratedActor $role }
        }
    }
    finally { if ($field) { $field.SetValue($null, $savedEncoding) } }
    if ($FixtureCase -ceq 'RestartWriter') {
        Send-CtsIntegratedBootstrap Writer '' Replacement $pins.Writer
        if (-not $actors.Replacement.WaitForExit(3000) -or $actors.Replacement.ExitCode -ne 21) { throw 'Replacement writer was not refused.' }
        [pscustomobject]@{ Decision = 'OriginalPinRefused'; Writes = 0; ServerStart = $false; ClientStart = $false
            OriginalWriter = $pins.Writer; Replacement = $pins.Replacement }
        return
    }

    if ($witness) {
        $probePins = @{ Provisioner = $provisionerPin; Supervisor = $pins.Supervisor; Writer = $pins.Writer
            Receiver = $pins.Receiver; Requester = $pins.Requester; Server = $pins.ServerChild; Client = $pins.ClientChild }
        foreach ($name in $probePins.Keys) {
            $fields = $probePins[$name].Split('|')
            $witness.Write("${name}Pid", [uint32]$fields[0]); $witness.Write("${name}Created", [long]$fields[1])
        }
        $witness.Write('ActorsReady', 1)
        $startupClock = [Diagnostics.Stopwatch]::StartNew()
        while ($witness.Read('Permit') -ne 1 -and $startupClock.ElapsedMilliseconds -lt 5000) { [Threading.Thread]::Sleep(5) }
        if ($witness.Read('Permit') -ne 1) { throw 'Controller did not confirm containment before bootstrap.' }
    }

    Send-CtsIntegratedBootstrap ServerChild "INERT|$($identities[0])|$($identities[1])"
    Send-CtsIntegratedBootstrap ClientChild "INERT|$($identities[2])|$($identities[3])"
    foreach ($role in 'Server','Client') {
        $node = if ($role -ceq 'Server') { 0 } else { 2 }
        $childRole = "${role}Child"
        $child = $actors[$childRole]
        $pin = $pins[$childRole].Split('|')
        $slots[$role] = [CtsReliability.PilotOfflineIntegratedStopSlot]::new([guid]$run, [guid]$attempt,
            ($role -ceq 'Client'), [guid]$ids[$node+1], [guid]$identities[$node], [guid]$identities[$node+1],
            [uint32]$pin[0], [long]$pin[1], $sid, $child.StandardInput.BaseStream, $child.StandardOutput.BaseStream)
    }
    Send-CtsIntegratedBootstrap Receiver "PEER|$($pins.Requester)"
    Send-CtsIntegratedBootstrap Writer "ROOT|$EnrolledRoot"
    $supervisorWriter = $pins.Writer
    if ($FixtureCase -ceq 'WrongWriterPin') {
        $parts = $supervisorWriter.Split('|')
        $supervisorWriter = "$($parts[0])|$([long]$parts[1] - 1)"
    }
    Send-CtsIntegratedBootstrap Supervisor "SUP|$supervisorWriter|$($pins.Receiver)|$($pins.Requester)|$($pins.ServerChild)|$($pins.ClientChild)|$($identities -join '|')"

    $reads = @{}
    foreach ($role in 'Supervisor','Writer','Receiver','Requester') {
        $reads[$role] = [CtsReliability.PilotOfflineCustody]::ReadAsync($actors[$role].StandardOutput.BaseStream)
    }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $stopDispatch = [Threading.CancellationTokenSource]::new()
    $report = $null
    $probe = $null
    $started = @{}; $exitSent = @{}; $stopTasks = @{}; $stopSent = @{}
    $negotiated = @{}; $offered = @{}; $barriers = @{}
    $wedged = $false
    $evidenceForwardingFailure = $null
    $claimForwardFailure = $null
    $startupForwardFailure = $null
    $pendingCloseSend = $null
    $relayBudget = 32000L
    while ($null -eq $report -and $watch.ElapsedMilliseconds -lt $relayBudget) {
        if ($pendingCloseSend) {
            if ($pendingCloseSend.Engaged.Task.IsCompleted -and -not $actors.Supervisor.HasExited) {
                $barriers.EvidenceSendEngagedWhileOpen = $true
            }
            if (-not $pendingCloseSend.Write.IsCompleted) {
                if ($actors.Supervisor.HasExited -and -not $pendingCloseSend.ClosedAt) {
                    $pendingCloseSend.ClosedAt = $watch.ElapsedMilliseconds
                }
                if ($pendingCloseSend.ClosedAt -and $watch.ElapsedMilliseconds - $pendingCloseSend.ClosedAt -ge 2000) {
                    throw 'Modeled close handoff did not settle within the write budget.'
                }
                [Threading.Thread]::Sleep(2)
                continue
            }
            $evidenceForwardingFailure = Complete-CtsIntegratedEvidence $pendingCloseSend.Write $watch $pendingCloseSend.Evidence
            if (-not $barriers.ContainsKey('EvidenceSendEngagedWhileOpen') -or -not $evidenceForwardingFailure -or
                $evidenceForwardingFailure['NativeError'] -notin 109, 232, 233) {
                throw 'Expected an engaged evidence sender and an actual kernel closed-pipe failure.'
            }
            $pendingCloseSend = $null
        }
        if ($evidenceForwardingFailure -and $null -ne $probe -and $probe.IsCompleted) { $probe = $null }
        foreach ($role in 'Supervisor','Writer','Receiver','Requester') {
            if (($evidenceForwardingFailure -or $startupForwardFailure) -and $role -cne 'Supervisor') { continue }
            if ($role -ceq 'Supervisor' -and $FixtureCase -ceq 'CloseDuringEvidence' -and
                $stopTasks.ContainsKey('Client') -and -not $stopSent.ContainsKey('Client')) { continue }
            $read = $reads[$role]
            if ($null -eq $read -or -not $read.IsCompleted) { continue }
            $line = $read.GetAwaiter().GetResult()
            if ($null -eq $line) { $reads[$role] = $null; continue }
            if ($role -ceq 'Supervisor') {
                if ($line -cmatch '\ASTARTUPREJECT\|(Provisioner|Writer|Receiver|Requester|ServerEndpoint|ClientEndpoint)\z') {
                    $stopDispatch.Cancel()
                    if ($evidenceForwardingFailure) { throw 'Unexpected startup refusal during evidence closeout.' }
                    $report = [pscustomobject]@{ Decision = 'StartupRejected'; Abort = $Matches[1]; Anchor = -1
                        Writes = 0; ServerStart = $false; ClientStart = $false }
                    break
                }
                if ($startupForwardFailure) {
                    if (-not $claimForwardFailure -and $line.StartsWith('RESULT|', [StringComparison]::Ordinal)) {
                        $candidate = Read-CtsPilotIntegratedFrozenReport $line.Substring(7)
                        if ($candidate.Decision -ceq 'Blocked' -and $candidate.Anchor -eq -1 -and
                            -not $candidate.ServerDispatch -and -not $candidate.ServerStart -and
                            -not $candidate.ClientDispatch -and -not $candidate.ClientStart) {
                            $stopDispatch.Cancel()
                            $report = $candidate
                            break
                        }
                    }
                    if ($claimForwardFailure) {
                        throw "Unexpected integrated supervisor output after writer claim send failed: $($claimForwardFailure.Exception.Message)"
                    }
                    throw "Unexpected integrated supervisor output after startup forward send failed: $($startupForwardFailure.Exception.Message)"
                }
                if ($line.StartsWith('RESULT|', [StringComparison]::Ordinal)) {
                    $stopDispatch.Cancel()
                    $report = Read-CtsPilotIntegratedFrozenReport $line.Substring(7)
                    break
                }
                if (-not $evidenceForwardingFailure -and $line -cmatch '\AWRITE\|[1-5]\|[ -~]+\z') {
                    Send-CtsIntegratedActor $actors.Writer $line
                }
                elseif (-not $evidenceForwardingFailure -and $line -cmatch "\AOFFER\|$session\|([3579])\z" -and
                    -not $offered.ContainsKey($line)) {
                    $offered[$line] = $true
                    Send-CtsIntegratedActor $actors.Receiver $line
                    if ($FixtureCase -cne 'HoldWire' -or -not $line.EndsWith('|5', [StringComparison]::Ordinal)) {
                        Send-CtsIntegratedActor $actors.Requester $line
                    }
                }
                elseif (-not $evidenceForwardingFailure -and $line -cmatch '\AACCEPT\|[A-Za-z0-9+/]{150}==\z') {
                    Send-CtsIntegratedActor $actors.Receiver $line
                }
                else {
                    $matched = $false
                    foreach ($endpointRole in 'Server','Client') {
                        $slot = $slots[$endpointRole]
                        if ($line -ceq "STARTRECORDED|$($slot.Key)" -and
                            -not $started.ContainsKey($endpointRole)) {
                            $started[$endpointRole] = $true; $matched = $true
                            if (-not $evidenceForwardingFailure -and $endpointRole -ceq 'Server') {
                                if ($FixtureCase -ceq 'LossAfterStart') { $actors.Requester.Kill() }
                                elseif ($FixtureCase -ceq 'ProvisionerDeath') { $witness.Write('StartBoundary', 1) }
                                elseif ($FixtureCase -ceq 'WedgedReport') {
                                    # Do not post another read on this actual stdout pipe.
                                    $reads.Supervisor = $null
                                    $wedged = $true
                                    $witness.Write('StartBoundary', 1)
                                    Send-CtsIntegratedActor $actors.Supervisor "WEDGE|$session"
                                }
                                elseif ($FixtureCase -ceq 'SaturateAfterStart') {
                                    for ($n = 0; $n -lt 5; $n++) { Send-CtsIntegratedActor $actors.Supervisor "SATURATE|$session" }
                                }
                                else { $probe = $slot.BeginProbe() }
                            }
                            break
                        }
                        # After a relay fault only a stop for an already-known start may cross to the role channel.
                        if ($line -ceq "STOP|$($slot.Key)" -and $started.ContainsKey($endpointRole) -and
                            -not $stopTasks.ContainsKey($endpointRole)) {
                            $matched = $true
                            if ($actors.Supervisor.HasExited -or $watch.ElapsedMilliseconds -ge $relayBudget -or
                                ($endpointRole -ceq 'Server' -and $null -ne $probe -and -not $probe.IsCompleted)) {
                                $stopTasks[$endpointRole] = [Threading.Tasks.Task]::FromResult('UNAVAILABLE')
                            }
                            else { $stopTasks[$endpointRole] = $slot.BeginStop($slot.Key, $actors.Supervisor.SafeHandle,
                                $watch, $relayBudget, $stopDispatch.Token) }
                            break
                        }
                    }
                    if (-not $matched -and -not $evidenceForwardingFailure) { throw 'Unexpected integrated supervisor effect.' }
                }
            }
            elseif ($role -ceq 'Writer') {
                if (-not (Confirm-CtsIntegratedRelay Writer)) { $reads.Writer = $null; continue }
                if ($line -ceq 'BARRIER|Writer' -and $FixtureCase -ceq 'HoldWriter') { $barriers.Writer = $true }
                elseif ($line -cmatch "\ACLAIM\|$run\|$attempt\|$EnrollmentDigest\z") {
                    try { Send-CtsIntegratedActor $actors.Supervisor $line }
                    catch {
                        $claimForwardFailure = $_
                        $startupForwardFailure = $_
                        $reads.Writer = $null
                        continue
                    }
                }
                elseif ($line -cmatch '\ARECEIPT\|[1-5]\|[ -~]+\z') {
                    Send-CtsIntegratedActor $actors.Supervisor $line
                    if ($FixtureCase -ceq 'SaturateAck' -and $line.StartsWith('RECEIPT|3|', [StringComparison]::Ordinal)) {
                        for ($n = 0; $n -lt 4; $n++) { Send-CtsIntegratedActor $actors.Supervisor $line }
                    }
                }
                elseif ($line -cmatch '\AREJECT\|[A-Za-z]+\z') {
                    try { Send-CtsIntegratedActor $actors.Supervisor $line }
                    catch {
                        $startupForwardFailure = $_
                        $reads.Writer = $null
                        continue
                    }
                }
                else { throw 'Unexpected original writer output.' }
            }
            else {
                if (-not (Confirm-CtsIntegratedRelay $role)) { $reads[$role] = $null; continue }
                if ($role -ceq 'Receiver' -and $line -ceq "READY|$session" -and -not $negotiated.ContainsKey('Ready')) {
                    $negotiated.Ready = $true
                    Send-CtsIntegratedBootstrap Requester "PEER|$($pins.Receiver)"
                }
                elseif ($line -cmatch "\AOBSERVED\|$session\|(1|3|5|7|9)\z") {
                    if ($Matches[1] -eq '1' -and -not $negotiated.ContainsKey($role)) {
                        $negotiated[$role] = $true
                        if ($negotiated.ContainsKey('Receiver') -and $negotiated.ContainsKey('Requester')) {
                            try { Send-CtsIntegratedActor $actors.Supervisor "HELLO|$session" }
                            catch {
                                $startupForwardFailure = $_
                                $reads[$role] = $null
                                continue
                            }
                        }
                    }
                }
                elseif ($role -ceq 'Receiver' -and $line -cmatch '\AREQUEST\|[A-Za-z0-9+/]{150}==\z') {
                    Send-CtsIntegratedActor $actors.Supervisor $line
                }
                elseif ($role -ceq 'Receiver' -and $line -cmatch "\AREADWAIT\|$session\|[3579]\z") {
                    if ($FixtureCase -ceq 'HoldWire' -and $line.EndsWith('|5', [StringComparison]::Ordinal)) {
                        $barriers.Wire = $true
                    }
                }
                else { throw 'Unexpected authenticated wire relay output.' }
            }
            if ($wedged -and $role -ceq 'Supervisor') { continue }
            $reads[$role] = [CtsReliability.PilotOfflineCustody]::ReadAsync($actors[$role].StandardOutput.BaseStream)
        }
        if ($null -ne $report) { break }
        if ($evidenceForwardingFailure -or $startupForwardFailure) {
            if ($null -eq $reads.Supervisor) { break }
            [Threading.Thread]::Sleep(2)
            continue
        }
        if ($wedged) {
            $sink = $actors.Supervisor.StandardOutput.BaseStream
            $pipeHandle = if ($sink.PSObject.Properties['SafePipeHandle']) { $sink.SafePipeHandle } else { $sink.SafeFileHandle }
            if (-not $actors.Supervisor.HasExited) { $witness.Write('PipePending', [CtsReliability.PilotOfflineIntegratedProbe]::Unread($pipeHandle)) }
            elseif ($actors.Supervisor.ExitCode -eq 23 -and $witness.Read('Report') -eq 2) {
                [pscustomobject]@{ Outcome = 'ReportUnavailable'; SupervisorExit = 23; Run = $run; Attempt = $attempt }
                return
            }
            else { throw 'Wedged probe did not end with report unavailable.' }
        }
        if ($null -ne $probe -and $probe.IsCompleted) {
            if ($probe.Status -eq 'RanToCompletion' -and $probe.Result) {
                $evidenceForwardingFailure = Send-CtsIntegratedEvidence $actors.Supervisor "READY|$($slots.Server.Key)" $watch `
                    @{ Role = 'Server'; Kind = 'Readiness' }
                if (-not $evidenceForwardingFailure) { $barriers.Ready = $true }
            }
            $probe = $null
            if ($evidenceForwardingFailure) { continue }
        }
        foreach ($role in 'Server','Client') {
            $slot = $slots[$role]
            $task = $stopTasks[$role]
            if ($FixtureCase -ceq 'CloseDuringEvidence' -and $role -ceq 'Client' -and
                $stopTasks.ContainsKey($role) -and -not $stopSent.ContainsKey($role) -and
                (-not $stopSent.ContainsKey('Server') -or -not $exitSent.ContainsKey('Server'))) { continue }
            if ($null -ne $task -and $task.IsCompleted -and -not $stopSent.ContainsKey($role)) {
                $stopSent[$role] = $true
                $status = if ($task.Status -eq 'RanToCompletion' -and $task.Result) { $task.Result } else { 'UNKNOWN' }
                if ($status -ceq 'HELD') { $barriers.Stop = $true }
                $evidence = @{ Role = $role; Kind = 'StopDelivery'; ObservedStatus = $status }
                if ($FixtureCase -ceq 'CloseDuringEvidence' -and $role -ceq 'Client') {
                    # Keep the original report read posted. Reserve and engage the normal
                    # evidence write now; the fixture gate defers its native call until close.
                    $engaged = [Threading.Tasks.TaskCompletionSource[bool]]::new()
                    $pendingCloseSend = @{
                        Engaged = $engaged; Evidence = $evidence; ClosedAt = 0L
                        Write = Start-CtsIntegratedEvidence $actors.Supervisor "$status|$($slot.Key)" $watch $engaged
                    }
                    break
                }
                $evidenceForwardingFailure = Send-CtsIntegratedEvidence $actors.Supervisor "$status|$($slot.Key)" $watch $evidence
                if ($evidenceForwardingFailure) { break }
            }
            if ($FixtureCase -ceq 'CloseDuringEvidence' -and $role -ceq 'Client' -and
                $stopTasks.ContainsKey($role) -and -not $stopSent.ContainsKey($role)) { continue }
            [uint32]$code = 0
            if ($started.ContainsKey($role) -and -not $exitSent.ContainsKey($role) -and $slot.TryObserveExit([ref]$code)) {
                $exitSent[$role] = $true
                $exitKey = if ($FixtureCase -ceq 'WrongExit' -and $role -ceq 'Server') {
                    $barriers.WrongExit = $true
                    $slot.Key -replace '\|[1-9][0-9]{0,9}\|[1-9][0-9]{0,18}\z', "|$($pins.ClientChild)"
                }
                else { $slot.Key }
                $evidenceForwardingFailure = Send-CtsIntegratedEvidence $actors.Supervisor "EXIT|$exitKey|$code" $watch `
                    @{ Role = $role; Kind = 'Exit' }
                if ($evidenceForwardingFailure) { break }
            }
        }
        [Threading.Thread]::Sleep(2)
    }
    if ($null -eq $report) {
        if ($claimForwardFailure) {
            throw "Writer claim send failed and no supervisor startup refusal was proven within the relay budget: $($claimForwardFailure.Exception.Message)"
        }
        if ($startupForwardFailure) {
            throw "Startup forward send failed and no supervisor startup refusal was proven within the relay budget: $($startupForwardFailure.Exception.Message)"
        }
        throw 'No closeout report from the original supervisor; preserve the enrolled evidence.'
    }
    if (($evidenceForwardingFailure -and $report.Decision -ceq 'Blocked') -or
        -not $actors.Supervisor.WaitForExit(2000) -or $actors.Supervisor.ExitCode -ne 0) {
        throw 'No closeout report from the original supervisor; preserve the enrolled evidence.'
    }
    if ($FixtureCase -ceq 'LateEvidence') {
        if ($report.CloseAt -lt $report.Anchor + 1500000 -or $report.Exits.PSObject.Properties['Server'] -or
            $report.Delivery.Server -cne 'Unknown') { throw 'No frozen held-endpoint evidence to probe.' }
        Send-CtsIntegratedActor $actors.Writer 'END'
        if (-not $actors.Writer.WaitForExit(2000) -or $actors.Writer.ExitCode -ne 0) { throw 'Writer exit unconfirmed.' }
        $journal = Join-Path $EnrolledRoot 'admission.pilot-journal'
        $hashBefore = (Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash
        $slot = $slots.Server
        if (-not $slot.ReleaseLateInertChild().Wait(2000)) { throw 'Late inert release stalled.' }
        if (-not $actors.ServerChild.WaitForExit(2000)) { throw 'Late inert child exit unconfirmed.' }
        [uint32]$code = 0
        if (-not $slot.TryObserveExit([ref]$code)) { throw 'Late child handle did not confirm exit.' }
        $attemptedAt = $watch.ElapsedMilliseconds
        $sink = $actors.Supervisor.StandardInput.BaseStream
        $pipeHandle = if ($sink.PSObject.Properties['SafePipeHandle']) { $sink.SafePipeHandle } else { $sink.SafeFileHandle }
        $lateWrite = [CtsReliability.PilotOfflineIntegratedProbe]::BeginClosedInputProbe($pipeHandle, "EXIT|$($slot.Key)|$code")
        if (-not $lateWrite.Wait(1000)) { throw 'Late evidence write did not settle.' }
        $closedError = $lateWrite.GetAwaiter().GetResult()
        if ($closedError -notin 109, 232, 233) { throw "No kernel closed-pipe result for late evidence: $closedError." }
        $hashAfter = (Get-FileHash -LiteralPath $journal -Algorithm SHA256).Hash
        if ($hashAfter -cne $hashBefore) { throw 'Frozen journal changed during late evidence probe.' }
        $report | Add-Member -NotePropertyName LateProbe -NotePropertyValue @{
            ObserverMilliseconds = $attemptedAt; FrozenCloseAt = $report.CloseAt
            OwnerAlreadyExited = $true; OriginalChildExitCode = $code; ClosedInputRejected = $true
            ClosedInputError = $closedError
            JournalBefore = $hashBefore; JournalAfter = $hashAfter
        }
    }
    $report | Add-Member -NotePropertyMembers @{ Run = $run; Attempt = $attempt; Session = $session; Reservations = $ids; Identities = $identities
        OriginalPins = $pins; ProvisionerPin = $provisionerPin; Barriers = $barriers; RelayMilliseconds = $watch.ElapsedMilliseconds
        EvidenceForwardingFailure = $evidenceForwardingFailure }
    $report
}
finally {
    if ($stopDispatch) { $stopDispatch.Cancel() }
    foreach ($key in $actors.Keys) {
        $p = $actors[$key]
        try {
            if ($attempted.ContainsKey($key) -and -not $owned.ContainsKey($key)) { $cleanupUnconfirmed = $true }
            elseif ($owned.ContainsKey($key) -and -not $p.HasExited) {
                $p.Kill()
                if (-not $p.WaitForExit(1000)) { $cleanupUnconfirmed = $true }
            }
        }
        catch { $cleanupUnconfirmed = $true }
    }
    if ($pendingActorWrites.Count -gt 0) {
        $drainWatch = [Diagnostics.Stopwatch]::StartNew()
        foreach ($pendingWrite in $pendingActorWrites) {
            $remaining = [int][Math]::Max(0L, 1000L - $drainWatch.ElapsedMilliseconds)
            try {
                if (-not $pendingWrite.Wait($remaining)) { $cleanupUnconfirmed = $true }
            }
            catch {
                # A write fault after actor termination has settled; do not mask teardown.
            }
        }
    }
    foreach ($key in $actors.Keys) {
        try { $actors[$key].Dispose() }
        catch { $cleanupUnconfirmed = $true }
    }
    foreach ($slot in $slots.Values) { $slot.Dispose() }
    if ($stopDispatch) { $stopDispatch.Dispose() }
    if ($witness) { $witness.Dispose() }
    if ($job) { $job.Dispose() }
    $env:TEMP = $oldTemp; $env:TMP = $oldTmp
    if ($cleanupUnconfirmed) { throw 'Owned actor exit unconfirmed. Keep scratch; do not retry.' }
}
