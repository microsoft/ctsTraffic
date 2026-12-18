# Private single-owner fixture model. The trusted driver supplies local monotonic samples and
# calls Tick independently of any relay. Null or non-Int64 samples mean clock uncertainty.
# The original-handle marker is an opaque object retained by the fixture, not a kernel handle.
class CtsPilotOfflineGuestLease {
    hidden [string]$binding
    hidden [object]$originalHandleMarker
    hidden [long]$duration
    hidden [long]$lastSample
    hidden [long]$leaseDeadline
    hidden [guid]$pending
    hidden [long]$pendingDeadline
    hidden [string]$loss
    hidden [bool]$stopReserved
    hidden [bool]$stopTaken
    hidden [bool]$exitObserved
    hidden [uint32]$exitCode

    CtsPilotOfflineGuestLease([string]$binding, [object]$originalHandleMarker, [object]$now, [long]$duration) {
        if ([string]::IsNullOrWhiteSpace($binding) -or $null -eq $originalHandleMarker -or
            $now -isnot [long] -or $now -lt 0 -or $duration -le 0 -or
            $now -gt ([long]::MaxValue - $duration)) {
            throw 'Invalid offline guest lease bootstrap.'
        }
        $this.binding = $binding
        $this.originalHandleMarker = $originalHandleMarker
        $this.duration = $duration
        $this.lastSample = $now
        $this.leaseDeadline = $now + $duration
    }

    [long] Deadline() { return $this.leaseDeadline }
    [string] LossReason() { return $this.loss }
    [bool] WasStopReserved() { return $this.stopReserved }
    [object] PositiveExitCode() {
        if ($this.exitObserved) { return $this.exitCode }
        return $null
    }

    hidden [void] ClearChallenge() {
        $this.pending = [guid]::Empty
        $this.pendingDeadline = 0
    }

    hidden [void] Lose([string]$reason) {
        $this.loss = $reason
        $this.ClearChallenge()
        $this.stopReserved = $true
    }

    [bool] Tick([object]$now) {
        if ($this.loss -or $this.exitObserved) { return $false }
        if ($now -isnot [long] -or $now -lt 0) { $this.Lose('ClockUncertain') }
        elseif ($now -lt $this.lastSample) { $this.Lose('ClockRegressed') }
        elseif ($now -ge $this.leaseDeadline) { $this.Lose('LeaseExpired') }
        else {
            $this.lastSample = $now
            return $true
        }
        return $false
    }

    [guid] IssueChallenge([object]$now) {
        if (-not $this.Tick($now) -or $this.pending -ne [guid]::Empty -or
            $now -gt ([long]::MaxValue - $this.duration)) { return [guid]::Empty }
        # Fix the maximum renewed deadline before the challenge can leave the guest.
        [long]$candidate = $now + $this.duration
        if ($candidate -le $this.leaseDeadline) { return [guid]::Empty }
        $this.pending = [guid]::NewGuid()
        $this.pendingDeadline = $candidate
        return $this.pending
    }

    [bool] AcceptRenewal([object]$now, [string]$binding, [guid]$challenge) {
        if (-not $this.Tick($now) -or $challenge -eq [guid]::Empty -or $challenge -ne $this.pending -or
            -not [string]::Equals($this.binding, $binding, [StringComparison]::Ordinal)) { return $false }
        $this.leaseDeadline = $this.pendingDeadline
        $this.ClearChallenge()
        return $true
    }

    [object] TakeStopIntent() {
        if (-not $this.stopReserved -or $this.stopTaken -or $this.exitObserved) { return $null }
        $this.stopTaken = $true
        return [pscustomobject]@{
            Binding = $this.binding
            OriginalHandleMarker = $this.originalHandleMarker
            Reason = $this.loss
        }
    }

    # Only a trusted fixture observer supplies this fact; there is no stop-ack input.
    [bool] ObserveOriginalExit([string]$binding, [object]$marker, [object]$signalled, [object]$code) {
        if ($this.exitObserved -or $signalled -isnot [bool] -or -not $signalled -or $code -isnot [uint32] -or
            -not [string]::Equals($this.binding, $binding, [StringComparison]::Ordinal) -or
            -not [object]::ReferenceEquals($this.originalHandleMarker, $marker)) { return $false }
        $this.exitObserved = $true
        $this.exitCode = $code
        $this.ClearChallenge()
        return $true
    }
}
