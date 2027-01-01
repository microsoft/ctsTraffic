#Requires -Version 5.1
# Private, single-owner transition contract. None of these transitions performs or authorizes I/O.
enum CtsFiniteRole { Invalid; Server; Client }
enum CtsFiniteSite { Invalid; HostDispatch; GuestStart }
enum CtsFiniteDelivery { NotRequested; Unknown; Delivered }

class CtsFiniteBinding {
    [guid]$Run
    [guid]$Attempt
    [long]$Epoch
    [CtsFiniteRole]$Role
    [guid]$Vm
    [guid]$Boot
    [string]$SpecHash
    [string]$ExecutableHash
    [guid]$GuardianPin
    [guid]$Reservation

    [string] Key() {
        if ($this.Run -eq [guid]::Empty -or $this.Attempt -eq [guid]::Empty -or $this.Epoch -le 0 -or
            $this.Role -notin @([CtsFiniteRole]::Server, [CtsFiniteRole]::Client) -or
            $this.Vm -eq [guid]::Empty -or $this.Boot -eq [guid]::Empty -or
            $this.SpecHash -cnotmatch '\A[0-9A-F]{64}\z' -or
            $this.ExecutableHash -cnotmatch '\A[0-9A-F]{64}\z' -or
            $this.GuardianPin -eq [guid]::Empty -or $this.Reservation -eq [guid]::Empty) { return '' }
        return "$($this.Run)|$($this.Attempt)|$($this.Epoch)|$($this.Role)|$($this.Vm)|$($this.Boot)|$($this.SpecHash)|$($this.ExecutableHash)|$($this.GuardianPin)|$($this.Reservation)"
    }
}

class CtsFiniteStartedBinding {
    [CtsFiniteBinding]$Binding
    [guid]$Start
    [guid]$ChildPin
    [long]$Created

    [string] Key() {
        if ($null -eq $this.Binding -or $this.Start -eq [guid]::Empty -or $this.ChildPin -eq [guid]::Empty -or
            $this.Created -le 0) { return '' }
        $roleKey = $this.Binding.Key()
        if (-not $roleKey) { return '' }
        return "$roleKey|$($this.Start)|$($this.ChildPin)|$($this.Created)"
    }
}

class CtsFiniteFence {
    hidden [string]$key
    hidden [string]$serverKey
    hidden [string]$originalChildKey
    hidden [long]$now
    hidden [long]$expires
    hidden [long]$maxLease
    hidden [long]$maxListenerAge
    hidden [CtsFiniteSite]$site
    hidden [CtsFiniteDelivery]$delivery
    hidden [bool]$lost
    hidden [bool]$spent
    hidden [Nullable[int]]$exitCode

    CtsFiniteFence([CtsFiniteSite]$site, [CtsFiniteBinding]$binding, [CtsFiniteStartedBinding]$server,
        [long]$now, [long]$expires, [long]$maxLease, [long]$maxListenerAge) {
        if ($site -notin @([CtsFiniteSite]::HostDispatch, [CtsFiniteSite]::GuestStart) -or
            $null -eq $binding -or $now -lt 0 -or $expires -le $now -or
            $expires - $now -gt $maxLease -or $maxListenerAge -le 0) { throw 'Invalid finite-pilot fence.' }
        $this.key = $binding.Key()
        if (-not $this.key) { throw 'Invalid finite-pilot binding.' }
        if ($binding.Role -eq [CtsFiniteRole]::Client) {
            if ($null -eq $server -or $null -eq $server.Binding -or $server.Binding.Role -ne [CtsFiniteRole]::Server -or
                $server.Binding.Run -ne $binding.Run -or $server.Binding.Attempt -ne $binding.Attempt -or
                $server.Binding.Epoch -ne $binding.Epoch -or $server.Binding.Vm -eq $binding.Vm -or
                $server.Binding.Reservation -eq $binding.Reservation -or
                -not ($this.serverKey = $server.Key())) { throw 'Invalid finite-pilot listener binding.' }
        }
        $this.site = $site
        $this.now = $now
        $this.expires = $expires
        $this.maxLease = $maxLease
        $this.maxListenerAge = $maxListenerAge
    }

    [void] Lose() { $this.lost = $true }
    [bool] IsLost() { return $this.lost }
    [bool] IsSpent() { return $this.spent }
    [CtsFiniteSite] FenceSite() { return $this.site }
    [CtsFiniteDelivery] StopDelivery() { return $this.delivery }
    [Nullable[int]] ObservedExitCode() { return $this.exitCode }

    [bool] CheckLease([long]$now) {
        if ($now -lt $this.now -or $now -ge $this.expires) { $this.Lose() }
        if ($this.lost) { return $false }
        $this.now = $now
        return $true
    }

    [bool] Renew([CtsFiniteBinding]$binding, [long]$now, [long]$expires) {
        if (-not $this.CheckLease($now) -or $null -eq $binding -or $binding.Key() -cne $this.key -or
            $expires -le $this.expires -or $expires - $now -gt $this.maxLease) { return $false }
        $this.expires = $expires
        return $true
    }

    # Each site supplies its own monotonic listener observation, not a peer's clock or a receipt.
    [bool] Spend([CtsFiniteBinding]$binding, [long]$now, [CtsFiniteStartedBinding]$listener, [long]$observed) {
        if (-not $this.CheckLease($now) -or $this.spent -or $null -eq $binding -or $binding.Key() -cne $this.key) {
            return $false
        }
        if ($this.serverKey -and ($null -eq $listener -or $listener.Key() -cne $this.serverKey -or
            $observed -lt 0 -or $observed -gt $now -or $now - $observed -ge $this.maxListenerAge)) { return $false }
        $this.spent = $true
        return $true
    }

    [bool] BindOriginalChild([CtsFiniteStartedBinding]$process) {
        if (-not $this.spent -or $this.originalChildKey -or $null -eq $process -or $null -eq $process.Binding -or
            $process.Binding.Key() -cne $this.key -or -not ($this.originalChildKey = $process.Key())) { return $false }
        return $true
    }

    hidden [bool] MatchChild([CtsFiniteStartedBinding]$process) {
        return $this.originalChildKey -and $null -ne $process -and $process.Key() -ceq $this.originalChildKey
    }

    [bool] ReserveStop([CtsFiniteStartedBinding]$process) {
        if ($null -ne $this.exitCode -or $this.delivery -ne [CtsFiniteDelivery]::NotRequested -or
            -not $this.MatchChild($process)) { return $false }
        $this.delivery = [CtsFiniteDelivery]::Unknown
        return $true
    }

    [bool] ObserveDelivery([CtsFiniteStartedBinding]$process) {
        if ($this.delivery -ne [CtsFiniteDelivery]::Unknown -or -not $this.MatchChild($process)) { return $false }
        $this.delivery = [CtsFiniteDelivery]::Delivered
        return $true
    }

    # Models input from an original-handle observation; does not open a process or validate a wire claim.
    [bool] ObserveOriginalExit([CtsFiniteStartedBinding]$process, [int]$code) {
        if ($null -ne $this.exitCode -or -not $this.MatchChild($process)) { return $false }
        $this.exitCode = $code
        return $true
    }
}

function Request-CtsPilotFiniteHostOperation {
    param([Parameter(Mandatory)][ValidateSet('Admit', 'ServerDispatch', 'ClientDispatch', 'CreateWorker')][string]$Operation)
    $failure = [NotSupportedException]::new(
        "Finite pilot $Operation requires the protected host supervisor and enrolled admission store. Do not retry.")
    throw [Management.Automation.ErrorRecord]::new(
        $failure, 'PilotSupervisorUnavailable', [Management.Automation.ErrorCategory]::NotImplemented, $null)
}

function Request-CtsPilotFiniteGuestOperation {
    param([Parameter(Mandatory)][ValidateSet('LaunchGuardian')][string]$Operation)
    $failure = [NotSupportedException]::new(
        'The finite-pilot guardian has no protected guest reservation or launch channel. Do not retry.')
    throw [Management.Automation.ErrorRecord]::new(
        $failure, 'PilotGuestReservationUnavailable', [Management.Automation.ErrorCategory]::NotImplemented, $null)
}
