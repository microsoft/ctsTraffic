<#
Purpose:
    Dot-sourced, definition-only offline reservation custody state machine
    (`CtsPilotReservationCustody`) and its supporting enums/binding/evidence
    types. Provides no in-process security boundary or launch authority.

Preconditions:
    - Windows PowerShell 5.1 or PowerShell 7+ (no external modules or
      `using module` directives; AST contains only the injected `$fixtureIssuer`
      command call).
    - Callers supply a non-null `[scriptblock]` trusted fixture issuer to
      `[CtsPilotReservationCustody]::new($fixtureIssuer)`.

Post-conditions:
    - Defines the custody enums and classes in the caller's scope with no file,
      network, or process side effects.
    - `ReserveHost` and `ReserveGuest` fail closed: settled refusals transition
      to `Denied`, while uncorrelated, missing, throwing, or uncertain evidence
      transitions stickily to `Unknown`.
#>
# Definition-only, single-owner fixture model. No in-process security boundary or launch authority.
enum CtsPilotCustodyOperation { HostCheck; HostPersist; GuestCheck; GuestPersist }
enum CtsPilotCustodyFinding { Unknown; SettledDenied; CurrentUnused; DurablyRecorded }
enum CtsPilotCustodyDecision { Denied; Unknown; HostRecorded; GuestRecorded }
enum CtsPilotCustodyState { New; CheckingHost; PersistingHost; HostRecorded; CheckingGuest; PersistingGuest; GuestRecorded; Denied; Unknown }

class CtsPilotCustodyBinding {
    [guid]$HostInstallation
    [guid]$GuestInstallation
    [guid]$Run
    [guid]$Attempt
    [long]$Epoch
    [string]$Role
    [guid]$Vm
    [guid]$Boot
    [string]$SpecHash
    [string]$ExecutableHash
    [guid]$GuardianPin
    [guid]$Reservation

    [string] Key() {
        if ($this.HostInstallation -eq [guid]::Empty -or $this.GuestInstallation -eq [guid]::Empty -or
            $this.Run -eq [guid]::Empty -or $this.Attempt -eq [guid]::Empty -or $this.Epoch -le 0 -or
            (-not [string]::Equals($this.Role, 'Server', [StringComparison]::Ordinal) -and
                -not [string]::Equals($this.Role, 'Client', [StringComparison]::Ordinal)) -or $this.Vm -eq [guid]::Empty -or
            $this.Boot -eq [guid]::Empty -or $this.GuardianPin -eq [guid]::Empty -or
            $this.Reservation -eq [guid]::Empty -or $this.SpecHash -cnotmatch '\A[0-9A-F]{64}\z' -or
            $this.ExecutableHash -cnotmatch '\A[0-9A-F]{64}\z') { return '' }
        return "$($this.HostInstallation)|$($this.GuestInstallation)|$($this.Run)|$($this.Attempt)|$($this.Epoch)|$($this.Role)|$($this.Vm)|$($this.Boot)|$($this.SpecHash)|$($this.ExecutableHash)|$($this.GuardianPin)|$($this.Reservation)"
    }
}

class CtsPilotCustodyEvidence {
    [CtsPilotCustodyOperation]$Operation
    [CtsPilotCustodyFinding]$Finding
    [string]$BindingKey
    [guid]$Challenge
    [guid]$HostSession
    [guid]$GuestSession
    [guid]$HostRecord
    [guid]$CheckedVersion
}

# One trusted fixture issuer supplies all evidence. Signature:
# (operation, bindingKey, challenge, hostSession, guestSession, hostRecord, checkedVersion)
# Echoes correlate responses; only the issuer is trusted to observe custody. On HostCheck it
# obtains both original session pins independently, not from the request. Later calls must
# revalidate those originals (not adopt replacement sessions).
#
# CurrentUnused asserts verified installer-enrolled roots, exact authorization, current original
# sessions, independent freshness, and affirmative unused state at a nonempty CheckedVersion.
# HostCheck checks installation-wide custody across runs; GuestCheck verifies the exact current
# host record and checks the guest's own unused reservation. Pristine bytes, lost history, or
# inability to exclude rollback/earlier uncertain attempts cannot yield CurrentUnused.
#
# Persist must revalidate the check's predicates and conditionally consume that version at the
# site, then corroborate the exact durable record before answering DurablyRecorded. HostPersist
# uses its challenge as the host record ID; both guest calls verify that same host record.
# Only a check may report SettledDenied: a known refusal, not an unknown persistence outcome.
# Guest refusal does not undo an existing host record.
# The issuer owns these assertions across model instances; this model does not implement atomic
# storage, recover receipts, mint permits, or provide enrollment or reconciliation.
class CtsPilotReservationCustody {
    hidden [scriptblock]$issuer
    hidden [CtsPilotCustodyState]$state
    hidden [string]$bindingKey
    hidden [guid]$hostSession
    hidden [guid]$guestSession
    hidden [guid]$hostRecord

    CtsPilotReservationCustody([scriptblock]$fixtureIssuer) {
        if ($null -eq $fixtureIssuer) { throw 'A trusted fixture issuer is required.' }
        $this.issuer = $fixtureIssuer
    }

    [CtsPilotCustodyDecision] ReserveHost([CtsPilotCustodyBinding]$request) {
        if ($this.state -eq [CtsPilotCustodyState]::Unknown) { return [CtsPilotCustodyDecision]::Unknown }
        if ($this.state -ne [CtsPilotCustodyState]::New) { return [CtsPilotCustodyDecision]::Denied }
        if ($null -eq $request -or -not ($this.bindingKey = $request.Key())) { return $this.Deny() }
        $this.state = [CtsPilotCustodyState]::CheckingHost
        return $this.Reserve([CtsPilotCustodyOperation]::HostCheck)
    }

    [CtsPilotCustodyDecision] ReserveGuest([CtsPilotCustodyBinding]$request) {
        if ($this.state -eq [CtsPilotCustodyState]::Unknown) { return [CtsPilotCustodyDecision]::Unknown }
        if ($this.state -ne [CtsPilotCustodyState]::HostRecorded) { return [CtsPilotCustodyDecision]::Denied }
        if ($null -eq $request -or
            -not [string]::Equals($request.Key(), $this.bindingKey, [StringComparison]::Ordinal)) { return $this.Deny() }
        $this.state = [CtsPilotCustodyState]::CheckingGuest
        return $this.Reserve([CtsPilotCustodyOperation]::GuestCheck)
    }

    hidden [CtsPilotCustodyDecision] Deny() {
        $this.state = [CtsPilotCustodyState]::Denied
        return [CtsPilotCustodyDecision]::Denied
    }

    hidden [CtsPilotCustodyDecision] MarkUnknown() {
        $this.state = [CtsPilotCustodyState]::Unknown
        return [CtsPilotCustodyDecision]::Unknown
    }

    hidden [CtsPilotCustodyDecision] Reserve([CtsPilotCustodyOperation]$operation) {
        $hostSite = $operation -eq [CtsPilotCustodyOperation]::HostCheck
        $empty = [guid]::Empty
        try {
            $check = $this.ReadEvidence($operation, [guid]::NewGuid(), $this.hostRecord, $empty)
            if ($null -eq $check) { return $this.MarkUnknown() }
            if ($check.Finding -eq [CtsPilotCustodyFinding]::SettledDenied -and
                $check.CheckedVersion -eq $empty) { return $this.Deny() }
            if ($check.Finding -ne [CtsPilotCustodyFinding]::CurrentUnused -or $check.CheckedVersion -eq $empty -or
                $check.HostSession -eq $empty -or $check.GuestSession -eq $empty) { return $this.MarkUnknown() }
            $version = $check.CheckedVersion
            $challenge = [guid]::NewGuid()
            if ($hostSite) {
                $this.hostSession = $check.HostSession
                $this.guestSession = $check.GuestSession
                $this.state = [CtsPilotCustodyState]::PersistingHost
                $receipt = $this.ReadEvidence([CtsPilotCustodyOperation]::HostPersist, $challenge, $challenge, $version)
            } else {
                $this.state = [CtsPilotCustodyState]::PersistingGuest
                $receipt = $this.ReadEvidence([CtsPilotCustodyOperation]::GuestPersist, $challenge, $this.hostRecord, $version)
            }
            if ($null -eq $receipt -or $receipt.Finding -ne [CtsPilotCustodyFinding]::DurablyRecorded) { return $this.MarkUnknown() }
            if ($hostSite) {
                $this.hostRecord = $challenge
                $this.state = [CtsPilotCustodyState]::HostRecorded
                return [CtsPilotCustodyDecision]::HostRecorded
            }
            $this.state = [CtsPilotCustodyState]::GuestRecorded
            return [CtsPilotCustodyDecision]::GuestRecorded
        } catch {
            return $this.MarkUnknown()
        }
    }

    hidden [CtsPilotCustodyEvidence] ReadEvidence([CtsPilotCustodyOperation]$operation, [guid]$challenge,
        [guid]$hostRecord, [guid]$checkedVersion) {
        $fixtureIssuer = $this.issuer
        try {
            $reply = & $fixtureIssuer $operation $this.bindingKey $challenge $this.hostSession $this.guestSession $hostRecord $checkedVersion 2>&1
        } catch {
            return $null
        }
        if ($reply -isnot [CtsPilotCustodyEvidence] -or $reply.Operation -ne $operation -or
            -not [string]::Equals($reply.BindingKey, $this.bindingKey, [StringComparison]::Ordinal) -or $reply.Challenge -ne $challenge -or
            $reply.HostRecord -ne $hostRecord -or
            ($operation -ne [CtsPilotCustodyOperation]::HostCheck -and
                ($reply.HostSession -ne $this.hostSession -or $reply.GuestSession -ne $this.guestSession)) -or
            ($checkedVersion -ne [guid]::Empty -and $reply.CheckedVersion -ne $checkedVersion)) {
            return $null
        }
        return $reply
    }
}
