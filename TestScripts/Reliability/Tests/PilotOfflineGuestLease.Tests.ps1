Describe 'Private offline guest lease model' {
    BeforeAll {
        . (Join-Path $PSScriptRoot '..\offline\PilotOfflineGuestLease.ps1')

        function Assert-LeaseValue {
            [CmdletBinding(PositionalBinding = $false)]
            param(
                [Parameter(ValueFromPipeline)] $Actual,
                [Parameter(Mandatory, Position = 0)] $Expected
            )
            process {
                if ((Get-Module Pester).Version.Major -eq 3) {
                    $Actual | Should Be $Expected
                } else {
                    $Actual | Should -Be $Expected
                }
            }
        }
    }

    It 'exposes the deadline through its declared public method' {
        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
        $lease.Deadline() | Assert-LeaseValue 100
    }

    It 'anchors an exact renewal to the guest pre-send sample, not receipt time' {
        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
        $challenge = $lease.IssueChallenge([long]20)
        ($challenge -ne [guid]::Empty) | Assert-LeaseValue $true

        $lease.AcceptRenewal([long]99, 'Fixture-A', $challenge) | Assert-LeaseValue $true
        $lease.Tick([long]119) | Assert-LeaseValue $true
        ($null -eq $lease.TakeStopIntent()) | Assert-LeaseValue $true
        $lease.Tick([long]120) | Assert-LeaseValue $false
        $lease.LossReason() | Assert-LeaseValue 'LeaseExpired'
    }

    It 'fences at equality without a relay even with an outstanding challenge' {
        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
        $challenge = $lease.IssueChallenge([long]20)
        ($challenge -ne [guid]::Empty) | Assert-LeaseValue $true
        $lease.Tick([long]99) | Assert-LeaseValue $true
        $lease.Tick([long]100) | Assert-LeaseValue $false
        $lease.LossReason() | Assert-LeaseValue 'LeaseExpired'

        $lease.AcceptRenewal([long]100, 'Fixture-A', $challenge) | Assert-LeaseValue $false
        $lease.AcceptRenewal([long]101, 'Fixture-A', $challenge) | Assert-LeaseValue $false
        ($lease.IssueChallenge([long]102) -eq [guid]::Empty) | Assert-LeaseValue $true
        $lease.Tick([long]103) | Assert-LeaseValue $false
        $lease.LossReason() | Assert-LeaseValue 'LeaseExpired'
    }

    It 'leaves the original expiry unchanged after unsolicited, empty, wrong and non-ordinal binding responses' {
        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
        $unissued = [guid]'b75daa2c-b860-4e07-9c07-b46e142de9e5'
        $lease.AcceptRenewal([long]10, 'Fixture-A', $unissued) | Assert-LeaseValue $false
        $lease.Tick([long]99) | Assert-LeaseValue $true
        $lease.Tick([long]100) | Assert-LeaseValue $false
        $lease.LossReason() | Assert-LeaseValue 'LeaseExpired'

        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
        $challenge = $lease.IssueChallenge([long]20)
        ($challenge -ne [guid]::Empty) | Assert-LeaseValue $true
        $wrong = if ($unissued -eq $challenge) { [guid]'05788d33-a9ed-4e03-8725-1f701451cf53' } else { $unissued }
        ($lease.IssueChallenge([long]21) -eq [guid]::Empty) | Assert-LeaseValue $true

        $lease.AcceptRenewal([long]22, 'Fixture-A', [guid]::Empty) | Assert-LeaseValue $false
        $lease.AcceptRenewal([long]23, 'Fixture-A', $wrong) | Assert-LeaseValue $false
        $lease.AcceptRenewal([long]24, 'fixture-a', $challenge) | Assert-LeaseValue $false
        $lease.Tick([long]99) | Assert-LeaseValue $true
        $lease.Tick([long]100) | Assert-LeaseValue $false
        $lease.LossReason() | Assert-LeaseValue 'LeaseExpired'
    }

    It 'rejects replay without extending the accepted lease' {
        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
        $first = $lease.IssueChallenge([long]20)
        $lease.AcceptRenewal([long]30, 'Fixture-A', $first) | Assert-LeaseValue $true
        $lease.AcceptRenewal([long]40, 'Fixture-A', $first) | Assert-LeaseValue $false
        $lease.Tick([long]119) | Assert-LeaseValue $true
        $lease.Tick([long]120) | Assert-LeaseValue $false
        $lease.LossReason() | Assert-LeaseValue 'LeaseExpired'
    }

    It 'rejects an out-of-order response without extending expiry or consuming the subsequent challenge' {
        foreach ($acceptCurrent in @($false, $true)) {
            $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
            $first = $lease.IssueChallenge([long]20)
            $lease.AcceptRenewal([long]30, 'Fixture-A', $first) | Assert-LeaseValue $true

            $second = $lease.IssueChallenge([long]50)
            ($second -ne [guid]::Empty -and $second -ne $first) | Assert-LeaseValue $true
            $lease.AcceptRenewal([long]60, 'Fixture-A', $first) | Assert-LeaseValue $false
            if ($acceptCurrent) {
                $lease.AcceptRenewal([long]70, 'Fixture-A', $second) | Assert-LeaseValue $true
                $lease.Tick([long]149) | Assert-LeaseValue $true
                $lease.Tick([long]150) | Assert-LeaseValue $false
            } else {
                $lease.Tick([long]119) | Assert-LeaseValue $true
                $lease.Tick([long]120) | Assert-LeaseValue $false
            }
            $lease.LossReason() | Assert-LeaseValue 'LeaseExpired'
        }
    }

    It 'fences on a regressed local sample even for an exact response' {
        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
        $challenge = $lease.IssueChallenge([long]20)
        ($challenge -ne [guid]::Empty) | Assert-LeaseValue $true
        $lease.Tick([long]40) | Assert-LeaseValue $true
        $lease.AcceptRenewal([long]39, 'Fixture-A', $challenge) | Assert-LeaseValue $false
        $lease.LossReason() | Assert-LeaseValue 'ClockRegressed'
        $lease.AcceptRenewal([long]41, 'Fixture-A', $challenge) | Assert-LeaseValue $false
        $lease.Tick([long]42) | Assert-LeaseValue $false
        $lease.LossReason() | Assert-LeaseValue 'ClockRegressed'
    }

    It 'fences on an absent or non-Int64 local sample and cannot recover the pending renewal' {
        foreach ($unknown in @($null, [int]30)) {
            $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', [object]::new(), [long]0, 100)
            $challenge = $lease.IssueChallenge([long]20)
            ($challenge -ne [guid]::Empty) | Assert-LeaseValue $true
            $lease.Tick($unknown) | Assert-LeaseValue $false
            $lease.LossReason() | Assert-LeaseValue 'ClockUncertain'
            $lease.AcceptRenewal([long]31, 'Fixture-A', $challenge) | Assert-LeaseValue $false
            $lease.Tick([long]32) | Assert-LeaseValue $false
            $lease.LossReason() | Assert-LeaseValue 'ClockUncertain'
        }
    }

    It 'yields one inert stop intent even when nothing confirms delivery' {
        $marker = [object]::new()
        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', $marker, [long]0, 100)
        ($null -eq $lease.TakeStopIntent()) | Assert-LeaseValue $true
        $lease.Tick([long]100) | Assert-LeaseValue $false
        $lease.WasStopReserved() | Assert-LeaseValue $true

        $intent = $lease.TakeStopIntent()
        ($null -ne $intent) | Assert-LeaseValue $true
        $intent.Binding | Assert-LeaseValue 'Fixture-A'
        [object]::ReferenceEquals($marker, $intent.OriginalHandleMarker) | Assert-LeaseValue $true
        $intent.Reason | Assert-LeaseValue 'LeaseExpired'
        ($null -eq $lease.PositiveExitCode()) | Assert-LeaseValue $true

        $lease.Tick([long]101) | Assert-LeaseValue $false
        ($null -eq $lease.TakeStopIntent()) | Assert-LeaseValue $true
        $lease.Tick([long]102) | Assert-LeaseValue $false
        ($null -eq $lease.TakeStopIntent()) | Assert-LeaseValue $true
        ($null -eq $lease.PositiveExitCode()) | Assert-LeaseValue $true
    }

    It 'records exit only from the signalled original fixture marker, not stop delivery or lookalikes' {
        $marker = [pscustomobject]@{ Fixture = 'original' }
        $lookalike = [pscustomobject]@{ Fixture = 'original' }
        $lease = [CtsPilotOfflineGuestLease]::new('Fixture-A', $marker, [long]0, 100)
        $lease.Tick([long]100) | Assert-LeaseValue $false
        $intent = $lease.TakeStopIntent()
        ($null -ne $intent) | Assert-LeaseValue $true
        $ack = [pscustomobject]@{ Delivered = $true; OriginalHandleMarker = $intent.OriginalHandleMarker }

        $lease.ObserveOriginalExit('Fixture-A', $marker, $ack, [uint32]0) | Assert-LeaseValue $false
        $lease.ObserveOriginalExit('Fixture-A', $marker, $false, [uint32]0) | Assert-LeaseValue $false
        $lease.ObserveOriginalExit('Fixture-A', $lookalike, $true, [uint32]0) | Assert-LeaseValue $false
        $lease.ObserveOriginalExit('fixture-a', $marker, $true, [uint32]0) | Assert-LeaseValue $false
        $lease.ObserveOriginalExit('Fixture-A', $marker, $true, [int]0) | Assert-LeaseValue $false
        ($null -eq $lease.PositiveExitCode()) | Assert-LeaseValue $true

        $lease.ObserveOriginalExit('Fixture-A', $marker, $true, [uint32]0) | Assert-LeaseValue $true
        ($lease.PositiveExitCode() -is [uint32]) | Assert-LeaseValue $true
        $lease.PositiveExitCode() | Assert-LeaseValue 0
        $lease.ObserveOriginalExit('Fixture-A', $marker, $true, [uint32]1) | Assert-LeaseValue $false
        $lease.PositiveExitCode() | Assert-LeaseValue 0
    }
}
