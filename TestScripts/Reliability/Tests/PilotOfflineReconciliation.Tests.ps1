Describe 'Pilot offline reconciliation contract' -Tag 'OfflineReconciliation' {
    BeforeAll {
        $ErrorActionPreference = 'Stop'
        $source = Join-Path (Split-Path -Parent $PSScriptRoot) 'offline\PilotOfflineReconciliation.ps1'
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Intended offline reconciliation model missing: $source"
        }
        . $source

        function New-ReconciliationFixture {
            $originals = @(
                @{ RoleId = 'client'; ProcessIdentity = '11111111-1111-4111-8111-11111111111a'; ObserverId = 'client-watch' }
                @{ RoleId = 'server'; ProcessIdentity = '22222222-2222-4222-8222-22222222222b'; ObserverId = 'server-watch' }
            )
            $frozen = @{
                AttemptId = 'attempt-01'
                Decision = 'Unknown'
                FrozenReportDigest = 'a' * 64
                ExpectedIdentities = $originals
            }
            $observations = @(
                @{
                    AttemptId = 'attempt-01'; RoleId = 'server'; ProcessIdentity = '22222222-2222-4222-8222-22222222222b'
                    ObserverId = 'server-watch'; ObservationId = 'exit-02'; PositiveExitProof = $true
                    EvidenceData = 'closed: ' + [char]0xe9 + [char]::ConvertFromUtf32(0x1f680)
                }
                @{
                    AttemptId = 'attempt-01'; RoleId = 'client'; ProcessIdentity = '11111111-1111-4111-8111-11111111111a'
                    ObserverId = 'client-watch'; ObservationId = 'exit-01'; PositiveExitProof = $true
                    EvidenceData = 'closed: client'
                }
            )
            # Fixed authorization fixture from an independently computed digest, not the source under test.
            $authorization = @{
                Purpose = 'AssessmentOnly'
                AttemptId = 'attempt-01'
                FrozenReportDigest = 'a' * 64
                EvidenceDigest = 'fb3d0087634b6a930d85725d0e6d05d52c01eb89c61efdd85041bae07737f260'
            }
            return @{ Frozen = $frozen; Observations = $observations; Authorization = $authorization }
        }

        function Assert-ReconciliationOutcome($Fixture, [string]$Expected) {
            $ErrorActionPreference = 'Stop'
            $actual = @(Test-CtsPilotOfflineReconciliation $Fixture.Frozen $Fixture.Observations $Fixture.Authorization)
            if ($actual.Count -ne 1 -or $actual[0] -isnot [string] -or
                -not [string]::Equals($actual[0], $Expected, [StringComparison]::Ordinal)) {
                throw "Expected exactly one string '$Expected'; got $($actual.Count) item(s): $actual"
            }
        }

        function Assert-InvalidReconciliationEvidence($Fixture) {
            $ErrorActionPreference = 'Stop'
            $digests = @(Get-CtsPilotOfflineReconciliationEvidenceDigest $Fixture.Frozen $Fixture.Observations)
            if ($digests.Count -ne 0) { throw "Expected no digest output; got: $digests" }
            Assert-ReconciliationOutcome $Fixture 'Deny'
        }

        function Assert-ReconciliationDigest($Fixture, [string]$Expected) {
            $ErrorActionPreference = 'Stop'
            $digests = @(Get-CtsPilotOfflineReconciliationEvidenceDigest $Fixture.Frozen $Fixture.Observations)
            if ($digests.Count -ne 1 -or $digests[0] -isnot [string] -or
                -not [string]::Equals($digests[0], $Expected, [StringComparison]::Ordinal)) {
                throw "Expected exactly one digest '$Expected'; got $($digests.Count) item(s): $digests"
            }
        }

        function Assert-ReconciliationUnchanged($Fixture, [string]$Before) {
            $after = ConvertTo-Json -InputObject $Fixture -Depth 8 -Compress
            if (-not [string]::Equals($after, $Before, [StringComparison]::Ordinal)) {
                throw 'Evaluation changed the fixture snapshot.'
            }
        }
    }

    It 'binds the complete original set independent of either list order, without mutating inputs' {
        $f = New-ReconciliationFixture
        for ($pass = 0; $pass -lt 4; $pass++) {
            $before = ConvertTo-Json -InputObject $f -Depth 8 -Compress
            Assert-ReconciliationDigest $f $f.Authorization.EvidenceDigest
            Assert-ReconciliationOutcome $f 'EligibleForAssessmentOnly'
            Assert-ReconciliationUnchanged $f $before
            if ($pass % 2 -eq 0) { [Array]::Reverse($f.Frozen.ExpectedIdentities) }
            else { [Array]::Reverse($f.Observations) }
        }
    }

    It 'permits assessment of StopUnknown without rewriting the frozen decision or adopting a receipt' {
        $f = New-ReconciliationFixture
        $f.Frozen.Decision = 'StopUnknown'
        $f.Authorization.EvidenceDigest = Get-CtsPilotOfflineReconciliationEvidenceDigest $f.Frozen $f.Observations
        $before = ConvertTo-Json -InputObject $f -Depth 8 -Compress
        Assert-ReconciliationOutcome $f 'EligibleForAssessmentOnly'
        Assert-ReconciliationUnchanged $f $before
    }

    It 'rejects <Case> rather than accepting an incomplete or substituted original set' -TestCases @(
        @{ Case = 'a missing observation'; Change = { param($f) $f.Observations = @($f.Observations[0]) } }
        @{ Case = 'an extra observation'; Change = {
            param($f)
            $third = $f.Observations[0].Clone()
            $third.ProcessIdentity = '33333333-3333-4333-8333-333333333333'
            $third.ObservationId = 'exit-03'
            $f.Observations += $third
        } }
        @{ Case = 'a duplicate observed tuple with a distinct observation ID'; Change = {
            param($f)
            $f.Observations[1] = $f.Observations[0].Clone()
            $f.Observations[1].ObservationId = 'exit-01'
        } }
        @{ Case = 'a duplicate observation ID on distinct tuples'; Change = { param($f) $f.Observations[1].ObservationId = 'exit-02' } }
        @{ Case = 'a duplicate expected tuple'; Change = { param($f) $f.Frozen.ExpectedIdentities[0] = $f.Frozen.ExpectedIdentities[1].Clone() } }
        @{ Case = 'a replacement process'; Change = { param($f) $f.Observations[0].ProcessIdentity = '33333333-3333-4333-8333-333333333333' } }
        @{ Case = 'the wrong role'; Change = { param($f) $f.Observations[0].RoleId = 'client' } }
        @{ Case = 'the wrong observer'; Change = { param($f) $f.Observations[0].ObserverId = 'client-watch' } }
        @{ Case = 'a role differing only in case'; Change = { param($f) $f.Observations[0].RoleId = 'Server' } }
        @{ Case = 'an observer differing only in case'; Change = { param($f) $f.Observations[0].ObserverId = 'Server-watch' } }
        @{ Case = 'an observation from another attempt'; Change = { param($f) $f.Observations[0].AttemptId = 'attempt-02' } }
        @{ Case = 'empty original and observed lists'; Change = { param($f) $f.Frozen.ExpectedIdentities = @(); $f.Observations = @() } }
    ) {
        param($Case, $Change)
        $f = New-ReconciliationFixture
        & $Change $f
        Assert-InvalidReconciliationEvidence $f
    }

    It 'does not treat <Case> as positive exit proof or mutate a denied snapshot' -TestCases @(
        @{ Case = 'silence'; Data = 'no reply' }
        @{ Case = 'timeout'; Data = 'deadline elapsed' }
        @{ Case = 'a stop request'; Data = 'stop requested' }
    ) {
        param($Case, $Data)
        $f = New-ReconciliationFixture
        $f.Observations[0].PositiveExitProof = $false
        $f.Observations[0].EvidenceData = $Data
        $before = ConvertTo-Json -InputObject $f -Depth 8 -Compress
        Assert-InvalidReconciliationEvidence $f
        Assert-ReconciliationUnchanged $f $before
    }

    It 'denies otherwise valid evidence with <Case> authorization' -TestCases @(
        @{ Case = 'no'; Change = { param($f) $f.Authorization = $null } }
        @{ Case = 'release-purpose'; Change = { param($f) $f.Authorization.Purpose = 'Release' } }
        @{ Case = 'case-changed purpose'; Change = { param($f) $f.Authorization.Purpose = 'assessmentonly' } }
        @{ Case = 'case-changed attempt'; Change = { param($f) $f.Authorization.AttemptId = 'Attempt-01' } }
        @{ Case = 'different report'; Change = { param($f) $f.Authorization.FrozenReportDigest = 'b' * 64 } }
        @{ Case = 'different evidence'; Change = { param($f) $f.Authorization.EvidenceDigest = 'b' * 64 } }
        @{ Case = 'uppercase digest'; Change = { param($f) $f.Authorization.EvidenceDigest = $f.Authorization.EvidenceDigest.ToUpperInvariant() } }
        @{ Case = 'array-wrapped digest'; Change = { param($f) $f.Authorization.EvidenceDigest = @($f.Authorization.EvidenceDigest) } }
        @{ Case = 'receipt-bearing'; Change = { param($f) $f.Authorization.Receipt = 'untrusted-receipt' } }
    ) {
        param($Case, $Change)
        $f = New-ReconciliationFixture
        $evidenceDigest = $f.Authorization.EvidenceDigest
        & $Change $f
        Assert-ReconciliationDigest $f $evidenceDigest
        Assert-ReconciliationOutcome $f 'Deny'
    }

    It 'denies replay against <Case> even when the changed target has independently valid evidence' -TestCases @(
        @{ Case = 'another attempt'; Change = {
            param($f)
            $f.Frozen.AttemptId = 'attempt-02'
            foreach ($o in $f.Observations) { $o.AttemptId = 'attempt-02' }
        } }
        @{ Case = 'a changed frozen report'; Change = { param($f) $f.Frozen.FrozenReportDigest = 'b' * 64 } }
        @{ Case = 'a changed frozen decision'; Change = { param($f) $f.Frozen.Decision = 'StopUnknown' } }
        @{ Case = 'a changed original process identity'; Change = {
            param($f)
            $f.Frozen.ExpectedIdentities[1].ProcessIdentity = '33333333-3333-4333-8333-333333333333'
            $f.Observations[0].ProcessIdentity = $f.Frozen.ExpectedIdentities[1].ProcessIdentity
        } }
        @{ Case = 'a changed observation ID'; Change = { param($f) $f.Observations[0].ObservationId = 'exit-03' } }
        @{ Case = 'a whitespace-only difference in evidence data'; Change = { param($f) $f.Observations[0].EvidenceData += ' ' } }
        @{ Case = 'canonically equivalent but differently encoded evidence data'; Change = {
            param($f)
            $f.Observations[0].EvidenceData = $f.Observations[0].EvidenceData.Normalize([Text.NormalizationForm]::FormD)
        } }
    ) {
        param($Case, $Change)
        $f = New-ReconciliationFixture
        Assert-ReconciliationOutcome $f 'EligibleForAssessmentOnly'
        & $Change $f
        $newDigest = Get-CtsPilotOfflineReconciliationEvidenceDigest $f.Frozen $f.Observations
        if ($newDigest -isnot [string] -or $newDigest -cnotmatch '\A[0-9a-f]{64}\z' -or
            $newDigest -ceq $f.Authorization.EvidenceDigest) {
            throw "Changed target must produce a new valid digest; got: $newDigest"
        }
        Assert-ReconciliationOutcome $f 'Deny'
        $f.Authorization.AttemptId = $f.Frozen.AttemptId
        $f.Authorization.FrozenReportDigest = $f.Frozen.FrozenReportDigest
        Assert-ReconciliationOutcome $f 'Deny'
        $f.Authorization.EvidenceDigest = $newDigest
        Assert-ReconciliationOutcome $f 'EligibleForAssessmentOnly'
    }

    It 'does not coerce or accept <Case>' -TestCases @(
        @{ Case = 'a string in place of Boolean proof'; Change = { param($f) $f.Observations[0].PositiveExitProof = 'true' } }
        @{ Case = 'an integer in place of Boolean proof'; Change = { param($f) $f.Observations[0].PositiveExitProof = 1 } }
        @{ Case = 'an array in place of Boolean proof'; Change = { param($f) $f.Observations[0].PositiveExitProof = @($true) } }
        @{ Case = 'a missing proof key'; Change = { param($f) $f.Observations[0].Remove('PositiveExitProof') } }
        @{ Case = 'a numeric PID in place of process identity'; Change = { param($f) $f.Observations[0].ProcessIdentity = 1234 } }
        @{ Case = 'a GUID object in place of the corresponding string'; Change = { param($f) $f.Observations[0].ProcessIdentity = [guid]$f.Observations[0].ProcessIdentity } }
        @{ Case = 'the zero process identity even when both sides match'; Change = {
            param($f)
            $f.Observations[0].ProcessIdentity = $f.Frozen.ExpectedIdentities[1].ProcessIdentity = '00000000-0000-0000-0000-000000000000'
        } }
        @{ Case = 'an empty evidence string'; Change = { param($f) $f.Observations[0].EvidenceData = '' } }
        @{ Case = 'a number in place of evidence text'; Change = { param($f) $f.Observations[0].EvidenceData = 42 } }
        @{ Case = 'an unpaired UTF-16 surrogate in evidence'; Change = { param($f) $f.Observations[0].EvidenceData = [string][char]0xd800 } }
        @{ Case = 'an ordered dictionary in place of a hashtable'; Change = {
            param($f)
            $orderedRecord = [ordered]@{}
            foreach ($key in $f.Observations[0].Keys) { $orderedRecord[$key] = $f.Observations[0][$key] }
            $f.Observations[0] = $orderedRecord
        } }
        @{ Case = 'a list object in place of object[]'; Change = { param($f) $f.Observations = [Collections.ArrayList]::new($f.Observations) } }
        @{ Case = 'different key casing'; Change = {
            param($f)
            $f.Observations[0].Remove('ObserverId')
            $f.Observations[0]['observerId'] = 'server-watch'
        } }
        @{ Case = 'a purported receipt in the observation'; Change = { param($f) $f.Observations[0].Receipt = 'untrusted-receipt' } }
        @{ Case = 'a non-unknown frozen decision'; Change = { param($f) $f.Frozen.Decision = 'Released' } }
    ) {
        param($Case, $Change)
        $f = New-ReconciliationFixture
        & $Change $f
        Assert-InvalidReconciliationEvidence $f
    }
}
