<#
Standalone synthetic fixture model. Dot-source to load these two entry points:

  Get-CtsPilotOfflineReconciliationEvidenceDigest $FrozenAttempt $Observations
    Outputs a lowercase SHA-256 string for valid inputs; no output otherwise.
    This computes a binding, not authorization or evidence of provenance.

  Test-CtsPilotOfflineReconciliation $FrozenAttempt $Observations $Authorization
    Outputs exactly 'Deny' or 'EligibleForAssessmentOnly'.

Inputs are ordinary in-memory hashtables with exactly the named, ordinal keys
below. Lists are nonempty object[] arrays. Supply settled fixture snapshots and
do not mutate them during evaluation. Do not pass integrated runner reports,
live receipts, deserialized objects, or objects with custom behavior.

FrozenAttempt: AttemptId, Decision ('Unknown' or 'StopUnknown'),
  FrozenReportDigest (opaque lowercase SHA-256), ExpectedIdentities (array of
  original { RoleId, ProcessIdentity, ObserverId } tuples fixed independently
  at freeze, never inferred from later observations).
Observations: array of { AttemptId, RoleId, ProcessIdentity, ObserverId,
  ObservationId, PositiveExitProof, EvidenceData }. ObservationId is unique in
  the set. Boolean true asserts direct, positive exit proof by fixture contract
  for that exact original instance; silence, timeout or a stop request are not
  such proof. EvidenceData is a nonempty, well-formed Unicode string, compared
  through the digest without trimming or normalization.
Authorization: { Purpose = 'AssessmentOnly', AttemptId, FrozenReportDigest,
  EvidenceDigest } from a separate, external fixture authority.

AttemptId, RoleId, ObserverId and ObservationId are case-sensitive ASCII tokens
of 1-128 characters: alphanumeric first, then alphanumeric or . _ -.
ProcessIdentity is a nonzero, lowercase dashed GUID assigned per original
process instance by the fixture, never a PID or process name. Identity and
digest comparisons are ordinal. No input, including the authorization record,
asserts trust; provenance and authority are assumed externally, not verified.
This model cannot release or alter a launch block or adopt a receipt.
#>

function Test-CtsPilotOfflineReconciliationRecord {
    param($Record, [string[]]$Fields)

    if ($null -eq $Record -or $Record.GetType() -ne [hashtable] -or $Record.psbase.Count -ne $Fields.Length) {
        return $false
    }
    foreach ($key in $Record.psbase.Keys) {
        if ($key -isnot [string] -or [Array]::IndexOf($Fields, $key) -lt 0) {
            return $false
        }
    }
    return $true
}

function Test-CtsPilotOfflineReconciliationText {
    param($Value, [string]$Pattern)

    return ($Value -is [string] -and [regex]::IsMatch($Value, $Pattern))
}

function Get-CtsPilotOfflineReconciliationTuple {
    param([hashtable]$Record)

    $token = '\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z'
    $guid = '\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z'
    if ((Test-CtsPilotOfflineReconciliationText $Record['RoleId'] $token) -and
        (Test-CtsPilotOfflineReconciliationText $Record['ProcessIdentity'] $guid) -and
        $Record['ProcessIdentity'] -cne '00000000-0000-0000-0000-000000000000' -and
        (Test-CtsPilotOfflineReconciliationText $Record['ObserverId'] $token)) {
        # No tuple field permits a colon.
        return ($Record['RoleId'] + ':' + $Record['ProcessIdentity'] + ':' + $Record['ObserverId'])
    }
}

function Get-CtsPilotOfflineReconciliationEvidenceDigest {
    param($FrozenAttempt, $Observations)

    $token = '\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z'
    $digest = '\A[0-9a-f]{64}\z'
    $tupleFields = @('RoleId', 'ProcessIdentity', 'ObserverId')
    if (-not (Test-CtsPilotOfflineReconciliationRecord $FrozenAttempt @('AttemptId', 'Decision', 'FrozenReportDigest', 'ExpectedIdentities'))) {
        return
    }
    $attemptId = $FrozenAttempt['AttemptId']
    $decision = $FrozenAttempt['Decision']
    $reportDigest = $FrozenAttempt['FrozenReportDigest']
    $expected = $FrozenAttempt['ExpectedIdentities']
    if (-not (Test-CtsPilotOfflineReconciliationText $attemptId $token) -or
        -not (Test-CtsPilotOfflineReconciliationText $decision '\A(?:Unknown|StopUnknown)\z') -or
        -not (Test-CtsPilotOfflineReconciliationText $reportDigest $digest) -or
        $null -eq $expected -or $expected.GetType() -ne [object[]] -or $expected.Length -eq 0 -or
        $null -eq $Observations -or $Observations.GetType() -ne [object[]] -or $Observations.Length -ne $expected.Length) {
        return
    }

    $unmatched = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($original in $expected) {
        if (-not (Test-CtsPilotOfflineReconciliationRecord $original $tupleFields)) { return }
        $tuple = Get-CtsPilotOfflineReconciliationTuple $original
        if ($null -eq $tuple -or -not $unmatched.Add($tuple)) { return }
    }

    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $evidence = [System.Collections.Generic.SortedDictionary[string, string[]]]::new([StringComparer]::Ordinal)
    $observationFields = $tupleFields + @('AttemptId', 'ObservationId', 'PositiveExitProof', 'EvidenceData')
    foreach ($observation in $Observations) {
        if (-not (Test-CtsPilotOfflineReconciliationRecord $observation $observationFields)) { return }
        $observedAttempt = $observation['AttemptId']
        $id = $observation['ObservationId']
        $positive = $observation['PositiveExitProof']
        $data = $observation['EvidenceData']
        $tuple = Get-CtsPilotOfflineReconciliationTuple $observation
        if ($observedAttempt -isnot [string] -or -not [string]::Equals($observedAttempt, $attemptId, [StringComparison]::Ordinal) -or
            -not (Test-CtsPilotOfflineReconciliationText $id $token) -or -not $ids.Add($id) -or
            $positive -isnot [bool] -or -not $positive -or
            $data -isnot [string] -or $data.Length -eq 0 -or
            $null -eq $tuple -or -not $unmatched.Remove($tuple)) {
            return
        }
        $evidence.Add($tuple, [string[]]@($id, $data))
    }
    if ($unmatched.Count -ne 0) { return }

    # The bijection binds the expected set through the ordinally sorted tuples.
    # Frame each field as invariant decimal UTF-16 length, ':', and exact text,
    # then encode the complete frame as strict UTF-8 without a BOM.
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $frame = [Text.StringBuilder]::new()
    foreach ($field in @('CtsPilotOfflineReconciliation:AssessmentOnly:v1', $attemptId, $decision, $reportDigest, $evidence.Count.ToString($culture))) {
        [void]$frame.Append($field.Length.ToString($culture)).Append(':').Append($field)
    }
    foreach ($entry in $evidence.GetEnumerator()) {
        # AttemptId is common to the whole set; proof has the one valid value.
        foreach ($field in @($entry.Key, $entry.Value[0], 'true', $entry.Value[1])) {
            [void]$frame.Append($field.Length.ToString($culture)).Append(':').Append($field)
        }
    }
    try {
        $bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($frame.ToString())
    } catch [Text.EncoderFallbackException] {
        return
    }
    $sha256 = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha256.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha256.Dispose()
    }
}

function Test-CtsPilotOfflineReconciliation {
    param($FrozenAttempt, $Observations, $Authorization)

    $digest = Get-CtsPilotOfflineReconciliationEvidenceDigest $FrozenAttempt $Observations
    if ($null -eq $digest -or
        -not (Test-CtsPilotOfflineReconciliationRecord $Authorization @('Purpose', 'AttemptId', 'FrozenReportDigest', 'EvidenceDigest'))) {
        return 'Deny'
    }
    $bindings = @{
        Purpose = 'AssessmentOnly'
        AttemptId = $FrozenAttempt['AttemptId']
        FrozenReportDigest = $FrozenAttempt['FrozenReportDigest']
        EvidenceDigest = $digest
    }
    foreach ($key in $bindings.Keys) {
        $value = $Authorization[$key]
        if ($value -isnot [string] -or -not [string]::Equals($value, $bindings[$key], [StringComparison]::Ordinal)) {
            return 'Deny'
        }
    }
    return 'EligibleForAssessmentOnly'
}
