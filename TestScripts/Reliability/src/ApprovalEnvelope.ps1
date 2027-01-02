#Requires -Version 7.5
<#
Purpose:
    Dot-sourced helper library (S14): the signed approval envelope, its trusted-key verifier, the single-use
    consumption ledger and the network-apply binding of the ctsTraffic reliability lab.
    An approval is "this exact digest, for this attempt, epoch, endpoint, machine set and time window, by this
    enrolled authority". The envelope is canon({domain:'ctsReliability.approvalEnvelope/1', envelopeSchemaVersion:1, subject, approvalSha256, attemptId, epoch,
    endpoint{vmId,guestName,hostMachineId}, machineScope[], authority{enrolledAuthorityId,publicKeySha256},
    notBeforeUtc, notAfterUtc}) (the S13 canonical JSON) plus signatureBase64. The algorithm is pinned to the one
    the host-admission authority already uses (ECDSA P-256 / SHA-256, 64-byte IEEE P1363 signature over the ASCII
    canonical text, signed by CtsPilotAuthoritySigner and verified by AuthorityEngine.VerifySignedReconciliation);
    no algorithm, key or key-hash member is accepted from input. The verifier trusts ONLY the enrolled key records
    handed to it (-EnrolledAuthorities): the key is looked up by enrolledAuthorityId, its recomputed SHA-256 must
    equal the enrolled hash and the envelope's authority.publicKeySha256, and the envelope epoch must equal the
    enrolled record's epoch. Subjects: run, networkApply, firewall, binaryStage, cleanup, enrollment. The
    cleanup and enrollment subjects are envelope shape support only (see below); nothing here enrolls, registers or
    writes a key store. Single use: Use-CtsApprovalLedgerEntry creates <HostLabRoot>\approvals\consumed\<approvalSha256>.json
    with FileMode.CreateNew and FileShare.None, checks the created handle's final path through the S13 pinned-handle
    native helper, and writes {attemptId, epoch, consumedUtcEpoch, consumerId, ...}. An existing entry refuses. A
    consumed approval is never reusable whatever happened afterwards: consume-then-crash is outcome Unknown and
    needs a NEW approval; nothing retries. Network apply binds applyPlanSha256 (Get-CtsApplyPlanSha256), the exact
    plan-file bytes SHA-256, the scenario planSha256 and its networkApply approval digest, labId, addressFamily,
    plan schema, host and addressPlanSha256 into one digest (Get-CtsNetworkApplyApprovalSha256); drift between the
    approved plan and a fresh observation refuses BEFORE anything is consumed or changed.
    The signed 'domain' member is fixed and required (SEC-S14-07), so the signed canonical text can never be mistaken for a
    message of another protocol. An envelope text over 8192 characters or bytes is refused before parsing (SEC-S14-02),
    and New-CtsApprovalEnvelope (before signing) and ConvertTo-CtsApprovalEnvelopeJson refuse to produce one (BS12).
    TRUST INPUTS: -HostLabRoot (the ledger root) and -EnrolledAuthorities (the key records) decide what is trusted and where
    consumption is recorded. They MUST come from fixed host configuration and the ACL-verified key store, NEVER from operator,
    scenario, plan or envelope input; slice S16 wires that. Nothing in this file reads the real key store or the real lab root.
    CLOCK: production code always uses the real UTC clock. The seam's -ApprovalContext accepts no clock key; the Assert-/Test-/
    Use- functions keep an explicit -NowUtcEpoch parameter, and tests may pin the clock through the internal module variable
    $script:CtsApprovalTestNowUtcEpoch (reachable only from code running inside the module, never from the context dictionary).
    NETWORK APPLY SEAM: Use-CtsNetworkApplyApproval is stricter than the general verifier: it needs machineScope to be exactly
    one entry equal to endpoint.hostMachineId, MachineId == endpoint.hostMachineId == the approved plan's host (case-insensitive).
    cleanup and enrollment FAIL CLOSED (SEC-S14-06): until S16 computes a canonical, domain-separated operation digest itself,
    Get-CtsExpectedApprovalSha256, Assert-CtsApprovalEnvelope (hence Test-CtsApprovalEnvelope and Use-CtsApprovalEnvelope) and
    Use-CtsApprovalLedgerEntry refuse both subjects with code Subject, and no caller-supplied operation digest is accepted.
    Functions: New-CtsApprovalAttemptId, New-CtsApprovalEnvelope, ConvertTo-CtsApprovalEnvelopeJson,
    ConvertFrom-CtsApprovalEnvelopeJson, Assert-CtsApprovalEnvelope, Test-CtsApprovalEnvelope,
    Get-CtsApprovalLedgerPath, Test-CtsApprovalConsumed, Use-CtsApprovalLedgerEntry, Use-CtsApprovalEnvelope,
    Assert-CtsApprovalPlanUsable, Get-CtsExpectedApprovalSha256, Get-CtsNetworkApplyApprovalSha256,
    Assert-CtsNetworkApplyNoDrift, Get-CtsNetworkApplyApprovalContext, Use-CtsNetworkApplyApproval.

Preconditions:
    - PowerShell 7.5 or later on Windows (#Requires above); compatible with Set-StrictMode -Version Latest.
    - Loaded as part of CtsReliability.psm1; uses CanonicalJson.ps1, SafePath.ps1, ScenarioSchema.ps1 (ordinal
      comparers), Lab.ps1 (Format-CtsMessageValue), TestNetwork.ps1 (Get-CtsApplyPlanSha256,
      ConvertTo-CtsComparableJson, the plan schema constant) and PilotHostAdmissionWrapper.ps1
      (Initialize-CtsPilotHostAdmissionAuthority) at call time. Verification and the ledger compile the existing
      C# authority and pinned-file types with Add-Type on first use (FullLanguage mode).
    - The key store and the ledger root are parameters (-EnrolledAuthorities, -HostLabRoot); there is no default
      to the real enrolled store. The ledger root must be an existing canonical local directory (no 8.3 names).
    - The source is ASCII only.

Post-conditions:
    - Every function except Use-CtsApprovalLedgerEntry, Use-CtsApprovalEnvelope and Use-CtsNetworkApplyApproval is
      pure: it reads its arguments (and, for Test-CtsApprovalConsumed, one file attribute) and changes nothing.
    - Use-CtsApprovalLedgerEntry creates the directories approvals and approvals\consumed under -HostLabRoot when
      missing and exactly one new ledger file per call, never modifies or deletes an existing one, and leaves the
      file in place on a failed write (the approval is then consumed). The only removal is a best-effort delete of
      a file it just created when the handle proves the path was diverted by a reparse point. A failure to dispose
      the ledger stream is ignored, so it never replaces the refusal being thrown or a completed (flushed) consumption.
    - Invalid arguments throw System.ArgumentException; a refusal throws System.InvalidOperationException whose
      Data['Code'] is the refusal code (Shape, Schema, Subject, Digest, Authority, Key, Signature, Epoch, Endpoint,
      Machine, NotYetValid, Expired, Window, AlreadyConsumed, LedgerFailure, LedgerPath, LedgerWriteFailed,
      PlanBlocked, PlanNoApprovals, PlanMismatch, ApplyPlan, Drift). Nothing is consumed unless
      Use-CtsApprovalLedgerEntry returns or throws LedgerWriteFailed. New-CtsApprovalEnvelope reports a shape or
      size refusal of its own input as System.ArgumentException.
#>

$script:CtsApprovalEnvelopeSchemaVersion = 1
$script:CtsApprovalAlgorithm = 'ECDSA_P256_SHA256'
$script:CtsApprovalSubjects = @('run', 'networkApply', 'firewall', 'binaryStage', 'cleanup', 'enrollment')
# Envelope subject -> subject name in the scenario plan's approvals.required[] (binaryStage is the plan's 'binary').
$script:CtsApprovalPlanSubjects = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
$script:CtsApprovalPlanSubjects['run'] = 'run'
$script:CtsApprovalPlanSubjects['networkApply'] = 'networkApply'
$script:CtsApprovalPlanSubjects['firewall'] = 'firewall'
$script:CtsApprovalPlanSubjects['binaryStage'] = 'binary'
$script:CtsApprovalEnvelopeDomain = 'ctsReliability.approvalEnvelope/1'
# Test-only clock pin (see the header, CLOCK); $null in production.
$script:CtsApprovalTestNowUtcEpoch = $null
# An envelope text is a few hundred characters; anything over this is refused before it is parsed.
$script:CtsApprovalMaxEnvelopeTextLength = 8192
$script:CtsApprovalEnvelopeMembers = @('domain', 'envelopeSchemaVersion', 'subject', 'approvalSha256', 'attemptId', 'epoch', 'endpoint', 'machineScope', 'authority', 'notBeforeUtc', 'notAfterUtc')
$script:CtsApprovalEnvelopeAllowed = $script:CtsApprovalEnvelopeMembers + @('signatureBase64')
# An approval may be valid for at most one day; a longer window has no use and is refused.
$script:CtsApprovalMaxLifetimeSeconds = 86400
$script:CtsApprovalMaxMachineScope = 16
$script:CtsApprovalMaxInteger = 9007199254740992
$script:CtsApprovalLedgerSchema = 'ctsReliability.approvalConsumption/1'

function New-CtsApprovalFailure {
    param([string]$Code, [string]$Message)
    $exception = [System.InvalidOperationException]::new("Approval refused ($Code): $Message")
    $exception.Data['Code'] = $Code
    return $exception
}

function New-CtsApprovalConsumedUnknown {
    # LedgerWriteFailed: the ledger file exists, so the approval is consumed and the outcome is Unknown. The digest and attempt id
    # travel in Data so a caller can journal the consumption although no consumption record could be returned.
    param([string]$Message, [string]$ApprovalSha256, [string]$AttemptId)
    $exception = New-CtsApprovalFailure 'LedgerWriteFailed' $Message
    $exception.Data['ApprovalSha256'] = $ApprovalSha256
    $exception.Data['AttemptId'] = $AttemptId
    return $exception
}

function Test-CtsApprovalInteger {
    param([AllowNull()]$Value, [long]$Minimum, [long]$Maximum = $script:CtsApprovalMaxInteger)
    if ($Value -isnot [int] -and $Value -isnot [long]) { return $false }
    return ([long]$Value -ge $Minimum -and [long]$Value -le $Maximum)
}

function Test-CtsApprovalToken {
    # Printable ASCII, no leading or trailing space: the signed text stays pure ASCII, which is what the signer encodes.
    param([AllowNull()]$Value, [int]$MaxLength = 256)
    return ($Value -is [string] -and $Value.Length -le $MaxLength -and $Value -cmatch '\A[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?\z')
}

function Test-CtsApprovalGuidText {
    param([AllowNull()]$Value)
    return ($Value -is [string] -and $Value -cmatch '\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z' -and $Value -cne '00000000-0000-0000-0000-000000000000')
}

function ConvertTo-CtsApprovalTree {
    # Deep, read-once copy: dictionaries and custom objects become ordinal ordered dictionaries, other collections become
    # object[], scalars pass through. Dictionaries and PSCustomObjects therefore behave the same at every depth.
    param([AllowNull()]$Value, [string]$Label, [int]$Depth = 0)
    if ($null -eq $Value -or $Value -is [string]) { return $Value }
    if ($Depth -gt 32) { throw (New-CtsApprovalFailure 'Shape' "$Label is nested deeper than 32 levels.") }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [System.Management.Automation.PSCustomObject]) {
        $map = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        if ($Value -is [System.Collections.IDictionary]) {
            foreach ($key in @($Value.Keys)) {
                if ($key -isnot [string]) { throw (New-CtsApprovalFailure 'Shape' "$Label has a member name that is not a string.") }
                $map[$key] = ConvertTo-CtsApprovalTree -Value $Value[$key] -Label $Label -Depth ($Depth + 1)
            }
        }
        else {
            foreach ($property in $Value.PSObject.Properties) { $map[$property.Name] = ConvertTo-CtsApprovalTree -Value $property.Value -Label $Label -Depth ($Depth + 1) }
        }
        return $map
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) { $items.Add((ConvertTo-CtsApprovalTree -Value $item -Label $Label -Depth ($Depth + 1))) }
        return , $items.ToArray()
    }
    return $Value
}

function Get-CtsApprovalMembers {
    # Snapshots an object (dictionary or custom object) into a deep, ordinal, read-once map; any other value is a shape fault.
    param([AllowNull()]$Object, [string]$Label)
    if ($Object -isnot [System.Collections.IDictionary] -and $Object -isnot [System.Management.Automation.PSCustomObject]) { throw (New-CtsApprovalFailure 'Shape' "$Label is not an object.") }
    return , (ConvertTo-CtsApprovalTree -Value $Object -Label $Label)
}

function Assert-CtsApprovalExactMembers {
    param($Map, [string[]]$Names, [string]$Label)
    foreach ($name in @($Map.Keys)) {
        if (-not (Test-CtsScnOrdinalIn $name $Names)) { throw (New-CtsApprovalFailure 'Shape' "$Label has the unknown member '$(Format-CtsMessageValue $name 64)'.") }
    }
    foreach ($name in $Names) {
        if (-not $Map.Contains($name)) { throw (New-CtsApprovalFailure 'Shape' "$Label is missing the member '$name'.") }
    }
}

function Get-CtsApprovalNowUtcEpoch {
    if ($null -ne $script:CtsApprovalTestNowUtcEpoch) { return [long]$script:CtsApprovalTestNowUtcEpoch }
    return [long][System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}

function New-CtsApprovalAttemptId {
    # The attempt id is a fresh lower-case D-format GUID. It identifies one approval attempt in the envelope and in the
    # consumption record; consumption itself is keyed by approvalSha256, so a new attemptId never re-opens a used approval.
    return [guid]::NewGuid().ToString('D')
}

function Read-CtsApprovalEnvelopeCore {
    # Validates the envelope shape in one pass over a read-once snapshot and returns the normalized, signed core
    # (never the caller's object) plus the signature text. Unknown members, algorithm or key members included, are refused.
    param([AllowNull()]$Envelope)
    $top = Get-CtsApprovalMembers -Object $Envelope -Label 'The envelope'
    foreach ($name in @($top.Keys)) {
        if (-not (Test-CtsScnOrdinalIn $name $script:CtsApprovalEnvelopeAllowed)) { throw (New-CtsApprovalFailure 'Shape' "The envelope has the unknown member '$(Format-CtsMessageValue $name 64)'; only the fixed members are accepted (no algorithm, key or key hash).") }
    }
    foreach ($name in $script:CtsApprovalEnvelopeAllowed) {
        if (-not $top.Contains($name)) { throw (New-CtsApprovalFailure 'Shape' "The envelope is missing the member '$name'.") }
    }
    if ($top['domain'] -isnot [string] -or -not [string]::Equals($top['domain'], $script:CtsApprovalEnvelopeDomain, [System.StringComparison]::Ordinal)) { throw (New-CtsApprovalFailure 'Schema' "domain must be exactly '$($script:CtsApprovalEnvelopeDomain)'.") }
    if (-not (Test-CtsApprovalInteger $top['envelopeSchemaVersion'] 1 1)) { throw (New-CtsApprovalFailure 'Schema' "envelopeSchemaVersion must be the integer $($script:CtsApprovalEnvelopeSchemaVersion).") }
    $subject = $top['subject']
    if (-not (Test-CtsScnOrdinalIn $subject $script:CtsApprovalSubjects)) { throw (New-CtsApprovalFailure 'Subject' "subject must be one of: $($script:CtsApprovalSubjects -join ', ').") }
    $approvalSha256 = $top['approvalSha256']
    if ($approvalSha256 -isnot [string] -or $approvalSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw (New-CtsApprovalFailure 'Digest' 'approvalSha256 must be 64 lower-case hexadecimal characters.') }
    $attemptId = $top['attemptId']
    if (-not (Test-CtsApprovalGuidText $attemptId)) { throw (New-CtsApprovalFailure 'Shape' 'attemptId must be a non-empty lower-case D-format GUID.') }
    $epoch = $top['epoch']
    if (-not (Test-CtsApprovalInteger $epoch 1)) { throw (New-CtsApprovalFailure 'Epoch' 'epoch must be an integer from 1 to 2^53.') }
    $notBefore = $top['notBeforeUtc']
    $notAfter = $top['notAfterUtc']
    if (-not (Test-CtsApprovalInteger $notBefore 0) -or -not (Test-CtsApprovalInteger $notAfter 0)) { throw (New-CtsApprovalFailure 'Window' 'notBeforeUtc and notAfterUtc must be integers (UTC epoch seconds).') }
    if ([long]$notAfter -le [long]$notBefore) { throw (New-CtsApprovalFailure 'Window' 'notAfterUtc must be later than notBeforeUtc.') }
    if ([long]$notAfter - [long]$notBefore -gt $script:CtsApprovalMaxLifetimeSeconds) { throw (New-CtsApprovalFailure 'Window' "The validity window is longer than $($script:CtsApprovalMaxLifetimeSeconds) seconds.") }

    $endpoint = Get-CtsApprovalMembers -Object $top['endpoint'] -Label 'endpoint'
    Assert-CtsApprovalExactMembers $endpoint @('vmId', 'guestName', 'hostMachineId') 'endpoint'
    foreach ($name in 'vmId', 'guestName', 'hostMachineId') {
        if (-not (Test-CtsApprovalToken $endpoint[$name])) { throw (New-CtsApprovalFailure 'Endpoint' "endpoint.$name must be a printable ASCII text of 1 to 256 characters without leading or trailing space.") }
    }
    $authority = Get-CtsApprovalMembers -Object $top['authority'] -Label 'authority'
    Assert-CtsApprovalExactMembers $authority @('enrolledAuthorityId', 'publicKeySha256') 'authority'
    if (-not (Test-CtsApprovalToken $authority['enrolledAuthorityId'] 128)) { throw (New-CtsApprovalFailure 'Authority' 'authority.enrolledAuthorityId must be a printable ASCII text of 1 to 128 characters.') }
    if ($authority['publicKeySha256'] -isnot [string] -or $authority['publicKeySha256'] -cnotmatch '\A[0-9A-F]{64}\z') { throw (New-CtsApprovalFailure 'Key' 'authority.publicKeySha256 must be 64 upper-case hexadecimal characters.') }

    $scope = $top['machineScope']
    if ($scope -is [string] -or $scope -is [System.Collections.IDictionary] -or $scope -isnot [System.Collections.IEnumerable]) { throw (New-CtsApprovalFailure 'Machine' 'machineScope must be an array of machine ids.') }
    $scopeItems = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $scope) {
        if (-not (Test-CtsApprovalToken $item)) { throw (New-CtsApprovalFailure 'Machine' 'Every machineScope entry must be a printable ASCII text of 1 to 256 characters without leading or trailing space.') }
        if (-not $seen.Add([string]$item)) { throw (New-CtsApprovalFailure 'Machine' 'machineScope has a duplicate entry.') }
        $scopeItems.Add([string]$item)
        if ($scopeItems.Count -gt $script:CtsApprovalMaxMachineScope) { throw (New-CtsApprovalFailure 'Machine' "machineScope has more than $($script:CtsApprovalMaxMachineScope) entries.") }
    }
    if ($scopeItems.Count -eq 0) { throw (New-CtsApprovalFailure 'Machine' 'machineScope must name at least one machine.') }

    $signature = $top['signatureBase64']
    if ($signature -isnot [string] -or $signature -cnotmatch '\A[A-Za-z0-9+/]{86}==\z') { throw (New-CtsApprovalFailure 'Signature' 'signatureBase64 must be the Base64 text of a 64-byte signature.') }
    try {
        if ([Convert]::ToBase64String([Convert]::FromBase64String($signature)) -cne $signature) { throw [System.FormatException]::new('not canonical') }
    }
    catch { throw (New-CtsApprovalFailure 'Signature' 'signatureBase64 is not canonical Base64.') }

    $core = [ordered]@{
        domain                = $script:CtsApprovalEnvelopeDomain
        envelopeSchemaVersion = [long]1
        subject               = [string]$subject
        approvalSha256        = $approvalSha256
        attemptId             = $attemptId
        epoch                 = [long]$epoch
        endpoint              = [ordered]@{ vmId = [string]$endpoint['vmId']; guestName = [string]$endpoint['guestName']; hostMachineId = [string]$endpoint['hostMachineId'] }
        machineScope          = [string[]]$scopeItems.ToArray()
        authority             = [ordered]@{ enrolledAuthorityId = [string]$authority['enrolledAuthorityId']; publicKeySha256 = [string]$authority['publicKeySha256'] }
        notBeforeUtc          = [long]$notBefore
        notAfterUtc           = [long]$notAfter
    }
    return [pscustomobject]@{ Core = $core; Signature = $signature }
}

function Get-CtsApprovalSigningText {
    # The signed payload: the canonical text of the core. The signer encodes it as ASCII, so anything else is refused.
    param($Core)
    $text = ConvertTo-CtsCanonicalJson -Value $Core
    if ($text -cnotmatch '\A[\x20-\x7e]+\z') { throw (New-CtsApprovalFailure 'Shape' 'The canonical envelope text is not pure ASCII.') }
    return $text
}

function New-CtsApprovalEnvelope {
    <#
    .SYNOPSIS
    Builds and signs an approval envelope with an injected signer (an enrolled authority's signer; tests pass an ephemeral one).
    .DESCRIPTION
    -Signer must expose SignCanonicalAscii, PublicKeySha256 and Algorithm = ECDSA_P256_SHA256 (CtsPilotAuthoritySigner).
    -Endpoint is a dictionary or object with vmId, guestName and hostMachineId. -ApprovalSha256 comes from
    Get-CtsExpectedApprovalSha256, which refuses a plan with blockers or without approvals. The result is an ordered
    dictionary with the signed members and signatureBase64; it carries no key, key hash beyond authority.publicKeySha256, or algorithm.
    An envelope whose canonical text would exceed the reader's size limit is refused before anything is signed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Signer,
        [Parameter(Mandatory)][string]$EnrolledAuthorityId,
        [Parameter(Mandatory)][string]$Subject,
        [Parameter(Mandatory)][string]$ApprovalSha256,
        [Parameter(Mandatory)][string]$AttemptId,
        [Parameter(Mandatory)][long]$Epoch,
        [Parameter(Mandatory)]$Endpoint,
        [Parameter(Mandatory)][string[]]$MachineScope,
        [Parameter(Mandatory)][long]$NotBeforeUtc,
        [Parameter(Mandatory)][long]$NotAfterUtc
    )
    if ($null -eq $Signer -or $null -eq $Signer.PSObject.Methods['SignCanonicalAscii']) { throw [System.ArgumentException]::new('Signer must provide SignCanonicalAscii (CtsPilotAuthoritySigner).') }
    if ([string]$Signer.Algorithm -cne $script:CtsApprovalAlgorithm) { throw [System.ArgumentException]::new("Signer algorithm must be $($script:CtsApprovalAlgorithm).") }
    $endpointMembers = Get-CtsApprovalMembers -Object $Endpoint -Label 'Endpoint'
    $unsigned = [ordered]@{
        domain                = $script:CtsApprovalEnvelopeDomain
        envelopeSchemaVersion = [long]$script:CtsApprovalEnvelopeSchemaVersion
        subject               = $Subject
        approvalSha256        = $ApprovalSha256
        attemptId             = $AttemptId
        epoch                 = $Epoch
        endpoint              = [ordered]@{ vmId = $endpointMembers['vmId']; guestName = $endpointMembers['guestName']; hostMachineId = $endpointMembers['hostMachineId'] }
        machineScope          = [string[]]@($MachineScope)
        authority             = [ordered]@{ enrolledAuthorityId = $EnrolledAuthorityId; publicKeySha256 = [string]$Signer.PublicKeySha256 }
        notBeforeUtc          = $NotBeforeUtc
        notAfterUtc           = $NotAfterUtc
    }
    # The shape check needs a signature to look at; the placeholder is replaced by the real one before anything is returned.
    $probe = [ordered]@{}
    foreach ($key in $unsigned.Keys) { $probe[$key] = $unsigned[$key] }
    $probe['signatureBase64'] = ('A' * 86) + '=='
    try {
        $checked = Read-CtsApprovalEnvelopeCore -Envelope $probe
        # The placeholder has the length of a real signature, so this is the final text length.
        $null = ConvertTo-CtsApprovalWholeText -Core $checked.Core -Signature $checked.Signature
    }
    catch { throw [System.ArgumentException]::new($_.Exception.Message, $_.Exception) }
    $signature = [string]$Signer.SignCanonicalAscii((Get-CtsApprovalSigningText -Core $checked.Core))
    $envelope = [ordered]@{}
    foreach ($key in $checked.Core.Keys) { $envelope[$key] = $checked.Core[$key] }
    $envelope['signatureBase64'] = $signature
    return $envelope
}

function ConvertTo-CtsApprovalWholeText {
    # Canonical text of the signed core plus signature. A text the reader would refuse for its size is never produced.
    param($Core, [string]$Signature)
    $whole = [ordered]@{}
    foreach ($key in $Core.Keys) { $whole[$key] = $Core[$key] }
    $whole['signatureBase64'] = $Signature
    $text = ConvertTo-CtsCanonicalJson -Value $whole
    if ($text.Length -gt $script:CtsApprovalMaxEnvelopeTextLength -or [System.Text.Encoding]::UTF8.GetByteCount($text) -gt $script:CtsApprovalMaxEnvelopeTextLength) {
        throw (New-CtsApprovalFailure 'Shape' "The envelope text is longer than $($script:CtsApprovalMaxEnvelopeTextLength) characters or bytes.")
    }
    return $text
}

function ConvertTo-CtsApprovalEnvelopeJson {
    # Canonical (S13) text of a signed envelope, unterminated; a file form may append one LF.
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Envelope)
    $checked = Read-CtsApprovalEnvelopeCore -Envelope $Envelope
    return (ConvertTo-CtsApprovalWholeText -Core $checked.Core -Signature $checked.Signature)
}

function ConvertFrom-CtsApprovalEnvelopeJson {
    # Strict reader: the text (with at most one trailing LF) must be EXACTLY the canonical form of what it parses to, so
    # whitespace, member reordering, duplicate members, floats and escapes that differ from canon are refused.
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Json)
    # Size gate first: nothing below runs on an oversized text (SEC-S14-02).
    if ($Json.Length -gt $script:CtsApprovalMaxEnvelopeTextLength -or [System.Text.Encoding]::UTF8.GetByteCount($Json) -gt $script:CtsApprovalMaxEnvelopeTextLength) {
        throw (New-CtsApprovalFailure 'Shape' "The envelope text is longer than $($script:CtsApprovalMaxEnvelopeTextLength) characters or bytes.")
    }
    $text = if ($Json.EndsWith("`n", [System.StringComparison]::Ordinal)) { $Json.Substring(0, $Json.Length - 1) } else { $Json }
    try {
        # PS 7.5+ would turn ISO-date-like strings into DateTime; -DateKind String keeps every token a string.
        $parseArguments = @{ InputObject = $text; ErrorAction = 'Stop' }
        if ((Get-Command -Name ConvertFrom-Json -CommandType Cmdlet).Parameters.ContainsKey('DateKind')) { $parseArguments['DateKind'] = 'String' }
        $parsed = ConvertFrom-Json @parseArguments
        $canonical = ConvertTo-CtsCanonicalJson -Value $parsed
    }
    catch { throw (New-CtsApprovalFailure 'Shape' "The envelope text is not canonical JSON: $(Format-CtsMessageValue $_.Exception.Message 160)") }
    if (-not [string]::Equals($canonical, $text, [System.StringComparison]::Ordinal)) { throw (New-CtsApprovalFailure 'Shape' 'The envelope text is not in canonical form.') }
    $null = Read-CtsApprovalEnvelopeCore -Envelope $parsed
    return $parsed
}

function Get-CtsApprovalEnrolledRecord {
    # Validates ONE key-store record completely (id, key, key hash recomputed, epoch); any fault is a refusal.
    param([AllowNull()]$Candidate)
    try { $record = Get-CtsApprovalMembers -Object $Candidate -Label 'An enrolled authority record' }
    catch { throw (New-CtsApprovalFailure 'Authority' 'The key store holds a record that is not an object; the key store is not trusted.') }
    $id = if ($record.Contains('EnrolledAuthorityId')) { $record['EnrolledAuthorityId'] } else { $null }
    if (-not (Test-CtsApprovalToken $id 128)) { throw (New-CtsApprovalFailure 'Authority' 'The key store holds a record without a valid EnrolledAuthorityId; the key store is not trusted.') }
    $keyHex = if ($record.Contains('PublicKeyHex')) { $record['PublicKeyHex'] } else { $null }
    $keyHash = if ($record.Contains('PublicKeySha256')) { $record['PublicKeySha256'] } else { $null }
    $epoch = if ($record.Contains('Epoch')) { $record['Epoch'] } else { $null }
    if ($keyHex -isnot [string] -or $keyHex -cnotmatch '\A04[0-9A-F]{128}\z') { throw (New-CtsApprovalFailure 'Key' 'An enrolled record has no valid P-256 public key.') }
    if ($keyHash -isnot [string] -or $keyHash -cnotmatch '\A[0-9A-F]{64}\z') { throw (New-CtsApprovalFailure 'Key' 'An enrolled record has no valid public key hash.') }
    if (-not (Test-CtsApprovalInteger $epoch 1)) { throw (New-CtsApprovalFailure 'Epoch' 'An enrolled record has no valid epoch.') }
    $keyBytes = [byte[]]::new(65)
    for ($i = 0; $i -lt 65; $i++) { $keyBytes[$i] = [Convert]::ToByte($keyHex.Substring(2 * $i, 2), 16) }
    if ((Get-CtsBytesSha256 -Bytes $keyBytes).ToUpperInvariant() -cne $keyHash) { throw (New-CtsApprovalFailure 'Key' 'An enrolled record key does not match its enrolled hash.') }
    return [pscustomobject]@{ EnrolledAuthorityId = [string]$id; PublicKeyHex = $keyHex; PublicKeySha256 = $keyHash; Epoch = [long]$epoch }
}

function Get-CtsApprovalEnrolledAuthority {
    # Fails closed: every record in the key store must be well formed and ids must be unique, or nothing is trusted.
    param([AllowNull()]$EnrolledAuthorities, [string]$EnrolledAuthorityId)
    $records = [System.Collections.Generic.List[object]]::new()
    $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($candidate in @($EnrolledAuthorities)) {
        $record = Get-CtsApprovalEnrolledRecord -Candidate $candidate
        if (-not $ids.Add($record.EnrolledAuthorityId)) { throw (New-CtsApprovalFailure 'Authority' "The key store enrolls the authority '$(Format-CtsMessageValue $record.EnrolledAuthorityId 64)' more than once; the key store is ambiguous.") }
        $records.Add($record)
    }
    foreach ($record in $records) {
        if (Test-CtsScnOrdinalEq $record.EnrolledAuthorityId $EnrolledAuthorityId) { return $record }
    }
    throw (New-CtsApprovalFailure 'Authority' "The authority '$(Format-CtsMessageValue $EnrolledAuthorityId 64)' is not enrolled.")
}

function Assert-CtsApprovalSubjectSupported {
    # SEC-S14-06: nothing computes a canonical operation digest for cleanup or enrollment yet, so no approval for them is honoured.
    param([string]$Subject)
    if ((Test-CtsScnOrdinalEq $Subject 'cleanup') -or (Test-CtsScnOrdinalEq $Subject 'enrollment')) {
        throw (New-CtsApprovalFailure 'Subject' "The subject '$Subject' is not supported yet: no canonical operation digest is computed for it (SEC-S14-06).")
    }
}

function Assert-CtsApprovalEnvelope {
    <#
    .SYNOPSIS
    Verifies an approval envelope against the enrolled key store, the expected digest and the consumer's identity; throws on any fault.
    .DESCRIPTION
    Order: shape (exact members, no algorithm or key), enrolled authority and key hash, signature over the canonical text with the
    ENROLLED key, then subject, approvalSha256, epoch (must equal the enrolled record's epoch), endpoint (vmId, guestName,
    hostMachineId, case-insensitive), machine (-MachineId must be in machineScope) and time (notBeforeUtc <= now < notAfterUtc).
    -EnrolledAuthorities are records {EnrolledAuthorityId, PublicKeyHex, PublicKeySha256 (upper-case), Epoch}. -NowUtcEpoch
    (UTC epoch seconds) is injectable. Returns a summary of the verified envelope; nothing is consumed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$Envelope,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()]$EnrolledAuthorities,
        [Parameter(Mandatory)][string]$ExpectedSubject,
        [Parameter(Mandatory)][string]$ExpectedApprovalSha256,
        [Parameter(Mandatory)]$ExpectedEndpoint,
        [Parameter(Mandatory)][string]$MachineId,
        [long]$NowUtcEpoch = (Get-CtsApprovalNowUtcEpoch)
    )
    if (-not (Test-CtsScnOrdinalIn $ExpectedSubject $script:CtsApprovalSubjects)) { throw [System.ArgumentException]::new("ExpectedSubject must be one of: $($script:CtsApprovalSubjects -join ', ').") }
    Assert-CtsApprovalSubjectSupported $ExpectedSubject
    if ($ExpectedApprovalSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw [System.ArgumentException]::new('ExpectedApprovalSha256 must be 64 lower-case hexadecimal characters.') }
    if (-not (Test-CtsApprovalToken $MachineId)) { throw [System.ArgumentException]::new('MachineId must be a printable ASCII text of 1 to 256 characters.') }
    $expected = Get-CtsApprovalMembers -Object $ExpectedEndpoint -Label 'ExpectedEndpoint'
    foreach ($name in 'vmId', 'guestName', 'hostMachineId') {
        if (-not $expected.Contains($name) -or -not (Test-CtsApprovalToken $expected[$name])) { throw [System.ArgumentException]::new("ExpectedEndpoint.$name must be a printable ASCII text of 1 to 256 characters.") }
    }

    $checked = Read-CtsApprovalEnvelopeCore -Envelope $Envelope
    $core = $checked.Core
    $record = Get-CtsApprovalEnrolledAuthority -EnrolledAuthorities $EnrolledAuthorities -EnrolledAuthorityId $core['authority']['enrolledAuthorityId']
    if (-not [string]::Equals($core['authority']['publicKeySha256'], $record.PublicKeySha256, [System.StringComparison]::Ordinal)) {
        throw (New-CtsApprovalFailure 'Key' 'The envelope key hash is not the enrolled key hash.')
    }
    Initialize-CtsPilotHostAdmissionAuthority
    try {
        $verified = [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::VerifySignedReconciliation((Get-CtsApprovalSigningText -Core $core), $record.PublicKeyHex, $record.PublicKeySha256, $checked.Signature)
    }
    catch { throw (New-CtsApprovalFailure 'Signature' 'The signature does not verify with the enrolled key.') }
    if (-not $verified) { throw (New-CtsApprovalFailure 'Signature' 'The signature does not verify with the enrolled key.') }

    if (-not [string]::Equals($core['subject'], $ExpectedSubject, [System.StringComparison]::Ordinal)) { throw (New-CtsApprovalFailure 'Subject' "The envelope is for the subject '$($core['subject'])', not '$ExpectedSubject'.") }
    if (-not [string]::Equals($core['approvalSha256'], $ExpectedApprovalSha256, [System.StringComparison]::Ordinal)) { throw (New-CtsApprovalFailure 'Digest' 'The envelope approves a different digest than the one being used.') }
    if ([long]$core['epoch'] -ne $record.Epoch) { throw (New-CtsApprovalFailure 'Epoch' "The envelope epoch $($core['epoch']) is not the enrolled authority epoch $($record.Epoch).") }
    foreach ($name in 'vmId', 'guestName', 'hostMachineId') {
        if (-not [string]::Equals($core['endpoint'][$name], [string]$expected[$name], [System.StringComparison]::OrdinalIgnoreCase)) { throw (New-CtsApprovalFailure 'Endpoint' "The envelope endpoint $name does not match the endpoint being used.") }
    }
    $inScope = $false
    foreach ($machine in $core['machineScope']) { if ([string]::Equals($machine, $MachineId, [System.StringComparison]::OrdinalIgnoreCase)) { $inScope = $true } }
    if (-not $inScope) { throw (New-CtsApprovalFailure 'Machine' "This machine '$(Format-CtsMessageValue $MachineId 64)' is not in the envelope's machine scope.") }
    if ($NowUtcEpoch -lt [long]$core['notBeforeUtc']) { throw (New-CtsApprovalFailure 'NotYetValid' 'The approval is not valid yet.') }
    if ($NowUtcEpoch -ge [long]$core['notAfterUtc']) { throw (New-CtsApprovalFailure 'Expired' 'The approval has expired.') }
    return [pscustomobject]@{
        Subject = $core['subject']; ApprovalSha256 = $core['approvalSha256']; AttemptId = $core['attemptId']; Epoch = [long]$core['epoch']
        EnrolledAuthorityId = $core['authority']['enrolledAuthorityId']; PublicKeySha256 = $core['authority']['publicKeySha256']
        NotBeforeUtc = [long]$core['notBeforeUtc']; NotAfterUtc = [long]$core['notAfterUtc']
        MachineScope = [string[]]@($core['machineScope']); HostMachineId = [string]$core['endpoint']['hostMachineId']
    }
}

function Test-CtsApprovalEnvelope {
    # Boolean form of Assert-CtsApprovalEnvelope (any exception is a refusal). -Detail returns { Valid, Code, Message, Verified }.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$Envelope,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()]$EnrolledAuthorities,
        [Parameter(Mandatory)][string]$ExpectedSubject,
        [Parameter(Mandatory)][string]$ExpectedApprovalSha256,
        [Parameter(Mandatory)]$ExpectedEndpoint,
        [Parameter(Mandatory)][string]$MachineId,
        [long]$NowUtcEpoch = (Get-CtsApprovalNowUtcEpoch),
        [switch]$Detail
    )
    $verified = $null
    $code = ''
    $message = ''
    try {
        $verified = Assert-CtsApprovalEnvelope -Envelope $Envelope -EnrolledAuthorities $EnrolledAuthorities -ExpectedSubject $ExpectedSubject -ExpectedApprovalSha256 $ExpectedApprovalSha256 `
            -ExpectedEndpoint $ExpectedEndpoint -MachineId $MachineId -NowUtcEpoch $NowUtcEpoch
    }
    catch {
        $code = if ($_.Exception.Data.Contains('Code')) { [string]$_.Exception.Data['Code'] } else { 'Argument' }
        $message = $_.Exception.Message
    }
    if ($Detail) { return [pscustomobject]@{ Valid = ($null -ne $verified); Code = $code; Message = $message; Verified = $verified } }
    return ($null -ne $verified)
}

function Get-CtsApprovalLedgerPath {
    # <HostLabRoot>\approvals\consumed\<approvalSha256>.json as a contained, canonical path (no reparse point, safe names).
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$HostLabRoot,
        [Parameter(Mandatory)][string]$ApprovalSha256
    )
    if ($ApprovalSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw [System.ArgumentException]::new('ApprovalSha256 must be 64 lower-case hexadecimal characters.') }
    if (-not [System.IO.Directory]::Exists($HostLabRoot) -and $HostLabRoot -cmatch '\A[A-Za-z]:\\[^:~?*<>|"]*\z' -and $HostLabRoot -cnotmatch '(\A|\\)\.{1,2}(\\|\z)') {
        throw (New-CtsApprovalFailure 'LedgerFailure' 'The host lab root does not exist; the ledger is unavailable.')
    }
    # A root that is not a canonical local path stays a caller-argument error (ArgumentException from the SafePath helper).
    try { return (Resolve-CtsContainedPath -Root $HostLabRoot -RelativePath "approvals\consumed\$ApprovalSha256.json") }
    catch [System.ArgumentException] { throw }
    catch { throw (New-CtsApprovalFailure 'LedgerPath' "The ledger path is not a safe contained path: $(Format-CtsMessageValue $_.Exception.Message 160)") }
}

function Test-CtsApprovalConsumed {
    # True when the ledger holds an entry for the digest. A consumed approval is never usable again, whatever its outcome.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$HostLabRoot,
        [Parameter(Mandatory)][string]$ApprovalSha256
    )
    return [System.IO.File]::Exists((Get-CtsApprovalLedgerPath -HostLabRoot $HostLabRoot -ApprovalSha256 $ApprovalSha256))
}

function Use-CtsApprovalLedgerEntry {
    <#
    .SYNOPSIS
    Consumes an approval: atomically creates its single-use ledger file, or refuses. Call it immediately before the first mutation.
    .DESCRIPTION
    Creates <HostLabRoot>\approvals\consumed\<approvalSha256>.json with FileMode.CreateNew and FileShare.None (exactly one of
    several concurrent consumers wins), verifies through the created handle (S13 pinned-handle helper) that the file really is at
    that path, and writes the canonical record {schema, approvalSha256, subject, attemptId, epoch, consumedUtcEpoch, consumerId} plus
    one LF, flushed to disk. An existing or concurrently created entry refuses with code AlreadyConsumed. A failure after the file
    exists (LedgerWriteFailed) leaves it in place: the approval is consumed, the outcome is Unknown and a new approval is needed.
    There is no retry, rollback or reset. Callers verify the envelope first (Use-CtsApprovalEnvelope does both).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$HostLabRoot,
        [Parameter(Mandatory)][string]$ApprovalSha256,
        [Parameter(Mandatory)][string]$Subject,
        [Parameter(Mandatory)][string]$AttemptId,
        [Parameter(Mandatory)][long]$Epoch,
        [Parameter(Mandatory)][string]$ConsumerId,
        [long]$NowUtcEpoch = (Get-CtsApprovalNowUtcEpoch)
    )
    if (-not (Test-CtsScnOrdinalIn $Subject $script:CtsApprovalSubjects)) { throw [System.ArgumentException]::new("Subject must be one of: $($script:CtsApprovalSubjects -join ', ').") }
    Assert-CtsApprovalSubjectSupported $Subject
    if (-not (Test-CtsApprovalGuidText $AttemptId)) { throw [System.ArgumentException]::new('AttemptId must be a non-empty lower-case D-format GUID.') }
    if (-not (Test-CtsApprovalInteger $Epoch 1)) { throw [System.ArgumentException]::new('Epoch must be an integer from 1 to 2^53.') }
    if (-not (Test-CtsApprovalToken $ConsumerId 128)) { throw [System.ArgumentException]::new('ConsumerId must be a printable ASCII text of 1 to 128 characters.') }
    if ($NowUtcEpoch -lt 0) { throw [System.ArgumentException]::new('NowUtcEpoch must not be negative.') }
    $path = Get-CtsApprovalLedgerPath -HostLabRoot $HostLabRoot -ApprovalSha256 $ApprovalSha256
    try { $null = [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($path)) }
    catch { throw (New-CtsApprovalFailure 'LedgerFailure' "The ledger directory could not be created: $(Format-CtsMessageValue $_.Exception.Message 160)") }
    # Re-check after creation: a reparse point planted at approvals or consumed is refused before the file is created.
    $path = Get-CtsApprovalLedgerPath -HostLabRoot $HostLabRoot -ApprovalSha256 $ApprovalSha256
    $record = [ordered]@{
        schema = $script:CtsApprovalLedgerSchema; approvalSha256 = $ApprovalSha256; subject = $Subject; attemptId = $AttemptId
        epoch = $Epoch; consumedUtcEpoch = $NowUtcEpoch; consumerId = $ConsumerId
    }
    $bytes = ConvertTo-CtsCanonicalJsonBytes -Value $record -AppendLf
    $stream = $null
    $diverted = $null
    try {
        try {
            $stream = [System.IO.FileStream]::new($path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::WriteThrough)
        }
        catch [System.IO.IOException] {
            # ERROR_FILE_EXISTS 80, ERROR_ALREADY_EXISTS 183, ERROR_SHARING_VIOLATION 32 (another consumer holds it right now).
            $win32 = $_.Exception.HResult -band 0xFFFF
            if ($win32 -eq 80 -or $win32 -eq 183 -or $win32 -eq 32) { throw (New-CtsApprovalFailure 'AlreadyConsumed' 'The approval was already consumed (or is being consumed); a new approval is required.') }
            throw (New-CtsApprovalFailure 'LedgerFailure' "The ledger entry could not be created: $(Format-CtsMessageValue $_.Exception.Message 160)")
        }
        catch {
            throw (New-CtsApprovalFailure 'LedgerFailure' "The ledger entry could not be created: $(Format-CtsMessageValue $_.Exception.Message 160)")
        }
        try {
            Initialize-CtsPinnedFileNative
            $state = [CtsReliability.PinnedFileNative]::Inspect($stream.SafeFileHandle)
            if (-not $state.FinalPath.Equals($path, [System.StringComparison]::OrdinalIgnoreCase) -or ($state.Attributes -band [uint32][System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $diverted = $state.FinalPath
                throw (New-CtsApprovalFailure 'LedgerPath' 'The ledger entry resolved to a different path than requested (reparse point); nothing is consumed.')
            }
        }
        catch {
            if ($null -eq $diverted -and $_.Exception.Data.Contains('Code') -eq $false) { throw (New-CtsApprovalConsumedUnknown "The ledger entry exists but could not be verified; the approval is consumed and its outcome is Unknown: $(Format-CtsMessageValue $_.Exception.Message 160)" $ApprovalSha256 $AttemptId) }
            throw
        }
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        }
        catch { throw (New-CtsApprovalConsumedUnknown "The ledger entry exists but could not be written; the approval is consumed and its outcome is Unknown: $(Format-CtsMessageValue $_.Exception.Message 160)" $ApprovalSha256 $AttemptId) }
    }
    finally {
        # A Dispose failure must not replace the refusal in flight (LedgerWriteFailed means consumed) or skip the delete
        # below; on success the record is already flushed to disk.
        if ($null -ne $stream) { try { $stream.Dispose() } catch { Write-Verbose 'The ledger stream could not be disposed.' } }
        if ($null -ne $diverted) { try { [System.IO.File]::Delete($diverted) } catch { Write-Verbose 'The diverted ledger file could not be removed.' } }
    }
    return [pscustomobject]@{
        ApprovalSha256 = $ApprovalSha256; Subject = $Subject; AttemptId = $AttemptId; Epoch = $Epoch
        ConsumedUtcEpoch = $NowUtcEpoch; ConsumerId = $ConsumerId; Path = $path
    }
}

function Use-CtsApprovalEnvelope {
    <#
    .SYNOPSIS
    Verifies an envelope (Assert-CtsApprovalEnvelope) and then consumes it (Use-CtsApprovalLedgerEntry); returns the consumption record.
    .DESCRIPTION
    Call it once, immediately before the first mutation of the approved subject, after every read-only check (drift, blockers) has
    passed. Any refusal means nothing was consumed, except LedgerWriteFailed (consumed, outcome Unknown). The caller treats a
    consumed approval whose subject then fails or crashes as Unknown and asks for a new approval; there is no retry.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$Envelope,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()]$EnrolledAuthorities,
        [Parameter(Mandatory)][string]$ExpectedSubject,
        [Parameter(Mandatory)][string]$ExpectedApprovalSha256,
        [Parameter(Mandatory)]$ExpectedEndpoint,
        [Parameter(Mandatory)][string]$MachineId,
        [Parameter(Mandatory)][string]$HostLabRoot,
        [Parameter(Mandatory)][string]$ConsumerId,
        [long]$NowUtcEpoch = (Get-CtsApprovalNowUtcEpoch)
    )
    $verified = Assert-CtsApprovalEnvelope -Envelope $Envelope -EnrolledAuthorities $EnrolledAuthorities -ExpectedSubject $ExpectedSubject -ExpectedApprovalSha256 $ExpectedApprovalSha256 `
        -ExpectedEndpoint $ExpectedEndpoint -MachineId $MachineId -NowUtcEpoch $NowUtcEpoch
    return (Use-CtsApprovalLedgerEntry -HostLabRoot $HostLabRoot -ApprovalSha256 $verified.ApprovalSha256 -Subject $verified.Subject -AttemptId $verified.AttemptId `
            -Epoch $verified.Epoch -ConsumerId $ConsumerId -NowUtcEpoch $NowUtcEpoch)
}

function Get-CtsApprovalPlanPreimageSha256 {
    # Recomputes the section 6 approval digest for one subject from the plan content (the same layout the translator mints).
    param($Plan, [string]$PlanSubject, [string]$PlanSha256)
    $identity = $Plan['identity']
    $run = $Plan['run']
    $setup = $Plan['setup']
    $digest = switch ($PlanSubject) {
        'run' { Get-CtsCanonicalJsonSha256 $run }
        'networkApply' { Get-CtsCanonicalJsonSha256 $setup['network'] }
        'firewall' {
            # The rule set digest is RECOMPUTED from setup.firewall.rules (the translator hashes the rules array); a plan claiming another
            # ruleSetSha256 than its own rules is refused (SEC-S14-03).
            $firewall = $setup['firewall']
            if ($firewall -isnot [System.Collections.IDictionary] -or -not $firewall.Contains('rules') -or $firewall['rules'] -is [string] -or $firewall['rules'] -isnot [System.Collections.IEnumerable]) {
                throw (New-CtsApprovalFailure 'PlanMismatch' 'The scenario plan has no setup.firewall.rules array.')
            }
            $rulesDigest = Get-CtsCanonicalJsonSha256 $firewall['rules']
            if (-not $firewall.Contains('ruleSetSha256') -or -not (Test-CtsScnOrdinalEq $firewall['ruleSetSha256'] $rulesDigest)) {
                throw (New-CtsApprovalFailure 'PlanMismatch' 'The scenario plan ruleSetSha256 does not match its firewall rules.')
            }
            $rulesDigest
        }
        'binary' { Get-CtsCanonicalJsonSha256 $identity['binary'] }
    }
    $preimage = [ordered]@{
        approvalSchemaVersion = [long]1; subject = $PlanSubject; scenarioId = $identity['scenarioId']; scenarioVersion = $identity['scenarioVersion']
        scenarioSha256 = $identity['scenarioSha256']; labSha256 = $identity['labSha256']; addressPlanSha256 = $identity['addressPlanSha256']
        snapshotSha256 = $identity['snapshotSha256']; architecture = $identity['architecture']
        binary = [ordered]@{ sha256 = $identity['binary']['sha256']; architecture = $identity['binary']['architecture'] }
        runId = $identity['runId']; planSha256 = $PlanSha256; watchdogMs = $run['watchdog']['watchdogMs']; subjectDigest = $digest
    }
    return [pscustomobject]@{ SubjectDigest = $digest; ApprovalSha256 = (Get-CtsCanonicalJsonSha256 $preimage) }
}

function Assert-CtsApprovalPlanUsable {
    <#
    .SYNOPSIS
    Refuses a scenario plan (Resolve-CtsScenarioPlan output) that may not be approved; returns the plan's approvals entry for the subject.
    .DESCRIPTION
    Refuses when blockers is not an empty array (PlanBlocked, SEC-S4-03), when approvals.required is empty (PlanNoApprovals), when the
    subject has no entry or more than one, and when the plan content does not reproduce its own digests: planSha256 is recomputed from the
    plan without approvals and planSha256, and the entry's subjectDigest and approvalSha256 are recomputed from the plan content
    (PlanMismatch), so a modified plan cannot reuse another plan's approval. -Subject is an envelope subject (binaryStage maps to the
    plan's binary); cleanup and enrollment have no plan entry and are refused here.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$ScenarioPlan, [Parameter(Mandatory)][string]$Subject)
    if (-not $script:CtsApprovalPlanSubjects.ContainsKey($Subject)) { throw [System.ArgumentException]::new("The subject '$Subject' has no scenario plan approval entry (run, networkApply, firewall, binaryStage).") }
    $planSubject = $script:CtsApprovalPlanSubjects[$Subject]
    $plan = Get-CtsApprovalMembers -Object $ScenarioPlan -Label 'The scenario plan'
    foreach ($name in 'identity', 'setup', 'run', 'blockers', 'approvals', 'planSha256') {
        if (-not $plan.Contains($name)) { throw (New-CtsApprovalFailure 'PlanMismatch' "The scenario plan has no '$name' member.") }
    }
    $blockers = $plan['blockers']
    if ($blockers -is [string] -or $blockers -isnot [System.Collections.IEnumerable] -or @($blockers).Count -ne 0) { throw (New-CtsApprovalFailure 'PlanBlocked' 'The scenario plan has blockers; it cannot be approved.') }
    $approvals = Get-CtsApprovalMembers -Object $plan['approvals'] -Label 'The scenario plan approvals'
    $required = if ($approvals.Contains('required')) { $approvals['required'] } else { $null }
    if ($null -eq $required -or $required -is [string] -or $required -isnot [System.Collections.IEnumerable] -or @($required).Count -eq 0) { throw (New-CtsApprovalFailure 'PlanNoApprovals' 'The scenario plan has no approvals to give.') }
    $planSha256 = $plan['planSha256']
    if ($planSha256 -isnot [string] -or $planSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw (New-CtsApprovalFailure 'PlanMismatch' 'The scenario plan has no valid planSha256.') }
    $core = [ordered]@{}
    foreach ($key in $plan.Keys) { if (-not (Test-CtsScnOrdinalIn $key @('approvals', 'planSha256'))) { $core[$key] = $plan[$key] } }
    try { $recomputedPlanSha = Get-CtsCanonicalJsonSha256 $core }
    catch { throw (New-CtsApprovalFailure 'PlanMismatch' "The scenario plan has no canonical form: $(Format-CtsMessageValue $_.Exception.Message 160)") }
    if ($recomputedPlanSha -cne $planSha256) { throw (New-CtsApprovalFailure 'PlanMismatch' 'The scenario plan content does not match its planSha256.') }
    $entries = @(foreach ($item in @($required)) { $members = Get-CtsApprovalMembers -Object $item -Label 'An approvals entry'; if ($members.Contains('subject') -and (Test-CtsScnOrdinalEq $members['subject'] $planSubject)) { , $members } })
    if ($entries.Count -ne 1) { throw (New-CtsApprovalFailure 'PlanNoApprovals' "The scenario plan has $($entries.Count) approval entries for '$planSubject'; exactly one is required.") }
    $entry = $entries[0]
    try { $recomputed = Get-CtsApprovalPlanPreimageSha256 -Plan (Get-CtsApprovalMembers -Object $plan -Label 'plan') -PlanSubject $planSubject -PlanSha256 $planSha256 }
    catch {
        if ($_.Exception.Data.Contains('Code')) { throw }
        throw (New-CtsApprovalFailure 'PlanMismatch' "The approval digest of the scenario plan cannot be recomputed: $(Format-CtsMessageValue $_.Exception.Message 160)")
    }
    if (-not (Test-CtsScnOrdinalEq $entry['subjectDigest'] $recomputed.SubjectDigest) -or -not (Test-CtsScnOrdinalEq $entry['approvalSha256'] $recomputed.ApprovalSha256)) {
        throw (New-CtsApprovalFailure 'PlanMismatch' "The '$planSubject' approval entry does not match the plan content.")
    }
    return [pscustomobject]@{ Subject = $Subject; PlanSubject = $planSubject; PlanSha256 = $planSha256; SubjectDigest = $recomputed.SubjectDigest; ApprovalSha256 = $recomputed.ApprovalSha256 }
}

function Get-CtsNetworkApplyApprovalSha256 {
    <#
    .SYNOPSIS
    The approval digest of a networkApply envelope: binds the scenario plan, the apply plan and the exact plan-file bytes.
    .DESCRIPTION
    approvalSha256 = SHA-256(canon({approvalSchemaVersion:1, subject:'networkApply', scenarioPlanSha256, scenarioApprovalSha256 (the plan's
    networkApply entry), applyPlanSha256, planFileSha256, labId, addressFamily, schema, host, addressPlanSha256})). -ApplyPlan is the
    plan/2 object (Read-CtsApprovedTestNetworkPlan .Plan); its applyPlanSha256 is RECOMPUTED with Get-CtsApplyPlanSha256 (S6's inputs are
    unchanged) and must equal the one it claims. -PlanFileSha256 is the SHA-256 of the exact plan-file bytes (the .Hash that
    Read-CtsApprovedTestNetworkPlan returns). The scenario plan must pass Assert-CtsApprovalPlanUsable and agree with the apply plan on
    labId and addressPlanSha256. Any difference in any bound value gives a different digest, so an old envelope cannot match a new plan.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$ScenarioPlan,
        [Parameter(Mandatory)]$ApplyPlan,
        [Parameter(Mandatory)][string]$PlanFileSha256
    )
    if ($PlanFileSha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z') { throw [System.ArgumentException]::new('PlanFileSha256 must be 64 hexadecimal characters.') }
    $entry = Assert-CtsApprovalPlanUsable -ScenarioPlan $ScenarioPlan -Subject 'networkApply'
    $apply = Get-CtsApprovalMembers -Object $ApplyPlan -Label 'The apply plan'
    foreach ($name in 'schema', 'host', 'labId', 'addressFamily', 'addressPlanSha256', 'applyPlanSha256', 'vms', 'operations', 'guestSteps') {
        if (-not $apply.Contains($name)) { throw (New-CtsApprovalFailure 'ApplyPlan' "The apply plan has no '$name' member.") }
    }
    foreach ($name in 'schema', 'host', 'labId') {
        if ($apply[$name] -isnot [string] -or [string]::IsNullOrWhiteSpace($apply[$name])) { throw (New-CtsApprovalFailure 'ApplyPlan' "The apply plan '$name' must be a non-empty string.") }
    }
    if (-not (Test-CtsScnOrdinalEq $apply['schema'] $script:CtsPlanSchema)) { throw (New-CtsApprovalFailure 'ApplyPlan' "The apply plan schema is not $($script:CtsPlanSchema).") }
    if (-not (Test-CtsScnOrdinalIn $apply['addressFamily'] @('IPv4', 'IPv6'))) { throw (New-CtsApprovalFailure 'ApplyPlan' 'The apply plan addressFamily must be IPv4 or IPv6.') }
    foreach ($name in 'addressPlanSha256', 'applyPlanSha256') {
        if ($apply[$name] -isnot [string] -or $apply[$name] -cnotmatch '\A[0-9a-f]{64}\z') { throw (New-CtsApprovalFailure 'ApplyPlan' "The apply plan '$name' must be 64 lower-case hexadecimal characters.") }
    }
    $recomputed = Get-CtsApplyPlanSha256 -HostName ([string]$apply['host']) -Vms $apply['vms'] -Operations $apply['operations'] -GuestSteps $apply['guestSteps'] -AddressPlanSha256 ([string]$apply['addressPlanSha256'])
    if (-not (Test-CtsScnOrdinalEq $apply['applyPlanSha256'] $recomputed)) { throw (New-CtsApprovalFailure 'ApplyPlan' 'The apply plan applyPlanSha256 does not match its content.') }
    $scenarioIdentity = Get-CtsApprovalMembers -Object (Get-CtsApprovalMembers -Object $ScenarioPlan -Label 'The scenario plan')['identity'] -Label 'The scenario plan identity'
    if (-not (Test-CtsScnOrdinalEq $scenarioIdentity['labId'] $apply['labId'])) { throw (New-CtsApprovalFailure 'PlanMismatch' 'The scenario plan and the apply plan are for different labs.') }
    if (-not (Test-CtsScnOrdinalEq $scenarioIdentity['addressPlanSha256'] $apply['addressPlanSha256'])) { throw (New-CtsApprovalFailure 'PlanMismatch' 'The scenario plan and the apply plan have different address plans.') }
    $binding = [ordered]@{
        approvalSchemaVersion = [long]1; subject = 'networkApply'; scenarioPlanSha256 = $entry.PlanSha256; scenarioApprovalSha256 = $entry.ApprovalSha256
        applyPlanSha256 = $recomputed; planFileSha256 = $PlanFileSha256.ToLowerInvariant(); labId = $apply['labId']; addressFamily = $apply['addressFamily']
        schema = $apply['schema']; host = $apply['host']; addressPlanSha256 = $apply['addressPlanSha256']
    }
    return (Get-CtsCanonicalJsonSha256 $binding)
}

function Assert-CtsNetworkApplyNoDrift {
    <#
    .SYNOPSIS
    Refuses (code Drift) when a fresh observation differs from the approved apply plan; read-only, run BEFORE anything is consumed.
    .DESCRIPTION
    -ApprovedPlan is the plan/2 object from the approved file; -CurrentPlan is a freshly observed plan
    (New-CtsTestNetworkPlanObject). Host, labId, addressFamily, schema, addressPlanSha256, vms, operations and guestSteps must be identical,
    the recomputed applyPlanSha256 values must be equal, and the current plan must be ApplyRequired with no blockers. Re-approval after
    drift is a new plan, hence a new applyPlanSha256 and a new envelope; the old envelope stays unconsumed and cannot match.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$ApprovedPlan, [Parameter(Mandatory)]$CurrentPlan)
    $approved = Get-CtsApprovalMembers -Object $ApprovedPlan -Label 'The approved plan'
    $current = Get-CtsApprovalMembers -Object $CurrentPlan -Label 'The observed plan'
    foreach ($name in 'schema', 'host', 'labId', 'addressFamily', 'addressPlanSha256', 'vms', 'operations', 'guestSteps') {
        if (-not $approved.Contains($name) -or -not $current.Contains($name)) { throw (New-CtsApprovalFailure 'Drift' "A plan has no '$name' member.") }
    }
    # The observed plan must state its status and blockers; a plan that omits them is not trusted (SEC-S14-04).
    foreach ($name in 'status', 'blockers') {
        if (-not $current.Contains($name)) { throw (New-CtsApprovalFailure 'Drift' "The observed plan has no '$name' member; re-plan.") }
    }
    foreach ($name in 'schema', 'host', 'labId', 'addressFamily', 'addressPlanSha256') {
        if (-not (Test-CtsScnOrdinalEq $current[$name] ([string]$approved[$name]))) { throw (New-CtsApprovalFailure 'Drift' "The observed $name differs from the approved plan; re-plan.") }
    }
    if ($current['blockers'] -is [string] -or $current['blockers'] -isnot [System.Collections.IEnumerable] -or @($current['blockers']).Count -ne 0) { throw (New-CtsApprovalFailure 'Drift' 'The observed state has blockers; re-plan.') }
    if (-not (Test-CtsScnOrdinalEq $current['status'] 'ApplyRequired')) { throw (New-CtsApprovalFailure 'Drift' "The observed plan status is '$(Format-CtsMessageValue $current['status'] 32)', not ApplyRequired; re-plan.") }
    foreach ($name in 'vms', 'operations', 'guestSteps') {
        if ((ConvertTo-CtsComparableJson $current[$name]) -cne (ConvertTo-CtsComparableJson $approved[$name])) { throw (New-CtsApprovalFailure 'Drift' "The observed $name differ from the approved plan; re-plan.") }
    }
    $approvedSha = Get-CtsApplyPlanSha256 -HostName ([string]$approved['host']) -Vms $approved['vms'] -Operations $approved['operations'] -GuestSteps $approved['guestSteps'] -AddressPlanSha256 ([string]$approved['addressPlanSha256'])
    $currentSha = Get-CtsApplyPlanSha256 -HostName ([string]$current['host']) -Vms $current['vms'] -Operations $current['operations'] -GuestSteps $current['guestSteps'] -AddressPlanSha256 ([string]$current['addressPlanSha256'])
    if ($approvedSha -cne $currentSha) { throw (New-CtsApprovalFailure 'Drift' 'The observed apply plan digest differs from the approved plan; re-plan.') }
}

function Get-CtsExpectedApprovalSha256 {
    <#
    .SYNOPSIS
    The one place that says which approvalSha256 an envelope for a subject must carry; refuses a plan that may not be approved.
    .DESCRIPTION
    run, firewall, binaryStage: the scenario plan's own approvals entry (Assert-CtsApprovalPlanUsable: no blockers, approvals present,
    digests recomputed). networkApply: Get-CtsNetworkApplyApprovalSha256 (needs -ApplyPlan and -PlanFileSha256). cleanup, enrollment:
    refused (code Subject) until S16 computes their operation digest (SEC-S14-06).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Subject,
        $ScenarioPlan,
        $ApplyPlan,
        [string]$PlanFileSha256
    )
    if (-not (Test-CtsScnOrdinalIn $Subject $script:CtsApprovalSubjects)) { throw [System.ArgumentException]::new("Subject must be one of: $($script:CtsApprovalSubjects -join ', ').") }
    Assert-CtsApprovalSubjectSupported $Subject
    if ($null -eq $ScenarioPlan) { throw [System.ArgumentException]::new("The '$Subject' subject needs the scenario plan.") }
    if (Test-CtsScnOrdinalEq $Subject 'networkApply') {
        if ($null -eq $ApplyPlan -or [string]::IsNullOrEmpty($PlanFileSha256)) { throw [System.ArgumentException]::new('The networkApply subject needs ApplyPlan and PlanFileSha256.') }
        return (Get-CtsNetworkApplyApprovalSha256 -ScenarioPlan $ScenarioPlan -ApplyPlan $ApplyPlan -PlanFileSha256 $PlanFileSha256)
    }
    return (Assert-CtsApprovalPlanUsable -ScenarioPlan $ScenarioPlan -Subject $Subject).ApprovalSha256
}

function Get-CtsNetworkApplyApprovalContext {
    # Validates the -ApprovalContext of Set-CtsTestNetwork once, before anything is read or changed, and returns a normalized copy.
    param([AllowNull()]$Context)
    if ($Context -isnot [System.Collections.IDictionary]) { throw [System.ArgumentException]::new('ApprovalContext must be a dictionary.') }
    $allowed = @('ScenarioPlan', 'EnrolledAuthorities', 'ExpectedEndpoint', 'HostLabRoot', 'ConsumerId', 'MachineId')
    $map = Get-CtsApprovalMembers -Object $Context -Label 'ApprovalContext'
    foreach ($name in @($map.Keys)) {
        if (-not (Test-CtsScnOrdinalIn $name $allowed)) { throw [System.ArgumentException]::new("ApprovalContext has the unknown key '$(Format-CtsMessageValue $name 64)' (there is no clock key; the clock is not caller-controlled).") }
    }
    foreach ($name in 'ScenarioPlan', 'EnrolledAuthorities', 'ExpectedEndpoint', 'HostLabRoot', 'ConsumerId') {
        if (-not $map.Contains($name) -or $null -eq $map[$name]) { throw [System.ArgumentException]::new("ApprovalContext needs the key '$name'.") }
    }
    if ($map['HostLabRoot'] -isnot [string] -or $map['ConsumerId'] -isnot [string]) { throw [System.ArgumentException]::new('ApprovalContext HostLabRoot and ConsumerId must be strings.') }
    # Validated here, before any guest is contacted, so a bad consumer id cannot be found only after the observation (SEC-S14-05).
    if (-not (Test-CtsApprovalToken $map['ConsumerId'] 128)) { throw [System.ArgumentException]::new('ApprovalContext ConsumerId must be a printable ASCII text of 1 to 128 characters without leading or trailing space.') }
    if (-not $map.Contains('MachineId') -or $null -eq $map['MachineId']) { $map['MachineId'] = [string]$env:COMPUTERNAME }
    if ($map['MachineId'] -isnot [string]) { throw [System.ArgumentException]::new('ApprovalContext MachineId must be a string.') }
    return , $map
}

function Use-CtsNetworkApplyApproval {
    <#
    .SYNOPSIS
    Seam for Set-CtsTestNetwork: refuses on drift, then verifies and consumes the networkApply envelope. Returns the consumption record.
    .DESCRIPTION
    -ApprovedPlan is the result of Read-CtsApprovedTestNetworkPlan (.Plan, .Hash = SHA-256 of the exact plan-file bytes);
    -CurrentPlan is the freshly observed plan. Order: Assert-CtsNetworkApplyNoDrift (nothing consumed on drift), the binding digest
    (Get-CtsNetworkApplyApprovalSha256), the single-host rule, Assert-CtsApprovalEnvelope for subject networkApply, the machine-scope rule
    and only then Use-CtsApprovalLedgerEntry. The caller must have made all of its own read-only refusals first and must not change
    anything unless this returns.
    Single-host rule (SEC-S14-01, stricter than the general verifier, which allows 1 to 16 machines): MachineId must equal
    ExpectedEndpoint.hostMachineId (code Machine) and that must equal the approved plan's host (code Endpoint), case-insensitively, and the
    verified envelope's machineScope must be exactly one entry equal to endpoint.hostMachineId (code Machine). A network apply changes one
    host, so an envelope that names several machines, or a machine other than the plan's host, is refused before it is consumed.
    HostLabRoot and EnrolledAuthorities must come from fixed host configuration and the ACL-verified key store, never from operator or
    scenario input (S16 wires that). The clock is the real clock unless a test pins $script:CtsApprovalTestNowUtcEpoch.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()]$Envelope,
        [Parameter(Mandatory)]$ApprovedPlan,
        [Parameter(Mandatory)]$CurrentPlan,
        [Parameter(Mandatory)]$ScenarioPlan,
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()]$EnrolledAuthorities,
        [Parameter(Mandatory)]$ExpectedEndpoint,
        [Parameter(Mandatory)][string]$MachineId,
        [Parameter(Mandatory)][string]$HostLabRoot,
        [Parameter(Mandatory)][string]$ConsumerId,
        [long]$NowUtcEpoch = (Get-CtsApprovalNowUtcEpoch)
    )
    $approved = Get-CtsApprovalMembers -Object $ApprovedPlan -Label 'The approved plan result'
    foreach ($name in 'Plan', 'Hash') { if (-not $approved.Contains($name)) { throw [System.ArgumentException]::new("ApprovedPlan has no '$name' member (Read-CtsApprovedTestNetworkPlan result).") } }
    Assert-CtsNetworkApplyNoDrift -ApprovedPlan $approved['Plan'] -CurrentPlan $CurrentPlan
    $digest = Get-CtsNetworkApplyApprovalSha256 -ScenarioPlan $ScenarioPlan -ApplyPlan $approved['Plan'] -PlanFileSha256 ([string]$approved['Hash'])
    $expected = Get-CtsApprovalMembers -Object $ExpectedEndpoint -Label 'ExpectedEndpoint'
    if (-not $expected.Contains('hostMachineId') -or -not (Test-CtsApprovalToken $expected['hostMachineId'])) { throw [System.ArgumentException]::new('ExpectedEndpoint.hostMachineId must be a printable ASCII text of 1 to 256 characters.') }
    $planHost = [string](Get-CtsApprovalMembers -Object $approved['Plan'] -Label 'The approved plan')['host']
    if (-not [string]::Equals($MachineId, [string]$expected['hostMachineId'], [System.StringComparison]::OrdinalIgnoreCase)) { throw (New-CtsApprovalFailure 'Machine' 'This machine is not the host named by the expected endpoint; a network apply is for one host.') }
    if (-not [string]::Equals([string]$expected['hostMachineId'], $planHost, [System.StringComparison]::OrdinalIgnoreCase)) { throw (New-CtsApprovalFailure 'Endpoint' 'The expected endpoint host is not the host of the approved plan.') }
    $verified = Assert-CtsApprovalEnvelope -Envelope $Envelope -EnrolledAuthorities $EnrolledAuthorities -ExpectedSubject 'networkApply' -ExpectedApprovalSha256 $digest `
        -ExpectedEndpoint $ExpectedEndpoint -MachineId $MachineId -NowUtcEpoch $NowUtcEpoch
    if (@($verified.MachineScope).Count -ne 1 -or -not [string]::Equals([string]@($verified.MachineScope)[0], [string]$expected['hostMachineId'], [System.StringComparison]::OrdinalIgnoreCase)) {
        throw (New-CtsApprovalFailure 'Machine' 'A networkApply envelope must name exactly one machine, the host of the plan.')
    }
    return (Use-CtsApprovalLedgerEntry -HostLabRoot $HostLabRoot -ApprovalSha256 $verified.ApprovalSha256 -Subject $verified.Subject -AttemptId $verified.AttemptId `
            -Epoch $verified.Epoch -ConsumerId $ConsumerId -NowUtcEpoch $NowUtcEpoch)
}
