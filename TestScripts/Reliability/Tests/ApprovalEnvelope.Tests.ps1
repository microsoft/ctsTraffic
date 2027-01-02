#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
.SYNOPSIS
    Pester tests for the signed approval envelope, trusted-key verifier, single-use ledger and network-apply binding (S14): src\ApprovalEnvelope.ps1.

.DESCRIPTION
    Purpose:
        Verifies, from the reconciled plan (section 6, second-review findings #2 and #3, the S14 row and amended spec #12), that
          - an envelope is built and signed by an injected authority signer, carries exactly the signed members plus signatureBase64
            (no algorithm, key or key-hash member), and is refused when any member is missing, unknown, embedded or of the wrong type,
          - the verifier trusts only the enrolled key records it is handed: the authority, the key hash (recomputed), the signature
            over the canonical text with the ENROLLED key, then subject, digest, epoch, endpoint, machine and time, in that order,
            and every single member of a signed envelope fails the signature when it is flipped after signing,
          - the time window is exactly notBefore <= now < notAfter, at most 86400 seconds, with boundary cases on both sides,
          - the JSON reader is strict (canonical text only, one optional LF; non-ASCII, floats, escapes, duplicates, unknown members and
            non-canonical Base64 are refused) and a key store with a hash mismatch, a duplicate record or a case mismatch is refused,
          - the ledger entry is created once (CreateNew, FileShare.None) at <root>\approvals\consumed\<digest>.json: a replay (also under
            a new attemptId) and a pre-existing or locked file are AlreadyConsumed, five real processes racing for one digest produce
            exactly one winner, a failure after creation leaves the file and cannot be retried, and a reparse point at approvals, consumed,
            the root or the final path consumes nothing,
          - the plan gate refuses blockers, an empty approvals list, a missing or doubled entry and a plan that does not reproduce its own
            digests, and its recomputed approval digests equal an independent golden recompute of Resolve-CtsScenarioPlan output,
          - the networkApply digest binds the plan-file hash, applyPlanSha256, labId, addressFamily, schema, host, addressPlanSha256 and the
            scenario planSha256 (every one flipped, against independently computed golden digests), drift refuses with nothing consumed,
            a changed plan file or a swapped scenario plan is refused, and the Set-CtsTestNetwork -ApprovalContext validator is strict,
          - cleanup and enrollment envelopes are built and parsed but every consumer refuses them as Subject and creates no ledger
            entry (SEC-S14-06),
          - the module exports total 76 and none of the S14 functions is exported.
        The functions are module-private, so they are reached with Invoke-InLab (the CtsReliability module scope).

    Preconditions:
        - Windows PowerShell 5.1 or PowerShell 7+ with Pester 5 or later; ..\CtsReliability.psm1 loads src\ApprovalEnvelope.ps1.
        - The source is ASCII only; non-ASCII test data is built from code points.

    Post-conditions:
        - Everything is created under a scratch directory below $env:TEMP (ephemeral in-memory fake signing keys, temporary ledger roots,
          junctions and child-process scripts) and removed again. The real key store, enrollment, VMs, the firewall, the registry,
          lab.local.json and the network are never touched; no key is enrolled.
#>

BeforeDiscovery {
    $script:Tamper = @(
        @{ Name = 'envelopeSchemaVersion 2'; Code = 'Schema'; Edit = { param($e, $c) $e['envelopeSchemaVersion'] = 2 } }
        @{ Name = 'envelopeSchemaVersion 0'; Code = 'Schema'; Edit = { param($e, $c) $e['envelopeSchemaVersion'] = 0 } }
        @{ Name = 'envelopeSchemaVersion as text'; Code = 'Schema'; Edit = { param($e, $c) $e['envelopeSchemaVersion'] = '1' } }
        @{ Name = 'envelopeSchemaVersion as double'; Code = 'Schema'; Edit = { param($e, $c) $e['envelopeSchemaVersion'] = [double]1 } }
        @{ Name = 'subject changed to another valid subject'; Code = 'Signature'; Edit = { param($e, $c) $e['subject'] = 'firewall' } }
        @{ Name = 'subject unknown'; Code = 'Subject'; Edit = { param($e, $c) $e['subject'] = 'bogus' } }
        @{ Name = 'subject differing only in case'; Code = 'Subject'; Edit = { param($e, $c) $e['subject'] = 'Run' } }
        @{ Name = 'approvalSha256 another digest'; Code = 'Signature'; Edit = { param($e, $c) $e['approvalSha256'] = ('b' * 64) } }
        @{ Name = 'approvalSha256 upper case'; Code = 'Digest'; Edit = { param($e, $c) $e['approvalSha256'] = ('A' * 64) } }
        @{ Name = 'approvalSha256 short'; Code = 'Digest'; Edit = { param($e, $c) $e['approvalSha256'] = ('a' * 63) } }
        @{ Name = 'attemptId another guid'; Code = 'Signature'; Edit = { param($e, $c) $e['attemptId'] = '11111111-2222-3333-4444-555555555555' } }
        @{ Name = 'attemptId upper case'; Code = 'Shape'; Edit = { param($e, $c) $e['attemptId'] = ([string]$e['attemptId']).ToUpperInvariant() } }
        @{ Name = 'attemptId nil guid'; Code = 'Shape'; Edit = { param($e, $c) $e['attemptId'] = '00000000-0000-0000-0000-000000000000' } }
        @{ Name = 'attemptId empty'; Code = 'Shape'; Edit = { param($e, $c) $e['attemptId'] = '' } }
        @{ Name = 'epoch another value'; Code = 'Signature'; Edit = { param($e, $c) $e['epoch'] = [long]8 } }
        @{ Name = 'epoch zero'; Code = 'Epoch'; Edit = { param($e, $c) $e['epoch'] = [long]0 } }
        @{ Name = 'epoch as text'; Code = 'Epoch'; Edit = { param($e, $c) $e['epoch'] = '7' } }
        @{ Name = 'epoch as double'; Code = 'Epoch'; Edit = { param($e, $c) $e['epoch'] = [double]7 } }
        @{ Name = 'epoch above 2^53'; Code = 'Epoch'; Edit = { param($e, $c) $e['epoch'] = [long]9007199254740993 } }
        @{ Name = 'endpoint.vmId another'; Code = 'Signature'; Edit = { param($e, $c) $e['endpoint']['vmId'] = '00000000-0000-0000-0000-000000000002' } }
        @{ Name = 'endpoint.guestName another'; Code = 'Signature'; Edit = { param($e, $c) $e['endpoint']['guestName'] = 'ctsRel-B' } }
        @{ Name = 'endpoint.hostMachineId another'; Code = 'Signature'; Edit = { param($e, $c) $e['endpoint']['hostMachineId'] = 'HOST-2' } }
        @{ Name = 'endpoint.vmId empty'; Code = 'Endpoint'; Edit = { param($e, $c) $e['endpoint']['vmId'] = '' } }
        @{ Name = 'endpoint.guestName leading space'; Code = 'Endpoint'; Edit = { param($e, $c) $e['endpoint']['guestName'] = ' ctsRel-A' } }
        @{ Name = 'endpoint.hostMachineId trailing space'; Code = 'Endpoint'; Edit = { param($e, $c) $e['endpoint']['hostMachineId'] = 'HOST-1 ' } }
        @{ Name = 'endpoint.guestName 257 characters'; Code = 'Endpoint'; Edit = { param($e, $c) $e['endpoint']['guestName'] = ('g' * 257) } }
        @{ Name = 'endpoint.vmId not text'; Code = 'Endpoint'; Edit = { param($e, $c) $e['endpoint']['vmId'] = 5 } }
        @{ Name = 'endpoint.guestName non-ASCII'; Code = 'Endpoint'; Edit = { param($e, $c) $e['endpoint']['guestName'] = ('caf' + [char]0x00E9) } }
        @{ Name = 'endpoint.hostMachineId with a control character'; Code = 'Endpoint'; Edit = { param($e, $c) $e['endpoint']['hostMachineId'] = ("HOST" + [char]9 + "1") } }
        @{ Name = 'endpoint not an object'; Code = 'Shape'; Edit = { param($e, $c) $e['endpoint'] = 'HOST-1' } }
        @{ Name = 'machineScope gains an entry'; Code = 'Signature'; Edit = { param($e, $c) $e['machineScope'] = @('HOST-1', 'HOST-2') } }
        @{ Name = 'machineScope entry changed'; Code = 'Signature'; Edit = { param($e, $c) $e['machineScope'] = @('HOST-9') } }
        @{ Name = 'machineScope empty'; Code = 'Machine'; Edit = { param($e, $c) $e['machineScope'] = @() } }
        @{ Name = 'machineScope duplicate ignoring case'; Code = 'Machine'; Edit = { param($e, $c) $e['machineScope'] = @('HOST-1', 'host-1') } }
        @{ Name = 'machineScope a bare string'; Code = 'Machine'; Edit = { param($e, $c) $e['machineScope'] = 'HOST-1' } }
        @{ Name = 'machineScope 17 entries'; Code = 'Machine'; Edit = { param($e, $c) $e['machineScope'] = @(1..17 | ForEach-Object { "HOST-$_" }) } }
        @{ Name = 'machineScope entry not text'; Code = 'Machine'; Edit = { param($e, $c) $e['machineScope'] = @(5) } }
        @{ Name = 'machineScope entry with a trailing space'; Code = 'Machine'; Edit = { param($e, $c) $e['machineScope'] = @('HOST-1 ') } }
        @{ Name = 'authority.enrolledAuthorityId another enrolled authority'; Code = 'Key'; Edit = { param($e, $c) $e['authority']['enrolledAuthorityId'] = 'authority-2' } }
        @{ Name = 'authority.enrolledAuthorityId not enrolled'; Code = 'Authority'; Edit = { param($e, $c) $e['authority']['enrolledAuthorityId'] = 'nobody' } }
        @{ Name = 'authority.enrolledAuthorityId differing only in case'; Code = 'Authority'; Edit = { param($e, $c) $e['authority']['enrolledAuthorityId'] = 'AUTHORITY-1' } }
        @{ Name = 'authority.enrolledAuthorityId 129 characters'; Code = 'Authority'; Edit = { param($e, $c) $e['authority']['enrolledAuthorityId'] = ('a' * 129) } }
        @{ Name = 'authority.enrolledAuthorityId non-ASCII'; Code = 'Authority'; Edit = { param($e, $c) $e['authority']['enrolledAuthorityId'] = ('authority-' + [char]0x00E9) } }
        @{ Name = 'authority.publicKeySha256 another key hash'; Code = 'Key'; Edit = { param($e, $c) $e['authority']['publicKeySha256'] = $c.OtherHash } }
        @{ Name = 'authority.publicKeySha256 lower case'; Code = 'Key'; Edit = { param($e, $c) $e['authority']['publicKeySha256'] = ([string]$e['authority']['publicKeySha256']).ToLowerInvariant() } }
        @{ Name = 'authority.publicKeySha256 short'; Code = 'Key'; Edit = { param($e, $c) $e['authority']['publicKeySha256'] = ('A' * 63) } }
        @{ Name = 'notBeforeUtc one second later'; Code = 'Signature'; Edit = { param($e, $c) $e['notBeforeUtc'] = [long]$e['notBeforeUtc'] + 1 } }
        @{ Name = 'notBeforeUtc one second earlier'; Code = 'Signature'; Edit = { param($e, $c) $e['notBeforeUtc'] = [long]$e['notBeforeUtc'] - 1 } }
        @{ Name = 'notAfterUtc one second later'; Code = 'Signature'; Edit = { param($e, $c) $e['notAfterUtc'] = [long]$e['notAfterUtc'] + 1 } }
        @{ Name = 'notAfterUtc one second earlier'; Code = 'Signature'; Edit = { param($e, $c) $e['notAfterUtc'] = [long]$e['notAfterUtc'] - 1 } }
        @{ Name = 'notAfterUtc as double'; Code = 'Window'; Edit = { param($e, $c) $e['notAfterUtc'] = [double]$e['notAfterUtc'] } }
        @{ Name = 'notBeforeUtc as text'; Code = 'Window'; Edit = { param($e, $c) $e['notBeforeUtc'] = [string]$e['notBeforeUtc'] } }
        @{ Name = 'signatureBase64 one character flipped'; Code = 'Signature'; Edit = { param($e, $c) $s = [string]$e['signatureBase64']; $e['signatureBase64'] = $s.Substring(0, 10) + $(if ($s[10] -ceq 'A') { 'B' } else { 'A' }) + $s.Substring(11) } }
        @{ Name = 'signatureBase64 all zero bytes'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = ('A' * 86) + '==' } }
        @{ Name = 'signatureBase64 of another envelope'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = $c.OtherSignature } }
        @{ Name = 'signatureBase64 63 bytes'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = [Convert]::ToBase64String([byte[]]::new(63)) } }
        @{ Name = 'signatureBase64 65 bytes'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = [Convert]::ToBase64String([byte[]]::new(65)) } }
        @{ Name = 'signatureBase64 without padding'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = ([string]$e['signatureBase64']).TrimEnd('=') } }
        @{ Name = 'signatureBase64 URL-safe alphabet'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = ('-' * 86) + '==' } }
        @{ Name = 'signatureBase64 with an embedded newline'; Code = 'Signature'; Edit = { param($e, $c) $s = [string]$e['signatureBase64']; $e['signatureBase64'] = $s.Substring(0, 40) + "`n" + $s.Substring(40) } }
        @{ Name = 'signatureBase64 empty'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = '' } }
        @{ Name = 'signatureBase64 null'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = $null } }
        @{ Name = 'signatureBase64 with trailing text'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = ([string]$e['signatureBase64']) + 'x' } }
        @{ Name = 'signatureBase64 with leading text'; Code = 'Signature'; Edit = { param($e, $c) $e['signatureBase64'] = 'x' + ([string]$e['signatureBase64']) } }
        @{ Name = 'member algorithm added'; Code = 'Shape'; Edit = { param($e, $c) $e['algorithm'] = 'ECDSA_P256_SHA256' } }
        @{ Name = 'member publicKey added'; Code = 'Shape'; Edit = { param($e, $c) $e['publicKey'] = $c.PublicKeyHex } }
        @{ Name = 'member publicKeyHex added'; Code = 'Shape'; Edit = { param($e, $c) $e['publicKeyHex'] = $c.PublicKeyHex } }
        @{ Name = 'member publicKeySha256 added at top level'; Code = 'Shape'; Edit = { param($e, $c) $e['publicKeySha256'] = $c.PublicKeySha256 } }
        @{ Name = 'member Subject (case variant of a known name) added'; Code = 'Shape'; Edit = { param($e, $c) $e['Subject'] = 'run' } }
        @{ Name = 'endpoint gains a member'; Code = 'Shape'; Edit = { param($e, $c) $e['endpoint']['extra'] = 'x' } }
        @{ Name = 'authority gains an algorithm member'; Code = 'Shape'; Edit = { param($e, $c) $e['authority']['algorithm'] = 'ECDSA_P256_SHA256' } }
        @{ Name = 'authority gains a publicKey member'; Code = 'Shape'; Edit = { param($e, $c) $e['authority']['publicKey'] = $c.PublicKeyHex } }
    )
    $script:MissingPaths = @(
        'envelopeSchemaVersion', 'subject', 'approvalSha256', 'attemptId', 'epoch', 'endpoint', 'machineScope', 'authority', 'notBeforeUtc', 'notAfterUtc', 'signatureBase64',
        'endpoint.vmId', 'endpoint.guestName', 'endpoint.hostMachineId', 'authority.enrolledAuthorityId', 'authority.publicKeySha256'
    ) | ForEach-Object { @{ Path = $_ } }
    $script:Subjects = @('run', 'networkApply', 'firewall', 'binaryStage', 'cleanup', 'enrollment') | ForEach-Object { @{ Subject = $_ } }
    # cleanup and enrollment envelopes can be built and parsed, but no consumer honours them yet (SEC-S14-06).
    $script:SupportedSubjects = @($script:Subjects | Where-Object { $_.Subject -cnotin 'cleanup', 'enrollment' })
    $script:RefusedSubjects = @($script:Subjects | Where-Object { $_.Subject -cin 'cleanup', 'enrollment' })
    $script:ApprovalFunctions = @(
        'New-CtsApprovalAttemptId', 'New-CtsApprovalEnvelope', 'ConvertTo-CtsApprovalEnvelopeJson', 'ConvertFrom-CtsApprovalEnvelopeJson', 'Assert-CtsApprovalEnvelope',
        'Test-CtsApprovalEnvelope', 'Get-CtsApprovalLedgerPath', 'Test-CtsApprovalConsumed', 'Use-CtsApprovalLedgerEntry', 'Use-CtsApprovalEnvelope', 'Assert-CtsApprovalPlanUsable',
        'Get-CtsExpectedApprovalSha256', 'Get-CtsNetworkApplyApprovalSha256', 'Assert-CtsNetworkApplyNoDrift', 'Get-CtsNetworkApplyApprovalContext', 'Use-CtsNetworkApplyApproval',
        'ConvertTo-CtsApprovalTree', 'New-CtsApprovalConsumedUnknown', 'Get-CtsApprovalEnrolledRecord'
    ) | ForEach-Object { @{ Name = $_ } }
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'SchemaV2.Support.ps1')
    . (Join-Path $PSScriptRoot 'CtsTestLab.Fixture.ps1')
    $script:Root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $script:Root 'CtsReliability.psm1') -Force
    $script:Module = Get-Module CtsReliability
    function Invoke-InLab([scriptblock]$Script, [object[]]$Arguments = @()) { & $script:Module $Script @Arguments }
    function Get-Thrown([scriptblock]$Script, [object[]]$Arguments = @()) {
        try { $null = Invoke-InLab $Script $Arguments } catch { return $_.Exception }
        return $null
    }
    # 'None' when nothing was thrown, the refusal code (Data['Code']) for a coded refusal, otherwise the exception type name.
    function Get-Outcome($Exception) {
        if ($null -eq $Exception) { return 'None' }
        if ($Exception.Data.Contains('Code')) { return [string]$Exception.Data['Code'] }
        return $Exception.GetType().Name
    }
    function Get-InLabOutcome([scriptblock]$Script, [object[]]$Arguments = @()) { Get-Outcome (Get-Thrown $Script $Arguments) }

    $script:Scratch = Join-Path $env:TEMP ('ctsS14-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
    if ($script:Scratch.Contains('~')) { throw 'The temp directory has an 8.3 name; the contained-path checks refuse it.' }
    [void][System.IO.Directory]::CreateDirectory($script:Scratch)
    $script:Junctions = [System.Collections.Generic.List[string]]::new()
    $script:Now = [long]1900000000
    $script:NotBefore = $script:Now - 100
    $script:NotAfter = $script:Now + 500
    $script:Sha = Get-TestSha256Hex (ConvertTo-TestUtf8 'approval-under-test')
    $script:Endpoint = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A'; hostMachineId = 'HOST-1' }
    $script:Signer = Invoke-InLab { New-CtsPilotAuthoritySigner }
    $script:Signer2 = Invoke-InLab { New-CtsPilotAuthoritySigner }
    function New-Enrolled($Signer, [string]$Id, $Epoch) {
        [pscustomobject]@{ EnrolledAuthorityId = $Id; PublicKeyHex = $Signer.PublicKeyHex; PublicKeySha256 = $Signer.PublicKeySha256; Epoch = $Epoch }
    }
    $script:Enrolled = @((New-Enrolled $script:Signer 'authority-1' 7), (New-Enrolled $script:Signer2 'authority-2' 3))

    function Copy-TestDeep($Value) {
        if ($null -eq $Value -or $Value -is [string] -or $Value -is [System.ValueType]) { return $Value }
        if ($Value -is [System.Collections.IDictionary]) {
            $copy = [ordered]@{}
            foreach ($key in @($Value.Keys)) { $copy[$key] = Copy-TestDeep $Value[$key] }
            return $copy
        }
        if ($Value -is [System.Collections.IEnumerable]) { return , @(foreach ($item in $Value) { , (Copy-TestDeep $item) }) }
        return $Value
    }
    function New-Env([hashtable]$Over = @{}, $Signer = $script:Signer) {
        $p = @{
            Signer = $Signer; EnrolledAuthorityId = 'authority-1'; Subject = 'run'; ApprovalSha256 = $script:Sha; AttemptId = [guid]::NewGuid().ToString('D'); Epoch = [long]7
            Endpoint = $script:Endpoint; MachineScope = @('HOST-1'); NotBeforeUtc = $script:NotBefore; NotAfterUtc = $script:NotAfter
        }
        foreach ($key in $Over.Keys) { $p[$key] = $Over[$key] }
        return (Invoke-InLab { param($a) New-CtsApprovalEnvelope @a } @(, $p))
    }
    # Signs the envelope's core members again (the signature member is replaced), for envelopes the builder would refuse.
    function Set-Signature($Envelope, $Signer = $script:Signer) {
        $core = Copy-TestDeep $Envelope
        $core.Remove('signatureBase64')
        $text = Invoke-InLab { param($c) ConvertTo-CtsCanonicalJson -Value $c } @(, $core)
        $core['signatureBase64'] = $Signer.SignCanonicalAscii($text)
        return $core
    }
    function Get-Verdict($Envelope, [hashtable]$Over = @{}) {
        $a = @{ Envelope = $Envelope; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1'; NowUtcEpoch = $script:Now }
        foreach ($key in $Over.Keys) { $a[$key] = $Over[$key] }
        return (Get-InLabOutcome { param($a) Assert-CtsApprovalEnvelope @a } @(, $a))
    }
    function Invoke-Verify($Envelope, [hashtable]$Over = @{}) {
        $a = @{ Envelope = $Envelope; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1'; NowUtcEpoch = $script:Now }
        foreach ($key in $Over.Keys) { $a[$key] = $Over[$key] }
        return (Invoke-InLab { param($a) Assert-CtsApprovalEnvelope @a } @(, $a))
    }
    function ConvertTo-EnvelopeText($Envelope) { Invoke-InLab { param($e) ConvertTo-CtsApprovalEnvelopeJson -Envelope $e } @(, $Envelope) }
    function Get-ReadOutcome([string]$Json) { Get-InLabOutcome { param($j) ConvertFrom-CtsApprovalEnvelopeJson -Json $j } @(, $Json) }
    function Remove-Path($Object, [string]$Path) {
        $parts = $Path.Split('.')
        $node = $Object
        for ($i = 0; $i -lt $parts.Count - 1; $i++) { $node = $node[$parts[$i]] }
        $node.Remove($parts[$parts.Count - 1])
    }

    function New-HostRoot {
        $path = Join-Path $script:Scratch ('root-' + [guid]::NewGuid().ToString('N').Substring(0, 10))
        [void][System.IO.Directory]::CreateDirectory($path)
        return $path
    }
    function New-Junction([string]$Path, [string]$Target) {
        [void][System.IO.Directory]::CreateDirectory($Target)
        $null = New-Item -ItemType Junction -Path $Path -Target $Target
        $script:Junctions.Add($Path)
    }
    function Remove-Junction([string]$Path) {
        if ([System.IO.Directory]::Exists($Path)) { [System.IO.Directory]::Delete($Path, $false) }
        [void]$script:Junctions.Remove($Path)
    }
    function Use-Ledger([string]$HostLabRoot, [string]$Digest, [hashtable]$Over = @{}) {
        $a = @{ HostLabRoot = $HostLabRoot; ApprovalSha256 = $Digest; Subject = 'run'; AttemptId = [guid]::NewGuid().ToString('D'); Epoch = [long]7; ConsumerId = 'consumer-1'; NowUtcEpoch = [long]1234 }
        foreach ($key in $Over.Keys) { $a[$key] = $Over[$key] }
        return (Invoke-InLab { param($a) Use-CtsApprovalLedgerEntry @a } @(, $a))
    }
    function Get-UseOutcome([string]$HostLabRoot, [string]$Digest, [hashtable]$Over = @{}) {
        try { $null = Use-Ledger $HostLabRoot $Digest $Over } catch { return (Get-Outcome $_.Exception) }
        return 'None'
    }
    function Get-LedgerFile([string]$HostLabRoot, [string]$Digest) { Join-Path $HostLabRoot "approvals\consumed\$Digest.json" }
    function Test-LedgerExists([string]$HostLabRoot, [string]$Digest) { [System.IO.File]::Exists((Get-LedgerFile $HostLabRoot $Digest)) }

    # The 4 approval subjects of a real Resolve-CtsScenarioPlan result (3 VMs, the schema-v2 base scenario).
    function New-ScenarioPlan([byte[]]$ScenarioBytes, [string]$RunId = 'run-0001') {
        $lab = New-CtsTestLab -VmCount 3
        $splat = @{
            ScenarioBytes = $ScenarioBytes; LabBytes = (New-CtsTestLabBytes -VmCount 3); SnapshotBytes = (ConvertTo-CtsTestSnapshotBytes -Snapshot (New-CtsTestSnapshot -Definition $lab))
            Architecture = 'amd64'; BinarySha256 = ('a' * 64); BinaryArchitecture = 'amd64'; RunId = $RunId; HostLabRoot = 'C:\ctsReliability'
        }
        return @(Invoke-InLab { param($p) Resolve-CtsScenarioPlan @p } @(, $splat))[0]
    }
    $script:BaseBytes = [System.IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'Fixtures\SchemaV2\base.scenario.json'))
    $script:BaseText = [System.Text.UTF8Encoding]::new($false).GetString($script:BaseBytes)
    $script:Plan = New-ScenarioPlan $script:BaseBytes
    $script:Plan2 = New-ScenarioPlan $script:BaseBytes 'run-0002'
    $unresolved = @([pscustomobject]@{ op = 'add'; path = '/unresolved'; value = @([pscustomobject]@{ id = 'open-1'; note = 'decide the port policy' }) })
    $script:BlockedPlan = New-ScenarioPlan (Edit-TestJson -Json $script:BaseText -Edits $unresolved)

    # Independent recompute of the section 6 digests (Support canon, hand-written preimage), never the product's functions.
    function Get-CanonSha($Value) { Get-TestSha256Hex (ConvertTo-TestUtf8 (ConvertTo-TestCanonJson $Value)) }
    function Get-GoldenSubjectDigest($Plan, [string]$PlanSubject) {
        switch ($PlanSubject) {
            'run' { return (Get-CanonSha $Plan['run']) }
            'networkApply' { return (Get-CanonSha $Plan['setup']['network']) }
            'firewall' { return (Get-CanonSha $Plan['setup']['firewall']['rules']) }
            'binary' { return (Get-CanonSha $Plan['identity']['binary']) }
        }
    }
    function Get-GoldenApprovalSha($Plan, [string]$PlanSubject, [string]$SubjectDigest = '') {
        $id = $Plan['identity']
        if (-not $SubjectDigest) { $SubjectDigest = Get-GoldenSubjectDigest $Plan $PlanSubject }
        $json = '{"addressPlanSha256":"' + $id['addressPlanSha256'] + '","approvalSchemaVersion":1,"architecture":"' + $id['architecture'] + '",' +
        '"binary":{"architecture":"' + $id['binary']['architecture'] + '","sha256":"' + $id['binary']['sha256'] + '"},"labSha256":"' + $id['labSha256'] + '","planSha256":"' + $Plan['planSha256'] + '",' +
        '"runId":"' + $id['runId'] + '","scenarioId":"' + $id['scenarioId'] + '","scenarioSha256":"' + $id['scenarioSha256'] + '","scenarioVersion":' + $id['scenarioVersion'] + ',' +
        '"snapshotSha256":"' + $id['snapshotSha256'] + '","subject":"' + $PlanSubject + '","subjectDigest":"' + $SubjectDigest + '","watchdogMs":' + $Plan['run']['watchdog']['watchdogMs'] + '}'
        return (Get-TestSha256Hex (ConvertTo-TestUtf8 $json))
    }
    function Get-PlanEntry($Plan, [string]$PlanSubject) { @($Plan['approvals']['required'] | Where-Object { $_['subject'] -ceq $PlanSubject })[0] }
    # A plan edited and re-sealed the way an attacker (or a later pipeline stage) could: planSha256 and every entry recomputed.
    function Update-PlanHashes($Plan) {
        $core = [ordered]@{}
        foreach ($key in $Plan.Keys) { if ($key -cne 'approvals' -and $key -cne 'planSha256') { $core[$key] = $Plan[$key] } }
        $Plan['planSha256'] = Get-CanonSha $core
        foreach ($entry in @($Plan['approvals']['required'])) {
            $entry['subjectDigest'] = Get-GoldenSubjectDigest $Plan $entry['subject']
            $entry['approvalSha256'] = Get-GoldenApprovalSha $Plan $entry['subject']
        }
        return $Plan
    }
    function New-SealedPlan([scriptblock]$Edit) {
        $plan = Copy-TestDeep $script:Plan
        & $Edit $plan
        return (Update-PlanHashes $plan)
    }
    function Get-PlanOutcome($Plan, [string]$Subject) { Get-InLabOutcome { param($p, $s) Assert-CtsApprovalPlanUsable -ScenarioPlan $p -Subject $s } @($Plan, $Subject) }

    # A plan/2 apply plan whose digest is computed independently of Get-CtsApplyPlanSha256.
    function New-ApplyPlan([hashtable]$Over = @{}) {
        $p = [ordered]@{
            schema = 'ctsReliability.testNetworkPlan/2'; host = 'HOST-1'; labId = [string]$script:Plan['identity']['labId']; addressFamily = 'IPv6'
            addressPlanSha256 = [string]$script:Plan['identity']['addressPlanSha256']; status = 'ApplyRequired'; blockers = @()
            vms = @([ordered]@{ name = 'ctsRel-A'; vmId = '00000000-0000-0000-0000-000000000001' }, [ordered]@{ name = 'ctsRel-B'; vmId = '00000000-0000-0000-0000-000000000002' })
            operations = @([ordered]@{ vm = 'ctsRel-A'; kind = 'Address'; before = @('fd00:1::2/64'); adds = @([ordered]@{ address = 'fd00:1::1'; prefixLength = 64 }); expected = @('fd00:1::1/64', 'fd00:1::2/64') })
            guestSteps = @()
        }
        foreach ($key in $Over.Keys) { $p[$key] = $Over[$key] }
        if (-not $Over.ContainsKey('applyPlanSha256')) {
            $p['applyPlanSha256'] = Get-CanonSha ([ordered]@{ host = $p['host']; vms = $p['vms']; operations = $p['operations']; guestSteps = $p['guestSteps']; addressPlanSha256 = $p['addressPlanSha256'] })
        }
        return $p
    }
    function Get-GoldenBinding($ScenarioPlan, $Apply, [string]$FileSha) {
        $json = '{"addressFamily":"' + $Apply['addressFamily'] + '","addressPlanSha256":"' + $Apply['addressPlanSha256'] + '","applyPlanSha256":"' + $Apply['applyPlanSha256'] + '","approvalSchemaVersion":1,' +
        '"host":"' + $Apply['host'] + '","labId":"' + $Apply['labId'] + '","planFileSha256":"' + $FileSha.ToLowerInvariant() + '","scenarioApprovalSha256":"' + (Get-PlanEntry $ScenarioPlan 'networkApply')['approvalSha256'] + '",' +
        '"scenarioPlanSha256":"' + $ScenarioPlan['planSha256'] + '","schema":"' + $Apply['schema'] + '","subject":"networkApply"}'
        return (Get-TestSha256Hex (ConvertTo-TestUtf8 $json))
    }
    function Get-BindingDigest($ScenarioPlan, $Apply, [string]$FileSha) {
        Invoke-InLab { param($s, $a, $f) Get-CtsNetworkApplyApprovalSha256 -ScenarioPlan $s -ApplyPlan $a -PlanFileSha256 $f } @($ScenarioPlan, $Apply, $FileSha)
    }
    function Get-BindingOutcome($ScenarioPlan, $Apply, [string]$FileSha) {
        Get-InLabOutcome { param($s, $a, $f) Get-CtsNetworkApplyApprovalSha256 -ScenarioPlan $s -ApplyPlan $a -PlanFileSha256 $f } @($ScenarioPlan, $Apply, $FileSha)
    }
    $script:FileSha = Get-TestSha256Hex (ConvertTo-TestUtf8 'the exact plan file bytes')
    $script:BaseApply = New-ApplyPlan
    $script:BaseDigest = Get-BindingDigest $script:Plan $script:BaseApply $script:FileSha

    $script:Ctx = @{
        OtherHash = $script:Signer2.PublicKeySha256; PublicKeyHex = $script:Signer.PublicKeyHex; PublicKeySha256 = $script:Signer.PublicKeySha256
        OtherSignature = [string](New-Env @{ Epoch = [long]5 })['signatureBase64']
    }
}

AfterAll {
    foreach ($junction in @($script:Junctions)) { try { [System.IO.Directory]::Delete($junction, $false) } catch { Write-Verbose 'junction already removed' } }
    if ($script:Scratch -and [System.IO.Directory]::Exists($script:Scratch)) { Remove-Item -LiteralPath $script:Scratch -Recurse -Force -ErrorAction SilentlyContinue }
    if ($script:Signer) { $script:Signer.Dispose() }
    if ($script:Signer2) { $script:Signer2.Dispose() }
}

Describe 'approval envelope: module boundary' -Tag 'S14', 'S14Approval' {
    It 'exports exactly 76 functions (77 as of S14, less the retired Get-CtsG1bBaselinePlan)' {
        @($script:Module.ExportedFunctions.Keys).Count | Should -Be 76
        $script:Module.ExportedFunctions.ContainsKey('Get-CtsG1bBaselinePlan') | Should -BeFalse
    }

    It '<Name> is not exported but exists inside the module' -ForEach $script:ApprovalFunctions {
        $script:Module.ExportedFunctions.ContainsKey($Name) | Should -BeFalse
        Get-Command -Module CtsReliability -Name $Name -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        (Invoke-InLab { param($n) [bool](Get-Command -Name $n -CommandType Function -ErrorAction SilentlyContinue) } @(, $Name)) | Should -BeTrue
    }

    It 'no exported function name mentions approval envelopes, ledgers or consumption' {
        @($script:Module.ExportedFunctions.Keys | Where-Object { $_ -match 'ApprovalEnvelope|ApprovalLedger|ApprovalConsumed|ApprovalAttempt|ApprovalPlanUsable|NetworkApplyApproval|NetworkApplyNoDrift|ExpectedApproval' }).Count | Should -Be 0
    }
}

Describe 'approval envelope: attempt id and builder' -Tag 'S14', 'S14Approval' {
    It 'New-CtsApprovalAttemptId is a fresh lower-case D-format non-nil GUID every time' {
        $ids = @(1..50 | ForEach-Object { Invoke-InLab { New-CtsApprovalAttemptId } })
        foreach ($id in $ids) { $id | Should -MatchExactly '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' }
        ($ids | Select-Object -Unique).Count | Should -Be 50
        $ids | Should -Not -Contain '00000000-0000-0000-0000-000000000000'
    }

    It 'builds exactly the signed members plus signatureBase64, with no algorithm, key or key material member' {
        $envelope = New-Env
        @($envelope.Keys | Sort-Object) -join ',' | Should -BeExactly 'approvalSha256,attemptId,authority,domain,endpoint,envelopeSchemaVersion,epoch,machineScope,notAfterUtc,notBeforeUtc,signatureBase64,subject'
        @($envelope['authority'].Keys | Sort-Object) -join ',' | Should -BeExactly 'enrolledAuthorityId,publicKeySha256'
        @($envelope['endpoint'].Keys | Sort-Object) -join ',' | Should -BeExactly 'guestName,hostMachineId,vmId'
        $envelope['envelopeSchemaVersion'] | Should -Be 1
        $envelope['epoch'] | Should -Be 7
        $envelope['authority']['publicKeySha256'] | Should -BeExactly $script:Signer.PublicKeySha256
        $envelope['signatureBase64'] | Should -MatchExactly '^[A-Za-z0-9+/]{86}==$'
        ([Convert]::FromBase64String($envelope['signatureBase64'])).Length | Should -Be 64
        (ConvertTo-EnvelopeText $envelope) | Should -Not -Match '(?i)algorithm|publicKeyHex|"publicKey"'
    }

    It 'the signature is over the canonical text of the core (an independent verify with the signer key)' {
        $envelope = New-Env
        $core = Copy-TestDeep $envelope
        $core.Remove('signatureBase64')
        $text = ConvertTo-TestCanonJson $core
        $verified = Invoke-InLab { param($t, $k, $h, $s) [Cts.Pilot.HostAdmission.Authority.AuthorityEngine]::VerifySignedReconciliation($t, $k, $h, $s) } @($text, $script:Signer.PublicKeyHex, $script:Signer.PublicKeySha256, $envelope['signatureBase64'])
        $verified | Should -BeTrue
        $text | Should -Match '^\{"approvalSha256":"[0-9a-f]{64}","attemptId":"[0-9a-f-]{36}","authority":\{"enrolledAuthorityId":"authority-1","publicKeySha256":"[0-9A-F]{64}"\},"domain":"ctsReliability\.approvalEnvelope/1","endpoint":\{"guestName":"ctsRel-A","hostMachineId":"HOST-1","vmId":"00000000-0000-0000-0000-000000000001"\},"envelopeSchemaVersion":1,"epoch":7,"machineScope":\["HOST-1"\],"notAfterUtc":\d+,"notBeforeUtc":\d+,"subject":"run"\}$'
    }

    It 'refuses a signer that is missing, has no SignCanonicalAscii or has another algorithm' {
        $fake = [pscustomobject]@{ Algorithm = 'RSA'; PublicKeySha256 = $script:Signer.PublicKeySha256 }
        $noMethod = [pscustomobject]@{ Algorithm = 'ECDSA_P256_SHA256'; PublicKeySha256 = $script:Signer.PublicKeySha256 }
        $wrong = [pscustomobject]@{ Algorithm = 'RSA'; PublicKeySha256 = $script:Signer.PublicKeySha256 }
        $wrong | Add-Member -MemberType ScriptMethod -Name SignCanonicalAscii -Value { param($t) 'x' }
        foreach ($signer in $fake, $noMethod, $wrong) {
            $thrown = Get-Thrown { param($s) New-CtsApprovalEnvelope -Signer $s -EnrolledAuthorityId 'a' -Subject 'run' -ApprovalSha256 ('a' * 64) -AttemptId ([guid]::NewGuid().ToString()) -Epoch 1 -Endpoint @{ vmId = 'v'; guestName = 'g'; hostMachineId = 'h' } -MachineScope @('m') -NotBeforeUtc 1 -NotAfterUtc 2 } @(, $signer)
            $thrown | Should -BeOfType ([System.ArgumentException])
        }
    }

    It 'refuses <Name> as an argument exception that names the shape code' -ForEach @(
        @{ Name = 'an unknown subject'; Over = @{ Subject = 'bogus' }; Code = 'Subject' }
        @{ Name = 'an upper-case digest'; Over = @{ ApprovalSha256 = ('A' * 64) }; Code = 'Digest' }
        @{ Name = 'a short digest'; Over = @{ ApprovalSha256 = ('a' * 63) }; Code = 'Digest' }
        @{ Name = 'an upper-case attempt id'; Over = @{ AttemptId = '11111111-2222-3333-4444-55555555555A' }; Code = 'Shape' }
        @{ Name = 'the nil attempt id'; Over = @{ AttemptId = '00000000-0000-0000-0000-000000000000' }; Code = 'Shape' }
        @{ Name = 'a text attempt id'; Over = @{ AttemptId = 'attempt-1' }; Code = 'Shape' }
        @{ Name = 'epoch 0'; Over = @{ Epoch = [long]0 }; Code = 'Epoch' }
        @{ Name = 'a negative epoch'; Over = @{ Epoch = [long]-1 }; Code = 'Epoch' }
        @{ Name = 'epoch 2^53 + 1'; Over = @{ Epoch = [long]9007199254740993 }; Code = 'Epoch' }
        @{ Name = 'a non-ASCII guest name'; Over = @{ Endpoint = @{ vmId = 'v'; guestName = ('caf' + [char]0x00E9); hostMachineId = 'h' } }; Code = 'Endpoint' }
        @{ Name = 'an endpoint without a host id'; Over = @{ Endpoint = @{ vmId = 'v'; guestName = 'g' } }; Code = 'Endpoint' }
        @{ Name = 'a duplicate machine ignoring case'; Over = @{ MachineScope = @('a', 'A') }; Code = 'Machine' }
        @{ Name = '17 machines'; Over = @{ MachineScope = @(1..17 | ForEach-Object { "m$_" }) }; Code = 'Machine' }
        @{ Name = 'a window of 86401 seconds'; Over = @{ NotBeforeUtc = [long]1000; NotAfterUtc = [long]87401 }; Code = 'Window' }
        @{ Name = 'an empty window'; Over = @{ NotBeforeUtc = [long]1000; NotAfterUtc = [long]1000 }; Code = 'Window' }
        @{ Name = 'a reversed window'; Over = @{ NotBeforeUtc = [long]1000; NotAfterUtc = [long]999 }; Code = 'Window' }
        @{ Name = 'a negative notBefore'; Over = @{ NotBeforeUtc = [long]-1; NotAfterUtc = [long]10 }; Code = 'Window' }
        @{ Name = 'an authority id of 129 characters'; Over = @{ EnrolledAuthorityId = ('a' * 129) }; Code = 'Authority' }
    ) {
        $thrown = Get-Thrown { param($o, $s, $sha, $ep) $a = @{ Signer = $s; EnrolledAuthorityId = 'authority-1'; Subject = 'run'; ApprovalSha256 = $sha; AttemptId = [guid]::NewGuid().ToString('D'); Epoch = [long]7; Endpoint = $ep; MachineScope = @('HOST-1'); NotBeforeUtc = [long]1000; NotAfterUtc = [long]2000 }; foreach ($k in $o.Keys) { $a[$k] = $o[$k] }; New-CtsApprovalEnvelope @a } @($Over, $script:Signer, $script:Sha, $script:Endpoint)
        $thrown | Should -BeOfType ([System.ArgumentException])
        $thrown.InnerException.Data['Code'] | Should -BeExactly $Code
    }

    It 'accepts the boundaries: epoch 2^53, 16 machines, a window of exactly 86400 seconds, epoch seconds 0' {
        $envelope = New-Env @{ Epoch = [long]9007199254740992; MachineScope = @(1..16 | ForEach-Object { "HOST-$_" }); NotBeforeUtc = [long]0; NotAfterUtc = [long]86400 }
        $envelope['epoch'] | Should -Be 9007199254740992
        @($envelope['machineScope']).Count | Should -Be 16
        $envelope['notAfterUtc'] | Should -Be 86400
    }

    It 'refuses an empty machine scope' {
        { New-Env @{ MachineScope = @() } } | Should -Throw
    }
}

Describe 'approval envelope: verification acceptance' -Tag 'S14', 'S14Approval' {
    It 'a freshly signed envelope verifies and the summary reports exactly what was verified' {
        $envelope = New-Env
        $verified = Invoke-Verify $envelope
        $verified.Subject | Should -BeExactly 'run'
        $verified.ApprovalSha256 | Should -BeExactly $script:Sha
        $verified.AttemptId | Should -BeExactly $envelope['attemptId']
        $verified.Epoch | Should -Be 7
        $verified.EnrolledAuthorityId | Should -BeExactly 'authority-1'
        $verified.PublicKeySha256 | Should -BeExactly $script:Signer.PublicKeySha256
        $verified.NotBeforeUtc | Should -Be $script:NotBefore
        $verified.NotAfterUtc | Should -Be $script:NotAfter
    }

    It 'verifies each supported subject (<Subject>) when the same subject and digest are expected' -ForEach $script:SupportedSubjects {
        $envelope = New-Env @{ Subject = $Subject }
        Get-Verdict $envelope @{ ExpectedSubject = $Subject } | Should -BeExactly 'None'
    }

    It 'an envelope for <Subject> is refused as Subject when another subject is expected' -ForEach $script:Subjects {
        $other = if ($Subject -ceq 'run') { 'firewall' } else { 'run' }
        Get-Verdict (New-Env @{ Subject = $Subject }) @{ ExpectedSubject = $other } | Should -BeExactly 'Subject'
    }

    It 'verifies an envelope that went through the canonical JSON text and back (a custom object)' {
        $envelope = New-Env
        $parsed = Invoke-InLab { param($j) ConvertFrom-CtsApprovalEnvelopeJson -Json $j } @(, (ConvertTo-EnvelopeText $envelope))
        Get-Verdict $parsed | Should -BeExactly 'None'
        (Invoke-Verify $parsed).AttemptId | Should -BeExactly $envelope['attemptId']
    }

    It 'verifies with enrolled records given as hashtables, ordered dictionaries or custom objects, and ignores extra record members' {
        $envelope = New-Env
        $record = $script:Enrolled[0]
        $hash = @{ EnrolledAuthorityId = $record.EnrolledAuthorityId; PublicKeyHex = $record.PublicKeyHex; PublicKeySha256 = $record.PublicKeySha256; Epoch = $record.Epoch; Note = 'extra' }
        $ordered = [ordered]@{ EnrolledAuthorityId = $record.EnrolledAuthorityId; PublicKeyHex = $record.PublicKeyHex; PublicKeySha256 = $record.PublicKeySha256; Epoch = [long]$record.Epoch }
        Get-Verdict $envelope @{ EnrolledAuthorities = @($hash) } | Should -BeExactly 'None'
        Get-Verdict $envelope @{ EnrolledAuthorities = @($ordered) } | Should -BeExactly 'None'
        Get-Verdict $envelope @{ EnrolledAuthorities = @($record) } | Should -BeExactly 'None'
    }

    It 'matches the endpoint and the machine ignoring case, as documented' {
        $envelope = New-Env
        $upper = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'CTSREL-A'; hostMachineId = 'host-1' }
        Get-Verdict $envelope @{ ExpectedEndpoint = $upper; MachineId = 'host-1' } | Should -BeExactly 'None'
    }

    It 'Test-CtsApprovalEnvelope returns a boolean and, with -Detail, the code and message of the first refusal' {
        $a = @{ Envelope = (New-Env); EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1'; NowUtcEpoch = $script:Now }
        (Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a } @(, $a)) | Should -BeTrue
        $detail = Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a -Detail } @(, $a)
        $detail.Valid | Should -BeTrue
        $detail.Code | Should -BeExactly ''
        $detail.Verified.Subject | Should -BeExactly 'run'
        $a['MachineId'] = 'HOST-2'
        (Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a } @(, $a)) | Should -BeFalse
        $detail = Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a -Detail } @(, $a)
        $detail.Valid | Should -BeFalse
        $detail.Code | Should -BeExactly 'Machine'
        $detail.Message | Should -Match 'Approval refused \(Machine\)'
        $detail.Verified | Should -BeNullOrEmpty
    }

    It 'an expected endpoint that is not an object is refused as Shape' {
        Get-Verdict (New-Env) @{ ExpectedEndpoint = 'v' } | Should -BeExactly 'Shape'
    }

    It 'rejects bad verifier arguments as argument exceptions: <Case>' -ForEach @(
        @{ Case = 'an unknown expected subject'; Over = @{ ExpectedSubject = 'bogus' } }
        @{ Case = 'an expected subject differing only in case'; Over = @{ ExpectedSubject = 'Run' } }
        @{ Case = 'an upper-case expected digest'; Over = @{ ExpectedApprovalSha256 = ('A' * 64) } }
        @{ Case = 'a short expected digest'; Over = @{ ExpectedApprovalSha256 = 'abc' } }
        @{ Case = 'an empty machine id'; Over = @{ MachineId = ' ' } }
        @{ Case = 'a non-ASCII machine id'; Over = @{ MachineId = ('h' + [char]0x00E9) } }
        @{ Case = 'an expected endpoint without a guest name'; Over = @{ ExpectedEndpoint = @{ vmId = 'v'; hostMachineId = 'h' } } }
    ) {
        Get-Verdict (New-Env) $Over | Should -BeExactly 'ArgumentException'
    }
}

Describe 'approval envelope: every member of a signed envelope is bound' -Tag 'S14', 'S14Approval' {
    It 'control: the untouched envelope verifies' {
        Get-Verdict (New-Env) | Should -BeExactly 'None'
    }

    It 'refuses with <Code> when: <Name>' -ForEach $script:Tamper {
        $envelope = Copy-TestDeep (New-Env)
        & $Edit $envelope $script:Ctx
        Get-Verdict $envelope | Should -BeExactly $Code
    }

    It 'a member that is removed (<Path>) is refused as Shape' -ForEach $script:MissingPaths {
        $envelope = Copy-TestDeep (New-Env)
        Remove-Path $envelope $Path
        Get-Verdict $envelope | Should -BeExactly 'Shape'
    }

    It 'refuses an envelope that carries an embedded algorithm or key even when it is validly signed by the enrolled key' {
        $withAlgorithm = Copy-TestDeep (New-Env)
        $withAlgorithm['algorithm'] = 'ECDSA_P256_SHA256'
        Get-Verdict (Set-Signature $withAlgorithm) | Should -BeExactly 'Shape'
        $withKey = Copy-TestDeep (New-Env)
        $withKey['publicKeyHex'] = $script:Signer.PublicKeyHex
        Get-Verdict (Set-Signature $withKey) | Should -BeExactly 'Shape'
        $nested = Copy-TestDeep (New-Env)
        $nested['authority']['publicKey'] = $script:Signer.PublicKeyHex
        Get-Verdict (Set-Signature $nested) | Should -BeExactly 'Shape'
    }

    It 'a re-signed envelope with a field-specific fault reaches that fault (the signature clause does not hide it): <Name>' -ForEach @(
        @{ Name = 'subject'; Over = @{ Subject = 'firewall' }; Code = 'Subject' }
        @{ Name = 'digest'; Over = @{ ApprovalSha256 = ('c' * 64) }; Code = 'Digest' }
        @{ Name = 'epoch below the enrolled epoch'; Over = @{ Epoch = [long]6 }; Code = 'Epoch' }
        @{ Name = 'epoch above the enrolled epoch'; Over = @{ Epoch = [long]8 }; Code = 'Epoch' }
        @{ Name = 'epoch of another authority'; Over = @{ Epoch = [long]3 }; Code = 'Epoch' }
        @{ Name = 'another virtual machine'; Over = @{ Endpoint = @{ vmId = '00000000-0000-0000-0000-000000000009'; guestName = 'ctsRel-A'; hostMachineId = 'HOST-1' } }; Code = 'Endpoint' }
        @{ Name = 'another guest name'; Over = @{ Endpoint = @{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-B'; hostMachineId = 'HOST-1' } }; Code = 'Endpoint' }
        @{ Name = 'another host'; Over = @{ Endpoint = @{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A'; hostMachineId = 'HOST-2' } }; Code = 'Endpoint' }
        @{ Name = 'another machine scope'; Over = @{ MachineScope = @('HOST-2', 'HOST-3') }; Code = 'Machine' }
    ) {
        Get-Verdict (New-Env $Over) | Should -BeExactly $Code
    }
}

Describe 'approval envelope: the trusted key store' -Tag 'S14', 'S14Approval' {
    It 'an authority that is not in the store is refused as Authority (null, empty and unrelated stores)' {
        $envelope = New-Env
        Get-Verdict $envelope @{ EnrolledAuthorities = $null } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @() } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[1]) } | Should -BeExactly 'Authority'
    }

    It 'an envelope validly signed by another enrolled authority is refused when its own id is not enrolled' {
        $other = New-Env @{ EnrolledAuthorityId = 'authority-2'; Epoch = [long]3 } $script:Signer2
        Get-Verdict $other | Should -BeExactly 'None' -Because 'control: both authorities are enrolled'
        Get-Verdict $other @{ EnrolledAuthorities = @($script:Enrolled[0]) } | Should -BeExactly 'Authority'
    }

    It 'an unenrolled signing key presenting an enrolled authority id is refused as Key (its own hash is not the enrolled one)' {
        $rogue = Invoke-InLab { New-CtsPilotAuthoritySigner }
        try {
            $envelope = New-Env @{} $rogue
            Get-Verdict $envelope | Should -BeExactly 'Key'
        }
        finally { $rogue.Dispose() }
    }

    It 'an unenrolled key claiming the enrolled key hash is refused as Signature (the verifier uses the enrolled key, not a presented one)' {
        $rogue = Invoke-InLab { New-CtsPilotAuthoritySigner }
        try {
            $claimed = Copy-TestDeep (New-Env)
            $forged = Set-Signature $claimed $rogue
            $forged['authority']['publicKeySha256'] | Should -BeExactly $script:Signer.PublicKeySha256
            Get-Verdict $forged | Should -BeExactly 'Signature'
        }
        finally { $rogue.Dispose() }
    }

    It 'the signature of a swapped key (enrolled under the id, envelope signed by the old key) is refused' {
        $envelope = New-Env
        $rotated = New-Enrolled $script:Signer2 'authority-1' 7
        Get-Verdict $envelope @{ EnrolledAuthorities = @($rotated) } | Should -BeExactly 'Key'
    }

    It 'an enrolled record whose hash does not match its key is refused as Key even when the envelope repeats that hash' {
        $badHash = ('F' * 64)
        $record = [pscustomobject]@{ EnrolledAuthorityId = 'authority-1'; PublicKeyHex = $script:Signer.PublicKeyHex; PublicKeySha256 = $badHash; Epoch = 7 }
        $envelope = Copy-TestDeep (New-Env)
        $envelope['authority']['publicKeySha256'] = $badHash
        Get-Verdict (Set-Signature $envelope) @{ EnrolledAuthorities = @($record) } | Should -BeExactly 'Key'
        Get-Verdict (New-Env) @{ EnrolledAuthorities = @($record) } | Should -BeExactly 'Key'
    }

    It 'a duplicate record for the id is refused as Authority, identical or not, and so is a case-variant id' {
        $envelope = New-Env
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[0], $script:Enrolled[0]) } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[0], (New-Enrolled $script:Signer2 'authority-1' 7)) } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @((New-Enrolled $script:Signer 'Authority-1' 7)) } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[0], (New-Enrolled $script:Signer2 'Authority-1' 7)) } | Should -BeExactly 'None' -Because 'a case-variant id is another authority, not a duplicate'
    }

    It 'a malformed record for the id is refused: <Name>' -ForEach @(
        @{ Name = 'no key'; Code = 'Key'; Edit = { param($r) $r.PublicKeyHex = $null } }
        @{ Name = 'a key in lower case'; Code = 'Key'; Edit = { param($r) $r.PublicKeyHex = $r.PublicKeyHex.ToLowerInvariant() } }
        @{ Name = 'a key that is too short'; Code = 'Key'; Edit = { param($r) $r.PublicKeyHex = $r.PublicKeyHex.Substring(0, 128) } }
        @{ Name = 'a key without the 04 prefix'; Code = 'Key'; Edit = { param($r) $r.PublicKeyHex = '05' + $r.PublicKeyHex.Substring(2) } }
        @{ Name = 'no hash'; Code = 'Key'; Edit = { param($r) $r.PublicKeySha256 = $null } }
        @{ Name = 'a hash in lower case'; Code = 'Key'; Edit = { param($r) $r.PublicKeySha256 = $r.PublicKeySha256.ToLowerInvariant() } }
        @{ Name = 'no epoch'; Code = 'Epoch'; Edit = { param($r) $r.Epoch = $null } }
        @{ Name = 'epoch 0'; Code = 'Epoch'; Edit = { param($r) $r.Epoch = 0 } }
        @{ Name = 'a text epoch'; Code = 'Epoch'; Edit = { param($r) $r.Epoch = '7' } }
        @{ Name = 'a floating point epoch'; Code = 'Epoch'; Edit = { param($r) $r.Epoch = [double]7 } }
    ) {
        $record = [pscustomobject]@{ EnrolledAuthorityId = 'authority-1'; PublicKeyHex = $script:Signer.PublicKeyHex; PublicKeySha256 = $script:Signer.PublicKeySha256; Epoch = 7 }
        & $Edit $record
        Get-Verdict (New-Env) @{ EnrolledAuthorities = @($record) } | Should -BeExactly $Code
    }

    It 'a record that is not an object, or has no valid id, makes the whole key store untrusted (Authority), even beside a good record' {
        $envelope = New-Env
        Get-Verdict $envelope @{ EnrolledAuthorities = @('authority-1', 5, $null) } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @(@{ PublicKeyHex = $script:Signer.PublicKeyHex; PublicKeySha256 = $script:Signer.PublicKeySha256; Epoch = 7 }) } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @('junk', $script:Enrolled[0]) } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[0], $null) } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[0], 5) } | Should -BeExactly 'Authority'
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[0], (New-Enrolled $script:Signer2 ' bad id' 3)) } | Should -BeExactly 'Authority'
    }

    It 'one malformed record blocks verification of every authority, however it is malformed: <Name>' -ForEach @(
        @{ Name = 'a bad key'; Code = 'Key'; Edit = { param($r) $r.PublicKeyHex = 'zz' } }
        @{ Name = 'a key that does not match its hash'; Code = 'Key'; Edit = { param($r) $r.PublicKeySha256 = ('A' * 64) } }
        @{ Name = 'a bad epoch'; Code = 'Epoch'; Edit = { param($r) $r.Epoch = 0 } }
        @{ Name = 'a bad id'; Code = 'Authority'; Edit = { param($r) $r.EnrolledAuthorityId = '' } }
    ) {
        $other = New-Enrolled $script:Signer2 'authority-2' 3
        & $Edit $other
        $envelope = New-Env
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[0], $other) } | Should -BeExactly $Code
        Get-Verdict $envelope @{ EnrolledAuthorities = @($other, $script:Enrolled[0]) } | Should -BeExactly $Code
        Get-Verdict $envelope @{ EnrolledAuthorities = @($script:Enrolled[0]) } | Should -BeExactly 'None' -Because 'control: the good record alone verifies'
    }

    It 'a record is read once as a snapshot: a hashtable record and a custom object record are equivalent' {
        $table = @{ EnrolledAuthorityId = 'authority-1'; PublicKeyHex = $script:Signer.PublicKeyHex; PublicKeySha256 = $script:Signer.PublicKeySha256; Epoch = 7 }
        Get-Verdict (New-Env) @{ EnrolledAuthorities = @($table) } | Should -BeExactly 'None'
    }

    It 'the enrolled epoch, not a number inside the envelope, decides: a record epoch of 8 refuses an epoch-7 envelope' {
        Get-Verdict (New-Env) @{ EnrolledAuthorities = @((New-Enrolled $script:Signer 'authority-1' 8)) } | Should -BeExactly 'Epoch'
        Get-Verdict (New-Env @{ Epoch = [long]8 }) @{ EnrolledAuthorities = @((New-Enrolled $script:Signer 'authority-1' 8)) } | Should -BeExactly 'None'
    }
}

Describe 'approval envelope: verification order' -Tag 'S14', 'S14Approval' {
    # Each case breaks two clauses at once; the earlier one in the documented order must be the one reported.
    It 'reports <Expected> before <Later>' -ForEach @(
        @{ Expected = 'Shape'; Later = 'Authority'; Build = { $e = Copy-TestDeep (New-Env); $e['authority']['enrolledAuthorityId'] = 'nobody'; $e['algorithm'] = 'x'; $e }; Over = @{} }
        @{ Expected = 'Key'; Later = 'Authority'; Build = { $e = Copy-TestDeep (New-Env); $e['authority']['enrolledAuthorityId'] = 'nobody'; $e['authority']['publicKeySha256'] = ('b' * 64); $e }; Over = @{} }
        @{ Expected = 'Authority'; Later = 'Key'; Build = { $e = Copy-TestDeep (New-Env); $e['authority']['enrolledAuthorityId'] = 'nobody'; $e['authority']['publicKeySha256'] = ('B' * 64); $e }; Over = @{} }
        @{ Expected = 'Key'; Later = 'Signature'; Build = { $e = Copy-TestDeep (New-Env); $e['authority']['publicKeySha256'] = ('B' * 64); $e['signatureBase64'] = ('A' * 86) + '=='; $e }; Over = @{} }
        @{ Expected = 'Signature'; Later = 'Subject'; Build = { $e = Copy-TestDeep (New-Env); $e['signatureBase64'] = ('A' * 86) + '=='; $e }; Over = @{ ExpectedSubject = 'firewall' } }
        @{ Expected = 'Subject'; Later = 'Digest'; Build = { New-Env }; Over = @{ ExpectedSubject = 'firewall'; ExpectedApprovalSha256 = ('d' * 64) } }
        @{ Expected = 'Digest'; Later = 'Epoch'; Build = { New-Env @{ Epoch = [long]8 } }; Over = @{ ExpectedApprovalSha256 = ('d' * 64) } }
        @{ Expected = 'Epoch'; Later = 'Endpoint'; Build = { New-Env @{ Epoch = [long]8 } }; Over = @{ ExpectedEndpoint = [ordered]@{ vmId = 'other'; guestName = 'ctsRel-A'; hostMachineId = 'HOST-1' } } }
        @{ Expected = 'Endpoint'; Later = 'Machine'; Build = { New-Env }; Over = @{ ExpectedEndpoint = [ordered]@{ vmId = 'other'; guestName = 'ctsRel-A'; hostMachineId = 'HOST-1' }; MachineId = 'HOST-2' } }
        @{ Expected = 'Machine'; Later = 'NotYetValid'; Build = { New-Env }; Over = @{ MachineId = 'HOST-2'; NowUtcEpoch = [long]10 } }
        @{ Expected = 'Machine'; Later = 'Expired'; Build = { New-Env }; Over = @{ MachineId = 'HOST-2'; NowUtcEpoch = [long]2000000000 } }
    ) {
        $envelope = & $Build
        Get-Verdict $envelope $Over | Should -BeExactly $Expected
    }

    It 'a window fault is a shape fault: it wins over a bad signature and over the clock' {
        $envelope = Copy-TestDeep (New-Env)
        $envelope['notAfterUtc'] = [long]$envelope['notBeforeUtc']
        $envelope['signatureBase64'] = ('A' * 86) + '=='
        Get-Verdict $envelope | Should -BeExactly 'Window'
    }
}

Describe 'approval envelope: the validity window' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        $script:Env = New-Env @{ NotBeforeUtc = [long]1000000; NotAfterUtc = [long]1000600 }
        function Get-AtVerdict([long]$At) { Get-Verdict $script:Env @{ NowUtcEpoch = $At } }
        function New-WindowEnvelope([long]$NotBefore, [long]$NotAfter) {
            $e = Copy-TestDeep (New-Env)
            $e['notBeforeUtc'] = $NotBefore
            $e['notAfterUtc'] = $NotAfter
            return (Set-Signature $e)
        }
    }

    It 'is valid exactly at notBefore (the start is inclusive)' { Get-AtVerdict 1000000 | Should -BeExactly 'None' }
    It 'is NotYetValid one second before notBefore' { Get-AtVerdict 999999 | Should -BeExactly 'NotYetValid' }
    It 'is NotYetValid long before notBefore' { Get-AtVerdict 0 | Should -BeExactly 'NotYetValid' }
    It 'is valid one second before notAfter' { Get-AtVerdict 1000599 | Should -BeExactly 'None' }
    It 'is Expired exactly at notAfter (the end is exclusive)' { Get-AtVerdict 1000600 | Should -BeExactly 'Expired' }
    It 'is Expired one second after notAfter' { Get-AtVerdict 1000601 | Should -BeExactly 'Expired' }
    It 'is Expired long after notAfter' { Get-AtVerdict 4000000000 | Should -BeExactly 'Expired' }

    It 'accepts a one second window only at notBefore' {
        $e = New-WindowEnvelope 5000 5001
        Get-Verdict $e @{ NowUtcEpoch = [long]5000 } | Should -BeExactly 'None'
        Get-Verdict $e @{ NowUtcEpoch = [long]5001 } | Should -BeExactly 'Expired'
        Get-Verdict $e @{ NowUtcEpoch = [long]4999 } | Should -BeExactly 'NotYetValid'
    }

    It 'accepts a window of exactly 86400 seconds and refuses 86401 (the length is a shape fault, whatever the clock)' {
        Get-Verdict (New-WindowEnvelope 1000000 1086400) @{ NowUtcEpoch = [long]1086399 } | Should -BeExactly 'None'
        Get-Verdict (New-WindowEnvelope 1000000 1086401) @{ NowUtcEpoch = [long]1000000 } | Should -BeExactly 'Window'
        Get-Verdict (New-WindowEnvelope 1000000 1086400) @{ NowUtcEpoch = [long]1086400 } | Should -BeExactly 'Expired'
    }

    It 'refuses an empty or reversed window and a window with a negative start as Window' {
        Get-Verdict (New-WindowEnvelope 1000 1000) @{ NowUtcEpoch = [long]1000 } | Should -BeExactly 'Window'
        Get-Verdict (New-WindowEnvelope 1000 999) @{ NowUtcEpoch = [long]1000 } | Should -BeExactly 'Window'
        Get-Verdict (New-WindowEnvelope 1000 1) @{ NowUtcEpoch = [long]500 } | Should -BeExactly 'Window'
        Get-Verdict (New-WindowEnvelope -1 10) @{ NowUtcEpoch = [long]5 } | Should -BeExactly 'Window'
    }

    It 'accepts the epoch-zero start' {
        Get-Verdict (New-WindowEnvelope 0 10) @{ NowUtcEpoch = [long]0 } | Should -BeExactly 'None'
    }

    It 'takes the clock from the system when none is injected (an envelope that expired long ago is Expired)' {
        $e = New-Env @{ NotBeforeUtc = [long]1000000; NotAfterUtc = [long]1000600 }
        $a = @{ Envelope = $e; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1' }
        (Get-InLabOutcome { param($a) Assert-CtsApprovalEnvelope @a } @(, $a)) | Should -BeExactly 'Expired'
        $future = New-Env @{ NotBeforeUtc = [long]4000000000; NotAfterUtc = [long]4000000600 }
        $a['Envelope'] = $future
        (Get-InLabOutcome { param($a) Assert-CtsApprovalEnvelope @a } @(, $a)) | Should -BeExactly 'NotYetValid'
        $a['Envelope'] = New-Env @{ NotBeforeUtc = [long]([System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 60); NotAfterUtc = [long]([System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 3600) }
        (Get-InLabOutcome { param($a) Assert-CtsApprovalEnvelope @a } @(, $a)) | Should -BeExactly 'None'
    }
}

Describe 'approval envelope: strict canonical JSON' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        $script:Valid = New-Env
        $script:ValidText = ConvertTo-EnvelopeText $script:Valid
        function Edit-Text([string]$Old, [string]$New) {
            $index = $script:ValidText.IndexOf($Old, [System.StringComparison]::Ordinal)
            if ($index -lt 0) { throw "test setup: '$Old' not found in the envelope text" }
            return $script:ValidText.Substring(0, $index) + $New + $script:ValidText.Substring($index + $Old.Length)
        }
    }

    It 'writes the canonical text: no whitespace, members in ordinal order, no trailing newline, and it equals the independent canon of the signed members' {
        $script:ValidText | Should -BeExactly (ConvertTo-TestCanonJson $script:Valid)
        $script:ValidText | Should -Not -Match '\s'
        $script:ValidText.EndsWith("`n") | Should -BeFalse
        $script:ValidText | Should -Match '^\{"approvalSha256":"'
        $script:ValidText | Should -Match ',"subject":"run"\}$' -Because 'signatureBase64 sorts before subject'
    }

    It 'reads the canonical text and the same text with exactly one trailing LF' {
        Get-ReadOutcome $script:ValidText | Should -BeExactly 'None'
        Get-ReadOutcome ($script:ValidText + "`n") | Should -BeExactly 'None'
    }

    It 'the parsed envelope has the same canonical text again (a lossless round trip)' {
        $parsed = Invoke-InLab { param($j) ConvertFrom-CtsApprovalEnvelopeJson -Json $j } @(, $script:ValidText)
        (ConvertTo-EnvelopeText $parsed) | Should -BeExactly $script:ValidText
    }

    It 'refuses text that is not exactly canonical: <Name>' -ForEach @(
        @{ Name = 'two trailing LFs'; Make = { $script:ValidText + "`n`n" } }
        @{ Name = 'a trailing CRLF'; Make = { $script:ValidText + "`r`n" } }
        @{ Name = 'a trailing space'; Make = { $script:ValidText + ' ' } }
        @{ Name = 'a leading space'; Make = { ' ' + $script:ValidText } }
        @{ Name = 'a leading newline'; Make = { "`n" + $script:ValidText } }
        @{ Name = 'pretty printing'; Make = { $script:ValidText.Replace(',"', ", `"").Replace('{"', '{ "') } }
        @{ Name = 'a space after the colon'; Make = { Edit-Text '"epoch":7' '"epoch": 7' } }
        @{ Name = 'an empty text'; Make = { '' } }
        @{ Name = 'a bare LF'; Make = { "`n" } }
        @{ Name = 'not JSON'; Make = { 'approved' } }
        @{ Name = 'a JSON array'; Make = { '[]' } }
        @{ Name = 'null'; Make = { 'null' } }
        @{ Name = 'truncated text'; Make = { $script:ValidText.Substring(0, $script:ValidText.Length - 5) } }
        @{ Name = 'members in a non-canonical order (reversed top level)'; Make = {
                $parsed = $script:ValidText | ConvertFrom-Json
                $names = @($parsed.PSObject.Properties.Name)
                [array]::Reverse($names)
                '{' + ((@($names | ForEach-Object { '"' + $_ + '":' + (ConvertTo-Json -InputObject $parsed.$_ -Compress -Depth 5) })) -join ',') + '}'
            }
        }
        @{ Name = 'a duplicate member'; Make = { Edit-Text '"epoch":7' '"epoch":7,"epoch":7' } }
        @{ Name = 'an integer written as a float'; Make = { Edit-Text '"epoch":7' '"epoch":7.0' } }
        @{ Name = 'an integer written with an exponent'; Make = { Edit-Text '"epoch":7' '"epoch":7e0' } }
        @{ Name = 'a number with a leading zero'; Make = { Edit-Text '"epoch":7' '"epoch":07' } }
        @{ Name = 'a fractional epoch'; Make = { Edit-Text '"epoch":7' '"epoch":7.5' } }
        @{ Name = 'an unnecessary escape'; Make = { Edit-Text '"subject":"run"' '"subject":"\u0072un"' } }
        @{ Name = 'an escaped slash in the signature'; Make = { $s = $script:Valid['signatureBase64']; if ($s.Contains('/')) { $script:ValidText.Replace('/', '\/') } else { $script:ValidText + 'x' } } }
        @{ Name = 'an upper-case escape'; Make = { Edit-Text '"epoch":7' '"epoch":7,"zzz":"\u00E9"' } }
    ) {
        Get-ReadOutcome (& $Make) | Should -BeExactly 'Shape'
    }

    It 'refuses canonical text with an unknown or embedded member: <Name>' -ForEach @(
        @{ Name = 'algorithm'; Member = 'algorithm'; Value = 'ECDSA_P256_SHA256' }
        @{ Name = 'publicKey'; Member = 'publicKey'; Value = 'x' }
        @{ Name = 'a harmless extra'; Member = 'note'; Value = 'x' }
    ) {
        $withExtra = Copy-TestDeep $script:Valid
        $withExtra[$Member] = $Value
        $text = ConvertTo-TestCanonJson $withExtra
        Get-ReadOutcome $text | Should -BeExactly 'Shape'
    }

    It 'refuses canonical text of the right members with the wrong member type: <Name>' -ForEach @(
        @{ Name = 'a float epoch (canonical writer would refuse, so spelled by hand)'; Old = '"epoch":7'; New = '"epoch":7.25'; Code = 'Shape' }
        @{ Name = 'a text epoch'; Old = '"epoch":7'; New = '"epoch":"7"'; Code = 'Epoch' }
        @{ Name = 'a null epoch'; Old = '"epoch":7'; New = '"epoch":null'; Code = 'Epoch' }
        @{ Name = 'a boolean epoch'; Old = '"epoch":7'; New = '"epoch":true'; Code = 'Epoch' }
        @{ Name = 'a text schema version'; Old = '"envelopeSchemaVersion":1'; New = '"envelopeSchemaVersion":"1"'; Code = 'Schema' }
        @{ Name = 'a schema version 2'; Old = '"envelopeSchemaVersion":1'; New = '"envelopeSchemaVersion":2'; Code = 'Schema' }
        @{ Name = 'an epoch above 2^53'; Old = '"epoch":7'; New = '"epoch":9007199254740993'; Code = 'Shape' }
        @{ Name = 'a null machine scope'; Old = '"machineScope":["HOST-1"]'; New = '"machineScope":null'; Code = 'Machine' }
        @{ Name = 'an object machine scope'; Old = '"machineScope":["HOST-1"]'; New = '"machineScope":{"a":"HOST-1"}'; Code = 'Machine' }
    ) {
        $text = Edit-Text $Old $New
        Get-ReadOutcome $text | Should -BeExactly $Code
    }

    It 'refuses non-ASCII member text and ASCII control text even when it is canonical' {
        $nonAscii = Copy-TestDeep $script:Valid
        $nonAscii['endpoint']['guestName'] = ('caf' + [char]0x00E9)
        Get-ReadOutcome (ConvertTo-TestCanonJson $nonAscii) | Should -BeExactly 'Endpoint'
        $astral = Copy-TestDeep $script:Valid
        $astral['endpoint']['guestName'] = ('g' + [char]::ConvertFromUtf32(0x1F600))
        Get-ReadOutcome (ConvertTo-TestCanonJson $astral) | Should -BeExactly 'Endpoint'
        $control = Copy-TestDeep $script:Valid
        $control['endpoint']['guestName'] = ('g' + [char]1)
        Get-ReadOutcome (ConvertTo-TestCanonJson $control) | Should -BeExactly 'Endpoint'
    }

    It 'refuses a non-canonical Base64 signature that decodes to the very same bytes (trailing bits set)' {
        $signature = [string]$script:Valid['signatureBase64']
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
        $last = $signature[85]
        $index = $alphabet.IndexOf($last)
        ($index % 16) | Should -Be 0 -Because 'the 86th character of a 64-byte signature carries four zero bits'
        $variant = $signature.Substring(0, 85) + $alphabet[$index + 1] + '=='
        $decoded = $null
        try { $decoded = [Convert]::ToBase64String([Convert]::FromBase64String($variant)) } catch { Write-Verbose 'this runtime refuses non-zero trailing bits itself' }
        if ($null -ne $decoded) { $decoded | Should -BeExactly $signature }
        $variant | Should -Not -BeExactly $signature
        $envelope = Copy-TestDeep $script:Valid
        $envelope['signatureBase64'] = $variant
        # .NET Framework decodes the variant (the product round-trip refuses it as Signature); .NET refuses it inside FromBase64String, uncoded.
        Get-Verdict $envelope | Should -BeIn 'Signature', 'MethodInvocationException'
        $text = ConvertTo-TestCanonJson $envelope
        Get-ReadOutcome $text | Should -BeIn 'Signature', 'MethodInvocationException'
    }

    It 'the writer refuses an envelope that fails the shape (it never writes a bad envelope)' {
        $bad = Copy-TestDeep $script:Valid
        $bad['algorithm'] = 'x'
        Get-InLabOutcome { param($e) ConvertTo-CtsApprovalEnvelopeJson -Envelope $e } @(, $bad) | Should -BeExactly 'Shape'
        $bad = Copy-TestDeep $script:Valid
        $bad['epoch'] = 1.5
        Get-InLabOutcome { param($e) ConvertTo-CtsApprovalEnvelopeJson -Envelope $e } @(, $bad) | Should -BeExactly 'Epoch'
    }

    It 'the writer and the reader accept an envelope given as a hashtable or a custom object with the same result' {
        $hash = @{}
        foreach ($key in $script:Valid.Keys) { $hash[$key] = $script:Valid[$key] }
        (ConvertTo-EnvelopeText $hash) | Should -BeExactly $script:ValidText
        $object = [pscustomobject]$script:Valid
        (ConvertTo-EnvelopeText $object) | Should -BeExactly $script:ValidText
    }

    It 'a non-object envelope is refused as Shape: <Name>' -ForEach @(
        @{ Name = 'null'; Value = $null }
        @{ Name = 'text'; Value = 'envelope' }
        @{ Name = 'a number'; Value = 5 }
        @{ Name = 'an array'; Value = @(1, 2) }
    ) {
        Get-Verdict $Value | Should -BeExactly 'Shape'
    }
}

Describe 'approval ledger: creation, record and replay' -Tag 'S14', 'S14Approval' {
    It 'creates <root>\approvals\consumed\<digest>.json with the canonical record and one LF, and returns what it wrote' {
        $root = New-HostRoot
        $attempt = '11111111-2222-3333-4444-555555555555'
        $result = Use-Ledger $root $script:Sha @{ AttemptId = $attempt; Epoch = [long]7; ConsumerId = 'consumer-1'; NowUtcEpoch = [long]1234; Subject = 'run' }
        $path = Get-LedgerFile $root $script:Sha
        $result.Path | Should -BeExactly $path
        $result.ApprovalSha256 | Should -BeExactly $script:Sha
        $result.AttemptId | Should -BeExactly $attempt
        $result.ConsumedUtcEpoch | Should -Be 1234
        $bytes = [System.IO.File]::ReadAllBytes($path)
        $expected = '{"approvalSha256":"' + $script:Sha + '","attemptId":"' + $attempt + '","consumedUtcEpoch":1234,"consumerId":"consumer-1","epoch":7,"schema":"ctsReliability.approvalConsumption/1","subject":"run"}' + "`n"
        [System.Text.UTF8Encoding]::new($false).GetString($bytes) | Should -BeExactly $expected
        $bytes[0] | Should -Be ([byte][char]'{') -Because 'no byte order mark'
        $bytes[$bytes.Length - 1] | Should -Be 10
    }

    It 'creates the approvals and consumed directories when they are missing and uses existing ones' {
        $root = New-HostRoot
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
        $null = Use-Ledger $root $script:Sha
        [System.IO.Directory]::Exists((Join-Path $root 'approvals\consumed')) | Should -BeTrue
        $null = Use-Ledger $root ('b' * 64)
        @(Get-ChildItem -LiteralPath (Join-Path $root 'approvals\consumed') -File).Count | Should -Be 2
    }

    It 'Test-CtsApprovalConsumed is false before and true after, and only for that digest' {
        $root = New-HostRoot
        $consumed = { param($r, $d) Test-CtsApprovalConsumed -HostLabRoot $r -ApprovalSha256 $d }
        (Invoke-InLab $consumed @($root, $script:Sha)) | Should -BeFalse
        $null = Use-Ledger $root $script:Sha
        (Invoke-InLab $consumed @($root, $script:Sha)) | Should -BeTrue
        (Invoke-InLab $consumed @($root, ('b' * 64))) | Should -BeFalse
    }

    It 'Get-CtsApprovalLedgerPath is pure, canonical and refuses a bad digest' {
        $root = New-HostRoot
        (Invoke-InLab { param($r, $d) Get-CtsApprovalLedgerPath -HostLabRoot $r -ApprovalSha256 $d } @($root, $script:Sha)) | Should -BeExactly (Get-LedgerFile $root $script:Sha)
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
        foreach ($bad in ('A' * 64), ('a' * 63), ('a' * 65), '', '..\..\x', ('a' * 63 + '/')) {
            (Get-InLabOutcome { param($r, $d) Get-CtsApprovalLedgerPath -HostLabRoot $r -ApprovalSha256 $d } @($root, $bad)) | Should -Not -BeExactly 'None'
        }
        (Get-InLabOutcome { param($r, $d) Get-CtsApprovalLedgerPath -HostLabRoot $r -ApprovalSha256 $d } @($root, ('A' * 64))) | Should -BeExactly 'ArgumentException'
    }

    It 'a replay of the same call is AlreadyConsumed and leaves the first record untouched' {
        $root = New-HostRoot
        $null = Use-Ledger $root $script:Sha @{ NowUtcEpoch = [long]1111 }
        $before = [System.IO.File]::ReadAllBytes((Get-LedgerFile $root $script:Sha))
        (Get-UseOutcome $root $script:Sha @{ NowUtcEpoch = [long]2222 }) | Should -BeExactly 'AlreadyConsumed'
        [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes((Get-LedgerFile $root $script:Sha))) | Should -BeExactly ([System.Convert]::ToBase64String($before))
        @(Get-ChildItem -LiteralPath (Join-Path $root 'approvals\consumed') -Force).Count | Should -Be 1
    }

    It 'a replay under a new attemptId, epoch, consumer or subject is still AlreadyConsumed (the key is the digest)' {
        $root = New-HostRoot
        $null = Use-Ledger $root $script:Sha
        foreach ($over in @{ AttemptId = '99999999-8888-7777-6666-555555555555' }, @{ Epoch = [long]9 }, @{ ConsumerId = 'consumer-2' }, @{ Subject = 'firewall' }) {
            (Get-UseOutcome $root $script:Sha $over) | Should -BeExactly 'AlreadyConsumed'
        }
        $content = [System.IO.File]::ReadAllText((Get-LedgerFile $root $script:Sha))
        $content | Should -Match '"consumerId":"consumer-1"'
        $content | Should -Match '"subject":"run"'
    }

    It 'a file that already exists (any content, including empty) is AlreadyConsumed and is not modified' {
        $root = New-HostRoot
        $dir = Join-Path $root 'approvals\consumed'
        [void][System.IO.Directory]::CreateDirectory($dir)
        [System.IO.File]::WriteAllText((Join-Path $dir "$($script:Sha).json"), 'foreign')
        [System.IO.File]::WriteAllText((Join-Path $dir "$('b' * 64).json"), '')
        (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'AlreadyConsumed'
        (Get-UseOutcome $root ('b' * 64)) | Should -BeExactly 'AlreadyConsumed'
        [System.IO.File]::ReadAllText((Join-Path $dir "$($script:Sha).json")) | Should -BeExactly 'foreign'
        ([System.IO.FileInfo]::new((Join-Path $dir "$('b' * 64).json"))).Length | Should -Be 0
    }

    It 'an entry held open by another consumer right now is AlreadyConsumed (it is being consumed)' {
        $root = New-HostRoot
        $dir = Join-Path $root 'approvals\consumed'
        [void][System.IO.Directory]::CreateDirectory($dir)
        $holder = [System.IO.FileStream]::new((Join-Path $dir "$($script:Sha).json"), [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'AlreadyConsumed' }
        finally { $holder.Dispose() }
    }

    It 'a directory at the entry path is a LedgerFailure and consumes nothing' {
        $root = New-HostRoot
        [void][System.IO.Directory]::CreateDirectory((Join-Path $root "approvals\consumed\$($script:Sha).json"))
        (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'LedgerFailure'
        Test-LedgerExists $root $script:Sha | Should -BeFalse
    }

    It 'refuses bad arguments as argument exceptions and creates nothing: <Name>' -ForEach @(
        @{ Name = 'a bad subject'; Over = @{ Subject = 'bogus' } }
        @{ Name = 'an upper-case attempt id'; Over = @{ AttemptId = 'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE' } }
        @{ Name = 'the nil attempt id'; Over = @{ AttemptId = '00000000-0000-0000-0000-000000000000' } }
        @{ Name = 'epoch 0'; Over = @{ Epoch = [long]0 } }
        @{ Name = 'epoch 2^53 + 1'; Over = @{ Epoch = [long]9007199254740993 } }
        @{ Name = 'an empty consumer id'; Over = @{ ConsumerId = ' ' } }
        @{ Name = 'a consumer id of 129 characters'; Over = @{ ConsumerId = ('c' * 129) } }
        @{ Name = 'a non-ASCII consumer id'; Over = @{ ConsumerId = ('c' + [char]0x00E9) } }
        @{ Name = 'a negative clock'; Over = @{ NowUtcEpoch = [long]-1 } }
        @{ Name = 'an upper-case digest'; Over = @{ ApprovalSha256 = ('A' * 64) } }
    ) {
        $root = New-HostRoot
        $digest = if ($Over.ContainsKey('ApprovalSha256')) { $Over['ApprovalSha256'] } else { $script:Sha }
        (Get-UseOutcome $root $digest $Over) | Should -BeExactly 'ArgumentException'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'refuses a root that is not a canonical local directory: <Name>' -ForEach @(
        @{ Name = 'a relative path'; Root = 'relative\root' }
        @{ Name = 'a path with an 8.3 style segment'; Root = 'C:\ctsS14-NOPE~1\x' }
        @{ Name = 'a path with a dot segment'; Root = 'C:\ctsS14-nope\..\x' }
        @{ Name = 'a UNC path'; Root = '\\server\share\x' }
        @{ Name = 'a path with an alternate data stream'; Root = 'C:\ctsS14-nope:stream' }
    ) {
        (Get-UseOutcome $Root $script:Sha) | Should -BeExactly 'ArgumentException'
    }

    It 'a root that does not exist consumes nothing and is not reported as a consumed approval' {
        $missing = Join-Path $script:Scratch 'no-such-root'
        $thrown = Get-Thrown { param($r, $d) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId ([guid]::NewGuid().ToString('D')) -Epoch 1 -ConsumerId 'c' -NowUtcEpoch 1 } @($missing, $script:Sha)
        $thrown | Should -Not -BeNullOrEmpty
        (Get-Outcome $thrown) | Should -Not -BeExactly 'AlreadyConsumed'
        [System.IO.Directory]::Exists($missing) | Should -BeFalse
    }
}

Describe 'approval ledger: reparse points and a failure after creation' -Tag 'S14', 'S14Approval' {
    It 'refuses a junction at approvals and writes nothing into its target' {
        $root = New-HostRoot
        $target = Join-Path $script:Scratch ('target-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Junction (Join-Path $root 'approvals') $target
        try {
            $thrown = Get-Thrown { param($r, $d) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId ([guid]::NewGuid().ToString('D')) -Epoch 1 -ConsumerId 'c' -NowUtcEpoch 1 } @($root, $script:Sha)
            $thrown | Should -BeOfType ([System.InvalidOperationException])
            $thrown.Message | Should -Match 'reparse point'
            @(Get-ChildItem -LiteralPath $target -Force).Count | Should -Be 0
            Test-LedgerExists $root $script:Sha | Should -BeFalse
        }
        finally { Remove-Junction (Join-Path $root 'approvals') }
    }

    It 'refuses a junction at consumed and writes nothing into its target' {
        $root = New-HostRoot
        [void][System.IO.Directory]::CreateDirectory((Join-Path $root 'approvals'))
        $target = Join-Path $script:Scratch ('target-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Junction (Join-Path $root 'approvals\consumed') $target
        try {
            (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'LedgerPath'
            @(Get-ChildItem -LiteralPath $target -Force).Count | Should -Be 0
        }
        finally { Remove-Junction (Join-Path $root 'approvals\consumed') }
    }

    It 'refuses a root that is itself a junction and a root below a junction' {
        $real = Join-Path $script:Scratch ('real-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $inner = Join-Path $real 'inner'
        [void][System.IO.Directory]::CreateDirectory($inner)
        $link = Join-Path $script:Scratch ('link-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Junction $link $real
        try {
            (Get-UseOutcome $link $script:Sha) | Should -BeExactly 'LedgerPath'
            (Get-UseOutcome (Join-Path $link 'inner') $script:Sha) | Should -BeExactly 'LedgerPath'
            [System.IO.Directory]::Exists((Join-Path $real 'approvals')) | Should -BeFalse
            [System.IO.Directory]::Exists((Join-Path $inner 'approvals')) | Should -BeFalse
        }
        finally { Remove-Junction $link }
    }

    It 'Test-CtsApprovalConsumed and Get-CtsApprovalLedgerPath fail closed on a junction instead of answering false' {
        $root = New-HostRoot
        $target = Join-Path $script:Scratch ('target-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Junction (Join-Path $root 'approvals') $target
        try {
            (Get-InLabOutcome { param($r, $d) Test-CtsApprovalConsumed -HostLabRoot $r -ApprovalSha256 $d } @($root, $script:Sha)) | Should -BeExactly 'LedgerPath'
            (Get-InLabOutcome { param($r, $d) Get-CtsApprovalLedgerPath -HostLabRoot $r -ApprovalSha256 $d } @($root, $script:Sha)) | Should -BeExactly 'LedgerPath'
        }
        finally { Remove-Junction (Join-Path $root 'approvals') }
    }

    It 'a handle that lands somewhere else than the checked path is LedgerPath, the diverted file is removed and nothing is consumed' {
        $root = New-HostRoot
        $consumed = Join-Path $root 'approvals\consumed'
        [void][System.IO.Directory]::CreateDirectory($consumed)
        $link = Join-Path $root 'diverted'
        New-Junction $link $consumed
        try {
            $script:RealLedgerPath = Invoke-InLab { ${function:Get-CtsApprovalLedgerPath} }
            $script:LedgerCalls = 0
            $script:LinkPath = $link
            Mock -ModuleName CtsReliability Get-CtsApprovalLedgerPath {
                $script:LedgerCalls++
                if ($script:LedgerCalls -eq 1) { & $script:RealLedgerPath -HostLabRoot $HostLabRoot -ApprovalSha256 $ApprovalSha256 }
                else { Join-Path $script:LinkPath "$ApprovalSha256.json" }
            }
            (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'LedgerPath'
            $script:LedgerCalls | Should -Be 2 -Because 'the path is checked again after the directories are created'
            Test-LedgerExists $root $script:Sha | Should -BeFalse
            @(Get-ChildItem -LiteralPath $consumed -Force).Count | Should -Be 0
        }
        finally { Remove-Junction $link }
    }

    It 'a failure after the entry exists is LedgerWriteFailed: the file stays, the approval is consumed, the outcome is Unknown and nothing retries' {
        $root = New-HostRoot
        Mock -ModuleName CtsReliability Initialize-CtsPinnedFileNative { throw 'the native helper is not available' }
        $thrown = Get-Thrown { param($r, $d) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId ([guid]::NewGuid().ToString('D')) -Epoch 1 -ConsumerId 'c' -NowUtcEpoch 1 } @($root, $script:Sha)
        (Get-Outcome $thrown) | Should -BeExactly 'LedgerWriteFailed'
        $thrown.Message | Should -Match 'consumed'
        $thrown.Message | Should -Match 'Unknown'
        Test-LedgerExists $root $script:Sha | Should -BeTrue
        (Invoke-InLab { param($r, $d) Test-CtsApprovalConsumed -HostLabRoot $r -ApprovalSha256 $d } @($root, $script:Sha)) | Should -BeTrue
        Should -Invoke -ModuleName CtsReliability Initialize-CtsPinnedFileNative -Times 1 -Exactly
        (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'AlreadyConsumed'
        Should -Invoke -ModuleName CtsReliability Initialize-CtsPinnedFileNative -Times 1 -Exactly
    }

    It 'the entry is held exclusively while it is created and written: no other handle can open it (FileShare.None)' {
        $root = New-HostRoot
        $script:ProbeRoot = $root
        $script:ShareProbe = 'not run'
        Mock -ModuleName CtsReliability Initialize-CtsPinnedFileNative {
            $file = @(Get-ChildItem -LiteralPath (Join-Path $script:ProbeRoot 'approvals\consumed') -File)[0].FullName
            try { $other = [System.IO.File]::Open($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite); $other.Dispose(); $script:ShareProbe = 'opened' }
            catch { $script:ShareProbe = $_.Exception.GetBaseException().GetType().Name }
            throw 'stop after the probe'
        }
        (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'LedgerWriteFailed'
        $script:ShareProbe | Should -BeExactly 'IOException'
    }

    It 'consume-then-crash through Use-CtsApprovalEnvelope: the verified envelope cannot be used again' {
        $root = New-HostRoot
        $envelope = New-Env
        Mock -ModuleName CtsReliability Initialize-CtsPinnedFileNative { throw 'the native helper is not available' }
        $a = @{ Envelope = $envelope; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1'; HostLabRoot = $root; ConsumerId = 'consumer-1'; NowUtcEpoch = $script:Now }
        (Get-InLabOutcome { param($a) Use-CtsApprovalEnvelope @a } @(, $a)) | Should -BeExactly 'LedgerWriteFailed'
        Test-LedgerExists $root $script:Sha | Should -BeTrue
        (Get-InLabOutcome { param($a) Use-CtsApprovalEnvelope @a } @(, $a)) | Should -BeExactly 'AlreadyConsumed'
        $a['Envelope'] = New-Env
        (Get-InLabOutcome { param($a) Use-CtsApprovalEnvelope @a } @(, $a)) | Should -BeExactly 'AlreadyConsumed' -Because 'a fresh envelope under a new attemptId is the same digest'
    }
}

Describe 'approval ledger: concurrent consumers in separate processes' -Tag 'S14', 'S14Approval', 'S14Concurrency' {
    It 'exactly one of five real processes consumes each of three digests; the others get AlreadyConsumed' {
        $out = Join-Path $script:Scratch ('race-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][System.IO.Directory]::CreateDirectory($out)
        $root = New-HostRoot
        $childScript = Join-Path $out 'child.ps1'
        $childText = @'
param([string]$Module, [string]$Root, [string]$Out, [int]$Index, [string]$Digests)
$ErrorActionPreference = 'Stop'
try {
    Import-Module $Module -Force
    $m = Get-Module CtsReliability
    & $m { Initialize-CtsPinnedFileNative }
    [System.IO.File]::WriteAllText((Join-Path $Out "ready-$Index"), 'x')
    $go = Join-Path $Out 'go'
    $deadline = [DateTime]::UtcNow.AddSeconds(180)
    while (-not [System.IO.File]::Exists($go)) { if ([DateTime]::UtcNow -gt $deadline) { throw 'no go signal' }; [System.Threading.Thread]::Sleep(1) }
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($d in ($Digests -split ',')) {
        try {
            $null = & $m { param($r, $d, $i) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId ([guid]::NewGuid().ToString('D')) -Epoch 1 -ConsumerId "consumer-$i" -NowUtcEpoch 100 } $Root $d $Index
            $lines.Add("$d WIN")
        }
        catch {
            $code = if ($_.Exception.Data.Contains('Code')) { [string]$_.Exception.Data['Code'] } else { 'EXC ' + $_.Exception.GetType().Name + ' ' + $_.Exception.Message }
            $lines.Add("$d $code")
        }
    }
    [System.IO.File]::WriteAllLines((Join-Path $Out "result-$Index.txt"), $lines.ToArray())
}
catch {
    [System.IO.File]::WriteAllText((Join-Path $Out "error-$Index.txt"), $_.Exception.ToString())
    exit 1
}
'@
        [System.IO.File]::WriteAllText($childScript, $childText, [System.Text.UTF8Encoding]::new($false))
        $digests = @(('1' * 64), ('2' * 64), ('3' * 64))
        $exe = (Get-Process -Id $PID).Path
        $module = Join-Path $script:Root 'CtsReliability.psm1'
        $processes = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()
        try {
            foreach ($index in 1..5) {
                $argumentList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$childScript`"", "`"$module`"", "`"$root`"", "`"$out`"", "$index", ($digests -join ','))
                $processes.Add((Start-Process -FilePath $exe -ArgumentList $argumentList -PassThru -WindowStyle Hidden))
            }
            $deadline = [DateTime]::UtcNow.AddSeconds(180)
            while (@(Get-ChildItem -LiteralPath $out -Filter 'ready-*').Count -lt 5) {
                if ([DateTime]::UtcNow -gt $deadline) { throw 'The child processes did not become ready in time.' }
                if (@(Get-ChildItem -LiteralPath $out -Filter 'error-*').Count -gt 0) { throw ('A child failed: ' + [System.IO.File]::ReadAllText((Get-ChildItem -LiteralPath $out -Filter 'error-*')[0].FullName)) }
                Start-Sleep -Milliseconds 100
            }
            [System.IO.File]::WriteAllText((Join-Path $out 'go'), 'go')
            foreach ($process in $processes) { if (-not $process.WaitForExit(180000)) { throw 'A child process did not finish.' } }
        }
        finally { foreach ($process in $processes) { if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force } } }
        @(Get-ChildItem -LiteralPath $out -Filter 'error-*').Count | Should -Be 0
        $results = @{}
        foreach ($i in 1..5) { $results[$i] = @([System.IO.File]::ReadAllLines((Join-Path $out "result-$i.txt"))) }
        foreach ($digest in $digests) {
            $outcomes = @(foreach ($i in 1..5) { ($results[$i] | Where-Object { $_.StartsWith($digest + ' ') }) -replace '^[0-9a-f]{64} ', '' })
            @($outcomes).Count | Should -Be 5
            @($outcomes | Where-Object { $_ -ceq 'WIN' }).Count | Should -Be 1 -Because "digest $digest outcomes: $($outcomes -join ', ')"
            @($outcomes | Where-Object { $_ -ceq 'AlreadyConsumed' }).Count | Should -Be 4 -Because "digest $digest outcomes: $($outcomes -join ', ')"
            $winners = @(1..5 | Where-Object { @($results[$_] | Where-Object { $_ -ceq "$digest WIN" }).Count -eq 1 })
            $winners.Count | Should -Be 1
            $content = [System.IO.File]::ReadAllText((Get-LedgerFile $root $digest))
            $record = $content | ConvertFrom-Json
            $record.consumerId | Should -BeExactly ('consumer-' + $winners[0]) -Because 'the record is the winner''s own, complete and not interleaved'
            $record.approvalSha256 | Should -BeExactly $digest
            $content | Should -Match '^\{.*\}\n$'
        }
        @(Get-ChildItem -LiteralPath (Join-Path $root 'approvals\consumed') -File).Count | Should -Be 3
    }
}

Describe 'approval ledger: verify then consume' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        function Invoke-Use($Envelope, [string]$Root, [hashtable]$Over = @{}) {
            $a = @{ Envelope = $Envelope; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1'; HostLabRoot = $Root; ConsumerId = 'consumer-1'; NowUtcEpoch = $script:Now }
            foreach ($key in $Over.Keys) { $a[$key] = $Over[$key] }
            return (Invoke-InLab { param($a) Use-CtsApprovalEnvelope @a } @(, $a))
        }
        function Get-UseEnvelopeOutcome($Envelope, [string]$Root, [hashtable]$Over = @{}) {
            try { $null = Invoke-Use $Envelope $Root $Over } catch { return (Get-Outcome $_.Exception) }
            return 'None'
        }
    }

    It 'consumes a valid envelope once: the record carries its digest, subject, attempt, epoch, consumer and the clock' {
        $root = New-HostRoot
        $envelope = New-Env
        $record = Invoke-Use $envelope $root
        $record.ApprovalSha256 | Should -BeExactly $script:Sha
        $record.AttemptId | Should -BeExactly $envelope['attemptId']
        $record.ConsumedUtcEpoch | Should -Be $script:Now
        $text = [System.IO.File]::ReadAllText((Get-LedgerFile $root $script:Sha))
        $text | Should -BeExactly ('{"approvalSha256":"' + $script:Sha + '","attemptId":"' + $envelope['attemptId'] + '","consumedUtcEpoch":' + $script:Now + ',"consumerId":"consumer-1","epoch":7,"schema":"ctsReliability.approvalConsumption/1","subject":"run"}' + "`n")
    }

    It 'the same envelope, and a new envelope under a new attemptId for the same digest, cannot be used again' {
        $root = New-HostRoot
        $envelope = New-Env
        $null = Invoke-Use $envelope $root
        Get-UseEnvelopeOutcome $envelope $root | Should -BeExactly 'AlreadyConsumed'
        Get-UseEnvelopeOutcome (New-Env) $root | Should -BeExactly 'AlreadyConsumed'
        Get-UseEnvelopeOutcome (New-Env @{ NotBeforeUtc = [long]($script:Now - 50); NotAfterUtc = [long]($script:Now + 50) }) $root | Should -BeExactly 'AlreadyConsumed'
    }

    It 'a refused envelope consumes nothing and does not even create the ledger directories: <Case>' -ForEach @(
        @{ Case = 'a bad signature'; Code = 'Signature'; Make = { $e = Copy-TestDeep (New-Env); $e['epoch'] = [long]8; $e }; Over = @{} }
        @{ Case = 'another subject'; Code = 'Subject'; Make = { New-Env }; Over = @{ ExpectedSubject = 'firewall' } }
        @{ Case = 'another digest'; Code = 'Digest'; Make = { New-Env }; Over = @{ ExpectedApprovalSha256 = ('e' * 64) } }
        @{ Case = 'another epoch'; Code = 'Epoch'; Make = { New-Env @{ Epoch = [long]6 } }; Over = @{} }
        @{ Case = 'another endpoint'; Code = 'Endpoint'; Make = { New-Env }; Over = @{ ExpectedEndpoint = [ordered]@{ vmId = 'x'; guestName = 'ctsRel-A'; hostMachineId = 'HOST-1' } } }
        @{ Case = 'another machine'; Code = 'Machine'; Make = { New-Env }; Over = @{ MachineId = 'HOST-2' } }
        @{ Case = 'an expired window'; Code = 'Expired'; Make = { New-Env }; Over = @{ NowUtcEpoch = [long]1900000500 } }
        @{ Case = 'a window not yet open'; Code = 'NotYetValid'; Make = { New-Env }; Over = @{ NowUtcEpoch = [long]1899999899 } }
        @{ Case = 'an unenrolled authority'; Code = 'Authority'; Make = { New-Env }; Over = @{ EnrolledAuthorities = @() } }
        @{ Case = 'an embedded key member'; Code = 'Shape'; Make = { $e = Copy-TestDeep (New-Env); $e['publicKey'] = 'x'; $e }; Over = @{} }
    ) {
        $root = New-HostRoot
        $envelope = & $Make
        Get-UseEnvelopeOutcome $envelope $root $Over | Should -BeExactly $Code
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
        Test-LedgerExists $root $script:Sha | Should -BeFalse
        Get-UseEnvelopeOutcome (New-Env) $root | Should -BeExactly 'None' -Because 'the envelope is still usable after a refusal that consumed nothing'
    }

    It 'consumes with the injected clock and records it' {
        $root = New-HostRoot
        $envelope = New-Env
        $record = Invoke-Use $envelope $root @{ NowUtcEpoch = [long]($script:Now + 7) }
        $record.ConsumedUtcEpoch | Should -Be ($script:Now + 7)
    }
}

Describe 'scenario plan gate and approval digests' -Tag 'S14', 'S14Approval' {
    It 'the plan from the translator has the four approvals and no blockers (control for the gate tests)' {
        @($script:Plan['blockers']).Count | Should -Be 0
        @($script:Plan['approvals']['required'] | ForEach-Object { $_['subject'] }) -join ',' | Should -BeExactly 'run,networkApply,firewall,binary'
    }

    It 'the <PlanSubject> subject digest and approval digest the gate recomputes equal an independent recompute of the plan body' -ForEach @(
        @{ PlanSubject = 'run' }, @{ PlanSubject = 'networkApply' }, @{ PlanSubject = 'firewall' }, @{ PlanSubject = 'binary' }
    ) {
        $entry = Get-PlanEntry $script:Plan $PlanSubject
        $recomputed = Invoke-InLab { param($p, $s) Get-CtsApprovalPlanPreimageSha256 -Plan $p -PlanSubject $s -PlanSha256 $p['planSha256'] } @($script:Plan, $PlanSubject)
        $recomputed.SubjectDigest | Should -BeExactly (Get-GoldenSubjectDigest $script:Plan $PlanSubject)
        $recomputed.ApprovalSha256 | Should -BeExactly (Get-GoldenApprovalSha $script:Plan $PlanSubject)
        $recomputed.SubjectDigest | Should -BeExactly $entry['subjectDigest']
        $recomputed.ApprovalSha256 | Should -BeExactly $entry['approvalSha256']
        $recomputed.ApprovalSha256 | Should -Not -BeExactly $recomputed.SubjectDigest
    }

    It 'the firewall subject digest is the rule-set hash the translator stored and equals the independent hash of the rules' {
        $stored = [string]$script:Plan['setup']['firewall']['ruleSetSha256']
        $stored | Should -BeExactly (Get-CanonSha $script:Plan['setup']['firewall']['rules'])
        (Invoke-InLab { param($p, $s) Get-CtsApprovalPlanPreimageSha256 -Plan $p -PlanSubject $s -PlanSha256 $p['planSha256'] } @($script:Plan, 'firewall')).SubjectDigest | Should -BeExactly $stored
    }

    It 'the planSha256 equals the independent hash of the plan without approvals and planSha256' {
        $core = [ordered]@{}
        foreach ($key in $script:Plan.Keys) { if ($key -cne 'approvals' -and $key -cne 'planSha256') { $core[$key] = $script:Plan[$key] } }
        Get-CanonSha $core | Should -BeExactly $script:Plan['planSha256']
    }

    It 'returns the matching entry for <Subject> (binaryStage maps to the plan binary subject)' -ForEach @(
        @{ Subject = 'run'; PlanSubject = 'run' }, @{ Subject = 'networkApply'; PlanSubject = 'networkApply' }, @{ Subject = 'firewall'; PlanSubject = 'firewall' }, @{ Subject = 'binaryStage'; PlanSubject = 'binary' }
    ) {
        $entry = Invoke-InLab { param($p, $s) Assert-CtsApprovalPlanUsable -ScenarioPlan $p -Subject $s } @($script:Plan, $Subject)
        $entry.Subject | Should -BeExactly $Subject
        $entry.PlanSubject | Should -BeExactly $PlanSubject
        $entry.PlanSha256 | Should -BeExactly $script:Plan['planSha256']
        $entry.ApprovalSha256 | Should -BeExactly (Get-PlanEntry $script:Plan $PlanSubject)['approvalSha256']
        $entry.SubjectDigest | Should -BeExactly (Get-PlanEntry $script:Plan $PlanSubject)['subjectDigest']
    }

    It 'refuses a subject with no plan entry as an argument exception: <Subject>' -ForEach @(
        @{ Subject = 'cleanup' }, @{ Subject = 'enrollment' }, @{ Subject = 'bogus' }, @{ Subject = 'binary' }
    ) {
        Get-PlanOutcome $script:Plan $Subject | Should -BeExactly 'ArgumentException'
    }

    It 'a plan with blockers is PlanBlocked for every subject, even though its approvals are empty (blockers are checked first)' -ForEach $script:Subjects {
        if ($Subject -ceq 'cleanup' -or $Subject -ceq 'enrollment') { Set-ItResult -Skipped -Because 'no plan entry'; return }
        @($script:BlockedPlan['blockers']).Count | Should -BeGreaterThan 0
        @($script:BlockedPlan['approvals']['required']).Count | Should -Be 0
        Get-PlanOutcome $script:BlockedPlan $Subject | Should -BeExactly 'PlanBlocked'
    }

    It 'a plan whose blockers are non-empty is PlanBlocked even when its approvals are present and consistent' {
        $plan = New-SealedPlan { param($p) $p['blockers'] = @([ordered]@{ id = 'open-1'; note = 'x' }) }
        @($plan['approvals']['required']).Count | Should -Be 4
        Get-PlanOutcome $plan 'run' | Should -BeExactly 'PlanBlocked'
    }

    It 'fails closed on a blockers member that is not an empty array: <Name>' -ForEach @(
        @{ Name = 'a text'; Value = 'none'; Code = 'PlanBlocked' }
        @{ Name = 'null'; Value = $null; Code = 'PlanBlocked' }
        @{ Name = 'a one item array'; Value = @('x'); Code = 'PlanBlocked' }
        @{ Name = 'an object'; Value = ([ordered]@{ a = 1 }); Code = 'PlanBlocked' }
    ) {
        $plan = Copy-TestDeep $script:Plan
        $plan['blockers'] = $Value
        Get-PlanOutcome $plan 'run' | Should -BeExactly $Code
    }

    It 'a plan without a blockers member is refused (it cannot be shown to have none)' {
        $plan = Copy-TestDeep $script:Plan
        $plan.Remove('blockers')
        Get-PlanOutcome $plan 'run' | Should -BeExactly 'PlanMismatch'
    }

    It 'a plan with no approvals to give is PlanNoApprovals: <Name>' -ForEach @(
        @{ Name = 'an empty required list'; Edit = { param($p) $p['approvals']['required'] = @() } }
        @{ Name = 'a null required list'; Edit = { param($p) $p['approvals']['required'] = $null } }
        @{ Name = 'a text required list'; Edit = { param($p) $p['approvals']['required'] = 'run' } }
        @{ Name = 'no required member'; Edit = { param($p) $p['approvals'].Remove('required') } }
    ) {
        $plan = Copy-TestDeep $script:Plan
        & $Edit $plan
        Get-PlanOutcome $plan 'run' | Should -BeExactly 'PlanNoApprovals'
        (Get-Thrown { param($p, $s) Assert-CtsApprovalPlanUsable -ScenarioPlan $p -Subject $s } @($plan, 'run')).Message | Should -Match 'no approvals to give'
    }

    It 'a missing or doubled entry for the subject is PlanNoApprovals' {
        $missing = Copy-TestDeep $script:Plan
        $missing['approvals']['required'] = @($missing['approvals']['required'] | Where-Object { $_['subject'] -cne 'binary' })
        Get-PlanOutcome $missing 'binaryStage' | Should -BeExactly 'PlanNoApprovals'
        Get-PlanOutcome $missing 'run' | Should -BeExactly 'None'
        $doubled = Copy-TestDeep $script:Plan
        $doubled['approvals']['required'] = @($doubled['approvals']['required']) + @(Copy-TestDeep (Get-PlanEntry $script:Plan 'run'))
        Get-PlanOutcome $doubled 'run' | Should -BeExactly 'PlanNoApprovals'
        Get-PlanOutcome $doubled 'firewall' | Should -BeExactly 'None'
    }

    It 'a plan with a missing member is refused as PlanMismatch: <Member>' -ForEach @(
        @{ Member = 'identity' }, @{ Member = 'setup' }, @{ Member = 'run' }, @{ Member = 'approvals' }, @{ Member = 'planSha256' }
    ) {
        $plan = Copy-TestDeep $script:Plan
        $plan.Remove($Member)
        Get-PlanOutcome $plan 'run' | Should -BeExactly 'PlanMismatch'
    }

    It 'a planSha256 that is not 64 lower-case hex is PlanMismatch: <Value>' -ForEach @(
        @{ Value = 'abc' }, @{ Value = $null }, @{ Value = 5 }
    ) {
        $plan = Copy-TestDeep $script:Plan
        $plan['planSha256'] = $Value
        Get-PlanOutcome $plan 'run' | Should -BeExactly 'PlanMismatch'
    }

    It 'a plan whose planSha256 is the upper-case form of the real one is PlanMismatch' {
        $plan = Copy-TestDeep $script:Plan
        $plan['planSha256'] = $plan['planSha256'].ToUpperInvariant()
        Get-PlanOutcome $plan 'run' | Should -BeExactly 'PlanMismatch'
    }

    It 'a mutated plan that keeps the old planSha256 and approvals is PlanMismatch for every subject: <Name>' -ForEach @(
        @{ Name = 'a larger watchdog'; Edit = { param($p) $p['run']['watchdog']['watchdogMs'] = [long]$p['run']['watchdog']['watchdogMs'] + 1 } }
        @{ Name = 'another run id'; Edit = { param($p) $p['identity']['runId'] = 'run-0002' } }
        @{ Name = 'another binary hash'; Edit = { param($p) $p['identity']['binary']['sha256'] = ('b' * 64) } }
        @{ Name = 'another architecture'; Edit = { param($p) $p['identity']['architecture'] = 'arm64' } }
        @{ Name = 'another address plan'; Edit = { param($p) $p['identity']['addressPlanSha256'] = ('c' * 64) } }
        @{ Name = 'another network setup'; Edit = { param($p) $p['setup']['network'] = [ordered]@{ changed = $true } } }
        @{ Name = 'another firewall rule set hash'; Edit = { param($p) $p['setup']['firewall']['ruleSetSha256'] = ('d' * 64) } }
        @{ Name = 'a changed topology'; Edit = { param($p) $p['topology'] = [ordered]@{ changed = $true } } }
    ) {
        $plan = Copy-TestDeep $script:Plan
        & $Edit $plan
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binaryStage') { Get-PlanOutcome $plan $subject | Should -BeExactly 'PlanMismatch' }
    }

    It 'a mutated plan with a recomputed planSha256 but another plan''s approval entries is PlanMismatch for every subject' {
        $plan = Copy-TestDeep $script:Plan
        $plan['run']['watchdog']['watchdogMs'] = [long]$plan['run']['watchdog']['watchdogMs'] + 1
        $core = [ordered]@{}
        foreach ($key in $plan.Keys) { if ($key -cne 'approvals' -and $key -cne 'planSha256') { $core[$key] = $plan[$key] } }
        $plan['planSha256'] = Get-CanonSha $core
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binaryStage') { Get-PlanOutcome $plan $subject | Should -BeExactly 'PlanMismatch' }
    }

    It 'a plan that reuses the approvals of a different plan (same shape, another run id) is PlanMismatch for every subject' {
        $plan = Copy-TestDeep $script:Plan2
        $plan['approvals'] = Copy-TestDeep $script:Plan['approvals']
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binaryStage') { Get-PlanOutcome $plan $subject | Should -BeExactly 'PlanMismatch' }
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binaryStage') { Get-PlanOutcome $script:Plan2 $subject | Should -BeExactly 'None' -Because 'the second plan is usable on its own' }
        (Get-PlanEntry $script:Plan2 'run')['approvalSha256'] | Should -Not -BeExactly (Get-PlanEntry $script:Plan 'run')['approvalSha256']
    }

    It 'a tampered approval entry is PlanMismatch: <Name>' -ForEach @(
        @{ Name = 'approvalSha256 flipped'; Edit = { param($e) $e['approvalSha256'] = ('f' * 64) } }
        @{ Name = 'approvalSha256 of another subject'; Edit = { param($e) $e['approvalSha256'] = $e['subjectDigest'] } }
        @{ Name = 'subjectDigest flipped'; Edit = { param($e) $e['subjectDigest'] = ('f' * 64) } }
        @{ Name = 'approvalSha256 upper case'; Edit = { param($e) $e['approvalSha256'] = ([string]$e['approvalSha256']).ToUpperInvariant() } }
        @{ Name = 'approvalSha256 missing'; Edit = { param($e) $e.Remove('approvalSha256') } }
    ) {
        $plan = Copy-TestDeep $script:Plan
        & $Edit (Get-PlanEntry $plan 'firewall')
        Get-PlanOutcome $plan 'firewall' | Should -BeExactly 'PlanMismatch'
        Get-PlanOutcome $plan 'run' | Should -BeExactly 'None' -Because 'the other entries are intact'
    }

    It 'a plan sealed again after a legitimate edit is usable and its digests are the independent golden ones (control)' {
        $plan = New-SealedPlan { param($p) $p['run']['watchdog']['watchdogMs'] = [long]$p['run']['watchdog']['watchdogMs'] + 1 }
        $plan['planSha256'] | Should -Not -BeExactly $script:Plan['planSha256']
        foreach ($subject in 'run', 'networkApply', 'firewall', 'binaryStage') { Get-PlanOutcome $plan $subject | Should -BeExactly 'None' }
        (Invoke-InLab { param($p) Assert-CtsApprovalPlanUsable -ScenarioPlan $p -Subject 'run' } @(, $plan)).ApprovalSha256 | Should -BeExactly (Get-GoldenApprovalSha $plan 'run')
    }

    It 'a plan given as a custom object loaded from JSON is accepted with the same digests as the table form: <Subject>' -ForEach @(
        @{ Subject = 'run' }, @{ Subject = 'networkApply' }, @{ Subject = 'firewall' }, @{ Subject = 'binaryStage' }
    ) {
        $tree = $script:Plan | ConvertTo-Json -Depth 50 -Compress | ConvertFrom-Json
        $tree | Should -BeOfType ([System.Management.Automation.PSCustomObject])
        Get-PlanOutcome $tree $Subject | Should -BeExactly 'None'
        $fromTree = Invoke-InLab { param($p, $s) Assert-CtsApprovalPlanUsable -ScenarioPlan $p -Subject $s } @($tree, $Subject)
        $fromTable = Invoke-InLab { param($p, $s) Assert-CtsApprovalPlanUsable -ScenarioPlan $p -Subject $s } @($script:Plan, $Subject)
        $fromTree.ApprovalSha256 | Should -BeExactly $fromTable.ApprovalSha256
        $fromTree.SubjectDigest | Should -BeExactly $fromTable.SubjectDigest
        $fromTree.PlanSha256 | Should -BeExactly $fromTable.PlanSha256
        $preimage = Invoke-InLab { param($p, $s) Get-CtsApprovalPlanPreimageSha256 -Plan $p -PlanSubject $s -PlanSha256 $p['planSha256'] } @($script:Plan, $(if ($Subject -ceq 'binaryStage') { 'binary' } else { $Subject }))
        $fromTree.ApprovalSha256 | Should -BeExactly $preimage.ApprovalSha256
    }

    It 'a custom object plan that was tampered after sealing is still PlanMismatch (the object form is no way around the digests)' {
        $tree = $script:Plan | ConvertTo-Json -Depth 50 -Compress | ConvertFrom-Json
        $tree.run.watchdog.watchdogMs = [long]$tree.run.watchdog.watchdogMs + 1
        Get-PlanOutcome $tree 'run' | Should -BeExactly 'PlanMismatch'
        $blocked = $script:Plan | ConvertTo-Json -Depth 50 -Compress | ConvertFrom-Json
        $blocked.blockers = @([pscustomobject]@{ id = 'x' })
        Get-PlanOutcome $blocked 'run' | Should -BeExactly 'PlanBlocked'
    }
}

Describe 'expected approval digest' -Tag 'S14', 'S14Approval' {
    It 'is the plan entry digest for run, firewall and binaryStage' -ForEach @(
        @{ Subject = 'run'; PlanSubject = 'run' }, @{ Subject = 'firewall'; PlanSubject = 'firewall' }, @{ Subject = 'binaryStage'; PlanSubject = 'binary' }
    ) {
        (Invoke-InLab { param($s, $p) Get-CtsExpectedApprovalSha256 -Subject $s -ScenarioPlan $p } @($Subject, $script:Plan)) | Should -BeExactly (Get-GoldenApprovalSha $script:Plan $PlanSubject)
    }

    It 'accepts no caller-supplied operation digest (there is no OperationSha256 parameter)' {
        (Invoke-InLab { (Get-Command Get-CtsExpectedApprovalSha256).Parameters.Keys }) | Should -Not -Contain 'OperationSha256'
    }

    It 'refuses a missing plan, an unknown subject and a networkApply request without an apply plan' {
        (Get-InLabOutcome { Get-CtsExpectedApprovalSha256 -Subject 'run' }) | Should -BeExactly 'ArgumentException'
        (Get-InLabOutcome { Get-CtsExpectedApprovalSha256 -Subject 'bogus' }) | Should -BeExactly 'ArgumentException'
        (Get-InLabOutcome { param($p) Get-CtsExpectedApprovalSha256 -Subject 'networkApply' -ScenarioPlan $p } @(, $script:Plan)) | Should -BeExactly 'ArgumentException'
        (Get-InLabOutcome { param($p, $a) Get-CtsExpectedApprovalSha256 -Subject 'networkApply' -ScenarioPlan $p -ApplyPlan $a } @($script:Plan, (New-ApplyPlan))) | Should -BeExactly 'ArgumentException'
    }

    It 'a plan with blockers has no expected digest for any plan subject' -ForEach @(
        @{ Subject = 'run' }, @{ Subject = 'firewall' }, @{ Subject = 'binaryStage' }
    ) {
        (Get-InLabOutcome { param($s, $p) Get-CtsExpectedApprovalSha256 -Subject $s -ScenarioPlan $p } @($Subject, $script:BlockedPlan)) | Should -BeExactly 'PlanBlocked'
    }

    It 'networkApply is the binding digest of the apply plan, the plan file hash and the scenario plan' {
        $apply = New-ApplyPlan
        $expected = Invoke-InLab { param($p, $a, $f) Get-CtsExpectedApprovalSha256 -Subject 'networkApply' -ScenarioPlan $p -ApplyPlan $a -PlanFileSha256 $f } @($script:Plan, $apply, $script:FileSha)
        $expected | Should -BeExactly (Get-GoldenBinding $script:Plan $apply $script:FileSha)
    }
}

Describe 'approval subjects without an operation digest fail closed (SEC-S14-06): <Subject>' -Tag 'S14', 'S14Approval' -ForEach $script:RefusedSubjects {
    BeforeAll {
        $script:RefusedMessage = "Approval refused (Subject): The subject '$Subject' is not supported yet: no canonical operation digest is computed for it (SEC-S14-06)."
        function Assert-Refused($Exception) {
            $Exception | Should -BeOfType ([System.InvalidOperationException])
            $Exception.Data['Code'] | Should -BeExactly 'Subject'
            $Exception.Message | Should -BeExactly $script:RefusedMessage
        }
        function New-UseArguments($Envelope, [string]$Root) {
            @{
                Envelope = $Envelope; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = $Subject; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint
                MachineId = 'HOST-1'; NowUtcEpoch = $script:Now; HostLabRoot = $Root; ConsumerId = 'consumer-1'
            }
        }
    }

    It 'the envelope is still built, serialized and parsed' {
        $parsed = Invoke-InLab { param($j) ConvertFrom-CtsApprovalEnvelopeJson -Json $j } @(, (ConvertTo-EnvelopeText (New-Env @{ Subject = $Subject })))
        $parsed.subject | Should -BeExactly $Subject
    }

    It 'Get-CtsExpectedApprovalSha256 refuses it, with or without a plan' {
        Assert-Refused (Get-Thrown { param($s) Get-CtsExpectedApprovalSha256 -Subject $s } @(, $Subject))
        Assert-Refused (Get-Thrown { param($s, $p) Get-CtsExpectedApprovalSha256 -Subject $s -ScenarioPlan $p } @($Subject, $script:Plan))
    }

    It 'Assert-CtsApprovalEnvelope refuses a validly signed envelope' {
        $a = New-UseArguments (New-Env @{ Subject = $Subject }) 'unused'
        $a.Remove('HostLabRoot'); $a.Remove('ConsumerId')
        Assert-Refused (Get-Thrown { param($a) Assert-CtsApprovalEnvelope @a } @(, $a))
    }

    It 'Test-CtsApprovalEnvelope returns false with code Subject' {
        $a = New-UseArguments (New-Env @{ Subject = $Subject }) 'unused'
        $a.Remove('HostLabRoot'); $a.Remove('ConsumerId')
        (Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a } @(, $a)) | Should -BeFalse
        $detail = Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a -Detail } @(, $a)
        $detail.Valid | Should -BeFalse
        $detail.Code | Should -BeExactly 'Subject'
        $detail.Message | Should -BeExactly $script:RefusedMessage
        $detail.Verified | Should -BeNullOrEmpty
    }

    It 'Use-CtsApprovalEnvelope refuses it and creates no ledger directory or file' {
        $root = New-HostRoot
        $a = New-UseArguments (New-Env @{ Subject = $Subject }) $root
        Assert-Refused (Get-Thrown { param($a) Use-CtsApprovalEnvelope @a } @(, $a))
        @(Get-ChildItem -LiteralPath $root -Force).Count | Should -Be 0
    }

    It 'Use-CtsApprovalLedgerEntry refuses it before creating anything' {
        $root = New-HostRoot
        Assert-Refused (Get-Thrown { param($r, $d, $s) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject $s -AttemptId ([guid]::NewGuid().ToString('D')) -Epoch 7 -ConsumerId 'consumer-1' -NowUtcEpoch 1234 } @($root, $script:Sha, $Subject))
        @(Get-ChildItem -LiteralPath $root -Force).Count | Should -Be 0
    }
}

Describe 'network apply approval digest binds every input' -Tag 'S14', 'S14Approval' {
    It 'equals an independently computed golden digest (hand-written preimage, independent apply-plan hash)' {
        $script:BaseApply['applyPlanSha256'] | Should -MatchExactly '^[0-9a-f]{64}$'
        $script:BaseDigest | Should -BeExactly (Get-GoldenBinding $script:Plan $script:BaseApply $script:FileSha)
        $script:BaseDigest | Should -Not -BeExactly (Get-PlanEntry $script:Plan 'networkApply')['approvalSha256']
    }

    It 'the independent apply plan digest equals the product apply plan digest (the preimage layout is the one S6 mints)' {
        $recomputed = Invoke-InLab { param($a) Get-CtsApplyPlanSha256 -HostName $a['host'] -Vms $a['vms'] -Operations $a['operations'] -GuestSteps $a['guestSteps'] -AddressPlanSha256 $a['addressPlanSha256'] } @(, $script:BaseApply)
        $recomputed | Should -BeExactly $script:BaseApply['applyPlanSha256']
    }

    It 'flipping <Name> changes the digest and the new digest equals its own golden value' -ForEach @(
        @{ Name = 'the plan file hash'; Make = { @{ Scenario = $script:Plan; Apply = $script:BaseApply; File = (Get-TestSha256Hex (ConvertTo-TestUtf8 'other file bytes')) } } }
        @{ Name = 'the applyPlanSha256 (an operation changes)'; Make = { @{ Scenario = $script:Plan; Apply = (New-ApplyPlan @{ operations = @([ordered]@{ vm = 'ctsRel-A'; kind = 'Address'; before = @('fd00:1::3/64'); adds = @([ordered]@{ address = 'fd00:1::1'; prefixLength = 64 }); expected = @('fd00:1::1/64', 'fd00:1::3/64') }) }); File = $script:FileSha } } }
        @{ Name = 'the applyPlanSha256 (a VM id changes)'; Make = { @{ Scenario = $script:Plan; Apply = (New-ApplyPlan @{ vms = @([ordered]@{ name = 'ctsRel-A'; vmId = '00000000-0000-0000-0000-000000000009' }, [ordered]@{ name = 'ctsRel-B'; vmId = '00000000-0000-0000-0000-000000000002' }) }); File = $script:FileSha } } }
        @{ Name = 'the applyPlanSha256 (a guest step is added)'; Make = { @{ Scenario = $script:Plan; Apply = (New-ApplyPlan @{ guestSteps = @([ordered]@{ vm = 'ctsRel-B'; kind = 'RemoteAccess'; dependentsToStop = @() }) }); File = $script:FileSha } } }
        @{ Name = 'the address family'; Make = { @{ Scenario = $script:Plan; Apply = (New-ApplyPlan @{ addressFamily = 'IPv4' }); File = $script:FileSha } } }
        @{ Name = 'the host'; Make = { @{ Scenario = $script:Plan; Apply = (New-ApplyPlan @{ host = 'HOST-2' }); File = $script:FileSha } } }
        @{ Name = 'the labId (apply plan and scenario plan agree on the new lab)'; Make = {
                @{ Scenario = (New-SealedPlan { param($p) $p['identity']['labId'] = 'ctsrel-v2' }); Apply = (New-ApplyPlan @{ labId = 'ctsrel-v2' }); File = $script:FileSha }
            }
        }
        @{ Name = 'the addressPlanSha256 (apply plan and scenario plan agree on the new address plan)'; Make = {
                @{ Scenario = (New-SealedPlan { param($p) $p['identity']['addressPlanSha256'] = ('e' * 64) }); Apply = (New-ApplyPlan @{ addressPlanSha256 = ('e' * 64) }); File = $script:FileSha }
            }
        }
        @{ Name = 'the scenario planSha256 (another run id)'; Make = { @{ Scenario = $script:Plan2; Apply = $script:BaseApply; File = $script:FileSha } } }
        @{ Name = 'the scenario planSha256 (a legitimately edited and re-sealed plan)'; Make = {
                @{ Scenario = (New-SealedPlan { param($p) $p['run']['watchdog']['watchdogMs'] = [long]$p['run']['watchdog']['watchdogMs'] + 1 }); Apply = $script:BaseApply; File = $script:FileSha }
            }
        }
    ) {
        $case = & $Make
        $digest = Get-BindingDigest $case.Scenario $case.Apply $case.File
        $digest | Should -MatchExactly '^[0-9a-f]{64}$'
        $digest | Should -Not -BeExactly $script:BaseDigest
        $digest | Should -BeExactly (Get-GoldenBinding $case.Scenario $case.Apply $case.File)
    }

    It 'all flipped digests are distinct from one another (no two bound inputs collapse)' {
        $digests = @(
            $script:BaseDigest
            (Get-BindingDigest $script:Plan $script:BaseApply (Get-TestSha256Hex (ConvertTo-TestUtf8 'f1')))
            (Get-BindingDigest $script:Plan (New-ApplyPlan @{ addressFamily = 'IPv4' }) $script:FileSha)
            (Get-BindingDigest $script:Plan (New-ApplyPlan @{ host = 'HOST-2' }) $script:FileSha)
            (Get-BindingDigest $script:Plan2 $script:BaseApply $script:FileSha)
        )
        ($digests | Select-Object -Unique).Count | Should -Be 5
    }

    It 'the plan file hash is bound in lower case: the upper-case spelling gives the same digest, a different hash a different one' {
        Get-BindingDigest $script:Plan $script:BaseApply $script:FileSha.ToUpperInvariant() | Should -BeExactly $script:BaseDigest
    }

    It 'refuses a plan file hash that is not 64 hexadecimal characters as an argument exception' {
        foreach ($bad in '', 'abc', ('g' * 64), ($script:FileSha + '0')) {
            Get-BindingOutcome $script:Plan $script:BaseApply $bad | Should -BeIn 'ArgumentException', 'ParameterBindingValidationException'
        }
    }

    It 'refuses an apply plan with <Name> as ApplyPlan' -ForEach @(
        @{ Name = 'a schema of plan/1'; Over = @{ schema = 'ctsReliability.testNetworkPlan/1' } }
        @{ Name = 'a schema differing only in case'; Over = @{ schema = 'ctsreliability.testnetworkplan/2' } }
        @{ Name = 'an empty host'; Over = @{ host = ' ' } }
        @{ Name = 'an empty labId'; Over = @{ labId = '' } }
        @{ Name = 'a lower-case address family'; Over = @{ addressFamily = 'ipv6' } }
        @{ Name = 'a Both address family'; Over = @{ addressFamily = 'Both' } }
        @{ Name = 'an upper-case address plan hash'; Over = @{ addressPlanSha256 = ('A' * 64) } }
        @{ Name = 'an upper-case apply plan hash'; Over = @{ applyPlanSha256 = ('A' * 64) } }
        @{ Name = 'an apply plan hash that does not match the content'; Over = @{ applyPlanSha256 = ('a' * 64) } }
    ) {
        Get-BindingOutcome $script:Plan (New-ApplyPlan $Over) $script:FileSha | Should -BeExactly 'ApplyPlan'
    }

    It 'refuses an apply plan missing <Member> as ApplyPlan' -ForEach @(
        @{ Member = 'schema' }, @{ Member = 'host' }, @{ Member = 'labId' }, @{ Member = 'addressFamily' }, @{ Member = 'addressPlanSha256' }, @{ Member = 'applyPlanSha256' }, @{ Member = 'vms' }, @{ Member = 'operations' }, @{ Member = 'guestSteps' }
    ) {
        $apply = Copy-TestDeep $script:BaseApply
        $apply.Remove($Member)
        Get-BindingOutcome $script:Plan $apply $script:FileSha | Should -BeExactly 'ApplyPlan'
    }

    It 'refuses a scenario plan for another lab or another address plan as PlanMismatch, even when the apply plan is self-consistent' {
        Get-BindingOutcome $script:Plan (New-ApplyPlan @{ labId = 'ctsrel-other' }) $script:FileSha | Should -BeExactly 'PlanMismatch'
        Get-BindingOutcome $script:Plan (New-ApplyPlan @{ addressPlanSha256 = ('9' * 64) }) $script:FileSha | Should -BeExactly 'PlanMismatch'
    }

    It 'refuses a scenario plan that may not be approved: blockers, empty approvals, a mismatched plan' {
        Get-BindingOutcome $script:BlockedPlan $script:BaseApply $script:FileSha | Should -BeExactly 'PlanBlocked'
        $empty = Copy-TestDeep $script:Plan
        $empty['approvals']['required'] = @()
        Get-BindingOutcome $empty $script:BaseApply $script:FileSha | Should -BeExactly 'PlanNoApprovals'
        $mismatch = Copy-TestDeep $script:Plan
        $mismatch['run']['watchdog']['watchdogMs'] = [long]1
        Get-BindingOutcome $mismatch $script:BaseApply $script:FileSha | Should -BeExactly 'PlanMismatch'
    }
}

Describe 'network apply drift' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        function Get-DriftOutcome($Approved, $Current) { Get-InLabOutcome { param($a, $c) Assert-CtsNetworkApplyNoDrift -ApprovedPlan $a -CurrentPlan $c } @($Approved, $Current) }
    }

    It 'an identical observation is not drift' {
        Get-DriftOutcome $script:BaseApply (Copy-TestDeep $script:BaseApply) | Should -BeExactly 'None'
    }

    It 'an observation with another <Name> is Drift' -ForEach @(
        @{ Name = 'host'; Edit = { param($c) $c['host'] = 'HOST-2' } }
        @{ Name = 'labId'; Edit = { param($c) $c['labId'] = 'ctsrel-v2' } }
        @{ Name = 'address family'; Edit = { param($c) $c['addressFamily'] = 'IPv4' } }
        @{ Name = 'schema'; Edit = { param($c) $c['schema'] = 'ctsReliability.testNetworkPlan/1' } }
        @{ Name = 'address plan'; Edit = { param($c) $c['addressPlanSha256'] = ('b' * 64) } }
        @{ Name = 'extra address (an operation adds one more)'; Edit = { param($c) $c['operations'][0]['adds'] = @($c['operations'][0]['adds']) + @([ordered]@{ address = 'fd00:1::9'; prefixLength = 64 }) } }
        @{ Name = 'before-state (a different set of addresses present)'; Edit = { param($c) $c['operations'][0]['before'] = @('fd00:1::7/64') } }
        @{ Name = 'expected end state'; Edit = { param($c) $c['operations'][0]['expected'] = @('fd00:1::1/64') } }
        @{ Name = 'operation list (the operation is gone)'; Edit = { param($c) $c['operations'] = @() } }
        @{ Name = 'VM list (another VM id)'; Edit = { param($c) $c['vms'][0]['vmId'] = '00000000-0000-0000-0000-000000000009' } }
        @{ Name = 'VM list (a VM is gone)'; Edit = { param($c) $c['vms'] = @($c['vms'][0]) } }
        @{ Name = 'guest step list (a step appeared)'; Edit = { param($c) $c['guestSteps'] = @([ordered]@{ vm = 'ctsRel-B'; kind = 'RemoteAccess' }) } }
    ) {
        $current = Copy-TestDeep $script:BaseApply
        & $Edit $current
        Get-DriftOutcome $script:BaseApply $current | Should -BeExactly 'Drift'
    }

    It 'an observation with another host, vms, operations or guestSteps value names that member in the refusal' -ForEach @(
        @{ Member = 'host'; Edit = { param($c) $c['host'] = 'HOST-2' } }
        @{ Member = 'vms'; Edit = { param($c) $c['vms'][0]['vmId'] = '00000000-0000-0000-0000-000000000009' } }
        @{ Member = 'operations'; Edit = { param($c) $c['operations'] = @() } }
        @{ Member = 'guestSteps'; Edit = { param($c) $c['guestSteps'] = @([ordered]@{ vm = 'ctsRel-B'; kind = 'RemoteAccess' }) } }
    ) {
        $current = Copy-TestDeep $script:BaseApply
        & $Edit $current
        $thrown = Get-Thrown { param($a, $c) Assert-CtsNetworkApplyNoDrift -ApprovedPlan $a -CurrentPlan $c } @($script:BaseApply, $current)
        (Get-Outcome $thrown) | Should -BeExactly 'Drift'
        $thrown.Message | Should -Match "observed $Member differ"
    }

    It 'an observation with blockers, or a status other than ApplyRequired, is Drift' {
        $blocked = Copy-TestDeep $script:BaseApply
        $blocked['blockers'] = @('H5: bridge bound')
        Get-DriftOutcome $script:BaseApply $blocked | Should -BeExactly 'Drift'
        foreach ($status in 'NoChange', 'Blocked', 'Unknown', 'applyrequired') {
            $current = Copy-TestDeep $script:BaseApply
            $current['status'] = $status
            Get-DriftOutcome $script:BaseApply $current | Should -BeExactly 'Drift'
        }
    }

    It 'a plan that lacks a compared member is Drift, on either side' -ForEach @(
        @{ Member = 'schema' }, @{ Member = 'host' }, @{ Member = 'labId' }, @{ Member = 'addressFamily' }, @{ Member = 'addressPlanSha256' }, @{ Member = 'vms' }, @{ Member = 'operations' }, @{ Member = 'guestSteps' }
    ) {
        $missing = Copy-TestDeep $script:BaseApply
        $missing.Remove($Member)
        Get-DriftOutcome $script:BaseApply $missing | Should -BeExactly 'Drift'
        Get-DriftOutcome $missing $script:BaseApply | Should -BeExactly 'Drift'
    }

    It 'compares plan content by value: a plan that went through JSON (a custom object) is not drift' {
        $reloaded = $script:BaseApply | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        Get-DriftOutcome $reloaded (Copy-TestDeep $script:BaseApply) | Should -BeExactly 'None'
        Get-DriftOutcome $script:BaseApply $reloaded | Should -BeExactly 'None'
    }
}

Describe 'network apply approval end to end (function level)' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        $script:ApplyApproved = [pscustomobject]@{ Plan = $script:BaseApply; Hash = $script:FileSha }
        function New-ApplyEnvelope($Scenario = $script:Plan, $Apply = $script:BaseApply, [string]$File = $script:FileSha, [hashtable]$Over = @{}) {
            $o = @{ Subject = 'networkApply'; ApprovalSha256 = (Get-GoldenBinding $Scenario $Apply $File) }
            foreach ($key in $Over.Keys) { $o[$key] = $Over[$key] }
            return (New-Env $o)
        }
        function Invoke-UseApply($Envelope, [string]$Root, [hashtable]$Over = @{}, [string[]]$Without = @()) {
            $a = @{
                Envelope = $Envelope; ApprovedPlan = $script:ApplyApproved; CurrentPlan = (Copy-TestDeep $script:BaseApply); ScenarioPlan = $script:Plan; EnrolledAuthorities = $script:Enrolled
                ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1'; HostLabRoot = $Root; ConsumerId = 'consumer-1'; NowUtcEpoch = $script:Now
            }
            foreach ($key in $Over.Keys) { $a[$key] = $Over[$key] }
            foreach ($key in $Without) { $a.Remove($key) }
            return (Invoke-InLab { param($a) Use-CtsNetworkApplyApproval @a } @(, $a))
        }
        function Get-UseApplyOutcome($Envelope, [string]$Root, [hashtable]$Over = @{}) {
            try { $null = Invoke-UseApply $Envelope $Root $Over } catch { return (Get-Outcome $_.Exception) }
            return 'None'
        }
    }

    It 'consumes the golden-digest envelope once, under the binding digest, and a replay is AlreadyConsumed' {
        $root = New-HostRoot
        $digest = Get-GoldenBinding $script:Plan $script:BaseApply $script:FileSha
        $record = Invoke-UseApply (New-ApplyEnvelope) $root
        $record.ApprovalSha256 | Should -BeExactly $digest
        $record.Subject | Should -BeExactly 'networkApply'
        Test-LedgerExists $root $digest | Should -BeTrue
        Get-UseApplyOutcome (New-ApplyEnvelope) $root | Should -BeExactly 'AlreadyConsumed'
    }

    It 'drift is refused as Drift with nothing consumed, no ledger directory and the envelope still usable afterwards: <Name>' -ForEach @(
        @{ Name = 'an extra address'; Edit = { param($c) $c['operations'][0]['adds'] = @($c['operations'][0]['adds']) + @([ordered]@{ address = 'fd00:1::9'; prefixLength = 64 }) } }
        @{ Name = 'a changed before-state'; Edit = { param($c) $c['operations'][0]['before'] = @('fd00:1::7/64') } }
        @{ Name = 'a different host'; Edit = { param($c) $c['host'] = 'HOST-2' } }
        @{ Name = 'a status of NoChange'; Edit = { param($c) $c['status'] = 'NoChange' } }
    ) {
        $root = New-HostRoot
        $envelope = New-ApplyEnvelope
        $current = Copy-TestDeep $script:BaseApply
        & $Edit $current
        Get-UseApplyOutcome $envelope $root @{ CurrentPlan = $current } | Should -BeExactly 'Drift'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
        Get-UseApplyOutcome $envelope $root | Should -BeExactly 'None'
    }

    It 'a plan file whose bytes changed after the approval is refused as Digest with nothing consumed' {
        $root = New-HostRoot
        $envelope = New-ApplyEnvelope
        $changed = [pscustomobject]@{ Plan = $script:BaseApply; Hash = (Get-TestSha256Hex (ConvertTo-TestUtf8 'the plan file was edited after the approval')) }
        Get-UseApplyOutcome $envelope $root @{ ApprovedPlan = $changed } | Should -BeExactly 'Digest'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'an apply plan whose content changed (and was re-hashed) after the approval is refused as Digest with nothing consumed' {
        $root = New-HostRoot
        $envelope = New-ApplyEnvelope
        $edited = New-ApplyPlan @{ operations = @([ordered]@{ vm = 'ctsRel-A'; kind = 'Address'; before = @('fd00:1::2/64'); adds = @([ordered]@{ address = 'fd00:1::5'; prefixLength = 64 }); expected = @('fd00:1::2/64', 'fd00:1::5/64') }) }
        Get-UseApplyOutcome $envelope $root @{ ApprovedPlan = [pscustomobject]@{ Plan = $edited; Hash = $script:FileSha }; CurrentPlan = (Copy-TestDeep $edited) } | Should -BeExactly 'Digest'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'an apply plan edited without re-hashing is refused as ApplyPlan before anything is consumed' {
        $root = New-HostRoot
        $envelope = New-ApplyEnvelope
        $edited = Copy-TestDeep $script:BaseApply
        $edited['operations'][0]['adds'][0]['address'] = 'fd00:1::77'
        Get-UseApplyOutcome $envelope $root @{ ApprovedPlan = [pscustomobject]@{ Plan = $edited; Hash = $script:FileSha }; CurrentPlan = (Copy-TestDeep $edited) } | Should -BeExactly 'ApplyPlan'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'a swapped scenario plan (another run id) is refused as Digest with nothing consumed' {
        $root = New-HostRoot
        $envelope = New-ApplyEnvelope
        Get-UseApplyOutcome $envelope $root @{ ScenarioPlan = $script:Plan2 } | Should -BeExactly 'Digest'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'a scenario plan with blockers refuses before anything is consumed' {
        $root = New-HostRoot
        Get-UseApplyOutcome (New-ApplyEnvelope) $root @{ ScenarioPlan = $script:BlockedPlan } | Should -BeExactly 'PlanBlocked'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'an envelope for the scenario run approval (another subject, even with the binding digest) is refused as Subject' {
        $root = New-HostRoot
        $envelope = New-ApplyEnvelope -Over @{ Subject = 'run' }
        Get-UseApplyOutcome $envelope $root | Should -BeExactly 'Subject'
        $runEnvelope = New-Env @{ Subject = 'networkApply'; ApprovalSha256 = (Get-PlanEntry $script:Plan 'networkApply')['approvalSha256'] }
        Get-UseApplyOutcome $runEnvelope $root | Should -BeExactly 'Digest' -Because 'the scenario plan entry digest alone is not the binding digest'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'every verifier clause still applies on the seam: <Case>' -ForEach @(
        @{ Case = 'another machine'; Code = 'Machine'; Over = @{ MachineId = 'HOST-2' } }
        @{ Case = 'an expired window'; Code = 'Expired'; Over = @{ NowUtcEpoch = [long]1900000500 } }
        @{ Case = 'another endpoint'; Code = 'Endpoint'; Over = @{ ExpectedEndpoint = [ordered]@{ vmId = 'x'; guestName = 'ctsRel-A'; hostMachineId = 'HOST-1' } } }
        @{ Case = 'an empty key store'; Code = 'Authority'; Over = @{ EnrolledAuthorities = @() } }
    ) {
        $root = New-HostRoot
        Get-UseApplyOutcome (New-ApplyEnvelope) $root $Over | Should -BeExactly $Code
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'the clock is the module clock when -NowUtcEpoch is omitted: a pin is used to verify and to record, no pin means the real clock' {
        $root = New-HostRoot
        & $script:Module { param($v) $script:CtsApprovalTestNowUtcEpoch = $v } ($script:Now + 11)
        try {
            $record = Invoke-UseApply (New-ApplyEnvelope) $root @{} @('NowUtcEpoch')
            $record.ConsumedUtcEpoch | Should -Be ($script:Now + 11)
        }
        finally { & $script:Module { $script:CtsApprovalTestNowUtcEpoch = $null } }
        $root2 = New-HostRoot
        $futureStart = [long]([System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 31536000)
        $thrown = Get-Thrown { param($a) Use-CtsNetworkApplyApproval @a } @(, @{
                Envelope = (New-ApplyEnvelope -Over @{ NotBeforeUtc = $futureStart; NotAfterUtc = ($futureStart + 500) }); ApprovedPlan = $script:ApplyApproved; CurrentPlan = (Copy-TestDeep $script:BaseApply); ScenarioPlan = $script:Plan; EnrolledAuthorities = $script:Enrolled
                ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1'; HostLabRoot = $root2; ConsumerId = 'consumer-1'
            })
        Get-Outcome $thrown | Should -BeExactly 'NotYetValid' -Because 'the window opens a year after the real clock'
        [System.IO.Directory]::Exists((Join-Path $root2 'approvals')) | Should -BeFalse
    }

    It 'a bad consumer id is an argument exception after verification with nothing created' {
        $root = New-HostRoot
        Get-UseApplyOutcome (New-ApplyEnvelope) $root @{ ConsumerId = ' consumer' } | Should -BeExactly 'ArgumentException'
        Get-UseApplyOutcome (New-ApplyEnvelope) $root @{ ConsumerId = ('c' * 129) } | Should -BeExactly 'ArgumentException'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
        Get-UseApplyOutcome (New-ApplyEnvelope) $root | Should -BeExactly 'None'
    }

    It 'the general verifier accepts a machine scope of two machines but the network apply seam refuses it as Machine with nothing consumed: <Name>' -ForEach @(
        @{ Name = 'the host and another machine'; Scope = @('HOST-1', 'HOST-2') }
        @{ Name = 'another machine and the host'; Scope = @('HOST-2', 'HOST-1') }
        @{ Name = 'sixteen machines including the host'; Scope = @('HOST-1') + @(2..16 | ForEach-Object { "HOST-$($_ + 10)" }) }
    ) {
        $root = New-HostRoot
        $envelope = New-ApplyEnvelope -Over @{ MachineScope = $Scope }
        Get-Verdict $envelope @{ ExpectedSubject = 'networkApply'; ExpectedApprovalSha256 = (Get-GoldenBinding $script:Plan $script:BaseApply $script:FileSha) } | Should -BeExactly 'None' -Because 'the general verifier allows 1 to 16 machines'
        Get-UseApplyOutcome $envelope $root | Should -BeExactly 'Machine'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
        Get-UseApplyOutcome (New-ApplyEnvelope) $root | Should -BeExactly 'None' -Because 'a refusal consumed nothing'
    }

    It 'a machine scope that does not name the host is refused as Machine, one entry or two: <Name>' -ForEach @(
        @{ Name = 'one other machine'; Scope = @('HOST-2') }
        @{ Name = 'two other machines'; Scope = @('HOST-2', 'HOST-3') }
    ) {
        $root = New-HostRoot
        Get-UseApplyOutcome (New-ApplyEnvelope -Over @{ MachineScope = $Scope }) $root | Should -BeExactly 'Machine'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'a machine scope with exactly the host is accepted case-insensitively and consumed once' {
        $root = New-HostRoot
        $record = Invoke-UseApply (New-ApplyEnvelope -Over @{ MachineScope = @('host-1') }) $root @{ MachineId = 'Host-1' }
        $record.Subject | Should -BeExactly 'networkApply'
        Get-LedgerFile $root $record.ApprovalSha256 | Should -Exist
    }

    It 'a machine id that is not the host named by the expected endpoint is Machine, even when the envelope names that machine' {
        $root = New-HostRoot
        $envelope = New-ApplyEnvelope -Over @{ MachineScope = @('HOST-2') }
        Get-UseApplyOutcome $envelope $root @{ MachineId = 'HOST-2' } | Should -BeExactly 'Machine'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'an expected endpoint host that is not the host of the approved plan is Endpoint, even when the envelope and the machine agree with it' {
        $root = New-HostRoot
        $endpoint = [ordered]@{ vmId = $script:Endpoint['vmId']; guestName = $script:Endpoint['guestName']; hostMachineId = 'HOST-2' }
        $envelope = New-ApplyEnvelope -Over @{ MachineScope = @('HOST-2'); Endpoint = $endpoint }
        Get-UseApplyOutcome $envelope $root @{ MachineId = 'HOST-2'; ExpectedEndpoint = $endpoint } | Should -BeExactly 'Endpoint'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'the expected endpoint host and the plan host are compared case-insensitively' {
        $root = New-HostRoot
        $endpoint = [ordered]@{ vmId = $script:Endpoint['vmId']; guestName = $script:Endpoint['guestName']; hostMachineId = 'host-1' }
        $envelope = New-ApplyEnvelope -Over @{ MachineScope = @('host-1'); Endpoint = $endpoint }
        (Invoke-UseApply $envelope $root @{ MachineId = 'HOST-1'; ExpectedEndpoint = $endpoint }).Subject | Should -BeExactly 'networkApply'
    }

    It 'the refusals come in a fixed order: drift, plan gate, machine, endpoint, verifier, machine scope' {
        $wrongEndpoint = [ordered]@{ vmId = $script:Endpoint['vmId']; guestName = $script:Endpoint['guestName']; hostMachineId = 'HOST-3' }
        $garbage = Copy-TestDeep (New-ApplyEnvelope)
        $garbage['epoch'] = [long]8
        $drifted = Copy-TestDeep $script:BaseApply
        $drifted['status'] = 'NoChange'
        $root = New-HostRoot
        # Drift is first: with a scenario plan with blockers, a wrong machine and a bad signature as well.
        Get-UseApplyOutcome $garbage $root @{ CurrentPlan = $drifted; ScenarioPlan = $script:BlockedPlan; MachineId = 'HOST-2'; ExpectedEndpoint = $wrongEndpoint } | Should -BeExactly 'Drift'
        # Then the binding digest computation (a scenario plan with blockers cannot be bound) before the machine and endpoint rules.
        Get-UseApplyOutcome $garbage $root @{ ScenarioPlan = $script:BlockedPlan; MachineId = 'HOST-2'; ExpectedEndpoint = $wrongEndpoint } | Should -BeExactly 'PlanBlocked'
        # Then the machine rule before the endpoint rule and before the verifier.
        Get-UseApplyOutcome $garbage $root @{ MachineId = 'HOST-2'; ExpectedEndpoint = $wrongEndpoint } | Should -BeExactly 'Machine'
        # Then the endpoint rule before the verifier (the bad signature).
        Get-UseApplyOutcome $garbage $root @{ MachineId = 'HOST-3'; ExpectedEndpoint = $wrongEndpoint } | Should -BeExactly 'Endpoint'
        # Then the verifier before the machine scope rule.
        Get-UseApplyOutcome $garbage $root | Should -BeExactly 'Signature'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'the expected endpoint host must be a printable ASCII token: <Name>' -ForEach @(
        @{ Name = 'missing'; Endpoint = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A' } }
        @{ Name = 'empty'; Endpoint = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A'; hostMachineId = '' } }
        @{ Name = 'a leading space'; Endpoint = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A'; hostMachineId = ' HOST-1' } }
        @{ Name = 'null'; Endpoint = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A'; hostMachineId = $null } }
    ) {
        $root = New-HostRoot
        Get-UseApplyOutcome (New-ApplyEnvelope) $root @{ ExpectedEndpoint = $Endpoint } | Should -BeExactly 'ArgumentException'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'an observation without a stated status or blockers is Drift with nothing consumed: <Member>' -ForEach @(@{ Member = 'status' }, @{ Member = 'blockers' }) {
        $root = New-HostRoot
        $current = Copy-TestDeep $script:BaseApply
        $current.Remove($Member)
        Get-UseApplyOutcome (New-ApplyEnvelope) $root @{ CurrentPlan = $current } | Should -BeExactly 'Drift'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'an approved plan result without Plan or Hash is an argument exception' {
        $root = New-HostRoot
        Get-UseApplyOutcome (New-ApplyEnvelope) $root @{ ApprovedPlan = [pscustomobject]@{ Plan = $script:BaseApply } } | Should -BeExactly 'ArgumentException'
        Get-UseApplyOutcome (New-ApplyEnvelope) $root @{ ApprovedPlan = [pscustomobject]@{ Hash = $script:FileSha } } | Should -BeExactly 'ArgumentException'
    }
}

Describe 'the Set-CtsTestNetwork approval context' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        function New-Context([hashtable]$Over = @{}, [string[]]$Remove = @()) {
            $c = @{ ScenarioPlan = $script:Plan; EnrolledAuthorities = $script:Enrolled; ExpectedEndpoint = $script:Endpoint; HostLabRoot = 'C:\ctsReliability'; ConsumerId = 'consumer-1' }
            foreach ($key in $Over.Keys) { $c[$key] = $Over[$key] }
            foreach ($key in $Remove) { $c.Remove($key) }
            return $c
        }
        function Get-ContextOutcome($Context) { Get-InLabOutcome { param($c) $null = Get-CtsNetworkApplyApprovalContext -Context $c } @(, $Context) }
    }

    It 'accepts the full key set, defaults the machine to the computer name and has no clock key' {
        $map = Invoke-InLab { param($c) Get-CtsNetworkApplyApprovalContext -Context $c } @(, (New-Context))
        $map['MachineId'] | Should -BeExactly ([string]$env:COMPUTERNAME)
        $map.Contains('NowUtcEpoch') | Should -BeFalse
        $map = Invoke-InLab { param($c) Get-CtsNetworkApplyApprovalContext -Context $c } @(, (New-Context @{ MachineId = 'HOST-1' }))
        $map['MachineId'] | Should -BeExactly 'HOST-1'
        $map.Contains('NowUtcEpoch') | Should -BeFalse
        $map['ConsumerId'] | Should -BeExactly 'consumer-1'
    }

    It 'accepts a ConsumerId of 1 and of 128 printable characters and refuses NowUtcEpoch as an unknown key' {
        Get-ContextOutcome (New-Context @{ ConsumerId = 'c' }) | Should -BeExactly 'None'
        Get-ContextOutcome (New-Context @{ ConsumerId = ('c' * 128) }) | Should -BeExactly 'None'
        $thrown = Get-Thrown { param($c) $null = Get-CtsNetworkApplyApprovalContext -Context $c } @(, (New-Context @{ NowUtcEpoch = [long]1 }))
        Get-Outcome $thrown | Should -BeExactly 'ArgumentException'
        $thrown.Message | Should -Match 'NowUtcEpoch'
    }

    It 'accepts an ordered dictionary' {
        $c = [ordered]@{ ScenarioPlan = $script:Plan; EnrolledAuthorities = $script:Enrolled; ExpectedEndpoint = $script:Endpoint; HostLabRoot = 'C:\ctsReliability'; ConsumerId = 'consumer-1' }
        Get-ContextOutcome $c | Should -BeExactly 'None'
    }

    It 'refuses a context that is not a dictionary: <Name>' -ForEach @(
        @{ Name = 'null'; Value = $null }
        @{ Name = 'a custom object'; Value = ([pscustomobject]@{ ScenarioPlan = 1 }) }
        @{ Name = 'a string'; Value = 'context' }
        @{ Name = 'an array'; Value = @(1) }
    ) {
        Get-ContextOutcome $Value | Should -BeExactly 'ArgumentException'
    }

    It 'refuses an unknown key (including a case variant of a known key)' {
        Get-ContextOutcome (New-Context @{ Extra = 1 }) | Should -BeExactly 'ArgumentException'
        Get-ContextOutcome (New-Context @{ AllowReplay = $true }) | Should -BeExactly 'ArgumentException'
        Get-ContextOutcome (New-Context @{ nowUtcEpoch = [long]1 }) | Should -BeExactly 'ArgumentException'
    }

    It 'refuses a missing or null required key: <Key>' -ForEach @(
        @{ Key = 'ScenarioPlan' }, @{ Key = 'EnrolledAuthorities' }, @{ Key = 'ExpectedEndpoint' }, @{ Key = 'HostLabRoot' }, @{ Key = 'ConsumerId' }
    ) {
        Get-ContextOutcome (New-Context -Remove @($Key)) | Should -BeExactly 'ArgumentException'
        Get-ContextOutcome (New-Context @{ $Key = $null }) | Should -BeExactly 'ArgumentException'
    }

    It 'refuses wrongly typed values: <Name>' -ForEach @(
        @{ Name = 'a non-string HostLabRoot'; Over = @{ HostLabRoot = 5 } }
        @{ Name = 'a non-string ConsumerId'; Over = @{ ConsumerId = 5 } }
        @{ Name = 'an empty ConsumerId'; Over = @{ ConsumerId = '' } }
        @{ Name = 'a ConsumerId with a leading space'; Over = @{ ConsumerId = ' c' } }
        @{ Name = 'a ConsumerId with a trailing space'; Over = @{ ConsumerId = 'c ' } }
        @{ Name = 'a ConsumerId of 129 characters'; Over = @{ ConsumerId = ('c' * 129) } }
        @{ Name = 'a ConsumerId with a control character'; Over = @{ ConsumerId = "c	c" } }
        @{ Name = 'a non-ASCII ConsumerId'; Over = @{ ConsumerId = ('c' + [char]0x00E9) } }
        @{ Name = 'a non-string MachineId'; Over = @{ MachineId = 5 } }
    ) {
        Get-ContextOutcome (New-Context $Over) | Should -BeExactly 'ArgumentException'
    }
}

Describe 'approval envelope: the strict reader keeps every token a string and verifies canonical Base64' -Tag 'S14', 'S14Approval' {
    It 'a date-like endpoint token stays a string through the reader and the whole envelope still verifies: <Token>' -ForEach @(
        @{ Token = '2025-01-01T00:00:00Z' }
        @{ Token = '2025-01-01' }
        @{ Token = '2025-01-01T00:00:00.000+00:00' }
        @{ Token = '12:30:45' }
        @{ Token = '1/2/2025' }
    ) {
        foreach ($member in 'vmId', 'guestName', 'hostMachineId') {
            $endpoint = [ordered]@{ vmId = '00000000-0000-0000-0000-000000000001'; guestName = 'ctsRel-A'; hostMachineId = 'HOST-1' }
            $endpoint[$member] = $Token
            $over = @{ Endpoint = $endpoint }
            if ($member -ceq 'hostMachineId') { $over['MachineScope'] = @($Token) }
            $envelope = New-Env $over
            $text = ConvertTo-EnvelopeText $envelope
            $parsed = Invoke-InLab { param($j) ConvertFrom-CtsApprovalEnvelopeJson -Json $j } @(, $text)
            $parsed.endpoint.$member | Should -BeOfType ([string])
            $parsed.endpoint.$member | Should -BeExactly $Token
            (ConvertTo-EnvelopeText $parsed) | Should -BeExactly $text
            $verify = @{ ExpectedEndpoint = $endpoint }
            if ($member -ceq 'hostMachineId') { $verify['MachineId'] = $Token }
            Get-Verdict $parsed $verify | Should -BeExactly 'None' -Because "the $member token must reach the verifier as the same string"
        }
    }

    It 'signatureBase64 whose unused trailing bits are not zero is refused as a coded Signature, though it decodes to the signed bytes' {
        $envelope = New-Env
        $signature = [string]$envelope['signatureBase64']
        $next = @{ 'A' = 'B'; 'Q' = 'R'; 'g' = 'h'; 'w' = 'x' }
        $last = [string]$signature[85]
        $next.ContainsKey($last) | Should -BeTrue -Because 'the 86th character of a canonical 64-byte Base64 text has four zero low bits'
        $forged = $signature.Substring(0, 85) + $next[$last] + '=='
        $forged | Should -Not -BeExactly $signature
        # .NET Framework (Windows PowerShell 5.1) decodes the forgery to the signed bytes; current .NET refuses it. Either way the verifier must refuse it.
        $decoded = $null
        try { $decoded = [Convert]::FromBase64String($forged) } catch [System.FormatException] { $decoded = $null }
        if ($null -ne $decoded) { $decoded | Should -Be ([Convert]::FromBase64String($signature)) }
        $envelope['signatureBase64'] = $forged
        Get-Verdict $envelope | Should -BeExactly 'Signature'
        $thrown = Get-Thrown { param($e, $k, $x) Assert-CtsApprovalEnvelope -Envelope $e -EnrolledAuthorities $k -ExpectedSubject 'run' -ExpectedApprovalSha256 $x.Sha -ExpectedEndpoint $x.Endpoint -MachineId 'HOST-1' -NowUtcEpoch $x.Now } @($envelope, $script:Enrolled, @{ Sha = $script:Sha; Endpoint = $script:Endpoint; Now = $script:Now })
        $thrown | Should -BeOfType ([System.InvalidOperationException])
        $thrown.Data['Code'] | Should -BeExactly 'Signature'
        $thrown.Message | Should -Match 'canonical'
        Get-ReadOutcome (ConvertTo-TestCanonJson $envelope) | Should -BeExactly 'Signature'
    }

    It 'a Base64 text of the right length that is not the base text of any byte string is a coded Signature, never a raw exception' {
        $envelope = New-Env
        foreach ($forged in (('A' * 85) + '*==', ('A' * 84) + '====', ('A' * 86) + '=A', (('A' * 43) + ' ' + ('A' * 42) + '=='))) {
            $envelope['signatureBase64'] = $forged
            Get-Verdict $envelope | Should -BeExactly 'Signature'
        }
    }
}

Describe 'approval envelope: subjects are matched ordinally' -Tag 'S14', 'S14Approval' {
    It 'the plan gate refuses the subject <Subject> as an argument error (the plan subjects are case-sensitive)' -ForEach @(
        @{ Subject = 'Run' }, @{ Subject = 'RUN' }, @{ Subject = 'NetworkApply' }, @{ Subject = 'networkapply' }, @{ Subject = 'Firewall' }, @{ Subject = 'binarystage' }, @{ Subject = 'BinaryStage' }, @{ Subject = 'binary' }
    ) {
        Get-PlanOutcome $script:Plan $Subject | Should -BeExactly 'ArgumentException'
    }

    It 'the verifier refuses an envelope subject that differs only in case: <Subject>' -ForEach @(
        @{ Subject = 'Run' }, @{ Subject = 'RUN' }, @{ Subject = 'NetworkApply' }, @{ Subject = 'FIREWALL' }, @{ Subject = 'BinaryStage' }
    ) {
        $envelope = New-Env
        $envelope['subject'] = $Subject
        Get-Verdict $envelope | Should -BeExactly 'Subject'
    }

    It 'the verifier refuses an expected subject that differs only in case (the envelope says run, the caller expects <Subject>)' -ForEach @(
        @{ Subject = 'Run' }, @{ Subject = 'RUN' }
    ) {
        Get-Verdict (New-Env) @{ ExpectedSubject = $Subject } | Should -Not -BeExactly 'None'
    }

    It 'the ledger refuses a subject that differs only in case and creates nothing: <Subject>' -ForEach @(
        @{ Subject = 'Run' }, @{ Subject = 'RUN' }, @{ Subject = 'NetworkApply' }
    ) {
        $root = New-HostRoot
        (Get-UseOutcome $root $script:Sha @{ Subject = $Subject }) | Should -BeExactly 'ArgumentException'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
    }

    It 'a plan whose approval entry names the subject in another case is not that entry (exactly one entry is required)' {
        $plan = New-SealedPlan { param($p) $p['approvals']['required'] = @($p['approvals']['required'] | ForEach-Object { if ($_['subject'] -ceq 'run') { $_['subject'] = 'Run' }; $_ }) }
        Get-PlanOutcome $plan 'run' | Should -BeExactly 'PlanNoApprovals'
    }
}

Describe 'approval ledger: an unusable root is a LedgerFailure' -Tag 'S14', 'S14Approval' {
    It 'a host lab root that does not exist is a LedgerFailure from every ledger function and nothing is created' {
        $missing = Join-Path $script:Scratch ('missing-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        (Get-UseOutcome $missing $script:Sha) | Should -BeExactly 'LedgerFailure'
        (Get-InLabOutcome { param($r, $d) Test-CtsApprovalConsumed -HostLabRoot $r -ApprovalSha256 $d } @($missing, $script:Sha)) | Should -BeExactly 'LedgerFailure'
        (Get-InLabOutcome { param($r, $d) Get-CtsApprovalLedgerPath -HostLabRoot $r -ApprovalSha256 $d } @($missing, $script:Sha)) | Should -BeExactly 'LedgerFailure'
        [System.IO.Directory]::Exists($missing) | Should -BeFalse
    }

    It 'a missing host lab root consumes nothing through Use-CtsApprovalEnvelope either' {
        $missing = Join-Path $script:Scratch ('missing-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $a = @{
            Envelope = (New-Env); EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint
            MachineId = 'HOST-1'; HostLabRoot = $missing; ConsumerId = 'c'; NowUtcEpoch = $script:Now
        }
        (Get-InLabOutcome { param($a) Use-CtsApprovalEnvelope @a } @(, $a)) | Should -BeExactly 'LedgerFailure'
        [System.IO.Directory]::Exists($missing) | Should -BeFalse
    }

    It 'a root that is a file is not a directory: LedgerFailure, the file is untouched' {
        $root = New-HostRoot
        $file = Join-Path $root 'rootfile'
        [System.IO.File]::WriteAllText($file, 'keep')
        (Get-UseOutcome $file $script:Sha) | Should -BeExactly 'LedgerFailure'
        [System.IO.File]::ReadAllText($file) | Should -BeExactly 'keep'
    }

    It 'a file named approvals is a LedgerFailure, the file is untouched and nothing is consumed' {
        $root = New-HostRoot
        $file = Join-Path $root 'approvals'
        [System.IO.File]::WriteAllText($file, 'not a directory')
        (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'LedgerFailure'
        [System.IO.File]::ReadAllText($file) | Should -BeExactly 'not a directory'
        [System.IO.File]::Exists($file) | Should -BeTrue
        @(Get-ChildItem -LiteralPath $root -Force).Count | Should -Be 1
    }

    It 'a file named consumed inside approvals is a LedgerFailure and nothing is consumed' {
        $root = New-HostRoot
        [void][System.IO.Directory]::CreateDirectory((Join-Path $root 'approvals'))
        $file = Join-Path $root 'approvals\consumed'
        [System.IO.File]::WriteAllText($file, 'not a directory')
        (Get-UseOutcome $root $script:Sha) | Should -BeExactly 'LedgerFailure'
        [System.IO.File]::ReadAllText($file) | Should -BeExactly 'not a directory'
    }

    It 'a LedgerFailure from a bad root is a coded InvalidOperationException, not an argument error' {
        $missing = Join-Path $script:Scratch ('missing-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $thrown = Get-Thrown { param($r, $d) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId ([guid]::NewGuid().ToString('D')) -Epoch 1 -ConsumerId 'c' -NowUtcEpoch 1 } @($missing, $script:Sha)
        $thrown | Should -BeOfType ([System.InvalidOperationException])
        $thrown.Data['Code'] | Should -BeExactly 'LedgerFailure'
    }
}

Describe 'approval ledger: the consumed-unknown refusal' -Tag 'S14', 'S14Approval' {
    It 'New-CtsApprovalConsumedUnknown is a coded LedgerWriteFailed carrying the digest and the attempt id' {
        $e = Invoke-InLab { New-CtsApprovalConsumedUnknown 'it broke' ('c' * 64) '11111111-2222-3333-4444-555555555555' }
        $e | Should -BeOfType ([System.InvalidOperationException])
        $e.Data['Code'] | Should -BeExactly 'LedgerWriteFailed'
        $e.Data['ApprovalSha256'] | Should -BeExactly ('c' * 64)
        $e.Data['AttemptId'] | Should -BeExactly '11111111-2222-3333-4444-555555555555'
        $e.Message | Should -BeExactly 'Approval refused (LedgerWriteFailed): it broke'
    }

    It 'a refusal from the ordinary builder carries no digest or attempt id (they belong to the Unknown refusal only)' {
        $e = Invoke-InLab { New-CtsApprovalFailure 'Window' 'x' }
        $e.Data.Contains('ApprovalSha256') | Should -BeFalse
        $e.Data.Contains('AttemptId') | Should -BeFalse
    }

    It 'a failure after the entry exists carries exactly the consumed digest and attempt id of that call' {
        $root = New-HostRoot
        Mock -ModuleName CtsReliability Initialize-CtsPinnedFileNative { throw 'the native helper is not available' }
        $attempt = [guid]::NewGuid().ToString('D')
        $thrown = Get-Thrown { param($r, $d, $a) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId $a -Epoch 1 -ConsumerId 'c' -NowUtcEpoch 1 } @($root, $script:Sha, $attempt)
        (Get-Outcome $thrown) | Should -BeExactly 'LedgerWriteFailed'
        $thrown.Data['ApprovalSha256'] | Should -BeExactly $script:Sha
        $thrown.Data['AttemptId'] | Should -BeExactly $attempt
    }

    It 'a failure while writing the record leaves the empty entry behind and carries the digest and attempt id' {
        $root = New-HostRoot
        Mock -ModuleName CtsReliability ConvertTo-CtsCanonicalJsonBytes { , $null } -ParameterFilter { $AppendLf }
        $attempt = [guid]::NewGuid().ToString('D')
        $thrown = Get-Thrown { param($r, $d, $a) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId $a -Epoch 1 -ConsumerId 'c' -NowUtcEpoch 1 } @($root, $script:Sha, $attempt)
        (Get-Outcome $thrown) | Should -BeExactly 'LedgerWriteFailed'
        $thrown.Data['ApprovalSha256'] | Should -BeExactly $script:Sha
        $thrown.Data['AttemptId'] | Should -BeExactly $attempt
        $entry = Join-Path $root "approvals\consumed\$($script:Sha).json"
        (Test-Path -LiteralPath $entry -PathType Leaf) | Should -BeTrue
        (Get-Item -LiteralPath $entry).Length | Should -Be 0
        $again = Get-Thrown { param($r, $d) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId ([guid]::NewGuid().ToString('D')) -Epoch 1 -ConsumerId 'c' -NowUtcEpoch 1 } @($root, $script:Sha)
        (Get-Outcome $again) | Should -BeExactly 'AlreadyConsumed'
    }
    It 'an input/output failure creating the entry that is not an existing file is a coded LedgerFailure, not a bare exception' {
        $root = New-HostRoot
        $global:S14RealLedgerPath = InModuleScope CtsReliability { ${function:Get-CtsApprovalLedgerPath} }
        $global:S14LedgerCalls = 0
        $global:S14Missing = Join-Path $root 'nowhere\gone.json'
        try {
            Mock -ModuleName CtsReliability Get-CtsApprovalLedgerPath {
                $global:S14LedgerCalls++
                if ($global:S14LedgerCalls -ge 2) { return $global:S14Missing }
                & $global:S14RealLedgerPath @PesterBoundParameters
            }
            $thrown = Get-Thrown { param($r, $d) Use-CtsApprovalLedgerEntry -HostLabRoot $r -ApprovalSha256 $d -Subject 'run' -AttemptId ([guid]::NewGuid().ToString('D')) -Epoch 1 -ConsumerId 'c' -NowUtcEpoch 1 } @($root, $script:Sha)
        }
        finally { Remove-Variable S14RealLedgerPath, S14LedgerCalls, S14Missing -Scope Global -ErrorAction SilentlyContinue }
        $thrown | Should -BeOfType ([System.InvalidOperationException])
        (Get-Outcome $thrown) | Should -BeExactly 'LedgerFailure'
        $thrown.Message | Should -Match 'The ledger entry could not be created'
    }
    It 'every other ledger refusal carries no digest or attempt id: <Name>' -ForEach @(
        @{ Name = 'AlreadyConsumed'; Make = { param($r) $null = Use-Ledger $r $script:Sha; Use-Ledger $r $script:Sha } }
        @{ Name = 'LedgerFailure'; Make = { param($r) Use-Ledger (Join-Path $r 'missing') $script:Sha } }
    ) {
        $root = New-HostRoot
        $thrown = $null
        try { $null = & $Make $root } catch { $thrown = $_.Exception }
        $thrown | Should -Not -BeNullOrEmpty
        $thrown.Data['Code'] | Should -BeExactly $Name
        $thrown.Data.Contains('ApprovalSha256') | Should -BeFalse
        $thrown.Data.Contains('AttemptId') | Should -BeFalse
    }
}

Describe 'approval key store: one record at a time and as a whole' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        function Get-RecordOutcome($Candidate) { Get-InLabOutcome { param($c) $null = Get-CtsApprovalEnrolledRecord -Candidate $c } @(, $Candidate) }
        function New-Rec([hashtable]$Over = @{}) {
            $r = [ordered]@{ EnrolledAuthorityId = 'authority-1'; PublicKeyHex = $script:Signer.PublicKeyHex; PublicKeySha256 = $script:Signer.PublicKeySha256; Epoch = [long]7 }
            foreach ($key in $Over.Keys) { $r[$key] = $Over[$key] }
            return $r
        }
        function Get-StoreOutcome($Records, [string]$Id = 'authority-1') { Get-InLabOutcome { param($r, $i) $null = Get-CtsApprovalEnrolledAuthority -EnrolledAuthorities $r -EnrolledAuthorityId $i } @($Records, $Id) }
    }

    It 'a good record comes back normalized: the id as text, the epoch as a long, the key and hash unchanged' {
        $record = Invoke-InLab { param($c) Get-CtsApprovalEnrolledRecord -Candidate $c } @(, (New-Rec @{ Epoch = 7 }))
        $record.EnrolledAuthorityId | Should -BeExactly 'authority-1'
        $record.PublicKeyHex | Should -BeExactly $script:Signer.PublicKeyHex
        $record.PublicKeySha256 | Should -BeExactly $script:Signer.PublicKeySha256
        $record.Epoch | Should -BeOfType ([long])
        $record.Epoch | Should -Be 7
    }

    It 'a hashtable, an ordered dictionary and a custom object are equivalent records' {
        $ht = @{ EnrolledAuthorityId = 'authority-1'; PublicKeyHex = $script:Signer.PublicKeyHex; PublicKeySha256 = $script:Signer.PublicKeySha256; Epoch = 7 }
        Get-RecordOutcome $ht | Should -BeExactly 'None'
        Get-RecordOutcome (New-Rec) | Should -BeExactly 'None'
        Get-RecordOutcome ([pscustomobject](New-Rec)) | Should -BeExactly 'None'
    }

    It 'an epoch of exactly 2^53 is accepted' {
        Get-RecordOutcome (New-Rec @{ Epoch = [long]9007199254740992 }) | Should -BeExactly 'None'
    }

    It 'a bad record is refused with its code: <Name>' -ForEach @(
        @{ Name = 'null'; Candidate = { $null }; Code = 'Authority' }
        @{ Name = 'a string'; Candidate = { 'junk' }; Code = 'Authority' }
        @{ Name = 'a number'; Candidate = { 5 }; Code = 'Authority' }
        @{ Name = 'an array'; Candidate = { , @('a', 'b') }; Code = 'Authority' }
        @{ Name = 'no id'; Candidate = { $r = New-Rec; $r.Remove('EnrolledAuthorityId'); $r }; Code = 'Authority' }
        @{ Name = 'an empty id'; Candidate = { New-Rec @{ EnrolledAuthorityId = '' } }; Code = 'Authority' }
        @{ Name = 'an id with a leading space'; Candidate = { New-Rec @{ EnrolledAuthorityId = ' authority-1' } }; Code = 'Authority' }
        @{ Name = 'an id of 129 characters'; Candidate = { New-Rec @{ EnrolledAuthorityId = ('a' * 129) } }; Code = 'Authority' }
        @{ Name = 'a non-ASCII id'; Candidate = { New-Rec @{ EnrolledAuthorityId = ('a' + [char]0x00E9) } }; Code = 'Authority' }
        @{ Name = 'an id that is not text'; Candidate = { New-Rec @{ EnrolledAuthorityId = 5 } }; Code = 'Authority' }
        @{ Name = 'no key'; Candidate = { $r = New-Rec; $r.Remove('PublicKeyHex'); $r }; Code = 'Key' }
        @{ Name = 'a key that is not hexadecimal'; Candidate = { New-Rec @{ PublicKeyHex = ('04' + ('Z' * 128)) } }; Code = 'Key' }
        @{ Name = 'a lower-case key'; Candidate = { New-Rec @{ PublicKeyHex = $script:Signer.PublicKeyHex.ToLowerInvariant() } }; Code = 'Key' }
        @{ Name = 'a key of 64 bytes'; Candidate = { New-Rec @{ PublicKeyHex = $script:Signer.PublicKeyHex.Substring(2) } }; Code = 'Key' }
        @{ Name = 'a key that is not an uncompressed point (prefix 05)'; Candidate = { New-Rec @{ PublicKeyHex = ('05' + $script:Signer.PublicKeyHex.Substring(2)) } }; Code = 'Key' }
        @{ Name = 'a key with a trailing newline'; Candidate = { New-Rec @{ PublicKeyHex = ($script:Signer.PublicKeyHex + "`n") } }; Code = 'Key' }
        @{ Name = 'no key hash'; Candidate = { $r = New-Rec; $r.Remove('PublicKeySha256'); $r }; Code = 'Key' }
        @{ Name = 'a lower-case key hash'; Candidate = { New-Rec @{ PublicKeySha256 = $script:Signer.PublicKeySha256.ToLowerInvariant() } }; Code = 'Key' }
        @{ Name = 'a short key hash'; Candidate = { New-Rec @{ PublicKeySha256 = $script:Signer.PublicKeySha256.Substring(1) } }; Code = 'Key' }
        @{ Name = 'a key hash of another key'; Candidate = { New-Rec @{ PublicKeySha256 = $script:Signer2.PublicKeySha256 } }; Code = 'Key' }
        @{ Name = 'a key hash that is only well formed'; Candidate = { New-Rec @{ PublicKeySha256 = ('A' * 64) } }; Code = 'Key' }
        @{ Name = 'a key of another key than its hash'; Candidate = { New-Rec @{ PublicKeyHex = $script:Signer2.PublicKeyHex } }; Code = 'Key' }
        @{ Name = 'no epoch'; Candidate = { $r = New-Rec; $r.Remove('Epoch'); $r }; Code = 'Epoch' }
        @{ Name = 'a null epoch'; Candidate = { New-Rec @{ Epoch = $null } }; Code = 'Epoch' }
        @{ Name = 'epoch 0'; Candidate = { New-Rec @{ Epoch = 0 } }; Code = 'Epoch' }
        @{ Name = 'a negative epoch'; Candidate = { New-Rec @{ Epoch = -1 } }; Code = 'Epoch' }
        @{ Name = 'a text epoch'; Candidate = { New-Rec @{ Epoch = '7' } }; Code = 'Epoch' }
        @{ Name = 'a floating point epoch'; Candidate = { New-Rec @{ Epoch = [double]7 } }; Code = 'Epoch' }
        @{ Name = 'an epoch above 2^53'; Candidate = { New-Rec @{ Epoch = [long]9007199254740993 } }; Code = 'Epoch' }
        @{ Name = 'a boolean epoch'; Candidate = { New-Rec @{ Epoch = $true } }; Code = 'Epoch' }
    ) {
        Get-RecordOutcome (& $Candidate) | Should -BeExactly $Code
    }

    It 'the first fault wins in the order id, key, key hash format, epoch, key hash match' {
        Get-RecordOutcome (New-Rec @{ EnrolledAuthorityId = ''; PublicKeyHex = 'zz'; Epoch = 0 }) | Should -BeExactly 'Authority'
        Get-RecordOutcome (New-Rec @{ PublicKeyHex = 'zz'; Epoch = 0 }) | Should -BeExactly 'Key'
        Get-RecordOutcome (New-Rec @{ PublicKeySha256 = ('A' * 63); Epoch = 0 }) | Should -BeExactly 'Key'
        Get-RecordOutcome (New-Rec @{ PublicKeySha256 = ('A' * 64); Epoch = 0 }) | Should -BeExactly 'Epoch'
        Get-RecordOutcome (New-Rec @{ PublicKeySha256 = ('A' * 64) }) | Should -BeExactly 'Key'
    }

    It 'the key store refuses a duplicate id even when the records agree, and even for the id asked about' {
        Get-StoreOutcome @((New-Rec), (New-Rec)) | Should -BeExactly 'Authority'
        Get-StoreOutcome @((New-Rec), (New-Rec @{ EnrolledAuthorityId = 'authority-2'; PublicKeyHex = $script:Signer2.PublicKeyHex; PublicKeySha256 = $script:Signer2.PublicKeySha256 }), (New-Rec)) | Should -BeExactly 'Authority'
    }

    It 'ids that differ only in case are two authorities, and a lookup is ordinal' {
        $two = @((New-Rec), (New-Rec @{ EnrolledAuthorityId = 'AUTHORITY-1'; PublicKeyHex = $script:Signer2.PublicKeyHex; PublicKeySha256 = $script:Signer2.PublicKeySha256 }))
        Get-StoreOutcome $two 'authority-1' | Should -BeExactly 'None'
        Get-StoreOutcome $two 'AUTHORITY-1' | Should -BeExactly 'None'
        Get-StoreOutcome $two 'Authority-1' | Should -BeExactly 'Authority'
        $found = Invoke-InLab { param($r) Get-CtsApprovalEnrolledAuthority -EnrolledAuthorities $r -EnrolledAuthorityId 'AUTHORITY-1' } @(, $two)
        $found.PublicKeySha256 | Should -BeExactly $script:Signer2.PublicKeySha256
    }

    It 'an id that is not enrolled, an empty store and a null store are Authority' {
        Get-StoreOutcome @((New-Rec)) 'nobody' | Should -BeExactly 'Authority'
        Get-StoreOutcome @() | Should -BeExactly 'Authority'
        Get-StoreOutcome $null | Should -BeExactly 'Authority'
    }

    It 'a single record (not wrapped in an array) is a store of one' {
        Get-StoreOutcome (New-Rec) | Should -BeExactly 'None'
    }

    It 'a key without the uncompressed-point prefix, with the matching hash, fails the whole key store: prefix <Prefix>' -ForEach @(
        @{ Prefix = '05' }, @{ Prefix = '02' }, @{ Prefix = '00' }
    ) {
        $keyHex = $Prefix + $script:Signer.PublicKeyHex.Substring(2)
        $keyHash = (Get-TestSha256Hex ([Convert]::FromHexString($keyHex))).ToUpperInvariant()
        $bad = New-Rec @{ EnrolledAuthorityId = 'other'; PublicKeyHex = $keyHex; PublicKeySha256 = $keyHash }
        $good = New-Rec
        Get-StoreOutcome @($good, $bad) | Should -BeExactly 'Key'
        Get-StoreOutcome @($bad, $good) | Should -BeExactly 'Key'
        Get-Verdict (New-Env) @{ EnrolledAuthorities = @($good, $bad) } | Should -BeExactly 'Key'
    }

    It 'one malformed record blocks every authority: <Name>' -ForEach @(
        @{ Name = 'null'; Bad = { $null }; Code = 'Authority' }
        @{ Name = 'junk text'; Bad = { 'junk' }; Code = 'Authority' }
        @{ Name = 'a bad key'; Bad = { New-Rec @{ EnrolledAuthorityId = 'other'; PublicKeyHex = 'zz' } }; Code = 'Key' }
        @{ Name = 'a key hash mismatch'; Bad = { New-Rec @{ EnrolledAuthorityId = 'other'; PublicKeySha256 = ('B' * 64) } }; Code = 'Key' }
        @{ Name = 'a bad epoch'; Bad = { New-Rec @{ EnrolledAuthorityId = 'other'; Epoch = 0 } }; Code = 'Epoch' }
    ) {
        $good = New-Rec
        Get-StoreOutcome @($good, (& $Bad)) 'authority-1' | Should -BeExactly $Code
        Get-StoreOutcome @((& $Bad), $good) 'authority-1' | Should -BeExactly $Code
        Get-StoreOutcome @($good) 'authority-1' | Should -BeExactly 'None'
        $envelope = New-Env
        Get-Verdict $envelope @{ EnrolledAuthorities = @($good, (& $Bad)) } | Should -BeExactly $Code
    }
}

Describe 'approval snapshots: the deep copy' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        function Get-Tree($Value) { (Invoke-InLab { param($v) [pscustomobject]@{ V = (ConvertTo-CtsApprovalTree -Value $v -Label 'test') } } @(, $Value)).V }
        function Get-TreeOutcome($Value) { Get-InLabOutcome { param($v) $null = ConvertTo-CtsApprovalTree -Value $v -Label 'test' } @(, $Value) }
        function New-Chain([int]$Count) {
            $node = 'leaf'
            for ($i = 0; $i -lt $Count; $i++) { $node = @{ n = $node } }
            return $node
        }
    }

    It 'a table becomes an ordered dictionary with ordinal (case-sensitive) member names' {
        $source = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
        $source['a'] = 1
        $source['A'] = 2
        $tree = Get-Tree $source
        $tree | Should -BeOfType ([System.Collections.Specialized.OrderedDictionary])
        $tree.Count | Should -Be 2
        $tree['a'] | Should -Be 1
        $tree['A'] | Should -Be 2
        $tree.Contains('a') | Should -BeTrue
        $tree.Contains('b') | Should -BeFalse
    }

    It 'a custom object and a table of the same content give the same tree, at every depth' {
        $viaTable = Get-Tree @{ x = @{ y = @(@{ z = 1 }, 2) }; s = 'text' }
        $viaObject = Get-Tree ([pscustomobject]@{ x = [pscustomobject]@{ y = @([pscustomobject]@{ z = 1 }, 2) }; s = 'text' })
        $viaObject | Should -BeOfType ([System.Collections.Specialized.OrderedDictionary])
        $viaObject['x'] | Should -BeOfType ([System.Collections.Specialized.OrderedDictionary])
        $viaObject['x']['y'][0] | Should -BeOfType ([System.Collections.Specialized.OrderedDictionary])
        (ConvertTo-TestCanonJson $viaObject) | Should -BeExactly (ConvertTo-TestCanonJson $viaTable)
    }

    It 'the copy is deep: changing the original afterwards (table, nested table, array element) does not change the copy' {
        $inner = @{ k = 'before' }
        $list = [System.Collections.ArrayList]@('one', 'two')
        $original = @{ inner = $inner; list = $list; arr = @('p', 'q') }
        $tree = Get-Tree $original
        $inner['k'] = 'after'
        $inner['extra'] = 1
        $list.Add('three') | Out-Null
        $list[0] = 'changed'
        $original['arr'][0] = 'changed'
        $original['new'] = 1
        $tree['inner']['k'] | Should -BeExactly 'before'
        $tree['inner'].Contains('extra') | Should -BeFalse
        @($tree['list']).Count | Should -Be 2
        $tree['list'][0] | Should -BeExactly 'one'
        $tree['arr'][0] | Should -BeExactly 'p'
        $tree.Contains('new') | Should -BeFalse
    }

    It 'the copy is independent the other way too: changing the copy does not change the original' {
        $original = @{ inner = @{ k = 'before' }; arr = @('p', 'q') }
        $tree = Get-Tree $original
        $tree['inner']['k'] = 'tampered'
        $tree['arr'][0] = 'tampered'
        $tree['added'] = 1
        $original['inner']['k'] | Should -BeExactly 'before'
        $original['arr'][0] | Should -BeExactly 'p'
        $original.Contains('added') | Should -BeFalse
    }

    It 'a custom object is copied, not referenced: a later change of the object does not reach the copy' {
        $object = [pscustomobject]@{ k = 'before'; arr = @('p') }
        $tree = Get-Tree $object
        $object.k = 'after'
        $tree['k'] | Should -BeExactly 'before'
    }

    It 'a collection becomes an object array, an empty one stays empty, and nesting is kept' {
        $tree = Get-Tree @{ list = [System.Collections.ArrayList]@(1, 2); empty = @(); nested = @(, @(1, 2)); typed = [string[]]@('a', 'b') }
        , $tree['list'] | Should -BeOfType ([object[]])
        @($tree['list']).Count | Should -Be 2
        , $tree['empty'] | Should -BeOfType ([object[]])
        @($tree['empty']).Count | Should -Be 0
        , $tree['typed'] | Should -BeOfType ([object[]])
        @($tree['nested']).Count | Should -Be 1
        @($tree['nested'][0]).Count | Should -Be 2
    }

    It 'scalars and null pass through unchanged: <Name>' -ForEach @(
        @{ Name = 'a long'; Value = [long]5 }
        @{ Name = 'an int'; Value = 5 }
        @{ Name = 'a bool'; Value = $true }
        @{ Name = 'a double'; Value = [double]1.5 }
        @{ Name = 'a string'; Value = 'text' }
        @{ Name = 'a null'; Value = $null }
    ) {
        $tree = Get-Tree @{ v = $Value }
        if ($null -eq $Value) { $tree['v'] | Should -BeNullOrEmpty; $tree.Contains('v') | Should -BeTrue }
        else { $tree['v'] | Should -BeOfType ($Value.GetType()); $tree['v'] | Should -Be $Value }
    }

    It 'a member name that is not text is a Shape refusal at any depth' {
        Get-TreeOutcome @{ 1 = 'x' } | Should -BeExactly 'Shape'
        Get-TreeOutcome @{ a = @{ 2 = 'x' } } | Should -BeExactly 'Shape'
        $keyed = [System.Collections.Hashtable]::new(); $keyed[[guid]::NewGuid()] = 1
        Get-TreeOutcome $keyed | Should -BeExactly 'Shape'
    }

    It 'nesting up to 33 levels is copied, deeper nesting is a Shape refusal' {
        Get-TreeOutcome (New-Chain 33) | Should -BeExactly 'None'
        Get-TreeOutcome (New-Chain 34) | Should -BeExactly 'Shape'
        Get-TreeOutcome (New-Chain 500) | Should -BeExactly 'Shape'
    }

    It 'a table that contains itself is a Shape refusal, not a stack overflow' {
        $loop = @{}
        $loop['self'] = $loop
        Get-TreeOutcome $loop | Should -BeExactly 'Shape'
    }

    It 'an envelope member is read once: an object whose member changes on every read is verified as its first read' {
        $valid = New-Env
        $reads = [pscustomobject]@{ Count = 0 }
        $sha = $script:Sha
        $object = [pscustomobject]@{}
        foreach ($key in @($valid.Keys)) { $object | Add-Member -NotePropertyName $key -NotePropertyValue $valid[$key] }
        $object | Add-Member -Force -MemberType ScriptProperty -Name approvalSha256 -Value { $reads.Count++; if ($reads.Count -le 1) { $sha } else { ('b' * 64) } }.GetNewClosure()
        Get-Verdict $object | Should -BeExactly 'None'
        $reads.Count | Should -Be 1
    }
}

Describe 'approval envelope: the signed domain member' -Tag 'S14', 'S14Approval' {
    It 'the builder writes the fixed domain and the canonical text carries it' {
        $envelope = New-Env
        $envelope['domain'] | Should -BeExactly 'ctsReliability.approvalEnvelope/1'
        (ConvertTo-EnvelopeText $envelope) | Should -Match '"authority":\{[^}]*\},"domain":"ctsReliability\.approvalEnvelope/1","endpoint"'
    }

    It 'a missing domain is Shape, also when the envelope is signed again without it' {
        $envelope = Copy-TestDeep (New-Env)
        $envelope.Remove('domain')
        Get-Verdict $envelope | Should -BeExactly 'Shape'
        Get-Verdict (Set-Signature $envelope) | Should -BeExactly 'Shape'
    }

    It 'a domain other than the fixed one is Schema, also when the envelope is signed again: <Name>' -ForEach @(
        @{ Name = 'another version'; Value = 'ctsReliability.approvalEnvelope/2' }
        @{ Name = 'no version'; Value = 'ctsReliability.approvalEnvelope' }
        @{ Name = 'another case (lower)'; Value = 'ctsreliability.approvalenvelope/1' }
        @{ Name = 'another case (upper)'; Value = 'CTSRELIABILITY.APPROVALENVELOPE/1' }
        @{ Name = 'an empty text'; Value = '' }
        @{ Name = 'a leading space'; Value = ' ctsReliability.approvalEnvelope/1' }
        @{ Name = 'a trailing space'; Value = 'ctsReliability.approvalEnvelope/1 ' }
        @{ Name = 'a number'; Value = [long]1 }
        @{ Name = 'a boolean'; Value = $true }
        @{ Name = 'null'; Value = $null }
        @{ Name = 'an array holding the domain'; Value = @('ctsReliability.approvalEnvelope/1') }
    ) {
        $envelope = Copy-TestDeep (New-Env)
        $envelope['domain'] = $Value
        Get-Verdict $envelope | Should -BeExactly 'Schema'
        Get-Verdict (Set-Signature $envelope) | Should -BeExactly 'Schema'
    }

    It 'the signature covers the domain: a signature made over another domain does not verify once the domain is restored' {
        $other = Copy-TestDeep (New-Env)
        $other['domain'] = 'ctsReliability.approvalEnvelope/2'
        $signedOther = Set-Signature $other
        $signedOther['domain'] = 'ctsReliability.approvalEnvelope/1'
        Get-Verdict $signedOther | Should -BeExactly 'Signature'
    }

    It 'the strict reader enforces the domain too: <Name>' -ForEach @(
        @{ Name = 'another version'; Old = '"domain":"ctsReliability.approvalEnvelope/1"'; New = '"domain":"ctsReliability.approvalEnvelope/2"'; Code = 'Schema' }
        @{ Name = 'a number'; Old = '"domain":"ctsReliability.approvalEnvelope/1"'; New = '"domain":1'; Code = 'Schema' }
        @{ Name = 'a missing member'; Old = '"domain":"ctsReliability.approvalEnvelope/1",'; New = ''; Code = 'Shape' }
    ) {
        $text = ConvertTo-EnvelopeText (New-Env)
        $index = $text.IndexOf($Old, [System.StringComparison]::Ordinal)
        $index | Should -BeGreaterOrEqual 0
        Get-ReadOutcome ($text.Substring(0, $index) + $New + $text.Substring($index + $Old.Length)) | Should -BeExactly $Code
    }

    It 'the domain is not caller-controlled: the builder has no domain parameter' {
        $thrown = Get-Thrown { param($a) New-CtsApprovalEnvelope @a -Domain 'other' } @(, @{
                Signer = $script:Signer; EnrolledAuthorityId = 'authority-1'; Subject = 'run'; ApprovalSha256 = $script:Sha; AttemptId = [guid]::NewGuid().ToString('D'); Epoch = [long]7
                Endpoint = $script:Endpoint; MachineScope = @('HOST-1'); NotBeforeUtc = $script:NotBefore; NotAfterUtc = $script:NotAfter
            })
        $thrown | Should -Not -BeNullOrEmpty
    }
}

Describe 'approval envelope: the text size gate runs before any parsing' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        function Get-ReadFailure([string]$Json) { Get-Thrown { param($j) ConvertFrom-CtsApprovalEnvelopeJson -Json $j } @(, $Json) }
        $script:E8 = [string][char]0x00E9
        $script:Euro = [string][char]0x20AC
    }

    It 'a text of exactly 8192 characters passes the gate (it is refused later as not JSON): <Name>' -ForEach @(
        @{ Name = 'ASCII'; Make = { 'a' * 8192 } }
        @{ Name = '4096 two-byte characters, exactly 8192 bytes'; Make = { $script:E8 * 4096 } }
        @{ Name = '2730 three-byte characters, 8190 bytes'; Make = { $script:Euro * 2730 } }
    ) {
        $failure = Get-ReadFailure (& $Make)
        Get-Outcome $failure | Should -BeExactly 'Shape'
        $failure.Message | Should -Not -Match 'longer than'
    }

    It 'a text over the limit is Shape with the size message, by characters or by bytes: <Name>' -ForEach @(
        @{ Name = '8193 ASCII characters'; Make = { 'a' * 8193 } }
        @{ Name = '4097 two-byte characters (8194 bytes, 4097 characters)'; Make = { $script:E8 * 4097 } }
        @{ Name = '2731 three-byte characters (8193 bytes, 2731 characters)'; Make = { $script:Euro * 2731 } }
        @{ Name = 'a canonical envelope padded past the limit'; Make = { (ConvertTo-EnvelopeText (New-Env)) + (' ' * 8192) } }
        @{ Name = 'a huge member count'; Make = { '{' + ((1..3000 | ForEach-Object { '"k' + $_ + '":1' }) -join ',') + '}' } }
        @{ Name = 'a very deep nesting'; Make = { '[' * 50000 } }
    ) {
        $failure = Get-ReadFailure (& $Make)
        Get-Outcome $failure | Should -BeExactly 'Shape'
        $failure.Message | Should -Match 'longer than 8192'
    }

    It 'nothing is parsed for an oversized text, and the parser is reached at exactly the limit' {
        Mock -ModuleName CtsReliability ConvertFrom-Json { throw 'the parser was reached' }
        (Get-Outcome (Get-ReadFailure ('a' * 8193))) | Should -BeExactly 'Shape'
        Should -Invoke -ModuleName CtsReliability ConvertFrom-Json -Times 0 -Exactly
        (Get-Outcome (Get-ReadFailure ($script:E8 * 4097))) | Should -BeExactly 'Shape'
        Should -Invoke -ModuleName CtsReliability ConvertFrom-Json -Times 0 -Exactly
        (Get-Outcome (Get-ReadFailure ('a' * 8192))) | Should -BeExactly 'Shape'
        Should -Invoke -ModuleName CtsReliability ConvertFrom-Json -Times 1 -Exactly
        (Get-Outcome (Get-ReadFailure ($script:E8 * 4096))) | Should -BeExactly 'Shape'
        Should -Invoke -ModuleName CtsReliability ConvertFrom-Json -Times 2 -Exactly
    }

    It 'a real envelope text is far below the limit and still reads' {
        $text = ConvertTo-EnvelopeText (New-Env)
        $text.Length | Should -BeLessThan 2048
        Get-ReadOutcome $text | Should -BeExactly 'None'
    }
}

Describe 'approval envelope: the signer and serializer enforce the text size limit (BS12)' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        # Sixteen distinct 256-character backslash entries: each escapes to 512 characters, so the text is over 8192 while every member is valid.
        $script:HugeScope = [string[]]@(0..15 | ForEach-Object { ('\' * 255) + '0123456789abcdef'[$_] })
        $script:BigScope = [string[]]@(0..15 | ForEach-Object { ('s' * 255) + '0123456789abcdef'[$_] })
        function Get-EnvelopeParams([string[]]$Scope) {
            @{
                Signer = $script:Signer; EnrolledAuthorityId = 'authority-1'; Subject = 'run'; ApprovalSha256 = $script:Sha; AttemptId = [guid]::NewGuid().ToString('D'); Epoch = [long]7
                Endpoint = $script:Endpoint; MachineScope = $Scope; NotBeforeUtc = $script:NotBefore; NotAfterUtc = $script:NotAfter
            }
        }
    }

    It 'New-CtsApprovalEnvelope refuses to sign an envelope whose canonical text exceeds the reader limit' {
        $thrown = Get-Thrown { param($o) New-CtsApprovalEnvelope @o } @(, (Get-EnvelopeParams $script:HugeScope))
        Get-Outcome $thrown | Should -BeIn 'Shape', 'ArgumentException' -Because 'an envelope over 8192 characters could never be read back'
    }

    It 'the serializer refuses an envelope whose text exceeds the limit' {
        $envelope = Copy-TestDeep (New-Env)
        $envelope['machineScope'] = $script:HugeScope
        $thrown = Get-Thrown { param($e) ConvertTo-CtsApprovalEnvelopeJson -Envelope $e } @(, $envelope)
        Get-Outcome $thrown | Should -BeIn 'Shape', 'ArgumentException'
    }

    It 'a large but in-limit envelope still builds, serializes and reads back' {
        $envelope = Invoke-InLab { param($o) New-CtsApprovalEnvelope @o } @(, (Get-EnvelopeParams $script:BigScope))
        $text = ConvertTo-EnvelopeText $envelope
        $text.Length | Should -BeGreaterThan 4096
        $text.Length | Should -BeLessThan 8192
        Get-ReadOutcome $text | Should -BeExactly 'None'
    }
}

Describe 'approval ledger: the stream dispose cannot mask the consumed-unknown refusal (BS13)' -Tag 'S14', 'S14Approval' {
    It 'Use-CtsApprovalLedgerEntry disposes its stream inside a try with a catch so a dispose failure cannot replace the primary exception' {
        $tokens = $null; $parseErrors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root 'src\ApprovalEnvelope.ps1'), [ref]$tokens, [ref]$parseErrors)
        $parseErrors.Count | Should -Be 0
        $function = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Use-CtsApprovalLedgerEntry' }, $true)
        $dispose = @($function.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -ceq 'Dispose' -and $n.Expression.ToString() -ceq '$stream' }, $true))
        $dispose.Count | Should -Be 1
        $node = $dispose[0].Parent
        $guarded = $false
        while ($null -ne $node -and $node -ne $function) {
            if ($node -is [System.Management.Automation.Language.TryStatementAst] -and $node.CatchClauses.Count -gt 0 -and $node.Body.Extent.StartOffset -le $dispose[0].Extent.StartOffset -and $dispose[0].Extent.EndOffset -le $node.Body.Extent.EndOffset) { $guarded = $true; break }
            $node = $node.Parent
        }
        $guarded | Should -BeTrue -Because 'the finally block must not let $stream.Dispose() throw over the ConsumedUnknown exception'
    }
}

Describe 'approval ledger: the consumer id and the injectable clock' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        function Set-TestClock($Value) { & $script:Module { param($v) $script:CtsApprovalTestNowUtcEpoch = $v } $Value }
        function Get-ModuleNow { & $script:Module { Get-CtsApprovalNowUtcEpoch } }
        function Invoke-UseDefaultClock($Envelope, [string]$Root, [hashtable]$Over = @{}) {
            $a = @{ Envelope = $Envelope; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1'; HostLabRoot = $Root; ConsumerId = 'consumer-1' }
            foreach ($key in $Over.Keys) { $a[$key] = $Over[$key] }
            return (Invoke-InLab { param($a) Use-CtsApprovalEnvelope @a } @(, $a))
        }
    }
    AfterEach { Set-TestClock $null }

    It 'a bad consumer id is an argument exception after verification, creates no ledger directory and leaves the envelope usable: <Name>' -ForEach @(
        @{ Name = 'a leading space'; Value = ' consumer' }
        @{ Name = 'a trailing space'; Value = 'consumer ' }
        @{ Name = 'a blank'; Value = ' ' }
        @{ Name = 'a tab'; Value = "con`tsumer" }
        @{ Name = 'a line feed'; Value = "con`nsumer" }
        @{ Name = '129 characters'; Value = ('c' * 129) }
        @{ Name = 'a non-ASCII character'; Value = ('c' + [char]0x00E9) }
    ) {
        $root = New-HostRoot
        $envelope = New-Env
        $thrown = Get-Thrown { param($a) Use-CtsApprovalEnvelope @a } @(, @{
                Envelope = $envelope; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint
                MachineId = 'HOST-1'; HostLabRoot = $root; ConsumerId = $Value; NowUtcEpoch = $script:Now
            })
        Get-Outcome $thrown | Should -BeExactly 'ArgumentException'
        [System.IO.Directory]::Exists((Join-Path $root 'approvals')) | Should -BeFalse
        Get-UseOutcome $root $script:Sha @{ ConsumerId = 'consumer-1' } | Should -BeExactly 'None'
    }

    It 'a consumer id of 1 and of 128 printable characters is accepted' {
        foreach ($id in 'c', ('c' * 128), 'a b', '~!') {
            $root = New-HostRoot
            Get-UseOutcome $root $script:Sha @{ ConsumerId = $id } | Should -BeExactly 'None'
        }
    }

    It 'the module test clock defaults to null' {
        (& $script:Module { $script:CtsApprovalTestNowUtcEpoch }) | Should -BeNullOrEmpty
        ($null -eq (& $script:Module { $script:CtsApprovalTestNowUtcEpoch })) | Should -BeTrue
    }

    It 'without a pin the clock is the real UTC clock' {
        $real = [long][System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $seen = Get-ModuleNow
        $seen | Should -BeGreaterOrEqual ($real - 5)
        $seen | Should -BeLessOrEqual ($real + 5)
    }

    It 'a pin is the clock, a pin of 0 included, and unsetting it restores the real clock' {
        Set-TestClock ([long]1234)
        Get-ModuleNow | Should -Be 1234
        Set-TestClock ([long]0)
        Get-ModuleNow | Should -Be 0
        Set-TestClock $null
        Get-ModuleNow | Should -BeGreaterThan 1700000000
    }

    It 'the verifier and the ledger use the pin when -NowUtcEpoch is omitted: consumed at the pinned time' {
        $root = New-HostRoot
        Set-TestClock ($script:Now + 7)
        $record = Invoke-UseDefaultClock (New-Env) $root
        $record.ConsumedUtcEpoch | Should -Be ($script:Now + 7)
        [System.IO.File]::ReadAllText((Get-LedgerFile $root $script:Sha)) | Should -Match ('"consumedUtcEpoch":' + ($script:Now + 7) + ',')
    }

    It 'Test-CtsApprovalEnvelope and the ledger entry use the pin when -NowUtcEpoch is omitted' {
        Set-TestClock ($script:Now + 3)
        $a = @{ Envelope = (New-Env); EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint; MachineId = 'HOST-1' }
        (Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a } @(, $a)) | Should -BeTrue
        $detail = Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a -Detail } @(, $a)
        $detail.Valid | Should -BeTrue
        Set-TestClock ($script:Now - 100000)
        $detail = Invoke-InLab { param($a) Test-CtsApprovalEnvelope @a -Detail } @(, $a)
        $detail.Code | Should -BeExactly 'NotYetValid'
        Set-TestClock ([long]4321)
        $root = New-HostRoot
        $l = @{ HostLabRoot = $root; ApprovalSha256 = $script:Sha; Subject = 'run'; AttemptId = [guid]::NewGuid().ToString('D'); Epoch = [long]7; ConsumerId = 'consumer-1' }
        (Invoke-InLab { param($a) Use-CtsApprovalLedgerEntry @a } @(, $l)).ConsumedUtcEpoch | Should -Be 4321
        [System.IO.File]::ReadAllText((Get-LedgerFile $root $script:Sha)) | Should -Match '"consumedUtcEpoch":4321,'
    }

    It 'with the pin removed the real clock decides: a window around the pin is not yet valid, a window around the real time is valid' {
        $real = [long][System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $future = New-Env @{ NotBeforeUtc = [long]($real + 1000); NotAfterUtc = [long]($real + 2000) }
        $root = New-HostRoot
        Set-TestClock ($real + 1500)
        $null = Invoke-UseDefaultClock $future $root
        Set-TestClock $null
        $root2 = New-HostRoot
        $thrown = Get-Thrown { param($a) Use-CtsApprovalEnvelope @a } @(, @{
                Envelope = $future; EnrolledAuthorities = $script:Enrolled; ExpectedSubject = 'run'; ExpectedApprovalSha256 = $script:Sha; ExpectedEndpoint = $script:Endpoint
                MachineId = 'HOST-1'; HostLabRoot = $root2; ConsumerId = 'consumer-1'
            })
        Get-Outcome $thrown | Should -BeExactly 'NotYetValid'
        [System.IO.Directory]::Exists((Join-Path $root2 'approvals')) | Should -BeFalse
        $current = New-Env @{ NotBeforeUtc = [long]($real - 100); NotAfterUtc = [long]($real + 3600) }
        (Invoke-UseDefaultClock $current (New-HostRoot)).ConsumedUtcEpoch | Should -BeGreaterOrEqual ($real - 5)
    }

    It 'an explicit -NowUtcEpoch wins over the pin' {
        Set-TestClock ([long]5)
        $root = New-HostRoot
        $record = Invoke-UseDefaultClock (New-Env) $root @{ NowUtcEpoch = [long]($script:Now + 3) }
        $record.ConsumedUtcEpoch | Should -Be ($script:Now + 3)
    }
}

Describe 'scenario plan gate: the firewall rule set digest is recomputed from the rules' -Tag 'S14', 'S14Approval' {
    It 'real plans from Resolve-CtsScenarioPlan are usable for all four subjects, with the golden approval digest' {
        foreach ($plan in $script:Plan, $script:Plan2) {
            foreach ($subject in 'run', 'networkApply', 'firewall', 'binaryStage') {
                Get-PlanOutcome $plan $subject | Should -BeExactly 'None'
                $planSubject = if ($subject -ceq 'binaryStage') { 'binary' } else { $subject }
                $entry = Invoke-InLab { param($p, $s) Assert-CtsApprovalPlanUsable -ScenarioPlan $p -Subject $s } @($plan, $subject)
                $entry.ApprovalSha256 | Should -BeExactly (Get-GoldenApprovalSha $plan $planSubject)
            }
        }
    }

    It 'the translator ruleSetSha256 is the digest of its own rules (the golden digest, computed independently)' {
        $firewall = $script:Plan['setup']['firewall']
        @($firewall['rules']).Count | Should -BeGreaterThan 0
        $firewall['ruleSetSha256'] | Should -BeExactly (Get-CanonSha $firewall['rules'])
    }

    It 'a firewall approval is refused as PlanMismatch when the plan states another ruleSetSha256, even though the plan was sealed again: <Name>' -ForEach @(
        @{ Name = 'another digest'; Edit = { param($p) $p['setup']['firewall']['ruleSetSha256'] = ('f' * 64) } }
        @{ Name = 'the right digest in upper case'; Edit = { param($p) $p['setup']['firewall']['ruleSetSha256'] = ([string]$p['setup']['firewall']['ruleSetSha256']).ToUpperInvariant() } }
        @{ Name = 'no digest'; Edit = { param($p) $p['setup']['firewall'].Remove('ruleSetSha256') } }
        @{ Name = 'a null digest'; Edit = { param($p) $p['setup']['firewall']['ruleSetSha256'] = $null } }
        @{ Name = 'a number as digest'; Edit = { param($p) $p['setup']['firewall']['ruleSetSha256'] = [long]5 } }
        @{ Name = 'a rule changed and the old digest kept'; Edit = { param($p) $p['setup']['firewall']['rules'][0]['action'] = 'Block' } }
        @{ Name = 'a rule removed and the old digest kept'; Edit = { param($p) $p['setup']['firewall']['rules'] = @($p['setup']['firewall']['rules'] | Select-Object -Skip 1) } }
        @{ Name = 'a rule added and the old digest kept'; Edit = { param($p) $p['setup']['firewall']['rules'] = @($p['setup']['firewall']['rules']) + @([ordered]@{ vm = 'A'; name = 'extra'; action = 'Allow' }) } }
    ) {
        $plan = New-SealedPlan $Edit
        Get-PlanOutcome $plan 'firewall' | Should -BeExactly 'PlanMismatch'
    }

    It 'a firewall plan without a rules array is PlanMismatch: <Name>' -ForEach @(
        @{ Name = 'rules removed'; Edit = { param($p) $p['setup']['firewall'].Remove('rules') } }
        @{ Name = 'rules null'; Edit = { param($p) $p['setup']['firewall']['rules'] = $null } }
        @{ Name = 'rules a string'; Edit = { param($p) $p['setup']['firewall']['rules'] = 'allow everything' } }
        @{ Name = 'rules a number'; Edit = { param($p) $p['setup']['firewall']['rules'] = [long]5 } }
        @{ Name = 'firewall a string'; Edit = { param($p) $p['setup']['firewall'] = 'none' } }
    ) {
        $plan = New-SealedPlan $Edit
        Get-PlanOutcome $plan 'firewall' | Should -BeExactly 'PlanMismatch'
    }

    It 'a plan sealed around a false ruleSetSha256 (the entry digests minted from the false claim) is still PlanMismatch: <Name>' -ForEach @(
        @{ Name = 'an invented digest'; Edit = { param($p) $p['setup']['firewall']['ruleSetSha256'] = ('f' * 64) } }
        @{ Name = 'a rule changed and the old digest kept'; Edit = { param($p) $p['setup']['firewall']['rules'][0]['action'] = 'Block' } }
    ) {
        $plan = New-SealedPlan $Edit
        $claimed = [string]$plan['setup']['firewall']['ruleSetSha256']
        $entry = Get-PlanEntry $plan 'firewall'
        $entry['subjectDigest'] = $claimed
        $entry['approvalSha256'] = Get-GoldenApprovalSha $plan 'firewall' $claimed
        Get-PlanOutcome $plan 'firewall' | Should -BeExactly 'PlanMismatch'
    }

    It 'a firewall plan whose rules are not an array is PlanMismatch even when the ruleSetSha256 is the digest of that value and the plan is sealed: <Name>' -ForEach @(
        @{ Name = 'a string'; Value = 'allow everything' }
        @{ Name = 'a number'; Value = [long]5 }
    ) {
        $plan = New-SealedPlan { param($p) $p['setup']['firewall']['rules'] = $Value; $p['setup']['firewall']['ruleSetSha256'] = Get-CanonSha $Value }
        Get-PlanOutcome $plan 'firewall' | Should -BeExactly 'PlanMismatch'
    }

    It 'a plan whose rules and ruleSetSha256 agree is accepted (the check is consistency, not a fixed value)' {
        $plan = New-SealedPlan { param($p)
            $p['setup']['firewall']['rules'][0]['action'] = 'Block'
            $p['setup']['firewall']['ruleSetSha256'] = Get-CanonSha $p['setup']['firewall']['rules']
        }
        Get-PlanOutcome $plan 'firewall' | Should -BeExactly 'None'
        $entry = Invoke-InLab { param($p) Assert-CtsApprovalPlanUsable -ScenarioPlan $p -Subject 'firewall' } @(, $plan)
        $entry.ApprovalSha256 | Should -BeExactly (Get-GoldenApprovalSha $plan 'firewall')
        $entry.ApprovalSha256 | Should -Not -BeExactly (Get-PlanEntry $script:Plan 'firewall')['approvalSha256']
    }

    It 'the firewall approval digest is Get-CtsExpectedApprovalSha256 for a plan whose rule set digest is inconsistent: refused' {
        $plan = New-SealedPlan { param($p) $p['setup']['firewall']['ruleSetSha256'] = ('f' * 64) }
        $thrown = Get-Thrown { param($p) Get-CtsExpectedApprovalSha256 -Subject 'firewall' -ScenarioPlan $p } @(, $plan)
        Get-Outcome $thrown | Should -BeExactly 'PlanMismatch'
    }
}

Describe 'network apply drift: the observed plan must state a clean status' -Tag 'S14', 'S14Approval' {
    BeforeAll {
        function Get-DriftFailure($Approved, $Current) { Get-Thrown { param($a, $c) Assert-CtsNetworkApplyNoDrift -ApprovedPlan $a -CurrentPlan $c } @($Approved, $Current) }
    }

    It 'an observation that does not state <Member> is Drift and says so' -ForEach @(@{ Member = 'status' }, @{ Member = 'blockers' }) {
        $current = Copy-TestDeep $script:BaseApply
        $current.Remove($Member)
        $failure = Get-DriftFailure $script:BaseApply $current
        Get-Outcome $failure | Should -BeExactly 'Drift'
        $failure.Message | Should -Match $Member
    }

    It 'a blockers value that is not an empty list is Drift: <Name>' -ForEach @(
        @{ Name = 'null'; Value = $null }
        @{ Name = 'a string'; Value = 'none' }
        @{ Name = 'an empty string'; Value = '' }
        @{ Name = 'a number'; Value = [long]0 }
        @{ Name = 'one blocker'; Value = @('H5: bridge bound') }
    ) {
        $current = Copy-TestDeep $script:BaseApply
        $current['blockers'] = $Value
        Get-Outcome (Get-DriftFailure $script:BaseApply $current) | Should -BeExactly 'Drift'
    }

    It 'a status that is not exactly ApplyRequired is Drift: <Name>' -ForEach @(
        @{ Name = 'null'; Value = $null }
        @{ Name = 'an empty string'; Value = '' }
        @{ Name = 'upper case'; Value = 'APPLYREQUIRED' }
        @{ Name = 'lower case'; Value = 'applyrequired' }
        @{ Name = 'a trailing space'; Value = 'ApplyRequired ' }
        @{ Name = 'a leading space'; Value = ' ApplyRequired' }
        @{ Name = 'a number'; Value = [long]1 }
        @{ Name = 'NoChange'; Value = 'NoChange' }
        @{ Name = 'Blocked'; Value = 'Blocked' }
    ) {
        $current = Copy-TestDeep $script:BaseApply
        $current['status'] = $Value
        $failure = Get-DriftFailure $script:BaseApply $current
        Get-Outcome $failure | Should -BeExactly 'Drift'
        $failure.Message | Should -Match 'status'
    }

    It 'an empty blockers array of any common kind is accepted' {
        foreach ($empty in @(), [object[]]@(), [System.Collections.ArrayList]::new(), [System.Collections.Generic.List[string]]::new()) {
            $current = Copy-TestDeep $script:BaseApply
            $current['blockers'] = $empty
            Get-Outcome (Get-DriftFailure $script:BaseApply $current) | Should -BeExactly 'None'
        }
    }

    It 'only the observation has to state status and blockers (the approved plan is compared on its content members)' {
        $approved = Copy-TestDeep $script:BaseApply
        $approved.Remove('status')
        $approved.Remove('blockers')
        Get-Outcome (Get-DriftFailure $approved (Copy-TestDeep $script:BaseApply)) | Should -BeExactly 'None'
    }
}
