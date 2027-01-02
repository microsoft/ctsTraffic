# Scenario runner (smoke runs)

`TestScripts\Reliability\Invoke-CtsScenarioRun.ps1` runs one finite TCP smoke
scenario on the lab VMs (ctsRel-A/B/C from [`lab.v1.json`](../../TestScripts/Reliability/lab.v1.json))
in four phases: **Review** (offline), **Firewall**, **Run** and **Cleanup**.
Each change needs a signed approval envelope bound to the scenario plan hash.
Envelopes are consumed before the change they approve; nothing is retried.

Scenarios (`TestScripts\Reliability\scenarios\`): `smoke-2vm-ipv4`,
`smoke-2vm-ipv6`, `smoke-3vm-ipv4`, `smoke-3vm-ipv6`.

Run every command in an elevated PowerShell from the repository root.

## 1. Runner config (once per host)

The runner reads only `C:\ProgramData\ctsReliability\runner.json`. It refuses
the file, its folder or `hostLabRoot` if anyone other than SYSTEM,
Administrators or TrustedInstaller can change them. `hostLabRoot` cannot be under
`Windows`, `Program Files`, `ProgramData` or `Users`. Keep it directly under
the drive root, so no user-writable folder is above it.

```powershell
New-Item -ItemType Directory -Force C:\ctsReliabilityRun, C:\ProgramData\ctsReliability | Out-Null
foreach ($dir in 'C:\ctsReliabilityRun', 'C:\ProgramData\ctsReliability') {
    icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
    icacls $dir /setowner '*S-1-5-32-544'
}
```

Write `runner.json` after enrollment (step 3), which gives the key values.

## 2. Lab, credential and snapshot

The lab must already be provisioned (`Invoke-CtsLabProvision.ps1 -Apply`), with
the clean checkpoints. The runner only creates absent approved `ctsRel-*`
firewall rules; every other lab rule must already be compliant.

```powershell
.\TestScripts\Reliability\Set-CtsGuestCredential.ps1
.\TestScripts\Reliability\New-CtsSystemSnapshot.ps1 -OutputRoot C:\ctsReliability\snapshots
$snapshot = '<C:\ctsReliability\snapshots\<id>\snapshot.json>'
```

## 3. Enroll the host and write the config (once per host)

Enrollment needs explicit owner approval (see the
[completion roadmap](completion-roadmap.md)). The runner never enrolls.

```powershell
Import-Module .\TestScripts\Reliability\CtsReliability.psm1
$m = Get-Module CtsReliability
$enroll = & $m { Register-CtsPilotConnectedHost -HostStoreDirectory C:\ctsReliability\admission\connected-host `
    -AuthorityKeyName ctsPilotAuth-ctsRel-amd64 }
$config = [ordered]@{
    schemaVersion = 1
    hostLabRoot = 'C:\ctsReliabilityRun'
    enrolledAuthorities = @([ordered]@{
        EnrolledAuthorityId = 'ctsRel-amd64'
        PublicKeyHex = $enroll.Signer.PublicKeyHex
        PublicKeySha256 = $enroll.Signer.PublicKeySha256
        Epoch = 1
    })
}
$enroll.Signer.Dispose()
$config | ConvertTo-Json -Depth 5 | Set-Content -Encoding ascii C:\ProgramData\ctsReliability\runner.json
```

Undo with `Unregister-CtsPilotConnectedHost` (module function, same approval).

## 4. Minting envelopes

Review the printed plan, argv and rules before signing. Each envelope is valid
for at most 24 hours and for one use.

```powershell
function New-RunEnvelope($Subject, $ApprovalSha256, $Endpoint, $Path) {
    & (Get-Module CtsReliability) {
        param($Subject, $Sha, $Endpoint, $Path)
        $authority = (Read-CtsScenarioRunnerConfig).EnrolledAuthorities[0]
        $signer = Open-CtsPilotPersistedAuthoritySigner -KeyName ctsPilotAuth-ctsRel-amd64 -RequireMachineScope $true
        try {
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $envelope = New-CtsApprovalEnvelope -Signer $signer -EnrolledAuthorityId $authority.EnrolledAuthorityId `
                -Subject $Subject -ApprovalSha256 $Sha -AttemptId (New-CtsApprovalAttemptId) -Epoch $authority.Epoch `
                -Endpoint $Endpoint -MachineScope @($env:COMPUTERNAME) -NotBeforeUtc ($now - 60) -NotAfterUtc ($now + 3600)
            [IO.File]::WriteAllText($Path, (ConvertTo-CtsApprovalEnvelopeJson -Envelope $envelope))
        }
        finally { $signer.Dispose() }
    } $Subject $ApprovalSha256 $Endpoint $Path
}
```

## 5. Run one scenario

Use the same scenario, snapshot and `-RunId` in every phase. A new run needs a
new `RunId` and new envelopes. `-Architecture` (default `amd64`; `arm64` uses the
checked-in arm64 binary) is part of the plan, so use the same value in every
phase. Set `$name` to `smoke-2vm-ipv4`,
`smoke-2vm-ipv6`, `smoke-3vm-ipv4` or `smoke-3vm-ipv6`.

```powershell
$name = 'smoke-2vm-ipv4'
$runner = '.\TestScripts\Reliability\Invoke-CtsScenarioRun.ps1'
$common = @{ ScenarioPath = ".\TestScripts\Reliability\scenarios\$name.scenario.json"
    SnapshotPath = $snapshot; RunId = [guid]::NewGuid().ToString('D') }
$out = "C:\ctsReliabilityRun\envelopes\$($common.RunId)"
New-Item -ItemType Directory -Force $out | Out-Null

$review = & $runner @common -Phase Review
$review | Format-List

New-RunEnvelope firewall $review.Approvals.firewall $review.Endpoint "$out\firewall.json"
$firewall = & $runner @common -Phase Firewall -FirewallEnvelopePath "$out\firewall.json"
$firewall | Format-List

$runArgs = @{}
if ($firewall.NetworkPlanPath) {
    # Review $firewall.NetworkPlanPath before signing.
    New-RunEnvelope networkApply $firewall.NetworkApprovalSha256 $review.Endpoint "$out\network.json"
    $runArgs = @{ NetworkPlanPath = $firewall.NetworkPlanPath; NetworkPlanSha256 = $firewall.NetworkPlanSha256
        NetworkEnvelopePath = "$out\network.json" }
}
New-RunEnvelope binaryStage $review.Approvals.binaryStage $review.Endpoint "$out\binary.json"
New-RunEnvelope run $review.Approvals.run $review.Endpoint "$out\run.json"
& $runner @common -Phase Run -BinaryStageEnvelopePath "$out\binary.json" -RunEnvelopePath "$out\run.json" @runArgs
```

Once `Run` has passed its early gates (idle host, completed `Firewall` journal,
readable binary and run envelopes, stored credential), it cleans up (removes
rules and the binary it created) whatever the outcome, and writes
`<hostLabRoot>\runs\<RunId>\summary-<attempt>.json`. It throws unless the
verdict is `Succeeded`; a cleanup that errors or leaves something behind makes
the verdict `Failed`, with the detail under `cleanup` in the summary. If an early
gate throws, nothing is cleaned up and no summary is written: the firewall rules
remain until you run `-Phase Cleanup`. Guest and host artifacts are under
`runs\<RunId>\` in `labRoot` and `hostLabRoot`.

The `run` envelope is consumed once for all pairs. Each server/client pair gets
its own engine RunId and AttemptId (the host admission ledger accepts each only
once), journaled in `run-<attempt>.journal.jsonl` before launch. Pairs run in
order; the first one that does not succeed, including a host that is not `Idle`
afterwards, stops the run.

Each pair's artifact folder is `<first 16 of planSha256>-p<pair>-<first 8 of
AttemptId>`; the journal and summary keep the full values. The engine limits each
path part to 63 characters and a full path to 240, so `Review` (and `Firewall`
and `Run`) refuses a `hostLabRoot` or lab root that would exceed that.

If a phase was interrupted, an early `Run` gate threw, or to undo a `Firewall`
phase without running:

```powershell
& $runner @common -Phase Cleanup
```

`Cleanup` removes only what the journals of that `RunId` say was created and
lists anything it left.
