# CtsReliability lab scripts

PowerShell tooling for the Windows networking reliability lab described in
[documents/reliability](../../documents/reliability/README.md). The lab values
come from [`lab.v1.json`](lab.v1.json) and are explained in
[lab configuration](../../documents/reliability/lab-configuration.md).

Every script that changes the system **plans by default** and changes nothing
until you add `-Apply`.

Guest firewall rules created by provisioning are scoped only by protocol,
ports, and local/remote IP addresses. Do not set application, package,
service, or interface filters; the guest configurator detects legacy filters.

| Script | Purpose | Needs elevation |
| --- | --- | --- |
| `Set-CtsLocalConfig.ps1 [-DebuggerSourceAmd64 <msi>] [-DebuggerSourceArm64 <msi>] [-Apply]` | Plan or write the internal debugger share paths to `C:\ctsReliability\lab.local.json`, outside the repository. Prompts for this host's architecture if no path is given | No |
| `Set-CtsGuestCredential.ps1` | Prompt for the guest `ctsadmin` password and store it in Windows Credential Manager | No |
| `Update-CtsDebuggerCache.ps1` | Refresh the host's cached debugger MSI when the share has a newer version | No |
| `Get-CtsWindowsIso.ps1 [-Source <url-or-path>] [-ExpectedSha256 <hash>] [-Apply]` | Plan or cache the Windows ISO under `C:\ctsReliability\iso`, verifying its SHA-256. A cached ISO is reused and only replaced with `-Refresh` | No |
| `New-CtsGoldenImage.ps1 [-IsoPath <iso>] [-Apply]` | Plan or build the read-only golden VHDX, from the cached ISO by default | For `-Apply` |
| `Invoke-CtsLabProvision.ps1 [-Apply]` | Plan or create switches, VMs and disks, configure guests, install the debugger, restart each guest once (a guest restart that must produce a new boot, never a hard reset), verify, then take and record the clean checkpoint. A VM whose recorded clean checkpoint exists is only verified, read-only; an unrecorded checkpoint with that name blocks the plan | For `-Apply` |
| `Set-CtsGuestClock.ps1 -PreTrafficCheck -ToleranceMilliseconds 1000 -EvidencePath <new-json>` | Read-only baseline clock check for every declared guest; legacy plan and approved apply modes are separate | Hyper-V Administrators (all modes) |
| `Set-CtsTestNetwork.ps1 -AddressFamily IPv4\|IPv6 [-PlanPath <json>] [-Apply [-Mesh] -ApprovedPlanSha256 <hash> -EvidencePath <jsonl> -ApprovalEnvelopePath <json> -ScenarioPath <json> -SnapshotPath <json> -RunId <guid>] [-Verify [-Mesh] -EvidencePath <json>]` (`-Verify` also accepts `-AddressFamily Both`) | Plan one family's test-NIC addresses and the external-isolation check; apply only a reviewed, hash-pinned plan with a `networkApply` approval envelope (guests only, never the host), or verify read-only before and after each run | Hyper-V Administrators (all modes) |
| `Invoke-CtsScenarioRun.ps1 -Phase Review\|Firewall\|Run\|Cleanup -ScenarioPath <json> -SnapshotPath <json> [-RunId <guid>]` | Run one smoke scenario in approved phases; see [scenario runner](../../documents/reliability/scenario-runner.md) | For all but offline review |
| `New-CtsSystemSnapshot.ps1 [-HostOnly]` | Capture a read-only host and guest snapshot. By procedure (the script does not check), capture the reference and every later snapshot from an elevated session over the same guest channel, so Defender exclusions are readable in both | Yes, by procedure |
| `Invoke-CtsBugcheckCaptureTest.ps1 -VMName <vm> -NotMyFaultPath <exe> [-Architecture amd64\|arm64] [-DebuggerPath <cdb>] -Stage Prepare\|Crash [-Apply]` | Plan, or with `-Apply` run, the deliberate bugcheck and MEMORY.DMP capture test on one guest with NotMyFault `crash 0x01`. `Prepare` stages the exe and verifies its EULA; `Crash` bugchecks the guest once, supervises recovery with a deadline, reads the dump with the host `cdb` and checks the bugcheck events and Defender. Both `-Apply` stages can crash the guest: each needs separate approval and is never retried, and both plans block unless the VM's `ctsReliability-clean` checkpoint is recorded in the ownership journal and the live checkpoint still has the recorded Id. The exe must be Sysinternals-signed for the selected `-Architecture` (default `amd64`; must equal the host architecture; rule in the [roadmap](../../documents/reliability/completion-roadmap.md#decisions-and-work-that-cut-across-steps)) and sit next to (or one folder below) a `metadata.json` with `exeName`, `exeSha256` and `peMachine` (naming the same architecture). Evidence goes to `<labRoot>\lab\bugcheck-<time>-<vm>`; an unresolved attempt blocks the next one until `-PreviousAttemptReviewed <folder>` | Yes |
| `Compare-CtsSystemSnapshot.ps1 -Reference <dir> -Difference <dir>` | Report drift between two snapshots | No |
| `Get-CtsPoolTagSnapshot.ps1 [-Path <csv>]` | Capture kernel pool usage per tag | Yes |
| `Compare-CtsPoolTagSnapshot.ps1 -Reference <csv> -Difference <csv>` | Report pool growth per tag | No |

First-time setup order, run from an elevated session. Never commit internal
server names or paths to this repository; `Set-CtsLocalConfig.ps1` keeps them
in `C:\ctsReliability\lab.local.json`, outside it.

```powershell
.\TestScripts\Reliability\Set-CtsLocalConfig.ps1                                             # prompts; review the plan
.\TestScripts\Reliability\Set-CtsLocalConfig.ps1 -DebuggerSourceArm64 '<path-to-dbg_arm64.msi>' -Apply
.\TestScripts\Reliability\Set-CtsGuestCredential.ps1
.\TestScripts\Reliability\Update-CtsDebuggerCache.ps1
.\TestScripts\Reliability\Get-CtsWindowsIso.ps1 -Source '<url-or-path>' -ExpectedSha256 <hash>          # review the plan
.\TestScripts\Reliability\Get-CtsWindowsIso.ps1 -Source '<url-or-path>' -ExpectedSha256 <hash> -Apply
.\TestScripts\Reliability\New-CtsGoldenImage.ps1                                             # review the plan
.\TestScripts\Reliability\New-CtsGoldenImage.ps1 -Apply
.\TestScripts\Reliability\Invoke-CtsLabProvision.ps1                                         # review the plan
.\TestScripts\Reliability\Invoke-CtsLabProvision.ps1 -Apply
```

Provisioning configures Hyper-V-only time once. The internal finite-pilot
runner runs the [read-only clock gate](../../documents/reliability/deliverables/clock-alignment.md#validation-only-workflow)
at server worker release. For standalone validation, use the approved
tolerance of **1000 ms** and a new evidence path, omitting the plan and approval
hash. Baseline policy checks the absolute reported guest-to-host offset,
inclusive of ±1000 ms, without adding uncertainty or drift. A confirmed
out-of-tolerance candidate blocks even if another candidate is aligned.
Missing or inconsistent timing produces `ReadyWithWarnings`, with unavailable
offsets explicitly distinguished from successful alignment and raw candidates
retained. The former 510 ms sample-age/span, 32 ms monotonic and 5000 ms
decision-age precision diagnostics cannot block baseline readiness; inconsistent
timestamps remain unavailable rather than a fabricated offset. Healthy external
NTP is not required for this host-relative check. VM/guest identity, guest
time-source configuration, transport, cleanup and evidence-write failures still
block or return `Unknown`. Only the current `Ready` or `ReadyWithWarnings`,
with independently verified identities for every declared VM, permits the
baseline release. This is not a workload authorization. The gate uses the existing lab
operation lock, not legacy apply claims. Do not rerun apply or alter its
claims as part of validation. Legacy hashed plans, clock-setting apply and
plan-bound checks retain their original conservative tolerance, host-health
and freshness rules. Direct module callers must explicitly select
`Test-CtsGuestClock -Policy Baseline -ToleranceMilliseconds 1000`; the module
default remains `Legacy`.

Test-network setup is another operator-approved step: plan one family,
approve the plan's SHA-256, apply, then `-Verify` before and after each run.
Provisioning disables interface learning (IPv4 DHCP and router discovery on
every guest NIC; IPv6 router discovery, DHCP and managed or other stateful
configuration on test NICs) so the isolation check can rely on it. The tool
changes guest addresses and, if planned, stops and disables RemoteAccess in a
guest; it never changes the host. The I6-Active echo probes are corroboration only: a reply fails the check, a missing reply proves nothing. IPv4 plan and verify have run live on the AMD64 and ARM64 labs (evidence in the
[tooling results](../../documents/reliability/history/tooling-results.md)); IPv6 has not been verified live. See [test network](../../documents/reliability/deliverables/test-network.md)
for the rules, the accepted host-trust risk and the commands.

Microsoft does not offer a stable download URL for the Windows ISO, so
`Get-CtsWindowsIso.ps1` does not scrape microsoft.com. Get a link for the
host's architecture from the
[Windows 11 x64 download page](https://www.microsoft.com/en-us/software-download/windows11)
("Download Windows 11 Disk Image (ISO) for x64 devices") or the
[Windows 11 Arm64 download page](https://www.microsoft.com/en-us/software-download/windows11arm64)
(the link expires after about 24 hours) and pass it, quoted, with the SHA-256
the page publishes for the chosen language. Only the URL without its query string is recorded. If no hash
is published, `-AllowUnverified` caches the ISO and records it as unverified.

The implementation is the `CtsReliability` module: `CtsReliability.psm1`
loads `src\*.ps1`.

The device inventory records both configured and active Driver Verifier query
output; a failed or empty query or a failed IFEO scan marks the verifier
section unavailable. A successful IFEO scan records
`applicationVerifierScanComplete: true`, even if no images have verifier
settings. Older v1 snapshots remain readable; comparing an older reference
with a new capture reports this added field as drift and may require
recapture and reapproval of the reference.

## Scenarios, architecture and runners (overview)

- **Scenario schema (implemented offline; live wiring pending).** The validator
  `Test-CtsScenario` (exported) accepts only
  `schemaVersion` 2 (`schemaVersion` 1 is reported as `SCN-SCHEMA-LEGACY`),
  reports every fault as `<code> <path>: <message>` (the schema logic is the
  internal `Test-CtsScenarioSchema`) and always reports that execution is
  unsupported. The exported `Resolve-CtsScenarioPlan` translates a valid
  scenario to a plan; both are implemented offline (S3/S4/S5/S6/S7/S9a/S9b). Live
  wiring (S10/S16) is pending: see the
  [completion roadmap](../../documents/reliability/completion-roadmap.md) and the
  [handoff](../../documents/reliability/HANDOFF-amd64.md). The prose
  [scenario template](../../documents/reliability/scenario-template.md) remains
  the human-readable form.
- **One set of files.** No variants or versions of config files: one
  `lab.v1.json` (raised to `vm.count = 3`) and one scenario schema; the legacy
  G1B v1/v2 presets and `Get-CtsG1bBaselinePlan` are retired after an
  equivalence proof.
- **Architecture is a parameter (plan).** Today it is bound to the preset
  version and hard-coded in the live adapter (see
  [roadmap Step 7](../../documents/reliability/completion-roadmap.md#delivery-order-and-exit-gates));
  the lab root (`C:` or `D:`) is likewise a parameter.
- **Two different runners.** The finite-pilot runner
  (`Invoke-CtsFinitePilotRun`) is plan-only: `-Apply` throws
  `ExecutionUnsupported` (`PilotRunner.ps1`). The G1B example live series
  runner is `Invoke-CtsG1bLiveSeries` (with
  `Invoke-CtsG1bLiveFailureCleanupRehearsal`) in `G1bLiveSeriesAdapter.ps1`; it
  is G1B-specific, was exercised on the AMD64 2-VM IPv4 lab, and no checked-in
  generic driver for live gates exists yet.

Thresholds and verdicts are optional scenario inputs; without them a run
reports `collected, complete, no verdict`.

For internal offline inspection, `Get-CtsG1bBaselinePlan -Scenario <object>
-SnapshotBytes <byte[]> -RunId <id> -Mode Characterization|Acceptance
-BinarySha256 <hash> -BinaryArchitecture <architecture>` resolves the
checked-in IPv4 G1B draft presets. V1 uses `arm64` and its original C: layout.
For the AMD64 lab, use `g1b-clean-baseline.v2.json`, `-BinaryArchitecture amd64`,
and `-HostLabRoot D:\ctsReliability`. Pass the original UTF-8 `snapshot.json` bytes. An
optional leading UTF-8 BOM is accepted and included in the snapshot SHA-256.
The function does not verify a snapshot manifest or authenticate the snapshot
or binary; the binary architecture and hash are caller declarations.
Both guest inventories must record Boolean `true` for
`applicationVerifierScanComplete` and an empty `applicationVerifierImages`
array. Recapture snapshots that lack valid scan evidence before planning.
The two AB adapters must record the same VLAN setting: both Untagged, or both
Access with the same VLAN ID (1-4094). Missing, unsupported or mismatched VLAN
evidence is rejected; recapture the snapshot if the evidence is missing.

The plan reports the bound participants, one persistent server, six client
slots, their argument vectors and proposed evidence paths, and execution
blockers. Guest paths are under `-GuestRootPath` (default
`C:\ctsReliability`; pass the definition's `guest.rootPath`). V2 puts host
evidence under `<HostLabRoot>\runs\baseline-<id>\evidence`. It validates the
host root syntax without resolving it or checking physical containment.
The v2 server vector has a 100-minute `-TimeLimit`; the watchdog and stop
model returns decisions and intents, not actions. Neither version checks or
reserves run paths, contacts the lab, approves or starts a workload. Both
plans still carry the `ExecutionUnsupported` blocker. The `Characterization` /
`Acceptance` modes stay unused or optional (`Acceptance` is valid only when
thresholds are supplied; nothing is calibrated now) and are to be revisited
with the generic translator.

Internal pilot-runner building blocks (guardians, workers, coordinator,
WER/system-dump collection, closeout, CSV readers) and their limits are
described in [INTERNALS](INTERNALS.md). As above, the finite-pilot runner is plan-only:
`-Apply` stops with `ExecutionUnsupported` before lab contact or evidence
writes. Do not retry. The independent host supervisor and durable launch
interlock required by the [unattended failure policy](../../documents/reliability/remote-control-and-firewall.md#loss-of-monitoring-or-control)
are not installed or enabled. The [Step 2 internal primitives](INTERNALS.md#step-2-offline-primitives-and-internal-wiring)
and [Step 3A offline authority, suspended-launch, and transport primitives](INTERNALS.md#step-3a-offline-authority-suspended-launch-and-transport-primitives)
provide offline-testable custody, durable admission/reservations, out-of-band
Registry/DPAPI anti-rollback and ECDSA-P256 reconciliation verification,
`CREATE_SUSPENDED` section/PEB verification, mutual peer auth, conservative
lease bounds, and original-handle stop/exit composition; they do not supply
privileged machine installation, connected guest transport or live
qualification, and are not exported.

Pool-tag CSV usage values and comparison deltas are **bytes**; allocation,
free, and outstanding-allocation values are counts. New CSV headings include
the units. The comparison script also accepts older CSVs with unlabeled
headings; module-returned PowerShell objects retain their original names.

## Tests

Every script has Pester tests in `Tests\`. Per decision G (see the
[completion roadmap](../../documents/reliability/completion-roadmap.md#decisions-and-work-that-cut-across-steps)),
the host, the test suite and the runner require PowerShell 7.5+ (`pwsh`) with
Pester 6.x; guest-executed scripts stay Windows PowerShell 5.1. The runner
refuses to start under Windows PowerShell (including `powershell.exe -File`).
`-IncludeGuestSmoke` adds a 5.1 parse-and-pattern check of the guest files; it
does not execute the guest code under 5.1. A prerelease of exactly 7.5.0 is
rejected; the release and later versions are accepted:

```powershell
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1
```

See [reliability tooling tests](../../documents/reliability/tooling-tests.md)
for why the tests exist, what each file proves, tags, recorded results, and
the manual elevated checks still to be done.
