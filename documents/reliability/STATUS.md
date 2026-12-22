# Reliability Automation Status

Last reviewed: **2026-12-22**, base `2a578e4` on
`docs/windows-networking-reliability-plan` (which committed Roadmap Step 2
and the nested Pester/custody harness fixes), plus uncommitted **Step 3A**
offline authority, suspended-launch, and peer-transport primitives (`3` new
internal `src/` libraries and `3` new independent test suites). **Full
80-file offline verification is green in both PowerShell editions**
(`Invoke-CtsReliabilityTests.ps1 -ExcludeLive`, unelevated, Pester 6.2.0):
PowerShell 7.7.1 **2,404 passed, 0 failed** (`16` skipped, `25` NotRun) and
Windows PowerShell 5.1.29728.1003 **2,405 passed, 0 failed** (`15` skipped,
`25` NotRun) prior to the `PilotHostAdmissionWrapper` `Reconcile` recovery fix
and 8 added regression tests, after which `Tests/PilotHostAdmissionWrapper.Tests.ps1`
passed **39 passed, 0 failed, 0 skipped** in both editions (**112 passed, 0
failed, 0 skipped** across the current Step 3A suites and **256 passed, 7
skipped, 0 failed** across the Step 2 suites per edition), with `0` CLR
crashes, `0` custody blocks, `0` registry leftovers, and `0` scratch leftovers.
Live refusals and `CtsReliability.psm1` exports remain unchanged; no
Hyper-V/VM contact or commit/push occurred.
Current handoff only; dated
evidence belongs in [tooling results](history/tooling-results.md). The
[readiness plan](end-to-end-readiness-plan.md) owns phases and gates; the
[completion roadmap](completion-roadmap.md) orders the remaining work.
Product design goals and component contracts are in the
[ctsTraffic architecture](../ctsTraffic_Architecture.md).

## Current lab

A **fresh two-VM lab is created, configured and running on the current
AMD64 Hyper-V host**. This is not the earlier reference host. Earlier VM IDs,
checkpoints, snapshots, binary approvals and workload approvals do not apply.

| Item | Current state |
| --- | --- |
| Host lab definition | `D:\ctsReliability\lab.v1.json`; pass it explicitly with `-LabDefinitionPath` to every entry script |
| Host lab storage | `D:\ctsReliability`: ISO, debugger cache, golden image, VM disks/configuration, snapshots and new validation evidence |
| Guest lab directory | `C:\ctsReliability` inside each guest; its backing virtual disk is on host D: |
| Guest image | Windows 11 Pro AMD64 `10.0.26300.9457` |
| VM resources | Each guest: Generation 2, 4 vCPU, static 8 GiB; Secure Boot On |
| Management | Internal `ctsRel-Mgmt`; host `192.168.250.254/24`, A `.1`, B `.2`; PowerShell Direct used for administration |
| Test link | Private `ctsRel-Private-AB`; A `192.168.1.1` / `fd00:1::1`, B `192.168.1.2` / `fd00:1::2` |
| Guest credential | New `ctsadmin` credential stored locally as `ctsReliability/guest`; never record its password here |
| Debugger | Cached Microsoft-signed AMD64 MSI `10.0.29708.1000`; installed during provisioning |
| Ownership | Fresh `D:\ctsReliability\lab\ownership.json`; unrelated VM/switch identities preserved |

| VM | Current VM ID | Recorded `ctsReliability-clean` checkpoint ID |
| --- | --- | --- |
| `ctsRel-A` | `3fdb0afb-69cf-4bbd-833b-a328ae0d0ab6` | `ec8bbac1-9304-4b45-bdde-b9a5d89eeb79` |
| `ctsRel-B` | `a9b62da3-ae29-410e-933f-3ab8d32754cc` | `fdc1cb45-4de6-4605-9060-b8de8a804d38` |

These are identity records, not authorization to restore, replace or crash
either VM.

## Verified on this host

- Official ISO SHA-256 matched the operator-supplied published hash.
- Golden image built successfully, marked read-only and passed `Test-VHD`.
- Existing provisioning script created the two switches and two VMs,
  configured guests, installed the debugger, restarted each guest once,
  verified configuration, and recorded clean checkpoints.
- Fresh read-only guest checks: **19/19 items Compliant on each guest**.
- Provisioning rerun in plan mode: **9 Keep, 0 Create, 0 Drift, 0 Collision**.
- Post-provision snapshot is complete; schema and manifest/hash checks pass.
- IPv4 and IPv6 verification each returned **Ready**, **Isolated**, and
  bidirectional **Reachable**. The isolation claim remains network-layer
  only; accepted host-relay/NAT risks are not proof of total disconnection.
- No ctsTraffic workload, deliberate crash, checkpoint restore, legacy guest
  clock apply, host peer/service configuration change or system-wide trace
  was performed.

Provisioning evidence: `D:\ctsReliability\lab\provision-20261214T222445Z`.
Fresh verification evidence: `D:\ctsReliability\validation\fresh-lab`.
Snapshots are under `D:\ctsReliability\snapshots`; the fresh capture's
timestamp is `20261214T223146Z`.

**After the restart:** Both running VM IDs still matched the ownership
journal. Fresh IPv4 and IPv6 verification each returned `Ready`, `Isolated`
and bidirectionally `Reachable`. The standalone 1000 ms clock baseline
returned `Ready` with no warnings and verified both guest identities.
This was a point-in-time check, not a workload approval. See
[post-restart evidence](history/tooling-results.md#2026-12-14---post-restart-network-and-clock-baseline).

## Blockers and limitations

**Offline AMD64 G1B planner, stop model, and offline series engine:** The
v2 IPv4 planner supports host `D:\ctsReliability` and guest
`C:\ctsReliability`. The 100-minute watchdog and bounded stop ladder
produce data-only intents (`G1bWatchdog.ps1` also supports `AbortStop`
with a 9-value allowlist). Committed at `5e5f924`, the Stage 4 offline G1B
engine (`G1bSnapshotQuiescence.ps1`, `G1bSeriesOrchestrator.ps1`, and 5
`CtsReliability.psm1` exports) implements snapshot bundles with
signed-integer `PagedDiff`/`NonPagedDiff` fields,
fixed-anchor 3×60 s idle noise schedules, continuous quiescence gating,
characterization/approved-threshold leak analysis, and handle-relative
Win32 artifact persistence (`G1bSecureArtifactStore`), with
`validForCalibration = $false` on synthetic offline runs. Both live
planner versions still report `ExecutionUnsupported`: there is no live
adapter, durable intent consumption, or capture-bound calibration. See
[Stage 4 offline validation](history/tooling-results.md#2026-12-21---stage-4-offline-g1b-snapshot-quiescence-leak-characterization-and-series-orchestrator).
The earlier planner batch is published at `254c2e7`.

**Finite IPv4 pilot: selected as the next checkpoint; live run not
authorized.** The operator packet is
`ctsTraffic-ipv4-pilot-draft.md` in the session artifacts. The finite runner's
v2 approval now separates D: host evidence from C: guest paths. The published
[offline change](history/tooling-results.md#2026-12-15---finite-ipv4-pilot-split-path-validation)
passed both PowerShell editions and independent review, but has not run on the
lab. The original candidate's provenance and runtime option/default behavior
have not been established for its pinned bytes. A traceable local replacement
has been built but not approved, executed, or staged. Launch also requires fresh
staging/hash, snapshot, network and integrated clock evidence, and separate
authorization. Historical `Ready` evidence does not release a pilot.

**Unattended stop policy:** No attending operator or backup is assumed.
The [approved failure policy](remote-control-and-firewall.md#loss-of-monitoring-or-control)
requires automated scoped stop, a durable launch block when exit cannot be
proven, and preservation of reachable evidence for offline analysis. The
finite runner now refuses `-Apply` with `ExecutionUnsupported` before lab
contact or evidence writes; plan-only behavior remains available. The
[offline guard validation](history/tooling-results.md#2026-12-15---finite-pilot-unattended-launch-guard)
and [local supervisor rehearsal](history/tooling-results.md#2026-12-15---offline-supervisor-rehearsal)
passed. The [offline admission model](history/tooling-results.md#2026-12-15---offline-supervisor-admission-model)
also passed. The [standalone host and journal fixture](history/tooling-results.md#2026-12-15---standalone-offline-host-and-journal)
then exercised that model in a separate process with a real scratch journal.
The December 16 local IPC and journal-custody tranches and December 18
[integrated offline actor fixture](../../TestScripts/Reliability/INTERNALS.md#integrated-offline-actor-fixture)
are now present. They use inert actors and are not wired into the finite
runner. The pinned `h271` offline harness passed its selected tests in
unelevated PowerShell 7 and Windows PowerShell 5.1, with documented skips.
**All six confirmed `h271` offline harness correctness defects** are
committed at `5e5f924`, and the subsequent uncommitted offline test-suite
reliability batch resolves the remaining Windows PowerShell 5.1 pipe-flush
stall in `Invoke-PilotOfflineIntegratedFixture.ps1`, the multi-file
Windows PowerShell 5.1 CLR unwind crash (`0xE0434352`) in
`PilotReservationCustody.ps1`, the opt-in scratch skip guard in
`PilotOfflineExecutableCustody.Tests.ps1`, and the shared-process
`Hyper-V` autoload isolation check in `PilotCoordinator.Tests.ps1`.
The full 72-file offline suite (`Invoke-CtsReliabilityTests.ps1 -ExcludeLive`,
unelevated) passed with **0 failures and 0 crashes** in both PowerShell 7
(`1,894` passed) and Windows PowerShell 5.1 (`1,895` passed) prior to
final deterministic test-cleanup and comment-banner edits on three test
files (`Tests/Clock.Tests.ps1`, `Tests/PilotCoordinator.Tests.ps1`, and
`Tests/PilotOfflineIntegrated.Tests.ps1`), after which all three updated
test files passed **281/281** in both editions;
see [full offline suite results](history/tooling-results.md#2026-12-21---full-72-file-offline-test-suite-reliability-fixes-dual-edition-green),
[Stage 1 results](history/tooling-results.md#2026-12-21---stage-1-h271-offline-harness-correctness-fixes),
and the earlier
[repair checklist](history/tooling-results.md#2026-12-18---finite-ipv4-offline-harness-handoff).
The Step 2 internal primitives (committed at `2a578e4`) and uncommitted Step 3A
libraries now provide protected-root/image custody, an enrolled durable
admission journal and witness, out-of-band Registry/DPAPI anti-rollback and
ECDSA-P256 signed reconciliation (`PilotHostAdmissionWrapper.ps1`),
create-time exclusive guest reservation claims, `CREATE_SUSPENDED` section/PEB
launch verification (`PilotSuspendedLaunch.ps1`), per-guardian mutual peer auth
and conservative lease bounds (`PilotTransportAuth.ps1`),
retained-original-process handles, and an independent monotonic stop/evidence
boundary. These are offline-validated contracts, not installed host/guest
authorities; the throwing live providers and module exports remain unchanged.
See [Step 2 contracts](../../TestScripts/Reliability/INTERNALS.md#step-2-offline-primitives-and-internal-wiring)
and [Step 3A contracts](../../TestScripts/Reliability/INTERNALS.md#step-3a-offline-authority-suspended-launch-and-transport-primitives).

**Step 2 & 3A trust and authority boundaries:** callers supply an existing
protected `TrustedRoot`; its owner/DACL and all descendants are validated,
while ancestors above it are pinned but their ACLs are trusted unless
`StrictVolumeRootAcl` is selected. Unelevated tests use protected test-owned
roots (`HKCU:\Software\ctsReliability-Test\Anchor\*` with `CurrentUser` DPAPI
and `Local\` mutex). Elevated machine-scope `HKLM` enforcement, HSM/service
key custody, connected guest installation/scheduling, real PowerShell Direct
suspend-margin calibration, and Step 3B live lab qualification remain separate
gates. Offline intent is neither process creation nor launch authority.

**Clock policy changed by operator approval on 2026-12-14.** The current
[read-only baseline](deliverables/clock-alignment.md#validation-only-workflow)
accepts absolute reported guest-to-host offset **<=1000 ms**, without adding
uncertainty. Timing inconsistency/unavailability warns (unavailable is not
aligned); confirmed >1000 ms blocks. Healthy external NTP is not required.
Identity, guest policy, transport and evidence-write failures remain
blocking/Unknown. Legacy apply and claim safety are unchanged.
The read-only implementation and focused offline validation are recorded in
[tooling results](history/tooling-results.md#2026-12-14---clock-baseline-implementation-and-focused-validation).
No live baseline result or workload readiness is claimed by those mocked tests.
The [round-four correction](history/tooling-results.md#2026-12-14---clock-baseline-final-recheck-correction)
closed the remaining evidence defect: a failed final Hyper-V recheck retains
the completed burst and warnings without marking the VM verified or permitting
dispatch. All 205 Clock tests passed in both PowerShell editions. Static
security and Vault passed; no confirmed bug-hunter candidates remain.
Agency Review was not run because its plugin was unavailable. The change is
published at `e306d4e`; the standalone live baseline passed after restart.
The integrated pilot gate has not run on this lab, and there is no workload
authorization.

Earlier 100 ms host-health blocks and relative-clock observations remain
historical in [tooling results](history/tooling-results.md). The tenth relative
observation rejected inconsistent timing without retaining its raw predicate;
neither genuine drift nor a specific cause was established. No new clock write,
resync or host remediation is authorized.

**Offline clock evidence replacement resilience:** `Write-CtsClockEvidence`
now retries transient sharing/lock/access-denied contention (`0x80070020`,
`0x80070021`, `0x80070005`) up to 5 attempts with bounded backoff
(`25`, `50`, `75`, `100` ms), revalidates both the `.writing` temporary
path and target path before every attempt, and preserves the `.writing`
file untouched on exhaustion so `Get-CtsClockClaims` continues to fail
closed on interrupted replacements. The 2-vs-5 guest burst test in
`Tests/Clock.Tests.ps1` now uses deterministic sample spacing. Historical
diagnostic artifacts under `D:\ctsReliability\validation\clock-fix` remain
unreferenced by production code; no WPR capture started.

**Path selection needs a usability follow-up.** Scripts currently select the
root through `-LabDefinitionPath`; a consistent `-LabRoot` convenience option
was proposed, not implemented. Omitting the definition still selects the
checked-in C: default. The current offline suite uses `C:\ctsReliability\cts-pilot-scratch`; Step 2,
custody and integrated fixtures use separate owned scratch outside that root and
TEMP, with cleanup in `finally`. Historical lab paths do not authorize their use
by offline checks on this host.
Process-local temporary paths were redirected to D: for image/provisioning
work. However, the golden-image script does not explicitly plumb DISM
scratch/log parameters: its Windows-managed DISM log was written to
`C:\Windows\Logs\DISM\dism.log`. Do not claim that every OS/tool-managed write
stayed on D:, and do not delete or relocate shared Windows logs.

The general G1B runner, live persistent-server stop adapter, and calibration
thresholds are unfinished. Check Insider build expiry before unattended
multi-day testing.

## Next steps

1. Review and commit the uncommitted Step 3A batch on top of `2a578e4`
   (`PilotHostAdmissionWrapper.ps1`, `PilotSuspendedLaunch.ps1`,
   `PilotTransportAuth.ps1`, their three independent Pester suites, and
   doc updates; the full 80-file `-ExcludeLive` suite passed `2,404`/`2,405`
   with `0` failures in both editions prior to the `PilotHostAdmissionWrapper`
   `Reconcile` recovery fix, after which `Tests/PilotHostAdmissionWrapper.Tests.ps1`
   passed `39/39` in both editions with `0` registry and `0` scratch leftovers;
   see [Step 3A results](history/tooling-results.md#2026-12-22---roadmap-step-3a-offline-authority-suspended-launch-and-transport-primitives)).
   Keep `-Apply` disabled; no lab contact is authorized.
2. Execute Step 3B (privileged machine-scope `HKLM` / service installation,
   connected benign-worker qualification, replacement-binary qualification,
   setup rehearsal, and the first authorized finite IPv4 pilot — each with
   its own separate approval packet). Do not reuse saved clock results, retry
   uncertain starts, or reconcile without positive exit for every potentially
   created child, including consumed but initially unbound starts.
3. Implement and validate consistent host-root selection and explicit
   scratch/log routing if approved; preserve the distinction between host
   and guest roots.
4. Continue the [G1B runner work](scenarios/goal1b-execution.md): wire a
   live transport/process adapter and durable guardian onto the offline
   G1B series engine once separately authorized. Calibration requires
   separately approved live series (`validForCalibration` remains `$false`
   for synthetic offline runs).

Earlier reference-lab work, including successful finite pilots and crash
capture, remains historical. See [tooling results](history/tooling-results.md)
and [readiness history](history/readiness-log-2026-11.md); the prior STATUS
at source revision `749d3b36800dbf38c15bd58bb09757905a6e59ea` preserves its
older handoff details.
