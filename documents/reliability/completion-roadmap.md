# ctsTraffic Reliability Automation: Remaining Work

Updated: **2026-12-31** (branch HEAD `8d24e26`; the Open-work register below describes `355c330` plus the change in the commit that follows it, 440b715; reliability baseline `4bd3a8c`,
which includes the Step 5 hardening). The ARM64 laptop has a 3-VM lab; the
AMD64 evidence below predates it. The branch is moving to an AMD64 workstation:
see [HANDOFF-amd64](HANDOFF-amd64.md) for finished, unfinished and
ARM64-only work, and [design/plan-reconciled.md](design/plan-reconciled.md) for the
frozen slice contract (S0-S17). The status text below was last refreshed
2026-12-31 for the open-work register and decision G, and 2026-12-29 elsewhere,
except where marked 2026-12-27. The lab owner reframed the
project on 2026-12-27 (see [STATUS](STATUS.md#goal-and-decisions-owner-2026-12-27-and-2026-12-28)):
the goal is reliable **infrastructure**, not authored scenarios, and the lab is
not final hardware, so nothing is calibrated or approved now. The
[readiness plan](end-to-end-readiness-plan.md) remains the authority for gates
and measurement IDs; [STATUS](STATUS.md) is the current handoff.

## What completion means

The infrastructure can set up, run and verify **any user-defined scenario** that
follows the versioned scenario schema, and collect all data the scenario
specifies. An operator can capture and review a versioned host/guest snapshot,
then select a compatible workload preset or optionally characterize the
system. From that snapshot and an approved, immutable run definition, the
tooling performs setup, revalidates the lab, runs and monitors the workload
unattended, stops safely, collects evidence, and reports what happened. It
retains the lab for reuse and never treats an uncertain start or stop as
permission to retry. Unattended execution does not remove pre-run approval or
approve any later recovery action.

We do **not** author or hard-code scenarios. Scenario design happens only after
the infrastructure is reliable. One or two **example scenarios** (G1B clean
baseline plus one different traffic shape, for example multi-address
connectivity) exist only to prove the infrastructure end to end; they are
fixtures, not requirements or deliverables. The [scenario catalog](goals-and-scenarios.md)
describes the wider project for later.

**Thresholds are optional.** Work-rate tolerances, leak thresholds, floors,
ceilings and pass/fail verdicts are optional scenario-supplied inputs for later
use on final hardware. Without them a run reports `collected, complete, no
verdict`. No baseline, threshold or acceptance verdict is a completion gate.

**Infrastructure completion gates:**

1. It **sets up** reliably.
2. It **runs** reliably, including cleanup and stop paths.
3. It **collects** all data the scenario specifies, with complete samples,
   valid snapshots and provenance.
4. It does so over **IPv4 first, then IPv4 + IPv6** (routable IPv4 x N,
   routable IPv6 x N, link-local).
5. On **AMD64 and ARM64** with provable parity: the same schema, plan and
   approval logic; AMD64 behavior pinned by tests; ARM64 is tooling
   qualification only, with no baselines.

**First release (lab-owner requirement):** qualify both AMD64 and ARM64, with
two- and three-VM topologies on each architecture. Drive provisioning,
participant roles, link selection, monitoring, stop and evidence collection
from the declared topology, not a fixed A/B pair.

## Open-work register (branch HEAD `8d24e26`, 2026-12-31)

The one list of work that is deferred, open, unrun or environmental on this
branch. The register describes branch HEAD `355c330` plus the change in the commit that follows it (440b715); the heading keeps its older HEAD so existing links stay valid. Other sections and [STATUS](STATUS.md) summarise these items and link here;
this is the full list. A later batch (the lows batch after `c70dbd9`) fixes
further items, marked "fixed" below; "fixed" means the change is in the tree, and
that batch's test results are in
[STATUS](STATUS.md#tests-offline-arm64-unless-noted). Finding IDs (`BS`, `BH`,
`BH-T`, `BH-R`, `BH-O`, `BHA`, `BHB`, `BHC`, `BHD`, `BHF`, `NB`, `V`, `INFO-R2`, `R`,
`L`, `I`, `P`, `U`, `E`) come from review and validation reports that
are not in the repository; each entry carries its own description. Paths are
under `TestScripts\Reliability`. Severities are the validated (capped) ones.
Line numbers for the validated findings come from the validation tree `b330a2d`
and may have drifted after `ce00463` and `55df84b` (for example BS14, BS34,
BH-T24, BH-T25 to T28); re-locate before use.
Fixed in `ce00463` and not listed: BS01, BS05 (cited sites), BS15, BS18, BS21,
BS27.

Closed in the commit that follows `355c330` (440b715): test and tooling changes
plus one product change (BS24). Suites below ran non-elevated under pwsh 7.7.1 and
Pester 6.2.0, each in its own process:

- **BS24** (pure-10054 per-slot timing, option A): an early `return $true` now
  requires zero 10054 resets as well; pure 10054 falls through to the existing
  slot window and cap check, fails closed on missing timing, and empty provenance
  rows are no longer rejected. `G1bLiveSeriesAdapter` 103/0/0 (11 of 17 new
  cases fail without the fix). Residual risk: BS24-R1.
- **BS05-R1** (translator site): `$byName.get_Keys()`; the test fails without it. The other `.Keys` uses in `src` (about 80) were not swept.
  The other two sites (`ScenarioSchema.ps1:991`, `ScenarioTranslator.ps1:689`)
  are untestable: link ids are restricted to `[A-E][A-E]` at `ScenarioSchema.ps1:962`,
  so the change there is behavior-neutral. `ScenarioTranslator` 437/0/0.
- **BH-T19**: run-unique `C:\cts-step3b1-guest-<GUID>` roots with a marker and
  marker-validated, reparse-refusing cleanup. `PilotGuestReservation` 64/0/1 in a
  fresh process (see U5).
- **BH-8**: stale `Order`/`$second` plumbing removed from `PilotHarnessContracts`.
- **NB-1**: vacuous `Later` sentinel replaced; tester-reported 19/19 with
  `CTS_PILOT_HARNESS_SCRATCH` set (17 skip without it). Vault could not reproduce
  it under its own scratch path.
- **NB-2, V-11, INFO-R2-2**: scan gaps closed (nested tokens, aliases and
  module-qualified names, the 7-only members, scoped `$PSStyle`, allow-list
  validation). Documented limits: splatting, `Set-Alias`, `Invoke-Expression`, and
  stale allow-list entries. `GuestScriptParseGate` 76/0/0.
- **NB-3**: the child-report validation checks types, with per-case synthetic
  roots in the tests. `InvokeCtsReliabilityTests`
  37/0/0.
- **NB-4**: `$PSHOME\pwsh.exe`, existence-checked, in `HostRequirements.ps1:32` and
  the two test files. `HostRequirements` 35/0/0.
- **BH-5**: `-Edition $null` is rejected.
- **V-12**: runner tests with a real guest file holding a 7-only construct.
- **Test-state leak** (found during review): `G1bLiveSeriesAdapter.Tests.ps1`
  dot-sources `src` class files, which left `PilotGuestReservationGuard` bound to a
  discarded scope, so `PilotGuestReservation` run after it in the same process
  failed (18/46 failed). Fixed by a module reimport in the G1b AfterAll and a
  `TestStateIsolation.Tests.ps1` regression test (fails without the fix; the
  one-process pair now gives 167/0/1). The remaining exposure (R4) is since fixed.

IDs added by these changes: R1 to R4, BH-R1, L2, I1, I2, V5, BS24-R1 (R3 = BH-R2,
R4 = BH-R4, R1 = BH-R3). Still open: R2, L2, I1, V5, BS24-R1; R1, R3, R4, BH-R1
and I2 are fixed.

| ID | Severity | Status | Description | Location | Reason deferred |
| --- | --- | --- | --- | --- | --- |
| BS24-R1 | Info | open | The new pure-10054 timing check (window `[start + timeLimit - 3 s, end + 22 s]`, cap `MaxSlotConnections` per slot) is validated only on synthetic fixtures, not against real lab server CSVs; a genuine reset outside the window or above the cap is now rejected. `EvidenceDir` is now required for a pure-10054 run (a caller that omits it fails closed). | `src\G1bLiveSeriesAdapter.ps1` (`Test-CtsG1bServerResetProvenance`) | Runtime evidence needed. |
| R1 | Low | fixed | (fixed; was: `-IncludeShare` on a host with no `debugger.sources.arm64` reported Skipped instead of failing, and the `BeforeDiscovery` catch hid lab-definition and import errors (= BH-R3, security I2).) The discovery-time skip is removed; requested `Share` tests now fail on such a host, and a direct `Invoke-Pester` there needs `-ExcludeTagFilter Share`. | `Tests\DebuggerCache.Tests.ps1` | n/a |
| R2 | Low | open | The allow-list validator `Test-CtsGuestAllowList` runs only in the gate test; neither `Test-CtsGuestParse`, the runner nor the 5.1 child report calls it. Stale or renamed entries are not detected. | `Tests\GuestScriptParse.ps1`; `Tests\GuestScriptParseGate.Tests.ps1` | Surfacing it in the runner was declined. |
| R3 | Low | fixed | (fixed; was: in the `G1bLiveSeriesAdapter` AfterAll a throwing `Import-Module` skipped the `SuiteRoot` and `ScratchBase` cleanup (= BH-R2).) The reimport is now last, in its own `finally`. | `Tests\G1bLiveSeriesAdapter.Tests.ps1` (AfterAll) | n/a |
| R4 | Medium-Low | fixed | (fixed; was: `PilotConnectedLaunch` dot-sourced `src` with no reimport and `PilotGuestReservation` and `PilotProductionStopBoundary` reused the module without `-Force`, so later files failed on stale classes (= BH-R4).) `PilotConnectedLaunch` now reimports in AfterAll, the two consumers import with `-Force`, and `TestStateIsolation` covers five pairs. `PilotOriginalProcessHandle`, which also dot-sources class files, is unchanged and no failure from it was reproduced. | `Tests\` | n/a |
| BH-R1 | Low | fixed | (fixed; was: the allow-list key check rejected a valid key for the `\|\|` token.) It now splits on the first `\|` only. | `Tests\GuestScriptParse.ps1` | n/a |
| L2 | Low | open | The offline-root delete in `PilotGuestReservation.Tests.ps1` checks the name grammar and reparse point but has no owner marker (the connected root has one); a junction planted inside the root is handled by .NET recursive delete on PowerShell 7, not verified on 5.1. Pre-existing, not worsened. | `Tests\PilotGuestReservation.Tests.ps1:385-389` | Pre-existing, not worsened. |
| I1 | Info | open | The PilotGuestReservation AfterAll removes a non-preexisting empty shared anchor parent key, and the preexisting flags are sampled in BeforeAll, so a concurrent run's keys can be removed or mis-attributed (test-infra flake). | `Tests\PilotGuestReservation.Tests.ps1:886-888,1314-1331` | Acceptable for an opt-in suite. |
| I2 | Info | fixed | (fixed; was: the `DebuggerCache` `BeforeDiscovery` swallowed any exception and skipped the 'Share' Describe, same cause as R1.) The block is removed. | `Tests\DebuggerCache.Tests.ps1` | n/a |
| BH-O1/O4/O5/O8 | Low | open (residual; O1 fixed) | Scan residuals (O1, fixed; was: a hyphenated module qualifier such as `Some-Module\Join-String` was missed): an allow-list entry for a renamed or removed file is never reported stale; abbreviated `-Par` on a dynamic `& $c` is now a false negative (by design). Separately, greedy first-match slot assignment could mis-assign only if slot windows overlap (time limit under about 25 s; not realistic at 300 s). | `Tests\GuestScriptParse.ps1`; `src\G1bLiveSeriesAdapter.ps1` | Declined or accepted in review. |
| V5 | Info | open (Not run) | The `PilotHarnessContracts` gated cases (NB-1) were not run by Vault: its scratch path was not an accepted owned fixed-drive root (2 passed, 17 failed); the hygiene tester's 19/19 is tester-reported and unreproduced. | `Tests\PilotHarnessContracts.Tests.ps1` | Not run by Vault. |
| NB-5 | Low | open | The offline-admission launcher floor is `>= 7.6.0` with no upper bound (7.7.1 accepted, exact `7.6.*` pin dropped); the child check is `7.*`. The suite is skipped without `CTS_ADMISSION_SCRATCH`. | `Tests\PilotOfflineAdmission.Tests.ps1:405,423,511` | Intended by decision F; the rejection path is partly run (see U2 below). |
| BH10 | Low | accepted limitation | The `PilotConnectedLaunch.ps1` monitor has only stochastic stress coverage; the deterministic BS18 test is the guard. | `src\PilotConnectedLaunch.ps1:237-238` | Pre-existing; the test comment states the limit. |
| BH-4 | Info | accepted by design | A 7.5.x preview above 7.5.0 is not vetted for `-DateKind` (7.5.0 previews and release candidates are rejected). | `src\HostRequirements.ps1:42-44` | Accepted by design in the host-version check. |
| BS15-R1 | Info | accepted trade-off | A failure in `Add-CtsOwnershipRecord` after a prepared disk leaves an unrecorded valid disk; the next plan treats it as a collision. | `src\Provision.ps1:442-458` | Stated trade-off of the BS15 fix; not a defect. |
| BHC-1 | Low | open | The guardian forced-stop loop marks the stop delivered on any observed exit, including after a failed `TerminateProcess`. | `support\PilotConnectedGuardian.ps1` (`Invoke-GracefulAndForcedStop`) | Found in review of the lows batch. |
| BHC-2 | Medium | open | A `Shutdown` after a watchdog or lease stop can report `Reason=Exited`, `StopRequested=false` and guardian exit 0, which hides the watchdog kill. | `support\PilotConnectedGuardian.ps1` (`Shutdown`) | Found in review of the lows batch. |
| BHC-3 | Low | open | The deadline monitor sets `fired` before it calls the arbitrator, so a concurrent `PollStatus` can report `lost=true`, `stopRequested=false`. | `support\PilotConnectedGuardian.ps1` (monitor loss trigger) | Found in review of the lows batch. |
| BHA-2 | Low | open | When `PollClient` sees an exit without an exit code it closes the slot but leaves `activeClient` set, and the next poll reports crashed. | `src\G1bLiveSeriesAdapter.ps1` (`Invoke-CtsG1bLivePollClient`) | Found in review of the lows batch. |
| BHA-3 | Low | open | `CloseoutClientSlot` does not wrap host auxiliary directory creation, so a failure there loses evidence. | `src\G1bLiveSeriesAdapter.ps1` (`Invoke-CtsG1bLiveCloseoutClientSlot`) | Found in review of the lows batch. |
| BHB-1 | Low | open | Pilot preflight throws, instead of returning Blocked, on a malformed `snapshot.json`. | `src\PilotPreflight.ps1` (`Test-CtsPilotPreflight`) | Found in review of the lows batch. |
| BHB-2 | Low | open | The decoded guardian secret is not cleared if creating the protected file throws. | `src\PilotConnectedLaunch.ps1` (bundle staging) | Found in review of the lows batch. |
| P-01 | Low | open | `management.hostAddress` may equal a derived VM address; validation does not reject it. | `src\Lab.ps1` (lab definition checks) | Found in review of the lows batch. |
| BHD-4 | Low | open | A relative snapshot `OutputRoot` resolves differently for `New-Item` and for the .NET writes. | `src\Snapshot.ps1` (`New-CtsSnapshot`) | Found in review of the lows batch. |
| BHF-1 (V-06) | Low | open | The stop helper sets `stopDelivered = $false` when its first check sees the child already exited, which can overwrite a proven `true` from an earlier stop. Narrow window: only when the exit is first seen at that check. Pre-existing. | `support\PilotConnectedGuardian.ps1:641-644` (`Invoke-GracefulAndForcedStop`) | Found in review; not fixed. |
| PS51-banners | Low | open | Preconditions banners still claim Windows PowerShell 5.1 support for host code, although `CtsReliability.psm1` requires PowerShell 7.5 or later (Core). Host-only files: `CanonicalJson`, `G1bSeriesOrchestrator`, `G1bSnapshotQuiescence` (also its header comment), `Lab`, `PilotHostAdmissionStore`, `PilotHostAdmissionWrapper`, `PilotProductionStopBoundary`, `Scenario`, `ScenarioSchema`, `ScenarioTranslator`, `TrafficOutput`. Host preconditions of mixed files: `Clock`, `G1bLiveSeriesAdapter`, `GuestConfig`, `PilotConnectedLaunch`, `Provision`, `TestNetwork`. Claims about dual, guest-only and guest script block code are correct. | `src\*.ps1` | Comment-only; pre-existing. |
| PIN-1 | Low | open | In the `G1bSeriesOrchestrator` test "pins runDir ... unlocks directory on completion", the earlier probe (the move must fail while pinned) accepts any exception, so a transient access-denied hold can also satisfy it without proving the pin. | `Tests\G1bSeriesOrchestrator.Tests.ps1:451-466` | The test fix retries only the final `Move`. |
| U1 | n/a | closed (run) | The new runner (decision G) ran on the lab host (AMD64, not elevated, `-IncludeGuestSmoke`, `Share` excluded). Final run `20270101T203907Z`: 9071 passed, 0 failed, 176 skipped, 2 NotRun; guest smoke 45/45; exit 0. Two earlier runs each had 1 intermittent failure, addressed by a test-only fix ([STATUS](STATUS.md#tests-offline-arm64-unless-noted)). Not covered: elevated, ARM64 host, `Share` tests, VM or live traffic. | `Tests\Invoke-CtsReliabilityTests.ps1` | Done. |
| U2 | n/a | partly run (GA 7.6.0 unrun) | Tester run 2027-01-01 at `9e672e9` with official win-x64 portable builds (hashes verified, nothing installed): the offline-admission launcher (`-Mode Both`) rejected pwsh 7.4.22, 7.5.13 and 7.6.0-rc.1 with its version-gate error (exit 1); installed 7.7.1 (Store build, not portable) passed the gate, then stopped on the test harness's deliberately nonexistent Pester manifest path (Pester was not uninstalled). `Import-Module CtsReliability.psm1` refused 7.4.22 and loaded on 7.5.13, 7.6.0-rc.1 and installed 7.7.1. Not covered: GA 7.6.0 (the exact floor), 7.6 previews, other patch versions, 7.5 prereleases, x86, arm64, the admission suite itself, or any module function on 7.5. | `Tests\PilotOfflineAdmission.Tests.ps1:405` | GA 7.6.0 was not run. |
| U3 | n/a | closed (run) | The Windows PowerShell 5.1 guest smoke was re-run with the file-count check in the U1 runs; final run `20270101T203907Z`: 45 passed, 0 failed over 45 files. | `Tests\Invoke-CtsReliabilityTests.ps1:198-200` | Done. |
| U4 | n/a | partly run (offline full pass done; elevated, ARM64 and 5.1 runs unrun) | Full offline pass on the change (`total.patch` applied to `355c330`, pwsh 7.7.1, Pester 6.2.0, non-elevated, all 100 `*.Tests.ps1` containers including `PilotGuestReservation` and `TestStateIsolation` in one `Invoke-Pester` run; run by the coordinator, log line `RESULT Passed=8988 Failed=0 Skipped=178 Containers=100`, no separate worker report): Passed=8988 Failed=0 Skipped=178; no `C:\cts-*` or `HKCU:\Software\ctsReliability-Test` leftovers (coordinator-reported). The previous pass on `55df84b` was 8822 passed, 5 failed, 172 skipped (the 5 failures were the E1 environmental ones, now skips). The skip count rose by 6 (5 E1 guards and 1 `PilotGuestReservation` skip); not itemized per test. The counts in E2 are for the `55df84b` pass. Still not run: elevated, ARM64-configured and Windows PowerShell 5.1 runs. | `Tests\` | About 34 minutes. |
| U5 | n/a | closed (run) | `PilotGuestReservation.Tests.ps1` ran 64 passed, 0 failed, 1 skipped (the intentional clock-equality skip) in a fresh process in several scratch runs; it is included in the full offline pass in U4 (Passed=8988 Failed=0 Skipped=178). In one process after `G1bLiveSeriesAdapter` it failed before the test-state leak fix (see the closed list; the remaining exposure, R4, is fixed). | `Tests\PilotGuestReservation.Tests.ps1` | Done in the full pass. |
| E1 | n/a | root-caused (environmental; skip guards added) | Five failures in the full offline pass (the same five on `e2eee82`), reproduced at `355c330`; no product defect found. (1, 2) Real debugger share 'reads the ARM64 MSI version from the share' and 'fills a fresh cache from the share with a valid Authenticode signature': `lab.local.json` has no `debugger.sources.arm64`, so the `BeforeAll` throws (`DebuggerCache.Tests.ps1:321`); the ad hoc pass runs `Share` tests, the official runner excludes them by default. (3) Guest script live dry run 'reads every section of a real VM configuration and changes nothing': needs elevation (`TimeSync` Blocked, HKLM `ctsReliability` key unreadable). (4, 5) `Get-CtsDeviceInventory` verifier tests: needs elevation (one unreadable IFEO subkey, `DefenderAgentScan.exe`, makes the whole section throw, `Inventory.ps1:189`). Fixed in the commit that follows `355c330` as test skip guards (`-Skip` on the ARM64 source or elevation; assertions unchanged): DebuggerCache 32/0/2, Inventory 20/0/3, GuestConfig 610/0/1. Elevated and ARM64-configured runs (skips lifted) were NOT run. An optional product change (tolerate a per-subkey `SecurityException` in the IFEO scan) is not made. | `Tests\DebuggerCache.Tests.ps1`; `Tests\Inventory.Tests.ps1`; `Tests\GuestConfig.Tests.ps1` | Correction to earlier wording: `-ExcludeLive` excludes only `Live`, and tests 1-2 are absent from runner runs because of the default `Share` exclusion; The cause is not a live-test problem. The later lows batch removed the ARM64-source `-Skip` on the `Share` tests (R1), so a requested `Share` run now fails on such a host. The inventory test 'marks verifier evidence unavailable...' is now a coverage gap when not elevated. |
| E2 | n/a | open | 172 skipped tests in the `55df84b` pass (176 on `ce00463`), itemized by the investigator (container: skipped, gate; counts are for that pass and may shift with the new E1 skips): `PilotOfflineIntegrated` 43 (`CTS_PILOT_INTEGRATED_SCRATCH`); `PilotOfflineStore` 24 (`CTS_PILOT_OFFLINE_SCRATCH`); `PilotOfflineHost` 19 (`CTS_PILOT_OFFLINE_EVIDENCE`, `CTS_PILOT_OFFLINE_SCRATCH`); `PilotHarnessContracts` 17 (`PilotHarnessScratchOptIn`); `PilotOfflineCustody` 11 (`CTS_PILOT_CUSTODY_SCRATCH`); `PilotOfflineExecutableCustody` 9 (`CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE` or `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK`); `PilotOfflineActivationAnchor` 7 (`CTS_PILOT_ANCHOR_TEST_SCRATCH`); `PilotGuardian` 10 (`PilotHarnessScratchOptIn`); `PilotCustodyNative` 6 (elevation or ACL fixtures, dynamic skips); `PilotOfflineAdmission` 6 (`CTS_ADMISSION_SCRATCH`); `SafePath` 6 (no symlink privilege, unelevated); `PilotSupervisorRehearsal` 4 (`PilotHarnessScratchOptIn`); `PilotJob` 2 and `PilotGuardianStop` 1 (`PilotHarnessScratchOptIn`); `PilotOfflinePipe` 2 (non-admin-group token fixture; Windows PowerShell 5.1 only); `ApprovalEnvelope` 2 (intentional, 'no plan entry'); `BugcheckTest` 1 (symlink, unelevated); `Inventory` 1 and `PoolTag` 1 (elevation). Total 172. | `Tests\` | Opt-in scratch gates, elevation and symlink privilege; runs with the `CTS_*` opt-ins or elevation were not done. |
| E3 | n/a | root-caused (environmental) | The older `e2eee82` run had 13 failures: the 5 in E1 plus 8 (`capture_device_profile` x4, `populate_template` x4 in `Prototypes.Tests.ps1`). They fail when `documents\reliability` is absent (the scripts read `device-profile-template.md` and `scenario-template.md` relative to `TestScripts\..\documents\reliability\`): a full tree of `e2eee82` and of `355c330` passes 10/0, a tree of `TestScripts\` alone gives 2 passed and 8 failed at both. The original `e2eee82` working directory was not seen; that it lacked `documents` is inferred. Optional hardening (not made): fail fast in `Prototypes.Tests.ps1` with one clear message. | `Tests\Prototypes.Tests.ps1` | Root cause found by investigation. |

### Validated findings left open (all Low, pre-existing unless noted)

No demonstrated wrong result; each is theoretical, fail-closed or a
test-oracle gap. Status: open unless marked fixed; none of the open ones is
scheduled. Source files (`src\`) for BS, `Tests\` for BH-T.

- **BS, Low, open:** BS02 generic pilot launch sets no `argumentPolicy`, so the
  exe fails closed (documented split); BS06 schema misses case-colliding
  threshold keys and Int64 above 2^53 (translator fails closed later); BS09
  contrived shapes escape the snapshot filter (`Snapshot.ps1:295-297`); BS22
  empty enrollment leaf after a native failure
  (`PilotConnectedLaunch.ps1:954-1026`); BS26 `AdaptersOverride` drops the
  offline disqualifier (`G1bLiveSeriesAdapter.ps1:3863-3867,4147`); BS31 second
  Crash fails at `CreateNew` (`BugcheckTest.ps1:866-876`). BS03 (Overstated)
  is a comment tension only (`TestNetwork.ps1:1903-1960`).
- **BS, fixed** (each "was" describes the old behavior): BS04 any
  `Get-NetIPAddress` error read as "not assigned"; BS07 `-cnotin`/`-cin` not
  ordinal; BS08 wrong prefix length in a hand-edited topology accepted; BS10
  uppercase `AMD64` failed late; BS11 `ScenarioId` always null; BS12 the signer
  and serializer skipped the 8192 size check, so `machineScope` entries whose
  escaping pushed the text past 8192 produced an envelope the reader refuses;
  BS13 a dispose failure could mask consumed-unknown (covered by a structural
  test only); BS14 VHD stayed mounted if `Get-Disk` failed; BS16 `diskMode` Copy
  ignored; BS17 management IP built by last-octet replacement; BS19 Direct
  session leaked if its probe failed; BS20 streams and process leaked on early
  failure; BS23 `DeadlineMs` unchecked for the client start; BS25 signer, secret
  and host auth undisposed when client closeout threw; BS28 plan hard-coded
  `C:\ctsReliability`; BS29 empty catch after `CleanCompletionObserved`; BS30
  unconfirmed stop still terminal; BS32 same-second snapshot ids overwrote;
  BS33 debugger kill unconfirmed at lock release (now awaited and reported);
  BS34 `8:*,13:*` passed `StartsWith("8:")`; BS35 `-ceq` ignored U+200B in guest
  step outcomes; BS36 `IssueStopLocked` ignored the `RequestStop` result.
- **BHA, fixed:** BHA-1 and BHA-1b (pre-existing): the failure-cleanup
  rehearsal passed `StartClient` (60000) and `StartServer` (30000) an absolute
  deadline instead of the current time plus that allowance.
- **Known limitations of these fixes:** the BS23 check does not mirror the
  server's post-launch deadline check; the host-side guardian stop (BS20) can
  add about 15 s under a hung Direct session; the guardian `StopOutcome` and
  stop error are not written to events or results; with a management subnet
  written with host bits, VM addresses now derive from the network address
  (intended by BS17); BS30 treats only an explicit `StoppedAfterTimeout=$false`
  as unconfirmed, so a failed or timed-out tool-call job keeps the timeout
  outcome.
- **BH-T, Low, test gaps, fixed** (suite `*.Tests.ps1`): ScenarioSchemaV2 T2
  missing digest passed, T3 flip test never applied the change, T4 case-only key
  rename missed; ScenarioSchema T5 exception left Errors empty (shared with
  ScenarioTranslator), T6 IPv4/IPv6 limit mix-up passed; ScenarioTranslator T7
  title broader than assertion (title narrowed to port rules); ScenarioEquivalence
  T8 unchecked `$out[0]`; Snapshot T13 `$global:LASTEXITCODE`; GuestConfig T16
  5.1 `` `e `` oracle, T17 `OpenSubKey` handles; PilotGuestReservation T20
  `WaitForExit` ignored; PilotSuspendedLaunch T22 untracked session;
  PilotConnectedLaunch T25 weak `--marker` oracle, T26 sentinel port, T27
  `ReadLine` without timeout, T28 marker/exit event race; G1bLiveSeriesAdapter
  T29 `$global:S15Cap`, T30 whether `clientStopped` came from the mock;
  ApprovalEnvelope T31 `Start-Process` before `try`, T32 `BaseApply` in another
  Describe, T33 weak winner oracle, T34 date window expiring about 2030-03, T35
  singleton arrays flattened; BugcheckTest T37 `catch { $null }`, T38 null plan
  passed Ready; Clock T39 key before `try`, T40 `if ($sample)` skipped
  assertions (a throwing call is still accepted if the message says
  "inconsistent"); TestNetwork T42 journal path never checked, T43 `-Mesh` on
  IPv4, T44 only `Skipped` flipped, T45 both sides upper-cased, T46 culture
  dependence, T47 global state and `CimCalls` reset. T16, T17 and T25 to T28 are
  hardening with no fail-before evidence.
- **BH-T, changed but review-only** (not behavior-verified): SafePath T9 handle
  leak, T10 `subst /d` unchecked; DebuggerCache T11 COM release success-path
  only; PilotCommand T14 fixed host path.
- **BH-T, open (Overstated, Low):** T1 fabricated `Outputs=0`/`Plan=$null` in
  catch blocks, T12 read-only real inventory, T15 mocks in one `BeforeAll`, T18
  hypothetical apply-side regression (`GuestConfig.Tests.ps1:633-643`, the only
  one from the merge), T21 late callback on a disposed event, T23 PID reuse, T24
  fixed `C:\cts-step3b2-connected-scratch`, T36 mock deletes `$FilePath`, T41
  pattern leak only in a filtered single-file run.

## Where the project stands (2026-12-27)

| Area | Verified & completed | Still open |
| --- | --- | --- |
| Lab and snapshot (`AMD64`) | Provisioned 2-VM AMD64 lab (`ctsRel-A` / `ctsRel-B`, `4–8 GiB` Dynamic Memory, lab root `D:\ctsReliability` on that host), verified `IPv4 Ready/Isolated/Reachable`, `1000 ms` clock baseline, pool-tag tool (`SystemPoolTagInformation`), and complete snapshots (`New-CtsSnapshot`). | ARM64 3-VM lab is provisioned (see [STATUS](STATUS.md)); **3-VM** qualification on both architectures; `IPv6` live validation beyond the AMD64 smoke runs (2027-01-02, see S16 below). |
| Unattended launch, custody & guardian | **Done on AMD64 (Steps 1–3B):** Host singleton enrollment + HKLM anti-rollback anchor, `CREATE_SUSPENDED` launch & job/creation-time pinning (`PilotSuspendedLaunch.ps1`), mutual-auth guest guardian (`PilotConnectedGuardian.ps1`), `PreLaunchAborted` & `StickyLoss` recovery, benign worker Gates 1a/1b/1c-i/1c-ii **PASSED**. | One-time host enrollment and verification on ARM64 guests & host (deferred; see Step 11 gate); complete Phase 3B WinRM vs PowerShell Direct comparison (or explicitly scope first release to PowerShell Direct). |
| Finite IPv4 workload | **Done on AMD64 (Step 3B Gates 2–3):** `2.0.4.0\x64\ctsTraffic.exe` (`9AC0F6A1...`) passed natural completion (`16/16`), `-TimeLimit` cutoff (`32/32`), setup rehearsal, and **`1,024 / 1,024` finite IPv4 pilot** (`0` errors, reconciled `Idle`). | Repeat on ARM64 (tooling qualification). |
| G1B example-scenario live runner & data collection | **Done on AMD64 2-VM IPv4 (Step 4 & Step 5 shakedown):** Persistent server (`CTRL_BREAK_EVENT` clean flush), `5 s` sampler (`0` missing samples), native `GetSystemTimes` quiescence, O(N) pool-tag indexing (`3.77 s`), bounded C# `Add-Type` artifact readers, `-TreatAbsentTagInCompleteSnapshotAsZero`, `-TimeLimit` `10053`/`ErrorNotAllDataTransferred` provenance, `WarmupAndAbort` cleanup rehearsal **PASS**, **3 valid clean-boot shakedown series** (`afc4ceb3`, `09b83ae0`, `4bbc652d`), `98/98` Medium-IL dual-edition tests + unanimous review **PASS**. | The G1B live adapter is G1B-specific (see Step 7); the only generic driver is the minimal smoke [scenario runner](scenario-runner.md). See Steps 6–13. |
| Scenario schema and translation | A prose [scenario template](scenario-template.md) and the validator `Test-CtsScenario`. | **Plan, not done:** versioned machine-readable schema, generic scenario-to-plan translator, translation test suite (Steps 6–8). |
| Broader scenario matrix (Step 14) | Scenario catalog, IO model options (`iocp`, `rioiocp`, `ReadWriteFile`), verifier profiles, and lifecycle specs drafted. | Scenario design, **after** the infrastructure is reliable. |

## Delivery order and exit gates

Steps 1–5 are done on AMD64. Steps 6–10 are **implemented offline** (slices
S3/S4/S5/S6/S7/S9a/S9b); the G1B adapter is wired (S10, `caee9f7`) and a minimal
scenario runner (S16) ran the smoke scenarios live on AMD64 (2027-01-02, see the
slice table). The rest of S16 and Steps 11–13 are
plan, not done. All come before any scenario-matrix work (Step 14).

| Step | Status | Summary & remaining work |
| --- | --- | --- |
| **1. Qualify the offline batch** | **DONE** | Dual-edition `pwsh 7.7.1` & `powershell 5.1` verified (dual-edition qualification was narrowed by decision G below (implemented in `55df84b`, reviewed; open items in the register above); historical figures from the earlier AMD64 qualification: `CtsReliability.psm1` `68` exports; `98/98` Medium-IL + `205/205` `absent-tag-zero-r2`; the `2,530/2,531` full 82-file baseline, run `20261224T044017Z`, with `16`/`15` skipped. Current: `CtsReliability.psm1` exports 76 functions and the offline sweep covers 96 test files; the 2026-12-29 sweep reports `0` failed in both editions, see [STATUS](STATUS.md)). The gated scratch suites await a rerun. |
| **2. Production launch & stop boundary** | **DONE (AMD64)** | Durable HKLM admission + `CREATE_SUSPENDED` + `PilotConnectedGuardian.ps1` + `PreLaunchAborted` + bounded C# artifact readers reviewed (`security-sdl`, `Vault`, `bug-hunter`, `security-review` all **PASS**). |
| **3. Live qualification & finite IPv4 pilot** | **DONE (AMD64 `2.0.4.0`)** | Gates 1a/1b/1c, Gates 2a/2b, and Gate 3 (`1,024 / 1,024` `Succeeded`) passed on `ctsRel-A`/`ctsRel-B`. Repeat on ARM64 as tooling qualification (Step 11). |
| **4. G1B example-scenario live series runner & rehearsal** | **DONE (AMD64 2-VM IPv4)** | Cleanup rehearsal (`486b5e60`) passed; persistent server `StoppedClean`, `0` missing samples, `S0..S5` quiescence, and `Noise0..2`/`PostCooldown` telemetry proven across 11 live 50-minute runs. |
| **5. Infrastructure shakedown evidence** | **DONE (AMD64; nothing pending approval)** | Collected 3 valid clean-boot `2.0.4.0\x64` series (`afc4ceb3`, `09b83ae0`, `4bbc652d`) and derived summary statistics (`Cmin=532`, `spread=90.73%`, `M=2`, Client `AfdB` `+16.39 MB` in `S3`). This is **infrastructure shakedown evidence**, not a calibration: the threshold proposal built from it is **archived, not needed, never approved, and nothing is wired into code**. No further series, recalibration or production-binary threshold lock is planned. See [goal1b-calibration](scenarios/goal1b-calibration.md). |
| **6. Versioned scenario schema** | **IMPLEMENTED OFFLINE (S3)** | A machine-readable, versioned scenario schema (`schemaVersion` 2): routable IPv4 and IPv6 address counts, optional explicit addresses with prefix length, ctsTraffic deployment layout, warm-up/cool-down, leak-data request, and optional thresholds. The validator `Test-CtsScenario` (exported) validates it through the internal `Test-CtsScenarioSchema`; the validator still reports execution as unsupported (the minimal S16 runner takes the translated plan). The prose [scenario template](scenario-template.md) remains the human-readable form. |
| **7. Generic scenario-to-plan translator** | **IMPLEMENTED OFFLINE (S4/S5/S6/S9a); G1B adapter wired (S10); minimal runner (S16) done** | The exported `Resolve-CtsScenarioPlan` (`ScenarioTranslator.ps1`) translates a schema-valid scenario to a plan. The legacy `Get-CtsG1bBaselinePlan` was retired (S11) after the equivalence proof (S9a). Architecture is a parameter ("Option 1") of the runner and the G1B live adapter, and the adapter's signed approval binds `planSha256`, so both architectures use the same schema, plan and approval logic. |
| **8. Translation test suite and example scenarios** | **IMPLEMENTED OFFLINE (S9a/S9b)** | Two example scenarios written purely against the schema (G1B clean baseline plus one different traffic shape, for example multi-address connectivity), with tests asserting each field affects the plan correctly and invalid fields are rejected. AMD64 behavior is pinned by these tests. |
| **9. Multi-address tooling** | **IMPLEMENTED OFFLINE (S1/S6/S7/S8); minimal runner smoke runs live (S16); link-local and the rest of S16 pending** | Any number of routable addresses per family per NIC, with or without explicit values, in the lab definition, provisioning, `Set-CtsTestNetwork`, snapshot/inventory and firewall rules; link-local zone handling. |
| **10. IPv6 setup, then IPv4 + IPv6 validation** | **IMPLEMENTED OFFLINE (S6); IPv6 state verified `Ready` and smoke traffic run live (`fed782f5`, `49d06fa4`); live IPv6 apply and full validation pending** | Plan and verify the test-NIC IPv6 addresses (plan hash approval before `-Apply`), then validate routable IPv4 x N, routable IPv6 x N and link-local together. IPv4 is verified first. |
| **11. Generic live runner/driver and ARM64 enrollment** | **PLAN** | A reviewed, checked-in driver for the live gates that runs any translated plan (only the minimal smoke runner exists today); one-time host enrollment (per host: each machine that runs live traffic needs its own); repeat the live gates on ARM64 as tooling qualification (no baselines; the ARM64-only items are in [HANDOFF-amd64](HANDOFF-amd64.md#h-must-be-done-on-an-arm64-device)). **Enrollment gate (owner decision C):** `Register-CtsPilotConnectedHost` is deferred until end-to-end runs are reproducible; before running it, show the exact command, the store path and the key name and obtain explicit approval. IPv4 live qualification on ARM64 (2-VM A-B) keeps the clean checkpoints untouched (decision D): re-stage and SHA-256-verify the binary in every guest after each revert. |
| **12. 3-VM topologies** | **PLAN** | A-B-C runs on ARM64, then on AMD64; `lab.v1.json` has `vm.count = 3` (raised from 2 in `ba0e414`; owner decision 2026-12-28: that one file, no variant copies; the local `lab.3vm.json` is retired) and AMD64 is revalidated against it later; see [topologies](topologies.md#link-and-address-model-decisions-owner-2026-12-28) and the docs list below. Provisioning compliance becomes N-address aware (existing clean checkpoints read as drifted once N > 1). |
| **13. Phase 3B and second-operator runbook** | **PLAN** | Direct vs WinRM comparison (or scope first release to PowerShell Direct) and second-operator runbook reproduction. |
| **14. Scenario design (later)** | **LATER** | Only after the infrastructure is reliable: owner-supplied scenarios (via the schema) (IPv6 and dual-family, Goal 1A `AV-DV-CORRECTNESS`, Goal 2 stress/recovery, Goal 3 churn, RIO / `ReadWriteFile` / UDP), run on final hardware where optional thresholds and long leak reruns can be supplied. |

### Decisions and work that cut across steps

- **Control channel:** PowerShell Direct is proven end-to-end on the local
  AMD64 Hyper-V lab. Phase 3B Direct vs WinRM comparison remains open (either
  run it in Step 13 or scope first release to PowerShell Direct).
- **One set of files (owner, 2026-12-28):** no variants or versions of config files; one lab definition and one scenario schema. The legacy G1B v1/v2 presets and `Get-CtsG1bBaselinePlan` are retired (S11) after an equivalence proof and G1B is converted into the schema (Steps 6-7). Acceptance mode is valid only when thresholds are supplied; thresholds stay opaque.
- **Multi-address / IPv6 rules (owner, 2026-12-28; Steps 9-10):** explicit addresses all-or-nothing per family, inside `192.168.L.0/24` and `fd00:L::/64` for now; link-local firewall via separate `-LL` rules; link-local observed not pinned; snapshot flatten-key change accepted with a one-time re-baseline; limits 24 IPv4 / 64 IPv6 per NIC; reachability diagonal (k<->k) by default, mesh opt-in; each link its own private switch, no cross-link routing.
- **ARM64 bugcheck (owner, 2026-12-28; slice S17, **closed**: security-sdl and Vault PASS, committed in `ba0e414`):** signed ARM64 NotMyFault builds exist (`notmyfault64a.exe`, `notmyfaultc64a.exe`; Microsoft-signed; recorded hashes are in [tooling results](history/tooling-results.md#2026-12-28---arm64-follow-up-read-only-checks-and-offline-results)). This is the authoritative statement of the rule: `-Architecture amd64|arm64` (default `amd64`) selects the NotMyFault PE machine (`0x8664` or `0xAA64`; `metadata.json` `peMachine` `AMD64` or `ARM64`) and the guest check, and must equal the host architecture (`BugcheckTest.ps1:911-912`). The debugger (`cdb`) must be Microsoft-signed, match the host PE machine (or be AMD64 on an ARM64 host) and not be writable by a non-admin (`BugcheckTest.ps1:370-406`); ARM64 default candidates are `Debuggers\arm64\cdb.exe`, then `C:\Debuggers\cdb.exe`, else pass `-DebuggerPath`. No arm64 hash is pinned in code: hashes live in each build's `metadata.json` and the Authenticode, signer and PE checks are the anchors. No live ARM64 bugcheck has been run.
- **Always dual-stack; schema fields; link-local; binary (owner, 2026-12-27):**
  every VM carries routable IPv4, routable IPv6 and link-local addresses; the
  scenario schema declares address counts, optional explicit addresses with
  prefix length and the ctsTraffic layout; link-local may carry traffic; order
  is IPv4 first, then IPv4 + IPv6; binary `2.0.4.0` (`Releases\2.0.4.0\arm64`),
  tooling qualification only; 3-VM, Phase 3B and the second-operator runbook are
  in the first release; credential `ctsReliability/guest` is reused.
- **Owner decisions A-E (2026-12-27/28):** **A** architecture is a parameter
  (Option 1, provable amd64/arm64 parity). **B** the generic runner is built
  after the schema and translator (Option 1). **C** host enrollment is deferred
  and gated (Step 11). **D** the clean checkpoints are kept untouched; the
  binary is re-staged and SHA-256-verified in every guest after each revert.
  **E** a signed ARM64 NotMyFault exists; architecture support is slice S17, closed (see the ARM64 bugcheck bullet).
  **F** `PilotOfflineAdmission`'s dedicated launcher pins PowerShell `7.6.*` and was
  not run on this host (`7.7.1`); its `Describe` is skipped unless
  `$env:CTS_ADMISSION_SCRATCH` is set. Relax the Core pin to a minimum of `7.6`, record the actual
  version in the report, keep the 5.1 pin; the suite also needs a scratch
  directory named `cts-admission-<12 hex>`. Queued behind the gates.
  (Implemented in `55df84b`, reviewed: the launcher now requires Core >= 7.6 and
  keeps the 5.1 pin; the host minimum stays 7.5, not conflated with it. Tester-reported run on
  `97670ce` via the launcher under 5.1 and pwsh 7.7.1: 6 passed each; see
  [STATUS](STATUS.md). The rejection of 7.5.13 and 7.6.0-rc.1 was run later; GA
  7.6.0 has not been run, see U2.)
- **PowerShell 7 on host and test runner only (owner decision G, 2026-12-31):**
  PowerShell 7 is required on the host and the test runner. Guests stay on
  in-box Windows PowerShell 5.1: nothing is installed in the guests or the
  golden image, because installing software would change the system under test
  (and no PowerShell 7 delivery mechanism exists; the image is ISO + unattend
  and setup-complete writes a marker only). Guest-executed payloads must stay
  5.1-compatible: the embedded guest scriptblocks in `GuestConfig.ps1`, the
  scriptblocks sent with `Invoke-Command`, and the child processes started
  through `powershell.exe`: the launch site is the `$startScript` scriptblock
  at `PilotConnectedLaunch.ps1:3067-3069` and the launched guardian is
  `support\PilotConnectedGuardian.ps1`. The host-side files that only carry
  the in-box `powershell.exe` path (`PilotConnectedLaunch.ps1:3408` and
  `G1bLiveSeriesAdapter.ps1:2959` parameter defaults, `PilotRunner.ps1:237`
  literal, `PilotGuardianLaunch.ps1` path validation) are classified by the
  code in them, not by the child they launch. No PowerShell 7-only
  constructs are known in host code: a partial scan on 2026-12-31 found no PS
  ternary in product code (the `?`/`??` hits were inside embedded C#); a full
  `ForEach-Object -Parallel` scan is not done and is part of item 1. Work
  items 2-4 are **implemented in `55df84b` and reviewed** (status below; item 1
  classification is recorded in the tooling-tests table; item 5 is this
  documentation update):
  1. Classify every script as host-only or guest-executed in one
     source-of-truth table in [tooling-tests](tooling-tests.md#host-and-guest-script-classification).
  2. Raise `#Requires -Version` to 7.5 on pure host-only files and keep 5.1 on
     guest-executed files. **Implemented in `55df84b`:** 9 `src` files
     and 12 `Tests` files now require 7.5; the 8 dual files, 2 guest-only
     files and the 2 standalone `ctsTraffic_reliability_*.ps1` scripts declare
     `#Requires -Version 5.1`; the 32 mixed files (host code plus
     guest-executed blocks) keep their existing `#Requires` and are parsed
     whole under 5.1 by the gate test. Eight tests that pinned Pester
     `RequiredVersion 6.2.0` now require `ModuleVersion 6.0`.
  3. Host bootstrap guard `src\HostRequirements.ps1` (`Assert-CtsHostPowerShell`),
     **implemented in `55df84b`**. The minimum is 7.5, not the 7.4
     suggested earlier: `ApprovalEnvelope.ps1` uses `ConvertFrom-Json -DateKind`
     (PowerShell 7.5+) and fails closed on 7.0-7.4. The guard is called from
     `CtsReliability.psm1` (every entry script imports it) and from the test
     runner. Decision F pins only `PilotOfflineAdmission`'s launcher (7.6+),
     reconciled by relaxing that pin, not by conflating it with the host minimum.
  4. Test runner: host tests under `pwsh` 7 with Pester 6 only; opt-in
     `-IncludeGuestSmoke` adds a 5.1 step that parses the guest-executed files
     under `powershell.exe` (no Pester); `-PlanOnly` prints the plan.
     **Implemented in `55df84b`.**
  5. Update the dual-edition statements in the docs once items 1-4 land:
     done in the same patch for `tooling-tests`, `README` and `STATUS`;
     historical figures are left as history.
- **No calibration:** the Step 5 threshold proposal is archived, not needed,
  never approved, with nothing wired into code; the `Characterization` /
  `Acceptance` modes in code stay unused or optional.
- **Equivalence proof for retiring the G1B v1/v2 presets and
  `Get-CtsG1bBaselinePlan` (written criteria):** (1) author the G1B example
  scenario purely against the schema; (2) on a 2-VM fixture, translate it for
  `amd64` and `arm64` and compare the result with the legacy plan
  field-by-field; every difference must be explained and approved or the plan
  fixed; (3) retain the legacy plans as golden vectors in the tests after the
  presets are removed; (4) run the existing G1B plan, approval and adapter
  suites unchanged against the translator; (5) independent review before
  removal. Nothing is removed until all five hold.
  *Status (S10+S11, committed in `caee9f7`):* (1)-(3) hold. For (4) the suites
  were updated, not run unchanged, because the adapter now builds from the
  translator.

### Implementation slice status (2026-12-28; updated 2026-12-29; committed in `ba0e414`)

| Slice | Status |
| --- | --- |
| S0, S1, S2 | Done. S1 (per-NIC address plan, `vm.count = 3`, `Get-CtsTestAddressPlan`, canonical JSON with a schema tag in the hashed document, message-value escaping) is closed (`security-sdl` and Vault PASS). The former open item **F1** (firewall scope pairing the local address with the remote prefix per link) is closed by S5. |
| S3 | **Closed** (`security-sdl` and Vault PASS): single schema validator with the `SCN-JSON-*` codes and caps. |
| S7 | **Closed** (`security-sdl` and Vault PASS): snapshot `schemaVersion` 2 (`interfaceIndex` on address items) with N addresses; v1 still accepted; a v1-vs-v2 compare drops `interfaceIndex` and warns; two new report tables. |
| S13 | **Closed** (`security-sdl` and Vault PASS): canonical JSON and safe-path helpers. |
| S17 | **Closed** (`security-sdl` and Vault PASS): ARM64 bugcheck tooling (see the ARM64 bugcheck bullet). |
| S5 | **Closed** (2026-12-29, `security-sdl` and Vault PASS): per-protocol/port/link firewall names, port-list cap 64, Hyper-V host guard, address-in-own-link-prefix check (see [remote control and firewall](remote-control-and-firewall.md#rules)). Carry-forwards SEC-S5-13/14/15 (Info/Low). |
| S4 | **Closed** (2026-12-29, `security-sdl` and Vault PASS): the resolve-plan translator. UDP is plan plus firewall only (blocker `UDP-NOT-LAUNCHABLE`, no approvals). Carry-forwards SEC-S4-02..10 (Info/Low). **Rule for S16: refuse any plan with non-empty blockers.** |
| S6 | **Closed** (`security-sdl` and Vault PASS): network tool plan `/2` with N addresses, apply, readiness V1-V6, per-pair reachability, I6 gates. Carry-forwards SEC-S6-12..16. |
| S9a | **Closed** (tests only): G1B fixture and equivalence against `Get-CtsG1bBaselinePlan` (2-VM in-memory), 3-VM participant subset, arch parity. Differences D1-D9; D3 is open for S10/S16 ([ledger](HANDOFF-amd64.md#f-carry-forward-ledger)). |
| S9b | **Closed** (Vault PASS; tests only, no security gate): multi-address fixture over AB, AC, BC. Low Vault advisories in the ledger. |
| S15 | **Closed** (`security-sdl` and Vault PASS): launch boundary (semantic argument registry, `ConvertTo-CtsWindowsCommandLine`). **S16 entry condition SEC-S15-01** (per-option value grammars, repeat cap); SEC-S15-02/03 open. |
| **S14** | **Closed (offline).** Approval envelope, trusted-key verify, single-use ledger, `networkApply` binding (`src\ApprovalEnvelope.ps1`; optional `-ApprovalEnvelope` / `-ApprovalContext` on `Set-CtsTestNetwork`; see [INTERNALS](../../TestScripts/Reliability/INTERNALS.md#approvalenvelope-s14-approval-gate)). `security-sdl` re-review closed SEC-S14-01..05 and -07; Vault PASS on the fixed code. Tests: `ApprovalEnvelope` 694 (+2 skipped, run `20270102T075818Z`), `TestNetwork` 763. SEC-S14-06: `cleanup`/`enrollment` now fail closed; enabling them is bound by the [S16 approval obligations](HANDOFF-amd64.md#s16-approval-obligations). |
| S8 | **Implemented and reviewed offline.** Link-local resolver. Tests are mocked only; live link-local formats are unverified and the S16 runner does not yet send over link-local. |
| S10 | **Done offline** (committed in `caee9f7`). Adapter and approval wiring (plan-bound architecture, version, watchdog; `planSha256` in the signed approval; replay rejections). The live G1B series has not been run since. |
| S16 | **Minimal done; remainder not done.** Done, implemented and reviewed: plan refusals, approval envelope, test-network envelope, SEC-S15-01, runner `-Architecture` ([scenario runner](scenario-runner.md)). Live on 2027-01-02, AMD64 lab: `smoke-2vm` and `smoke-3vm`, IPv4 and IPv6, all `Succeeded` (RunIds `1da7c651-6437-4755-b9ba-af9d20ed068b`, `fed782f5-1637-45e2-9fda-5e1cb80b6b4b`, `ef17d7dc-d431-4c06-ad1b-3abcf5dc4467`, `49d06fa4-32c8-4df5-a80f-c865f13f3dd4`). The arm64 runner path was not run live. **Not done:** concurrent instances, link-local (including `fe80::1%1`), UDP, wildcard listen, warm-up/iterations, leak collection, `-Endpoints` mesh cap. |
| S11 | **Done** (committed in `caee9f7`). Legacy G1B builder retired; golden vectors kept. |
| S12 | **Offline part passed, INCONCLUSIVE** ([HANDOFF-amd64](HANDOFF-amd64.md#b-slice-status)). |

Remaining order: the rest of S16, then the rest of S12 (S10 and S11 are done).

Canonical JSON digests are computed over the unterminated value (no trailing
LF). A wildcard listen address is allowed only when explicit.

### Docs to update when `lab.v1.json` goes to 3

The file has `vm.count = 3` (committed in `ba0e414`; it was 2 before).
Update [STATUS](STATUS.md),
[clock alignment](deliverables/clock-alignment.md) (names and `vm.count`),
[lab configuration](lab-configuration.md), [topologies](topologies.md),
[tooling results](history/tooling-results.md) (the 3-VM copy note) and Step 12
above; then retire the local `lab.3vm.json`.

### Other cross-cutting notes

- **Local-only artifacts** (`%TEMP%\ctsarm64-*`, `lab.3vm.json`, the
  `ctsarm64-gated2` run) live on the ARM64 host only and are not reproducible
  from the repository.
- **Lab paths & architecture:** `TestScripts\Reliability\lab.v1.json` uses
  `C:\ctsReliability` on host and guests by default (a parameter; the earlier AMD64 host used `D:\ctsReliability`) and parameterizes `{arch}` (`amd64` /
  `arm64`) for ISO, golden image, and debugger MSI. On ARM64 hardware, supply
  the ARM64 Windows 11 ISO/SHA-256 and ARM64 debugger MSI via
  `Set-CtsLocalConfig.ps1` and verify `SystemPoolTagInformation` (`Get-CtsPoolTagSnapshot`)
  on the ARM64 build.
- **Production `ctsTraffic` vs `2.0.4.0`:** Pre-hardening `2.0.4.0` `-TimeLimit`
  teardowns produced occasional `10053`/`ErrorNotAllDataTransferred` cutoff bursts
  (handled via `Test-CtsG1bServerResetProvenance`) and 4 `10060` hangs in earlier
  diagnostic runs. Binary qualification is tooling qualification only; no
  threshold is locked to any binary.
- **Leak data:** when a scenario requests it, the tooling collects data after a
  warm-up and after a cool-down/quiescence and returns the numbers with no
  leak/not-leak verdict; see [leak detection](leak-detection.md).
