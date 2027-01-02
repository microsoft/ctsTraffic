# Reliability Automation Status

Status snapshot: **2026-12-31** (run IDs are UTC), branch
`docs/windows-networking-reliability-plan` at HEAD `8d24e26`, based on reliability
baseline `4bd3a8c`. This page tracks implementation slices, validation evidence, and
remaining work; open items are identified below. The initial implementation
was done on an **ARM64 host (`DESKTOP-BCUQIHL`)**; earlier live evidence is
AMD64. The branch is moving to an AMD64 workstation: **start with
[HANDOFF-amd64](HANDOFF-amd64.md)** (what is finished, what is not, what must
still be done on an ARM64 device). Frozen slice contract:
[design/plan-reconciled.md](design/plan-reconciled.md).

Pointers: goal, owner decisions A-G, equivalence proof and slice status are in the
[completion roadmap](completion-roadmap.md); phases and gates in the
[readiness plan](end-to-end-readiness-plan.md); dated evidence in
[tooling results](history/tooling-results.md); outcomes rule in
[run outcomes](goals-and-scenarios.md#run-outcomes-mandatory-incidents-versus-optional-verdicts).

## Goal and decisions (owner, 2026-12-27 and 2026-12-28)

Reliable infrastructure for any schema-defined scenario; G1B plus one
other shape are example fixtures; nothing is calibrated; no verdict unless a
scenario supplies criteria. Approval gates still apply under
`--allow-all` / `--autopilot`.

## Slices ([roadmap](completion-roadmap.md#implementation-slice-status-2026-12-28-updated-2026-12-29-committed-in-ba0e414))

| Slice | Status |
| --- | --- |
| S0 | Contract frozen ([design/plan-reconciled.md](design/plan-reconciled.md)) |
| S1, S2, S3, S4, S5, S6, S7, S13, S15, S17 | **Closed** (`security-sdl` and Vault PASS per the handoff brief; S17 offline only) |
| S9a, S9b | **Closed** (tests only; S9b Vault PASS, no security gate needed) |
| **S14** | **Closed (offline).** Approval envelope, trusted-key verify, single-use ledger, `networkApply` binding (`src\ApprovalEnvelope.ps1`, optional `-ApprovalEnvelope` / `-ApprovalContext` on `Set-CtsTestNetwork`). `security-sdl` re-review closed SEC-S14-01..05 and -07; Vault PASS on the fixed code. `cleanup`/`enrollment` now fail closed (SEC-S14-06; [S16 obligations](HANDOFF-amd64.md#s16-approval-obligations)). Tests: `ApprovalEnvelope` 694 (+2 skipped, run `20270102T075818Z`), `TestNetwork` 763 |
| S8 | Implemented and reviewed offline (link-local resolver); tests are mocked only, live link-local formats unverified |
| S10 | Not started (adapter and approval wiring); after S8 |
| S16, S11 | Not started; after S10 (S16 also needs S14, S15, S9a, and S8 for link-local) |
| S12 | Offline part passed, INCONCLUSIVE ([HANDOFF-amd64](HANDOFF-amd64.md#b-slice-status)) |
| S16 rule | Refuse any plan with non-empty blockers (UDP plans carry `UDP-NOT-LAUNCHABLE`) |

Order: S10, then S16 and S11, then S12 (S14 is closed; S8 is done offline). Carry-forward
ledger: [HANDOFF-amd64](HANDOFF-amd64.md#f-carry-forward-ledger).

## Lab (ARM64 laptop, provisioned 2026-12-27)

3 VMs `ctsRel-A`/`B`/`C` on lab root `C:\ctsReliability` (a parameter; the AMD64
host used `D:`), guest image `10.0.26300.9457`, host build `29728`, all
Running. Links A-B `192.168.1.x`, A-C `192.168.2.x`, B-C `192.168.3.x`;
management `192.168.250.0/24`. Clean checkpoints stay untouched; after each
revert re-stage the ARM64 `ctsTraffic.exe` `2.0.4.0` (SHA256
`B25DC19081F21248769B9125ABE645E31F3D2CAEC54FC6C34223E2E008694FA4`) and verify
it in every guest (decision D). VM and checkpoint IDs are in
[tooling results](history/tooling-results.md). IDs are identity records, not
authorization to restore or crash a VM. `lab.v1.json` has
`vm.count = 3` (committed in `ba0e414`; it was 2 before; docs list in the
[roadmap](completion-roadmap.md#docs-to-update-when-labv1json-goes-to-3)).

Read-only checks passed (2026-12-28): IPv4 and IPv6 verify Ready, isolated, all
3 pairs reachable both ways; clock `ReadyWithWarnings`; snapshot complete;
pool-tag capture on host and all three guests. IPv6 and 3-VM **traffic** have not run.

Local to this ARM64 host and not reproducible from the repository:
`C:\ctsReliability\postprov-20261228`, `lab.3vm.json` (to be retired),
`%TEMP%\ctsarm64-*`, `ctsarm64-gated2`.

## Host state (factual)

An unmocked S5 test applied guest configuration to this **host**. Group 1 was
reverted. Groups 2 and 3 remain as left: page file, CrashControl, Windows Update
policy, power plan, WinRM start type, and the marker, directories and WER key.
They have not been reverted or reviewed; treat the host as modified.

## Tests (offline, ARM64 unless noted)

The dual-edition columns below are historical. The runner now runs the host
suite under PowerShell 7.5+ with Pester 6 only, plus an optional 5.1 guest parse
step (decision G; implemented in `55df84b` and reviewed by Vault, security-sdl
and bug-hunter; run on the lab host as recorded below).

**Latest full run: lows batch on the lab host** (`DESKTOP-3QI97NR`, AMD64, **not
elevated**; `Invoke-CtsReliabilityTests.ps1 -IncludeGuestSmoke`, `Share` excluded;
pwsh 7.7.1, Pester 6.2.0, Windows PowerShell 5.1.29728.1003):

| Run ID (UTC) | Code | pwsh pass/fail/skip/NotRun | 5.1 guest smoke |
| --- | --- | --- | --- |
| `20270101T185927Z` | before the test fix | 9070 / 1 / 176 / 2 | 45 / 45 |
| `20270101T192834Z` | before the test fix | 9070 / 1 / 176 / 2 | 45 / 45 |
| `20270101T203907Z` | final | 9071 / 0 / 176 / 2, exit 0 | 45 / 45 |

The one failure was intermittent: the `G1bSeriesOrchestrator` test "pins runDir
... unlocks directory on completion". In repeats it also failed on base `c70dbd9`
(28 of 150; 40 of 150 on the batch code). The cause is a brief access-denied hold
on files, inferred to be an on-access scanner (not proved). The fix is test-only:
the final `Move` is retried for up to 2 s on access denied
([PIN-1](completion-roadmap.md#open-work-register-branch-head-8d24e26-2026-12-31)
stays open). Not covered: an elevated run, an ARM64 host, `Share` tests, VM or
live traffic.

2026-12-31 offline pass on `55df84b` (pwsh 7.7.1, Pester 6.2.0, 98 containers,
same exclusions): 8822 passed, 5 failed (the same 5 listed below), 172 skipped.
`PilotOfflineAdmission.Tests.ps1` is entirely skipped without its scratch
opt-in, so the launcher's 7.6 floor is not exercised by any test. At that point
the new guest smoke step had not been run end to end; the follow-up below
covers it. The host suite is not run under Windows PowerShell 5.1 by design.

Follow-up on `97670ce` (offline, pwsh 7.7.1, Pester 6.2.0, Windows PowerShell
5.1.29728.1003; figures below are tester-reported runs, not re-verified by a
second run; the lab host was not exercised by them):

- `PilotOfflineAdmission.Tests.ps1`, run through its launcher under both
  Windows PowerShell 5.1 and pwsh 7.7.1: 6 passed, 0 failed, 0 skipped each.
  Plain `Invoke-Pester` gives 6 skipped, because the launcher builds
  `admission-fixture.dll`. Only 7.7.1 is installed, so the launcher's rejection
  of 7.5 or a 7.6 prerelease was not exercised (it was run on 2027-01-01; GA 7.6.0
  still not run, see
  [U2](completion-roadmap.md#open-work-register-branch-head-8d24e26-2026-12-31)).
  The parent `3a586ca` launcher
  refuses pwsh 7.7.1 on its `-notlike '7.6.*'` check; `55df84b` fixed that.
- The 5.1 guest smoke step was run end to end (`-IncludeGuestSmoke`, 33.6
  minutes): the 5.1 row was 45 passed, 0 failed over 45 files. The guest scan
  parses 45 files under 5.1.29728.1003 and pwsh 7.7.1. `powershell.exe -File`
  and `-Command` both fail early with the 'requires PowerShell 7.5' message.
  This 45/0 run predates the runner's file-count check (a report whose file
  count differs from the guest set now fails the step); the latest full run
  above ran with the check.
- In that run the host suite had 8 failures: the tester's scratch copy lacked
  `documents\reliability` (root-caused; see E3 in the
  [register](completion-roadmap.md#open-work-register-branch-head-8d24e26-2026-12-31)).

2026-12-31 offline pass on `ce00463` (pwsh 7.7.1, Pester 6.2.0, 95 containers,
excluding `PilotGuestReservation.Tests.ps1` (run once, in a tester scratch copy on
`97670ce`: 64 tests, 63 passed, 0 failed, 1 skipped; not reviewed, not in a full-tree
pass): 8755 passed, 5 failed, 176 skipped.
The 5 failures are Real debugger share x2, Guest script live dry run x1 and
`Get-CtsDeviceInventory` verifier x2. They also fail on the older HEAD
`e2eee82` (an older 81-container run that also had 8 other failures). Root cause
(E1 in the register): environmental, the share tests need `debugger.sources.arm64`
and the other three need elevation; the commit that follows `355c330` adds skip
guards, and elevated or ARM64-configured runs were not run. Windows PowerShell 5.1
was not run in this pass. Full offline pass of the change that follows `355c330`
(pwsh 7.7.1, Pester 6.2.0, non-elevated, 100 containers; run by the coordinator, no worker report): Passed=8988 Failed=0
Skipped=178; the previous pass on `55df84b` was 8822/5/172.

| Date (UTC) | Host | Run ID | pwsh 7.7.1 pass/fail/skip | PS 5.1 pass/fail/skip |
| --- | --- | --- | --- | --- |
| 2026-12-24 | AMD64 (older) | `20261224T044017Z` | 2530 / 0 / 16 | 2531 / 0 / 15 |
| 2026-12-28 | ARM64 | `20261228T053656Z` | 2480 / 0 / 166 | 2481 / 0 / 165 |
| 2026-12-28 | ARM64 gated harness | `20261228T065928Z` | 39 / 0 / 0 | 39 / 0 / 0 |
| 2026-12-28 | ARM64 later suite (Vault) | n/a | 3085 passed, 3 load-artifact failures passed on rerun | 3087 / 0 |
| 2026-12-29 | ARM64 full offline sweep, 96 files, `-ExcludeLive`, each file alone | n/a | 8749 / 0 / 194 (+25 NotRun) | 8746 / 0 / 197 (+25 NotRun) |

The 25 NotRun are the `-ExcludeLive` tag exclusion (`Credential` 5, `DebuggerCache` 3,
`GuestConfig` 1, `Inventory` 9, `PilotListener` 1, `PoolTag` 1, `Snapshot` 5); the
`Clock` test passed. Intended edition differences: `ScenarioSchemaV2` 581 versus 579,
`SafePath` 358 versus 356, `PilotOfflinePipe` 5/13 versus 6/12 (passed/skipped).
Per-file counts: [tooling-tests](tooling-tests.md#recorded-results).

`PilotOfflineAdmission` is skipped (6 tests) unless `$env:CTS_ADMISSION_SCRATCH` is
set. Its launcher now requires PowerShell Core 7.6 or later (decision F relaxation, in
`55df84b`; tester-reported run 6 passed on 5.1 and pwsh 7.7.1 above; rejection of 7.5.13 and
7.6.0-rc.1 run on 2027-01-01, GA 7.6.0 not run, see
[U2](completion-roadmap.md#open-work-register-branch-head-8d24e26-2026-12-31))
and keeps the 5.1 pin; it must be proven on the ARM64 laptop. The
`ctsarm64-gated2` rerun result is pending from the owner. Detail:
[tooling results](history/tooling-results.md).

## Open / blocked

- **Open-work register:** deferred findings, open review items, unrun
  validations and test gaps are listed in full in the
  [completion roadmap](completion-roadmap.md#open-work-register-branch-head-8d24e26-2026-12-31),
  with the items closed in the commit that follows `355c330` (440b715).
- **Must be done on an ARM64 device:** see
  [HANDOFF-amd64 section h](HANDOFF-amd64.md#h-must-be-done-on-an-arm64-device).
  Nothing else requires one.
- **Not yet run on ARM64:** custody/guardian live gates, benign worker, finite
  pilot, G1B example cleanup rehearsal and series, 3-VM traffic runs. No
  checked-in driver for live gates exists yet.
- ARM64 bugcheck tooling (S17) is closed but no live ARM64 bugcheck has run.
- Phase 3B (Direct vs WinRM, second-operator runbook) is in the first release.
- Check Insider build expiry before unattended multi-day testing.

## Next

Remaining slices (above) and Steps 6-14 of the roadmap (all **plan, not done**).
Resume checklist: [HANDOFF-amd64](HANDOFF-amd64.md#c-resume-checklist-amd64-workstation).
Commit and push only when the owner asks.

## Operating notes

- Pass `-LabDefinitionPath` explicitly. Evidence paths must not be under
  `<labRoot>\lab\`. Provisioning has no plan hash; `Set-CtsTestNetwork` does.
