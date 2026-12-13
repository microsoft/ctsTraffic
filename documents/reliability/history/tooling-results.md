# Reliability Tooling Test Results

Status: **Historical record**. Moved unchanged from
[reliability tooling tests](../tooling-tests.md), which explains how to run
the tests. Record new results here.

## G1B offline planner author checks (2026-12-12)

At `8875e8627d61217ad4cd87168b86a69f0bef0bd1` plus the uncommitted planner,
targeted `Scenario.Tests.ps1` run `20261212T212941Z` (`-ExcludeLive`) passed
13 tests in each edition: PowerShell 7.7.1 / Pester 6.2.0 and Windows
PowerShell 5.1.29727.1000 / Pester 5.7.1. These tests exercise the unchanged
preliminary validator, not the new planner.

Full non-live run `20261212T212947Z` excluded `Live` and `Share`. Each
edition reported 1,421 passed, 1 failed, 1 skipped and 25 not run. The
only failure was `EntryScripts.Tests.ps1`'s source-coverage check:
`ScenarioPlan.ps1` did not yet have a matching test file.

An in-memory author probe in both editions resolved six synthetic client
slots and verified a same-byte snapshot digest including the UTF-8 BOM.
Both editions rejected exact, case-only, and JSON-escaped duplicate keys.
These are local checks, not independent test coverage or lab evidence.

Full suite run `20261206T062044Z` (`-ExcludeLive`, 2026-12-05), on the ARM64
lab host, after the BH-3 pre-traffic sampling redesign (back-to-back burst,
500 ppm drift budget, 5000 ms decision-age limit) and its tests. Not
committed. Output was written to the session worker folder, not
`Tests\results`.

| Edition | PowerShell | Pester | Passed | Failed | Skipped | NotRun |
| --- | --- | --- | --- | --- | --- | --- |
| pwsh | 7.7.0 | 6.2.0 | 663 | 0 | 1 | 25 |
| powershell | 5.1.29722.1000 | 5.7.1 | 663 | 0 | 1 | 25 |

`Clock` 54 of 54 passed. All 20 new pre-traffic tests failed against the
pre-redesign `Clock.ps1` (scratch run `20261206T061955Z`) and pass now.

Full suite run `20261206T054748Z` (`-ExcludeLive`, 2026-12-05), on the ARM64
lab host, after the clock fixes (BH-1, BH-4), the 810000 ms pilot server cap
(BH-2) and their regression tests. Not committed.

| Edition | PowerShell | Pester | Passed | Failed | Skipped | NotRun |
| --- | --- | --- | --- | --- | --- | --- |
| pwsh | 7.7.0 | 6.2.0 | 646 | 0 | 1 | 25 |
| powershell | 5.1.29722.1000 | 5.7.1 | 646 | 0 | 1 | 25 |

Per file: `Clock` 37, `EntryScripts` 41, `PilotCommand` 7,
`PilotCoordinator` 26, all passed. Each BH regression test failed on a scratch
copy of the pre-fix code in both editions. The V3 entry-script tests failed on
a scratch copy with the entry script's checks removed. The pilot-cap fixture
override (`-TimeLimit:840000`) is gone; the coordinator test now uses the
production pair with a 30-second startup allowance.

Intermediate full runs on 2026-12-05, all 0 failed in both editions:
`20261206T051525Z` (634 passed, after the first clock fixes),
`20261206T052252Z` (634 passed, review build check) and `20261206T053159Z`
(634 passed, after BH-1/BH-4).

Full suite run `20261206T045726Z` (`-ExcludeLive`, 2026-12-05), on the ARM64
lab host, with the uncommitted clock utility and the 12/13-minute pilot-cap
fixture change:

| Edition | PowerShell | Pester | Passed | Failed | Skipped | NotRun |
| --- | --- | --- | --- | --- | --- | --- |
| pwsh | 7.7.0 | 6.2.0 | 624 | 9 | 1 | 26 |
| powershell | 5.1.29722.1000 | 5.7.1 | 624 | 9 | 1 | 26 |

All 9 failures were in `Clock.Tests.ps1` (24 of 34 passed, 1 not run), the
same in both editions; the Describe block also failed with "Collection was
modified". Every other file passed, including `EntryScripts.Tests.ps1` (33)
and `PilotCoordinator.Tests.ps1` (25). `NotRun` counts are the tests excluded
by `-ExcludeLive`. The clock failures went to forge for a fix.

Earlier full suite run: `20261129T075827Z`, on the ARM64 lab host. It includes
the system-dump inventory and transfer tests, but predates run-closeout coverage.

| Edition | PowerShell | Pester | Passed | Failed | Skipped | NotRun |
| --- | --- | --- | --- | --- | --- | --- |
| pwsh | 7.7.0 | 6.2.0 | 450 | 0 | 1 | 2 |
| powershell | 5.1.29715.1000 | 5.7.1 | 450 | 0 | 1 | 2 |

Previous full suite before system-dump coverage, run `20261129T054652Z`:

| Edition | PowerShell | Pester | Passed | Failed | Skipped | NotRun |
| --- | --- | --- | --- | --- | --- | --- |
| pwsh | 7.7.0 | 6.2.0 | 434 | 0 | 1 | 2 |
| powershell | 5.1.29715.1000 | 5.7.1 | 434 | 0 | 1 | 2 |

Focused follow-up after the coordinator change: run `20261129T060252Z` passed
48 coordinator, worker, and source-test coverage checks in each edition. The
full suite's one skip is the expected non-elevated-only negative PoolTag case;
the two `NotRun` cases require the debugger share.

Focused firewall-policy follow-up on 2026-11-29: `GuestConfig.Tests.ps1`
passed all 30 tests under PowerShell 7.7.0 / Pester 6.2.0 and Windows
PowerShell 5.1.29715.1000 / Pester 5.7.1.

Focused system-dump follow-up on 2026-11-29: `PilotSystemDump.Tests.ps1`
passed all 10 tests under PowerShell 7.7.0 / Pester 6.2.0 and Windows
PowerShell 5.1.29715.1000 / Pester 5.7.1. These are mocked inventory and
transfer checks; no guest dump was collected.

Focused closeout/source-coverage run `20261129T180808Z` passed 50 tests in
each edition: 30 `EntryScripts`, 10 `PilotSystemDump`, and 10
`PilotRunCloseout`. This did not exercise guest remoting or collect real dump
files.

Focused scenario-contract run `20261129T201413Z` passed all 13
`Scenario.Tests.ps1` tests in each edition. The preliminary G1B validator
reports 10 blockers: execution is unsupported, five calibration thresholds are
missing, and four declared requirements remain unresolved. These metadata
checks do not authorize or exercise ctsTraffic.

Focused preflight-gate run `20261129T202335Z` passed 50 tests in each edition:
30 `EntryScripts`, 13 `Scenario`, and 7 `PilotPreflight`. The preflight tests
use synthetic snapshots; they do not capture live inventory or exercise guest
remoting.

Focused executable/snapshot-integrity run `20261129T202912Z` passed 79 tests
in each edition: 36 `Snapshot`, 9 `PilotPreflight`, 4 `PilotBinary`, and
30 `EntryScripts`. The snapshot suite includes a live host-only capture;
the executable preflight checks use synthetic guest snapshots.

Focused live-binary-probe run `20261129T203535Z` passed 48 tests in each
edition: 9 `PilotBinary`, 9 `PilotPreflight`, and 30 `EntryScripts`. Remote
sessions were mocked; a local fixture verified the file-reading and hashing
script. No live guest probe or traffic workload was run.

Focused live-preflight integration run `20261129T204043Z` passed 54 tests in
each edition: 15 `PilotPreflight`, 9 `PilotBinary`, and 30 `EntryScripts`.
Those integration tests mock remote sessions. A separate read-only
PowerShell Direct probe confirmed both guest binaries match their retained
snapshot records; it did not exercise the integrated gate or launch traffic.

Focused guest-continuity run `20261129T204246Z` passed 66 tests in each
edition: 17 `PilotPreflight`, 10 `PilotHealth`, 9 `PilotBinary`, and
30 `EntryScripts`. The integration tests use mocked guest sessions. A separate
fresh two-guest snapshot and read-only live health samples confirmed both
guests matched the snapshot's identity and boot time; the integrated preflight
remained blocked by unreviewed drift.

Focused snapshot-comparison run `20261129T204646Z` passed 85 tests in each
edition: 38 `Snapshot`, 17 `PilotPreflight`, and 30 `EntryScripts`. The
comparison tests cover firewall filter changes and top-level remoting metadata
using synthetic snapshots; the snapshot suite also includes a live host-only
capture. A separate comparison of the retained and fresh lab snapshots found
166 unreviewed value-level drift entries. No workload was run.

Focused update-setting gate run `20261129T210148Z` passed 48 tests in each
edition: 18 `PilotPreflight` and 30 `EntryScripts`. Synthetic snapshots
verify that matching noncompliant or missing update settings block live probes.
Separate read-only gate runs against the lab snapshots confirmed two update
blockers before remediation and none afterward; both remained blocked by
drift and other requirements. These checks do not authorize a workload.

Focused live-update gate run `20261129T210658Z` passed 71 tests in each
edition: 13 `PilotHealth`, 19 `PilotPreflight`, 9 `PilotBinary`, and 30
`EntryScripts`. The gate tests mock remote sessions; separate read-only
Direct probes observed Disabled, Stopped and `NoAutoUpdate=1` on both lab
guests. A later integrated read-only gate exercise using the reviewed and
fresh snapshots retained two successful observations for each live check
and no non-scenario blockers; the 10 scenario findings still blocked it.
Neither exercise authorizes a workload.

Focused pilot command and lifecycle compatibility run `20261129T214107Z`
passed 59 tests in each edition: 5 `PilotCommand`, 6 `PilotCoordinator`,
6 `PilotRunLayout`, 10 `PilotRunCloseout`, 13 `Scenario`, and 19
`PilotPreflight`. The new command check remains fail-closed, and the
coordinator/layout checks use mocked workers. Separately, read-only host and
guest pool-tag captures produced nonempty CSVs with matching row counts; they
were not part of a workload or an end-to-end runner rehearsal.

Focused closeout compatibility run `20261129T220119Z` passed 25 tests in each
edition: 7 `PilotCoordinator`, 6 `PilotRunLayout`, and 12 `PilotRunCloseout`.
One test composes reservation, coordination and closeout with mocked guest
operations and verifies the copied host event log and manifest. This is not a
live lifecycle rehearsal or authorization for ctsTraffic.

Focused endpoint-binding run `20261129T220914Z` passed 26 tests in each
edition: 7 `PilotCoordinator`, 6 `PilotRunLayout`, and 13 `PilotRunCloseout`.
It checks coordinator VM/directory receipts, rejects swapped closeout sessions,
wrong run paths and duplicate session IDs before reservation or collection,
and retains the mocked layout-to-closeout integration test.

Guardian stop-signal run `20261129T221623Z` passed 29 tests in each edition,
including 10 guardian tests with local benign child processes. They exercise
opt-in signaling, a signal before launch, a different token, and disabled
signaling. Follow-up run `20261129T222119Z` passed 20 staging, result and
worker tests in each edition, including default-off staging and incomplete
worker evidence for a stop request. These are not guest or crash-detection
tests and do not authorize a pilot.

One-shot guardian stop run `20261129T222909Z` passed all 4 tests in each
edition. A benign local guardian and child exercise the session-owned marker
path and its rejection cases; remote submission and receipt handling are
mocked. It does not validate PowerShell Direct, confirm a crash, or authorize
an automatic stop. The source-coverage and entry-script run `20261129T223007Z`
also passed all 30 tests in each edition.

Child-identity runs `20261129T223451Z`, `20261129T223614Z` and
`20261129T223939Z` passed in both editions: 36 startup/result/listener/worker
tests, 14 guardian/stop tests, and 18 updated startup/result tests respectively.
The local guardian test compares recorded FILETIME values with the actual
benign child process; the tests do not establish crash-event correlation.
The guardian suite was rerun after the error-message fallback change as
`20261129T224045Z`, with all 10 tests passing in each edition.

Crash-observation and worker integration run `20261129T225659Z` passed 56
tests in each edition, including coordinator and entry-script coverage.
Final focused run `20261129T230738Z` passed 62 crash, worker, coordinator and
entry-script tests in each edition. The collector also read both guests'
Application Error logs over PowerShell Direct without inducing a crash:
neither had matching events from the preceding day and both boot observations
were stable. Local existing events were parsed read-only; a controlled guest
crash and end-to-end peer stopping have not been tested.

Combined baseline and mocked lifecycle run `20261129T231718Z` passed 61
preflight, coordinator, closeout, WER and system-dump tests in each edition.
Both guests also returned matching read-only WER and system-dump baselines;
no dumps existed at the observed paths. This does not validate live dump
creation, automatic peer stopping, or the complete live lifecycle.

Crash-to-peer control run `20261129T233707Z` passed 113 coordinator, worker,
closeout, guardian-stop, crash, preflight and entry-script tests in each
edition. Tests cover both crash directions, rejected or unknown observations,
failed persistence, one-shot delivery, cross-process signaling and marker
closeout. A live single-guest rehearsal manually signaled a sleeping child
through its worker and guardian, verified the resulting marker and guardian
result hashes, and found no remaining process tied to the rehearsal
directory. It did not induce a crash or validate a full two-VM pilot. The
follow-up worker race test run `20261129T234014Z` passed all 17 tests in each
edition.

The two-VM synthetic crash rehearsal at
`C:\ctsReliability\runs\pilot-50f41d59e91c4623ac1af91653ff0b3c`
correlated a deliberately crashed server child with its real Application
Error event, signaled the client worker, and recorded the client guardian's
`StopRequested` result. Twenty-two closeout artifacts and both synthetic
scripts were hash-verified; WER and system-dump comparisons completed with
unchanged boots, and no run-related processes or test listener remained.
Closeout was incomplete because six ctsTraffic output files were deliberately
absent. No ctsTraffic or system crash was induced.
After aligning the scenario's peer-stop wording with the confirmed-crash
policy, run `20261129T234641Z` passed all 37 scenario and preflight tests in
each edition.

The synthetic normal-completion rehearsal at
`C:\ctsReliability\runs\pilot-52159702b4e449b2b20ad48c297bfb73`
completed coordinated startup, both zero-exit workers and closeout. All 27
closeout artifacts and both scripts passed independent host size/hash checks;
the six traffic-output placeholder files were verified as explicitly labeled
synthetic. Both WER and system-dump comparisons completed without a boot
change or new candidate, and neither guest retained a run-related process or
TCP/4444 listener. This does not validate ctsTraffic output or system-reboot
handling.

The combined run-review and scenario tests passed 53 tests in both PowerShell
7.7.0 / Pester 6.2.0 and Windows PowerShell 5.1 / Pester 5.7.1.
The non-authorizing two-VM diagnostic review recorded matching live binaries,
network samples and WER/system-dump baselines; its fresh reference snapshot was
used for diagnostics before the operator subsequently reviewed and accepted it
for future preflight comparisons. This did not approve traffic.

The crash-capture, reboot monitoring and recovery integration passed 130
targeted tests in each PowerShell edition, excluding one live-tagged test.
Separate live checks passed the configured dump-path, pagefile, guest-space,
boot-bracketing and reboot-event probes on both guests. Synthetic files were
copied and verified on both guests and the host. No real reboot, bugcheck or
real dump transfer was tested.

After adding a guard against enabling reboot peer stopping without crash peer
control, a nine-file targeted run passed 124 tests in each edition; one
live-tagged test was excluded. Run: `20261130T215323Z`.

The late-reboot closeout check, recovery, and coordinator tests passed 46
tests in each edition in run `20261130T220117Z`. These checks use mocked
reboot evidence and do not exercise a real reboot or automatic dump recovery.
The subsequent two-VM benign lifecycle rehearsal at
`C:\ctsReliability\runs\pilot-b45622ee04584a5bb5aca9531b5bcc89`
also exercised the live reboot watchers and final anchor checks, all reporting
`NotObserved`. No reboot or ctsTraffic workload was run.

After adding handling for queued reports after a peer finishes, 50 focused
tests passed in each edition in run `20261130T221102Z`. A second benign
two-VM rehearsal passed at
`C:\ctsReliability\runs\pilot-e15aeb07003642c788b727bb5f2490e4`;
it did not induce a reboot or validate real dump creation or recovery.

The shared scenario preflight and finite-pilot review tests passed 53 tests in
each edition in run `20261130T222742Z`. A subsequent read-only live review
passed both guest binary, network and capture-baseline checks but remained
blocked on pilot execution validation and the runner.

The revised finite review can return `ReviewInputsValid` when its inputs pass,
but never authorizes traffic. Binary pinning and VM-bound worker integration
were also exercised in a benign two-VM lifecycle rehearsal at
`C:\ctsReliability\runs\pilot-1c7d6cb0213f424d8df4f704c3d730de`.
This was not a ctsTraffic run, reboot, or real dump-recovery test.
The binary, command, preflight, worker, coordinator, closeout and reboot
recovery suites passed 123 tests in each PowerShell edition in run
`20261130T230910Z`, including uncertain client starts and withheld collection.

The combined pilot and scenario suites passed 151 tests per PowerShell edition
in run `20261130T232118Z`. Subsequent runner gate tests passed 15 per edition
in run `20261130T232621Z`, and 16 per edition in run `20261201T023514Z`.
The integrated synthetic runner rehearsal at
`C:\ctsReliability\runs\pilot-700588a698d5495bbbef96b5782a76b6`
exercised two VM-bound pinned workers, pool snapshots, reboot monitoring and
closeout; all 27 artifacts passed independent hash and size checks. It did
not run ctsTraffic or induce a reboot.

The separately approved real finite pilot subsequently ran at
`C:\ctsReliability\runs\pilot-0cc68b3a228b4acb81161f250c7fafd9`.
Closeout completed and all 27 transferred artifacts matched their hashes and
sizes. It recorded 451 successful connections per endpoint, eight server
network errors near the client time cap, and no observed reboot; see the
[pilot result](readiness-log-2026-11.md#approved-finite-pilot-result--2026-11-30)
for limitations and evidence.

After the host VPN drift policy change, the preflight, pilot runner, and
snapshot suites passed 86 tests in each PowerShell edition, with five tests
not run (Live and Share tags excluded), in run `20261201T041022Z`. The
retained pilot snapshots were also checked read-only: the 14 host VPN address
changes were recorded as nonblocking, with no other snapshot-drift blocker.
This did not perform live
guest checks. The subsequently approved second pilot completed 1,024
successful connections per endpoint; its local evidence and limitations are
recorded in the [continuation handoff](readiness-log-2026-11.md#continuation-handoff--2026-11-30).
Afterward, the client/server pilot limits and corresponding test expectations
were changed to 12/13 minutes; tests were not rerun at the operator's request.

The earlier baseline below is from 2026-11-25, before the later reliability
tooling and coordinator tests were added.

Host: the ARM64 lab host, not elevated, not in Hyper-V Administrators.
Date: 2026-11-25, run `20261125T213059Z`. The `-IncludeShare` row is from
run `20261125T204059Z`, before `Set-CtsLocalConfig.ps1` was added, reading
the share path from `lab.local.json`.

| Edition | PowerShell | Pester | Passed | Failed | Skipped | NotRun |
| --- | --- | --- | --- | --- | --- | --- |
| pwsh | 7.7.0 | 6.2.0 | 269 | 0 | 2 | 2 |
| powershell | 5.1.29715.1000 | 5.7.1 | 269 | 0 | 2 | 2 |
| pwsh with `-IncludeShare` | 7.7.0 | 6.2.0 | 259 | 0 | 2 | 0 |

The per-file counts are the same in both editions:

| File | Total | Passed | Skipped | NotRun |
| --- | --- | --- | --- | --- |
| Credential | 5 | 5 | 0 | 0 |
| DebuggerCache | 30 | 28 | 0 | 2 (Share) |
| EntryScripts | 30 | 30 | 0 | 0 |
| GoldenImage | 19 | 19 | 0 | 0 |
| GuestConfig | 23 | 23 | 0 | 0 |
| Inventory | 10 | 9 | 1 (Elevated) | 0 |
| IsoCache | 24 | 24 | 0 | 0 |
| Lab | 31 | 31 | 0 | 0 |
| LocalConfig | 10 | 10 | 0 | 0 |
| PoolTag | 11 | 10 | 1 (Elevated) | 0 |
| Prototypes | 10 | 10 | 0 | 0 |
| Provision | 24 | 24 | 0 | 0 |
| Snapshot | 33 | 33 | 0 | 0 |
| Transport | 13 | 13 | 0 | 0 |

Skipped because the session was not elevated:

- `Get-CtsHyperVInventory (real Hyper-V)`
- `Get-CtsPoolTagSnapshot captures this machine's pool tags when elevated`

Run the suite from an elevated session to cover them, and record the result
here.

### Defects the tests found

These were fixed before the results above were recorded.

| Area | Defect | Fix |
| --- | --- | --- |
| Guest config script | A `-DryRun` switch cannot be bound positionally through `Invoke-Command -ArgumentList`, so the script always ran in its default mode. | `DryRun` is now `[bool]`, defaulting to `$true`. |
| Guest config script | When invoked through the module, the module's strict mode applied and failed on absent optional properties. | The script sets `Set-StrictMode -Off` for itself. |
| Guest config script | An empty list returned from a script block arrives as `$null`, and `@($null).Count` is 1, so empty lists looked non-empty. | Empty checks use `-not`. |
| Guest config script | Windows returns IPv4 firewall remote addresses in mask form (`192.168.1.0/255.255.255.0`), so compliant rules looked changed. | Both sides are normalized before comparison. |
| Test runner | Per-file counts were taken from Pester containers, which hold blocks rather than tests, so every file showed 1. | Counts are grouped by each test's source file. |

The elevated ARM64 golden-image check on 2026-11-25 also found that disk
initialization had already created a Microsoft Reserved partition; the build
created a second one. The build now reuses the existing partition, creating
one only when absent. Both cases have regression tests.
The focused `GoldenImage.Tests.ps1` run passed all 21 tests in both PowerShell
7 and Windows PowerShell 5.1 after the fix.

The first elevated two-VM provisioning run on 2026-11-26 exposed three more
live-only issues: the ARM64 page-file CIM provider rejected valid sizes, WinRM
was configured for delayed startup and was stopped at post-reboot verification,
and checkpoint AVHDX attachments were incorrectly reported as disk drift.
Guest configuration now writes the page-file boot setting as a registry
multi-string and configures immediate automatic WinRM startup. The provisioning
plan follows checkpoint ancestry while retaining the actual attached disk path.
Verification also reports Tamper Protection as Blocked instead of WouldChange.
The final focused runs passed all 29 GuestConfig tests and 27 Provision tests
in both PowerShell editions. The live retry verified both guests after reboot,
9216 MB allocated page files, running WinRM, bidirectional IPv4/IPv6 test-link
reachability, enabled firewalls, and a seven-Keep/no-drift provisioning plan.
The host-plus-two-guest snapshot was complete and passed schema/manifest
validation. Tamper Protection remains enabled in both guests; this is a
reported setup finding, not a clean-baseline reliability pass.
