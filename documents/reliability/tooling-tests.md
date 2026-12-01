# Reliability Tooling Tests

Status: **Current** for the uncommitted `TestScripts/Reliability` tooling.
This document covers the tests that prove the lab scripts work. It does not
cover ctsTraffic reliability scenarios; those are defined in
[goals and scenarios](goals-and-scenarios.md).

## Why these tests exist

The reliability lab scripts create and change Hyper-V switches, VMs, disks,
guest firewall rules, registry settings and credentials. A scripting bug can
cost a long run, damage unrelated host resources, or produce evidence that is
quietly wrong. The tests exist so that:

- **Every script is proven before it touches a real lab.** Each module source
  file and each entry script has a test file. A coverage test fails if a new
  script is added without one.
- **Plan and apply stay separate.** The tests check that every changing
  command plans by default, refuses to apply a blocked plan, and refuses to
  apply when not elevated.
- **Unsafe states are refused.** These include name collisions, unowned
  resources, drift, subnet overlap, missing images, an existing output file,
  a downgraded debugger, and a password left in an unattend file.
- **Evidence formats stay stable.** Snapshot schema validation, manifest
  hashes, drift comparison and pool-tag parsing are checked against fixed
  inputs.
- **Both PowerShell editions keep working.** The host may run the scripts
  under PowerShell 7, while some guest-side code runs under Windows PowerShell
  5.1, so every test runs under both.
- **Anyone can rerun them.** The tests, the runner and this document are in
  the repository. Nothing depends on a session folder or a particular
  machine.

Most tests mock Hyper-V, CIM, the firewall, storage and the guest session.
Mocked tests prove the script's decisions and arguments, not that Windows
behaves as assumed. Behavior that only a real elevated lab can prove is listed
under [manual verification](#manual-verification-not-automated).

## How to run

Requirements:

- Pester 5 or later in each edition you run. The results below used Pester
  6.2.0 in PowerShell 7 and Pester 5.7.1 in Windows PowerShell 5.1.
- No elevation is needed. Elevated-only tests skip themselves.
- The Hyper-V PowerShell module must be installed for the provisioning tests.
  They mock every Hyper-V cmdlet, but Pester can only mock a command that
  exists. Without the module, those tests are skipped.

Run everything under both editions from the repository root:

```powershell
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1
```

The runner starts a clean `-NoProfile` child process per edition and writes
these files to `TestScripts\Reliability\Tests\results\<utc>\`, which git
ignores:

| File | Contents |
| --- | --- |
| `summary.md` | Totals per edition, per-file counts, and failed test names |
| `<edition>.nunit.xml` | NUnit XML for tools or pipelines |
| `<edition>.summary.json` | Machine-readable counts |

The runner exits with code 1 if any test fails or an edition cannot run.

| Option | Effect |
| --- | --- |
| `-Edition pwsh` or `-Edition powershell` | Run one edition only |
| `-IncludeShare` | Also run tests that read the real debugger MSI from the internal share configured in `lab.local.json` |
| `-ExcludeLive` | Skip tests that read the real local machine |
| `-Path <file>` | Run selected test files |

To run one file interactively:

```powershell
Invoke-Pester .\TestScripts\Reliability\Tests\Provision.Tests.ps1 -Output Detailed
```

### Tags

| Tag | Meaning | Default |
| --- | --- | --- |
| *(none)* | Fully mocked or uses only `TestDrive` and an HKCU test key | Run |
| `Live` | Reads the real local machine (CIM inventory, Credential Manager, the installed debugger, a guest-config dry run on the host) without changing configuration | Run |
| `Elevated` | Needs an administrator session (real Hyper-V inventory, real pool tags); skips itself otherwise | Run, but skipped when not elevated |
| `Share` | Reads the real MSI on the internal share configured in `lab.local.json` | Excluded unless `-IncludeShare` |

The `Live` guest-config dry run only reads settings. Apply mode of the guest
script is never run on the host.

## What each test file proves

All files are in `TestScripts\Reliability\Tests\`.

| File | Covers | What it proves |
| --- | --- | --- |
| `Lab.Tests.ps1` | `src\Lab.ps1` | The lab definition loads, applies the local override file (but never a `labRoot` override), keeps internal paths out of the checked-in file, and rejects missing or invalid fields, including ISO and golden image file names with a path, and ISO hashes not keyed by `amd64` or `arm64`. IPv4 helpers reject bad CIDRs. Subnet-overlap detection works. For each VM count, the topology has the documented link numbering, VM names, management addresses, and unique static MACs, with peers paired symmetrically. |
| `LocalConfig.Tests.ps1` | `src\LocalConfig.ps1` | Plan mode lists the change, notes an unreachable share, and writes nothing. Apply writes a file that `Get-CtsLabDefinition` merges, keeping values already in it. A repeated path is NoChange. Relative or non-MSI paths, no path, and a file inside the repository are blocked, and `-Apply` then throws without writing. The default file is `lab.local.json` under `labRoot`. |
| `Credential.Tests.ps1` | `src\Credential.ps1` | Write, read, and remove round trip through Windows Credential Manager, using a dummy target and password (`Live`). |
| `Transport.Tests.ps1` | `src\Transport.ps1` | The JSONL log writes one line per entry. Logged operations record success, and record and rethrow failure. PowerShell Direct uses `-VMName`. WinRM uses Negotiate against the management address. Guest command and copy helpers work. Waiting for a guest returns when it answers, or throws after the timeout. |
| `Inventory.Tests.ps1` | `src\Inventory.ps1` | Local device inventory sections (`Live`). Hyper-V inventory with mocked and real Hyper-V (`Elevated`), including missing VMs. |
| `Snapshot.Tests.ps1` | `src\Snapshot.ps1` | Schema validation, the manifest hash check, and detection of modified or deleted files. Report rendering. Drift comparison, including inserted routes, changed firewall filters, and default versus explicit ignore policies. A real host-only snapshot, with no drift between two back-to-back captures (`Live`). |
| `PoolTag.Tests.ps1` | `src\PoolTag.ps1` | Parsing of the 64-bit and 32-bit `SystemPoolTagInformation` layouts. A clear elevation error when only the non-admin placeholder entry is returned. CSV output that refuses to overwrite. Growth comparison and filtering. A real capture (`Elevated`). |
| `DebuggerCache.Tests.ps1` | `src\DebuggerCache.ps1` | Version comparison and MSI property reads. The cache refresh rule: refresh only when the share is reachable and has a newer version, and never downgrade. The previous version is kept. With no source configured, the cache is used with a warning, or setup fails and says how to configure one. Bad signatures and version mismatches are rejected without leaving partial files. Guest install decisions and exit codes, including 3010 reboot. Query of the installed tools on this machine (`Live`). The real share MSI (`Share`). |
| `IsoCache.Tests.ps1` | `src\IsoCache.ps1` | `{arch}` in the ISO and golden image file names resolves to `amd64` or `arm64`, and only that architecture's pinned hash applies. URL query strings and fragments, which hold the download token, are stripped before anything is shown or recorded. The plan blocks on no source and no cache, plain http, a missing source file, a missing hash without `-AllowUnverified`, a malformed hash, or one that contradicts the hash pinned in the lab definition. Plan mode creates nothing. Apply caches a read-only copy with metadata, records unverified copies as unverified, deletes a leftover partial file, and leaves nothing behind on a hash mismatch. An existing cache is reused without a source, a new source is ignored without `-Refresh`, a changed or mismatched cached ISO is detected, and `-Refresh` replaces the cache and records the old hash. |
| `GoldenImage.Tests.ps1` | `src\GoldenImage.ps1` | The unattend XML has the right passes and computer name, and the password only in encoded form. XML special characters are escaped. SetupComplete removes unattend copies. The plan blocks on a missing ISO, an existing target, a partial file, or low free space. Apply refuses without elevation or with a blocked plan. A failed build dismounts the ISO and leaves no final VHDX. |
| `GuestConfig.Tests.ps1` | `src\GuestConfig.ps1` | The desired configuration derived from the lab definition. The guest script's dry-run versus apply behavior, Compliant, WouldChange, Changed, Failed and Blocked statuses, and the reboot flag. Registry sections, run against an HKCU test key. Adapter addressing, port/IP-only firewall rules (including replacement of legacy application/interface-scoped rules), and Defender with Tamper Protection reported as Blocked, all mocked. A real read-only dry run on the host (`Live`). |
| `Provision.Tests.ps1` | `src\Provision.ps1` | The pure plan's Create, Keep, Drift and Collision decisions and their blocking rules. The ownership journal: lab-ID check, replacement and atomic write. Hyper-V state capture. Apply orchestration with mocked Hyper-V: refuses when blocked or not elevated, creates only planned items, journals each one, and stops at the first failure while keeping evidence. |
| `EntryScripts.Tests.ps1` | Every `TestScripts\Reliability\*.ps1` | Coverage checks: every source file and entry script has a test, and every entry script parses and has help. Each entry script loads the lab definition, plans by default, and passes exactly the intended arguments. Credential checks: user-name match, empty password, `-WhatIf`, and the password is never echoed. The snapshot comparison validates both snapshots before comparing. The golden image build defaults to the cached ISO and explains how to get one when none is cached. The local config script prompts for this host's architecture only when no path is given. |
| `PilotCoordinator.Tests.ps1` | `src\PilotCoordinator.ps1` | The client starts only after recent server-listener evidence; stale or missing readiness prevents launch. The coordinator enforces enough server time for the client plus startup allowance and a safety margin, permits matching guest-local directories on distinct VMs, persists ordered worker events, and reports incomplete when either worker's result is incomplete. |
| `PilotCrash.Tests.ps1` | `src\PilotCrash.ps1` | Crash-event XML parsing and process-identity correlation, empty or truncated searches, changed boot, malformed events, query failure, and timed collection. Mocks do not establish guest crash-event semantics. |
| `PilotGuardianStop.Tests.ps1` | `src\PilotGuardianStop.ps1` | A local guardian receives a one-shot request only through its tracked, pinned process record and matching staged specification. Mocked transport checks validate receipts and retain uncertain outcomes without retry. |
| `PilotSystemDump.Tests.ps1` | `src\PilotSystemDump.ps1` | Configured dump-path comparisons identify new/changed candidates, retain removed files and reboot state as incomplete evidence, and reject changed paths or malformed inventories. Cleanup attempts one exclusive guest copy and verified host transfer per candidate, retains unknown outcomes without retry, and refuses mismatched guests or source/destination paths. Host transfers verify length and SHA-256. |
| `PilotRunCloseout.Tests.ps1` | `src\PilotRunCloseout.ps1` | Closeout enumerates expected traffic/guardian files, worker events, WER and system dumps; verifies guest and host transfers; writes a no-overwrite manifest; and records missing or unknown files as incomplete. It accepts matching local paths on distinct guest sessions, rejects aliased sessions or mismatched VM identities, refuses guest collection while workers are unsettled, and does not retry the same run directory. |
| `Prototypes.Tests.ps1` | `TestScripts\ctsTraffic_reliability_*.ps1` | The device profile and scenario template scripts fill every token, refuse to overwrite a file, refuse a missing directory or a bad VHDX path, and fail when no processor inventory is returned. |
| `Invoke-CtsReliabilityTests.ps1` | — | The runner. It is not itself under test; its output is checked by reading `summary.md` after each run. |

## Recorded results

Latest full suite run: `20261129T075827Z`, on the ARM64 lab host. It includes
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
[pilot result](end-to-end-readiness-plan.md#approved-finite-pilot-result--2026-11-30)
for limitations and evidence.

After the host VPN drift policy change, the preflight, pilot runner, and
snapshot suites passed 86 tests in each PowerShell edition, with five tests
not run (Live and Share tags excluded), in run `20261201T041022Z`. The
retained pilot snapshots were also checked read-only: the 14 host VPN address
changes were recorded as nonblocking, with no other snapshot-drift blocker.
This did not perform live
guest checks. The subsequently approved second pilot completed 1,024
successful connections per endpoint; its local evidence and limitations are
recorded in the [continuation handoff](end-to-end-readiness-plan.md#continuation-handoff--2026-11-30).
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

## Manual verification not automated

These operations need an elevated session, real Hyper-V and a Windows ISO.
No unelevated test can prove them. Record each result here when performed.

| Item | Command | Proves | Status |
| --- | --- | --- | --- |
| Local config | `Set-CtsLocalConfig.ps1 -DebuggerSourceArm64 <msi> -Apply` | The debugger share path is stored outside the repository and merged by `Get-CtsLabDefinition` | Done 2026-11-25: file written, plan run reports NoChange, Share tests read the path through it |
| Store guest credential | `Set-CtsGuestCredential.ps1` | The credential is stored under `ctsReliability/guest` | Done 2026-11-24: stored for `ctsadmin` |
| ISO cache | `Get-CtsWindowsIso.ps1 -Source <url-or-path> -ExpectedSha256 <hash> -Apply` | A real download or copy completes, through BITS for https, the hash matches, metadata is written, and the cached ISO is read-only | Done 2026-11-25: English ARM64 ISO downloaded through BITS; SHA-256 matched Microsoft's published value |
| Golden image build | `New-CtsGoldenImage.ps1 -Apply` | The edition applies, bcdboot works for ARM64 from the host, metadata is written, and the VHDX is read-only | Done 2026-11-25: Windows 11 Pro ARM64 10.0.26300.9457 built; hash matched metadata; Test-VHD passed; read-only inspection verified one ESP, one MSR, one Windows partition, and ARM64 UEFI boot files; ISO/VHDX detached. Guest boot verified during provisioning on 2026-11-26 |
| Unattend injection | Part of provisioning Apply | `Set-CtsVhdUnattend` finds the Windows partition. OOBE completes without prompts, including a product key prompt. SetupComplete removes every password-bearing copy. | Done 2026-11-26: both guests completed unattended boot, SetupComplete markers exist, and UnattendCleanup verified compliant |
| Lab provisioning | `Invoke-CtsLabProvision.ps1 -Apply` | Switches, host address, disks, VMs and journal entries are created. A second run plans only Keep. | Done 2026-11-26: two guests, both switches, clean checkpoints and complete validated snapshot created; follow-up plan has seven Keep, no Create/Drift/Collision |
| Guest phase | Part of provisioning Apply | Guest configuration applies and verifies. `Restart-VM -Wait -For Heartbeat` works. The High performance power plan exists on ARM64. Defender is Blocked only by Tamper Protection. The debugger MSI installs cdb, ntsd and appverif. | Done with finding 2026-11-26: both guests rebooted, 15 configuration items compliant per guest; debugger 10.0.29680.1004 installed with all three tools; Defender remains Blocked by Tamper Protection in both guests |
| Elevated tests | Runner from an elevated session | Real Hyper-V inventory and pool-tag capture | Done 2026-11-28: the elevated full-suite run passed both live checks; the non-elevated-only PoolTag negative case was skipped as expected |
| WinRM channel | Phase 3B | Host TrustedHosts and the WinRM listener work over NIC-Mgmt | Partially verified on both guests; the [channel evaluation](remote-control-and-firewall.md#interim-two-guest-evaluation) and selection remain incomplete |

## Maintaining the tests

- Add or change a test with every script change. The coverage tests fail if a
  `src\*.ps1` file has no matching `Tests\*.Tests.ps1`, or if an entry script
  is not named in `EntryScripts.Tests.ps1`.
- Use dummy passwords only. Never put a real lab password in a test, fixture,
  log or result file.
- Mock module-internal calls with `Mock -ModuleName CtsReliability`. Mocks of
  commands called by entry scripts and prototype scripts need no module name.
- In Pester 6, a filtered mock that does not match does not fall through to
  the real command. Prefer unfiltered mocks that branch on their parameters
  for common cmdlets.
- Strongly typed parameters on mocked Hyper-V, storage and firewall cmdlets
  need `-RemoveParameterType`, for example `VM`, `VMNetworkAdapter`,
  `DiskImage` and `AssociatedNetFirewallRule`.
- After a full run, update [recorded results](#recorded-results) with the
  date, host and counts for both editions.
