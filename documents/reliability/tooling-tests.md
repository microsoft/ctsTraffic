# Reliability Tooling Tests

Status: **Current** for the `TestScripts/Reliability` tooling.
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
  apply when not elevated where the command checks elevation. The guest
  clock utility has no explicit elevation check; without Hyper-V rights its
  first Hyper-V call fails and the result is `Blocked`.
- **Unsafe states are refused.** These include name collisions, unowned
  resources, drift, subnet overlap, missing images, an existing output file,
  a downgraded debugger, and a password left in an unattend file.
- **Evidence formats stay stable.** Snapshot schema validation, manifest
  hashes, drift comparison and pool-tag parsing are checked against fixed
  inputs.
- **Host PowerShell 7, guests 5.1.** The host suite runs under PowerShell 7.5+
  with Pester 6 only. Guests keep in-box Windows PowerShell 5.1, so
  guest-executed files must stay 5.1-compatible; a gate test and the optional
  runner step parse them under `powershell.exe`. (Decision G in the
  [completion roadmap](completion-roadmap.md#decisions-and-work-that-cut-across-steps);
  implemented in `55df84b`.)
- **Anyone can rerun them.** The tests, the runner and this document are in
  the repository. Nothing depends on a session folder or a particular
  machine.

Most tests mock Hyper-V, CIM, the firewall, storage and the guest session.
Mocked tests prove the script's decisions and arguments, not that Windows
behaves as assumed. Behavior that only a real elevated lab can prove is listed
under [manual verification](#manual-verification-not-automated).

## Host and guest script classification

Classification of the 205 scripts under `TestScripts` (src 70, Tests 105, plus
support, offline and standalone scripts; verified by the classify worker
report; the `55df84b` edition change was reviewed in rounds, Vault and `security-sdl` PASS). It is the source of truth for which files may
require PowerShell 7 (host only) and which must stay Windows PowerShell 5.1
compatible (guest-executed). The file lists the gate enforces live in
`Tests\GuestScriptParse.ps1`.

| Class | Count | Runs on | Required edition | Members |
| --- | --- | --- | --- | --- |
| Dual (copied to and run on the guest, also dot-sourced by the host) | 8 `src` files | Host and guest | `#Requires -Version 5.1` | `PilotCustodyNative`, `PilotOriginalProcessHandle`, `PilotFiniteFence`, `PilotSuspendedLaunch`, `PilotGuestReservation`, `PilotTransportAuth`, `SafePath`, `CtsTrafficArguments` |
| Guest-only | 2 | Guest | `#Requires -Version 5.1` | `support\PilotConnectedGuardian.ps1`, `support\PilotGuardian.ps1` |
| Mixed (host code plus blocks that run on the guest) | 32 `src` files | Host, with guest blocks | Existing `#Requires` unchanged (5.1 only where it already was); whole file parsed under 5.1 by the gate | `BugcheckTest`, `Clock`, `DebuggerCache`, `G1bLiveSeriesAdapter`, `GuestConfig`, `Inventory`, `PoolTag`, `PilotDirectory`, `Snapshot`, `TestNetwork`, `PilotBinary`, `PilotConnectedLaunch`, `PilotCrash`, `PilotCrashCapture`, `PilotGuardianResult`, `PilotGuardianStage`, `PilotGuardianStartup`, `PilotGuardianStop`, `PilotHealth`, `PilotHeartbeat`, `PilotListener`, `PilotNetwork`, `PilotProcess`, `PilotReboot`, `PilotRebootRecovery`, `PilotRunCloseout`, `PilotRunner`, `PilotSystemDump`, `PilotWer`, `PilotWerTransfer`, `Provision`, `Transport` |
| Standalone device scripts | 2 | Device | `#Requires -Version 5.1` | `ctsTraffic_reliability_capture_device_profile.ps1`, `ctsTraffic_reliability_populate_template.ps1` |
| Host bootstrap | 1 | Host, parsed on 5.1 so the guard can explain | none | `src\HostRequirements.ps1` |
| Pure host-only | Remaining `src` files, `Tests`, offline scripts | Host and test runner | PowerShell 7.5 (`#Requires -Version 7.5` on the 9 `src` and 12 `Tests` files that carried 5.1; other files have no `#Requires` and are covered by the guard in `CtsReliability.psm1`) | `ApprovalEnvelope`, `CanonicalJson`, `Lab`, `PilotHostAdmissionStore`, `PilotHostAdmissionWrapper`, `Scenario`, `ScenarioLegacyPreset`, `ScenarioSchema`, `ScenarioTranslator`, and the rest |

Classify a file by the code it contains, not by the child it launches. The
scriptblocks inside a mixed file are guest-executed even though the file is
host-side; the gate parses the whole file under 5.1 as a conservative superset.
A new guest-executed file must be added to `Tests\GuestScriptParse.ps1`; the
gate does not discover unclassified files by itself. The gate is a 5.1 parse
plus a token/AST scan for known 7-only constructs (`?.`, `??`, `??=`, `?:`,
`&&`, `||`, including inside expandable strings and here-strings;
`ConvertFrom-Json -AsHashtable/-DateKind`, `Join-String`, `Get-Error`,
`Test-Json`, `ConvertTo-Json -EnumsAsStrings`, `-SkipHttpErrorCheck`,
`Get-Content/Set-Content/Add-Content -AsByteStream`, `utf8NoBOM`,
`ForEach-Object -Parallel/-ThrottleLimit` including the `%` and `foreach`
aliases, `$PSStyle` (including `$global:`/`$script:`/`$using:` scopes); aliases
of the checked commands (`gc`, `cat`, `type`, `sc`, `ac`, `irm`, `iwr`, `curl`,
`wget`) and module-qualified names (`Microsoft.PowerShell.Utility\Join-String`)
are resolved first; a command whose name is not a literal is checked against
every such parameter by exact name, while a literal command also accepts an
unambiguous prefix), with mutation tests and a reasoned allow-list
(currently empty; every entry is validated, whether or not its file is scanned,
by the gate test (`Test-CtsGuestAllowList`); the 5.1 child reports only a blank-reason
entry for the file it scans (`Find-CtsSevenOnlyConstruct`), and malformed keys and entries for unscanned files are gate-test-only;
an entry with a blank reason or a malformed key is reported and not honored).
It is not execution under 5.1:
7-only cmdlets or .NET members not on the list are not caught. The scan is
heuristic: splatted parameters, `Set-Alias`-defined aliases and
`Invoke-Expression` strings are not followed.

Three mixed files (`G1bLiveSeriesAdapter`, `PilotConnectedLaunch`, `Provision`)
keep `#Requires -Version 5.1` although they hold host-only code; they are
classified mixed, and their host-only paths rely on the `CtsReliability.psm1`
guard, so the `#Requires` line must not be read as a statement that they run
on a 5.1 host.

The runner starts its child as `$PSHOME\pwsh.exe`. A version check treats a
prerelease of exactly 7.5.0 as below the minimum (fail closed) and accepts
later prereleases such as 7.6.0-preview. The cross-process singleton and
reconciliation-signature tests run PowerShell 7 on both sides, because no 5.1
signer or verifier exists.

## How to run

Requirements:

- PowerShell 7.5 or later (Core) and Pester 6 or later. Started from Windows
  PowerShell 5.1 the runner stops with a clear message. Except for the
  [latest full run](#recorded-results), the results below are historical: Pester 6.2.0 in PowerShell 7 and Pester 5.7.1 in Windows
  PowerShell 5.1 (the 5.1 column is no longer produced by the runner).
- No elevation is needed. Elevated-only tests skip themselves, as do the
  `Inventory` driver-verifier tests and the `GuestConfig` live dry run (needs
  elevation). The `DebuggerCache` real-share tests do not skip: when run, they
  fail without `debugger.sources.arm64` in `lab.local.json` (a direct
  `Invoke-Pester` on such a host needs `-ExcludeTagFilter Share`).
- The Hyper-V PowerShell module must be installed for the provisioning tests.
  They mock every Hyper-V cmdlet, but Pester can only mock a command that
  exists. Without the module, those tests are skipped.

Run the host suite under PowerShell 7 from the repository root:

```powershell
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1
```

The runner starts a clean `-NoProfile` child process per step and writes
these files to `TestScripts\Reliability\Tests\results\<utc>\`, which git
ignores:

| File | Contents |
| --- | --- |
| `summary.md` | Totals per step, per-file counts, and failed test names |
| `<edition>.nunit.xml` | NUnit XML for tools or pipelines (host step) |
| `<edition>.summary.json` | Machine-readable counts |

The runner exits with code 1 if any test fails or a step cannot run.

| Option | Effect |
| --- | --- |
| `-IncludeGuestSmoke` | Also run a Windows PowerShell 5.1 step that parses the guest-executed files under `powershell.exe` (no Pester) |
| `-PlanOnly` | Print the run plan and exit; runs and writes nothing |
| `-Edition pwsh` | The only accepted value; `powershell` is rejected (use `-IncludeGuestSmoke`) |
| `-IncludeShare` | Also run tests that read the real debugger MSI from the internal share configured in `lab.local.json` (they fail when `debugger.sources.arm64` is not set) |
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
| `Share` | Reads the real MSI on the internal share configured in `lab.local.json` | Excluded unless `-IncludeShare`; with `-IncludeShare` but no `debugger.sources.arm64` configured, the tests fail |

The `Live` guest-config dry run only reads settings. Apply mode of the guest
script is never run on the host.

## What each test file proves

All files are in `TestScripts\Reliability\Tests\`.

| File | Covers | What it proves |
| --- | --- | --- |
| `Lab.Tests.ps1` | `src\Lab.ps1` | The lab definition loads, applies the local override file (but never a `labRoot` override), keeps internal paths out of the checked-in file, and rejects missing or invalid fields, including ISO and golden image file names with a path, and ISO hashes not keyed by `amd64` or `arm64`. `guest.rootPath` is canonicalized for accepted roots and rejected for drive roots, drive-relative, UNC, device and relative paths, `.`/`..` and empty segments, wildcards, `%`/`$`/`~`/`/`/`:` characters, trailing dots or spaces, system folders or folders under them, and an empty or missing value. IPv4 helpers reject bad CIDRs. Subnet-overlap detection works. For each VM count, the topology has the documented link numbering, VM names, management addresses, and unique static MACs, with peers paired symmetrically. |
| `LocalConfig.Tests.ps1` | `src\LocalConfig.ps1` | Plan mode lists the change, notes an unreachable share, and writes nothing. Apply writes a file that `Get-CtsLabDefinition` merges, keeping values already in it. A repeated path is NoChange. Relative or non-MSI paths, no path, and a file inside the repository are blocked, and `-Apply` then throws without writing. The default file is `lab.local.json` under `labRoot`. |
| `Credential.Tests.ps1` | `src\Credential.ps1` | Write, read, and remove round trip through Windows Credential Manager, using a dummy target and password (`Live`). |
| `Transport.Tests.ps1` | `src\Transport.ps1` | The JSONL log writes one line per entry. Logged operations record success, and record and rethrow failure. PowerShell Direct uses `-VMName`. WinRM uses Negotiate against the management address. Guest command and copy helpers work. Waiting for a guest returns when it answers, or throws after the timeout. |
| `Inventory.Tests.ps1` | `src\Inventory.ps1` | Local device inventory sections (`Live`). Defender exclusions are recorded as readable, not readable or unavailable, with only lab paths and processes kept (a sibling such as `C:\ctsReliabilityOther` is not), and computer status survives a failed preference read. Hyper-V inventory with mocked and real Hyper-V (`Elevated`), including missing VMs. |
| `Snapshot.Tests.ps1` | `src\Snapshot.ps1` | Schema validation, the manifest hash check, and detection of modified or deleted files. Report rendering. Drift comparison, including inserted routes, changed firewall filters, and default versus explicit ignore policies. A real host-only snapshot, with no drift between two back-to-back captures (`Live`). |
| `PoolTag.Tests.ps1` | `src\PoolTag.ps1` | Parsing of the 64-bit and 32-bit `SystemPoolTagInformation` layouts. A clear elevation error when only the non-admin placeholder entry is returned. CSV output that refuses to overwrite. Growth comparison and filtering. A real capture (`Elevated`). |
| `DebuggerCache.Tests.ps1` | `src\DebuggerCache.ps1` | Version comparison and MSI property reads. The cache refresh rule: refresh only when the share is reachable and has a newer version, and never downgrade. The previous version is kept. With no source configured, the cache is used with a warning, or setup fails and says how to configure one. Bad signatures and version mismatches are rejected without leaving partial files. Guest install decisions and exit codes, including 3010 reboot. Query of the installed tools on this machine (`Live`). The real share MSI (`Share`). |
| `IsoCache.Tests.ps1` | `src\IsoCache.ps1` | `{arch}` in the ISO and golden image file names resolves to `amd64` or `arm64`, and only that architecture's pinned hash applies. URL query strings and fragments, which hold the download token, are stripped before anything is shown or recorded. The plan blocks on no source and no cache, plain http, a missing source file, a missing hash without `-AllowUnverified`, a malformed hash, or one that contradicts the hash pinned in the lab definition. Plan mode creates nothing. Apply caches a read-only copy with metadata, records unverified copies as unverified, deletes a leftover partial file, and leaves nothing behind on a hash mismatch. An existing cache is reused without a source, a new source is ignored without `-Refresh`, a changed or mismatched cached ISO is detected, and `-Refresh` replaces the cache and records the old hash. |
| `GoldenImage.Tests.ps1` | `src\GoldenImage.ps1` | The unattend XML has the right passes and computer name, and the password only in encoded form. XML special characters are escaped. SetupComplete removes unattend copies. The plan blocks on a missing ISO, an existing target, a partial file, or low free space. Apply refuses without elevation or with a blocked plan. A failed build dismounts the ISO and leaves no final VHDX. |
| `GuestConfig.Tests.ps1` | `src\GuestConfig.ps1` | The desired configuration derived from the lab definition, which refuses a definition built in memory with a bad `guest.rootPath` and derives the exclusions from the canonical root. The guest script's dry-run versus apply behavior, Compliant, WouldChange, Changed, Failed and Blocked statuses, and the reboot flag. Registry sections, run against an HKCU test key. Adapter addressing, port/IP-only firewall rules (including replacement of legacy application/interface-scoped rules), and Defender exclusions (Compliant only when every lab path and process exclusion is present, Set adds only the missing ones and never removes others, unreadable `N/A:` lists and adds that throw are Failed, and adds that Defender does not record are Blocked; a too-broad exclusion path or process is Failed before Defender is read or changed), all mocked. A real read-only dry run on the host (`Live`). |
| `Provision.Tests.ps1` | `src\Provision.ps1` | The pure plan's Create, Keep, Drift and Collision decisions and their blocking rules. The ownership journal: lab-ID check, replacement and atomic write. Hyper-V state capture. Each VM's clean checkpoint is planned as Keep only when recorded, and as a Collision when unrecorded. Apply orchestration with mocked Hyper-V: refuses when blocked or not elevated, creates only planned items, journals each one, restarts each new guest once, takes and records its clean checkpoint, and stops at the first failure while keeping evidence and the failing script line. A Blocked `TimeSync` or `DefenderExclusions` item stops provisioning before the checkpoint; other Blocked items are findings. A recorded checkpoint that is missing is planned as Create while the VM stays Keep. |
| `EntryScripts.Tests.ps1` | Every `TestScripts\Reliability\*.ps1` | Coverage checks: every source file and entry script has a test, and every entry script parses and has help. Each entry script loads the lab definition, plans by default, and passes exactly the intended arguments. Credential checks: user-name match, empty password, `-WhatIf`, and the password is never echoed. The snapshot comparison validates both snapshots before comparing. The golden image build defaults to the cached ISO and explains how to get one when none is cached. The local config script prompts for this host's architecture only when no path is given. The clock entry script routes `-PreTrafficCheck` to the read-only check, throws when Apply or the pre-traffic check returns Blocked or Unknown, rejects `-Apply` with `-PreTrafficCheck`, and rejects approval and evidence parameters in plan mode. |
| `Clock.Tests.ps1` | `src\Clock.ps1` | Covers declared VM/host/guest identity binding, offset calculation and legacy plan/apply protections. The [current read-only baseline](deliverables/clock-alignment.md#validation-only-workflow) uses reported absolute offset <=1000 ms, without uncertainty, with timing/host-NTP diagnostics warning rather than imposing legacy precision gates; unavailable alignment is not a pass. Confirmed excess, identity, configuration, transport and evidence failures retain their distinct handling. Legacy plan-bound checks still exercise strict uncertainty, age/span, monotonic/drift and host-health gates, successful apply claims, one-shot mutation, unresolved/orphan `.writing` markers and lock serialization. Evidence remains create-only/atomic; failed writes are not clearance. Guests are mocked: real PowerShell Direct latency, DST conversion and live identities are not proven. See dated tooling results for actual executed selections and limitations. |
| `BugcheckTest.Tests.ps1` | `src\BugcheckTest.ps1` | Plan mode is read-only and Blocked on a missing, unsigned or wrong-architecture NotMyFault (per `-Architecture`, default `amd64`; guest mismatch also blocks) or a missing, unsigned, wrong-machine or non-admin-writable cdb (host-matched), a hash that does not match `metadata.json`, missing exclusions, an invalid `guest.rootPath`, a clean checkpoint that is not recorded in the ownership journal or whose live Id differs from the record, an unresolved earlier attempt, or too little guest or host space (including a VM with other than one virtual disk). Attempt markers are created once and never overwritten. Prepare records the EULA receipt and driver state before and after each call, and an unexpected reboot leaves the attempt unresolved. Crash rechecks the EULA receipt and exe hash right before the trigger, runs the trigger once, supervises recovery in a child process with a deadline, and on timeout keeps partial files labeled and the outcome Unknown. Event 41 (decimal code, hex or decimal parameters) and event 1001 parsing, the cdb dump reader and complete-dump check (full address space only; .bugcheck and DUMP_HEADER64 must agree; a Complete dump must be at least guest memory, and a Bitmap dump at least its HeaderSize plus its page count and its pages at least 99% of guest memory; cdb truncation or corruption warnings and non-local extension repositories fail), the dump/event cross-check, evidence paths confined to the run folder, and Defender detection (full identity tuple) and log-continuity checks, all mocked. |
| `PilotCoordinator.Tests.ps1` | `src\PilotCoordinator.ps1` | The client starts only after recent server-listener evidence; stale or missing readiness prevents launch. The coordinator enforces enough server time for the client plus startup allowance and a safety margin, permits matching guest-local directories on distinct VMs, persists ordered worker events, and reports incomplete when either worker's result is incomplete. The production server and client pair passes with the production 30-second startup allowance. |
| `PilotCrash.Tests.ps1` | `src\PilotCrash.ps1` | Crash-event XML parsing and process-identity correlation, empty or truncated searches, changed boot, malformed events, query failure, and timed collection. Mocks do not establish guest crash-event semantics. |
| `PilotGuardianStop.Tests.ps1` | `src\PilotGuardianStop.ps1` | A local guardian receives a one-shot request only through its tracked, pinned process record and matching staged specification. Mocked transport checks validate receipts and retain uncertain outcomes without retry. |
| `PilotSystemDump.Tests.ps1` | `src\PilotSystemDump.ps1` | Configured dump-path comparisons identify new/changed candidates, retain removed files and reboot state as incomplete evidence, and reject changed paths or malformed inventories. Cleanup attempts one exclusive guest copy and verified host transfer per candidate, retains unknown outcomes without retry, and refuses mismatched guests or source/destination paths. Host transfers verify length and SHA-256. |
| `PilotRunCloseout.Tests.ps1` | `src\PilotRunCloseout.ps1` | Closeout enumerates expected traffic/guardian files, worker events, WER and system dumps; verifies guest and host transfers; writes a no-overwrite manifest; and records missing or unknown files as incomplete. It accepts matching local paths on distinct guest sessions, rejects aliased sessions or mismatched VM identities, refuses guest collection while workers are unsettled, and does not retry the same run directory. |
| `CanonicalJson.Tests.ps1` | `src\CanonicalJson.ps1` | Slice S13. Canonical JSON writer: byte-exact golden file, scalars and layout, integers, UTF-8 key order, case-colliding keys, lone surrogates, depth and cycles, RFC 6901 pointers. Count: see the runner. |
| `SafePath.Tests.ps1` | `src\SafePath.ps1` | Slice S13. Path segment rules, contained-path resolution (names, shape, reparse points) and pinned-handle opens (digest and size limit, release on failure, writers/deleters/renamers blocked). Count: see the runner. |
| `ScenarioSchema.Tests.ps1` | `Test-CtsScenarioSchema` in `src\ScenarioSchema.ps1` | Slice S3. Result shape, legacy `schemaVersion 1`, the negative table (exact code and JSON pointer, all faults reported), the accept table, removed members, lab-dependent and multi-address lab checks. Count: see the runner. |
| `ScenarioSchemaHardening.Tests.ps1` | `src\ScenarioSchema.ps1` | Slice S3 hardening. Fatal parse caps, `SCN-LIMIT` list limits and the 100-fault cap, bounded cost on hostile documents, RFC 6901 pointer escaping, wildcard and listen rules, id grammar. Count: see the runner. |
| `ScenarioSchemaV2.Tests.ps1` | Schema v2 fixtures and `Resolve-CtsScenarioPlan` | Slice S2/S4 data and translator tables (tags `SchemaV2Data`, `SchemaV2Translator`): base scenario, field-effect manifest, negative table, canonical JSON and approval reference vectors, accept rows. Count: see the runner. |
| `ScenarioTranslator.Tests.ps1` | `Resolve-CtsScenarioPlan` in `src\ScenarioTranslator.ps1` | Slice S4. Identity, hashing and determinism, every bound input flipping `planSha256` and the approvals, ports and the 64-port cap, explicit wildcard listen, firewall rule set, approvals preimage and replay. Count: see the runner. |
| `ScenarioEquivalence.Tests.ps1` | `Resolve-CtsScenarioPlan` and `Get-CtsG1bBaselinePlan` | Slice S9a. G1B equivalence vectors, legacy builder and translator against them, the classified legacy-versus-translator difference set, the 3-VM participant subset, arm64/amd64 parity, determinism. Count 51 (run `20270101T203907Z`). |
| `ScenarioLegacyPreset.Tests.ps1` | `src\ScenarioLegacyPreset.ps1` | Private legacy G1B preset check, kept until S11 retires it; ordinal text comparison (SEC-S5-03). Count: see the runner. |
| `ScenarioOrdinal.Tests.ps1` | `Test-CtsScenario` and the scenario translator | `schemaVersion 2` enum, mode, family, listen and id text comparisons are ordinal (SEC-S5-03). Count: see the runner. |
| `ScenarioRunner.Tests.ps1` | `src\ScenarioRunner.ps1` | Slice S16-min: the checked-in smoke scenarios resolve with no runner refusals. Count: see the runner. |
| `CtsTrafficArguments.Tests.ps1` | `src\CtsTrafficArguments.ps1` | Slices S4 and S15. Argument registry data, `extraArguments` classification, names and values, result shape and determinism, and the launch boundary (`Test-CtsTrafficLaunchArgv` default deny, host-owned output paths). Count 365 (run `20270101T203907Z`). |
| `LabAddresses.Tests.ps1` | `src\Lab.ps1` | Slice S1. `New-CtsTestLab` 2-VM fixture, checked-in `lab.v1.json`, address derivation vectors, no collisions across VMs or links, scalar fields equal index 0, explicit overrides, definition rules, reader cap (scalar 64; 24 IPv4 / 64 IPv6). Count 317 (run `20270101T203907Z`). |
| `SnapshotAddresses.Tests.ps1` | `src\Snapshot.ps1` | Slice S7. One address subtree per address in comparison, hostile strings neutralised in report tables, Markdown cell escaping, `schemaVersion` stamp and versions. Count: see the runner. |
| `ScenarioMultiAddress.Tests.ps1` | `Resolve-CtsScenarioPlan` on an in-memory 3-VM lab | Slice S9b. One multi-address scenario over links AB, AC and BC: default layout, collected-complete-no-verdict, mesh opt-in, table-driven listen layouts, index selection, ports, `-LL` rules, participant reduction, the 24 IPv4 / 64 IPv6 boundary and S4 negative rows. Tagged `S9b`. Count 93 (run `20270101T203907Z`). |
| `ApprovalEnvelope.Tests.ps1` | `src\ApprovalEnvelope.ps1` | Slice S14 (closed offline). Envelope build and strict canonical reader, verification order and every signed member, the enrolled key store, the validity window, the single-use ledger (replay, reparse points, a failure after creation, concurrent consumers in separate processes), the plan gate, the `networkApply` digest, drift refusal and the `Set-CtsTestNetwork` approval context. Tagged `S14`, `S14Approval` (`S14Concurrency` for the concurrent-consumer block). `cleanup`/`enrollment` are refused by every consumer (SEC-S14-06). Count 694 plus 2 intentional skips (run `20270102T075818Z`, `-ExcludeLive`, this file only, AMD64 elevated). |
| `Prototypes.Tests.ps1` | `TestScripts\ctsTraffic_reliability_*.ps1` | The device profile and scenario template scripts fill every token, refuse to overwrite a file, refuse a missing directory or a bad VHDX path, and fail when no processor inventory is returned. The scripts read their templates from `documents\reliability`, so the tests fail in a copy of `TestScripts` alone (see the completion roadmap, E3). |
| `TestStateIsolation.Tests.ps1` | `G1bLiveSeriesAdapter.Tests.ps1` AfterAll | Regression for same-process test-state leakage (dot-sourced class definitions breaking a later file), in five child `pwsh` cases. Two check that `G1bLiveSeriesAdapter` and `PilotConnectedLaunch` leave the module usable after their AfterAll reimport; three dot-source `src` without a reimport and check that `PilotGuestReservation` (two cases) and `PilotProductionStopBoundary` (one) still pass because they import with `-Force`. |
| `Invoke-CtsReliabilityTests.ps1` | — | The runner. It is not itself under test; its output is checked by reading `summary.md` after each run. |

Support files in `Tests\` (dot-sourced, not suites): `SchemaV2.Support.ps1`
(independent canonical-JSON writer, JSON-pointer edits and plan diffing, written
from the spec and sharing no code with `src\`, so a product defect cannot hide
behind the same test defect) and `CtsTestLab.Fixture.ps1` (`New-CtsTestLab`,
`New-CtsTestLabBytes`, `New-CtsTestSnapshot`: in-memory lab definitions, lab bytes
and synthetic snapshots, so no test depends on the VM count of the checked-in
`lab.v1.json`). `Fixtures\` holds `canonical-json-golden.bin` (byte-exact; marked
binary in `Fixtures\.gitattributes`), `LegacyG1b\` (the legacy G1B v1/v2 presets,
kept until S11), `SchemaV2\` (base and multi-address scenarios, the G1B v3
fixture, the field-effect manifest, negative and S3 schema tables, canonical-JSON,
approval and equivalence vectors) and two recorded debugger and reboot fixtures.
`EntryScripts.Tests.ps1` requires a `Tests\<BaseName>.Tests.ps1` for every
`src\*.ps1`, so a stray script in `TestScripts\Reliability` fails it.

## Recorded results

Results and defects found are recorded in
[tooling test results](history/tooling-results.md). The latest full run is below.

**Latest full run, `20270101T203907Z`** (lab host, AMD64, not elevated,
`-IncludeGuestSmoke`, `Share` excluded, `Live` included), exit 0:

| Step | Passed | Failed | Skipped | NotRun |
| --- | --- | --- | --- | --- |
| pwsh 7.7.1, Pester 6.2.0 | 9071 | 0 | 176 | 2 |
| Windows PowerShell 5.1 guest parse smoke (45 files) | 45 | 0 | 0 | 0 |

Per-file pwsh passed counts (plus skips where shown): `ApprovalEnvelope` 682
(plus 2), `TestNetwork` 763, `EntryScripts` 64, `LabAddresses` 317,
`ScenarioMultiAddress` 93, `ScenarioEquivalence` 51, `CtsTrafficArguments` 365,
`PilotSuspendedLaunch` 125, `PilotConnectedLaunch` 87, `G1bLiveSeriesAdapter`
111, `G1bSeriesOrchestrator` 48, `GuestConfig` 615 (plus 1), `Provision` 177,
`Lab` 172, `ScenarioTranslator` 437, `ScenarioSchema` 522, `GoldenImage` 21.
The 2 NotRun are in `DebuggerCache`. Failures in the two earlier runs and the
limits of this run are in [STATUS](STATUS.md#tests-offline-arm64-unless-noted).

**Full offline sweep, 2026-12-29 (ARM64 laptop, ARM64 handoff).** 96 test files,
`-ExcludeLive`, each file run alone and sequentially:

| Edition | Passed | Failed | Skipped | NotRun |
| --- | --- | --- | --- | --- |
| pwsh 7.7.1 | 8749 | 0 | 194 | 25 |
| Windows PowerShell 5.1 | 8746 | 0 | 197 | 25 |

Intended edition differences: `ScenarioSchemaV2` 581 versus 579 (2 skipped on 5.1
for `-AsHashtable`), `SafePath` 358 versus 356 (2 symlink tests skipped on 5.1),
`PilotOfflinePipe` 5 passed and 13 skipped on pwsh versus 6 and 12 on 5.1. The 25
NotRun are the `-ExcludeLive` tag exclusion: `Credential` 5, `DebuggerCache` 3,
`GuestConfig` 1 (the live dry-run at `GuestConfig.Tests.ps1:3126`), `Inventory` 9,
`PilotListener` 1, `PoolTag` 1, `Snapshot` 5; the `Clock` test passed.

Per-file counts (measured under PowerShell 7; historical figures predate decision G) unless stated above:
`ApprovalEnvelope` 678 (plus 2 intentional skips), `TestNetwork` 749,
`EntryScripts` 64, `LabAddresses` 313, `ScenarioMultiAddress` 93,
`ScenarioEquivalence` 51, `CtsTrafficArguments` 365, `PilotSuspendedLaunch` 121,
`PilotConnectedLaunch` 73, `G1bLiveSeriesAdapter` 86, `GuestConfig` 585,
`Provision` 173, `Lab` 168, `ScenarioTranslator` 433, `ScenarioSchema` 522,
`GoldenImage` 21. Other counts: see the runner. The earlier combined run of seven
suites at the S6 close (2441 passed, 0 failed, 1 NotRun) predates S14 and is
superseded by this sweep. The earlier `20261206T062044Z` run (663 passed, 0 failed
in each edition) predates the S-slice work; later runs are in
[STATUS](STATUS.md#tests-offline-arm64-unless-noted).

`PilotOfflineAdmission` is not a failure: its `Describe` (about line 511, 6 tests)
is skipped unless `$env:CTS_ADMISSION_SCRATCH` is set, which only the dedicated
launcher sets. The launcher previously required PowerShell `7.6.*` and so was not run on
this 7.7.1 host; `55df84b` relaxes it to Core 7.6 or later (decision F). On
`97670ce` a tester-reported launcher run passed 6 of 6 under 5.1 and pwsh 7.7.1 (see [STATUS](STATUS.md));
it must still be proven on the ARM64 laptop (7.7.1).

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
| Guest phase, Defender exclusions | Part of provisioning Apply | The lab Defender path and process exclusions apply and verify with real-time protection and Tamper Protection on | Done 2026-12-08 (UTC): provisioning Apply succeeded on all 18 steps (`provision-20261208T072212Z`); the snapshot read the exclusions on both guests (three paths and the `ctsTraffic.exe` process) with real-time protection and Tamper Protection on; the dry run after the restore to the clean checkpoint (2026-12-09 UTC) on ctsRel-A reported all 19 configuration items Compliant |
| Bugcheck capture | `Invoke-CtsBugcheckCaptureTest.ps1 -Stage Prepare -Apply`, then `-Stage Crash -Apply` (each separately approved) | With real-time protection on and the lab exclusions in place, the guest bugchecks with 0xD1, reboots, writes a complete MEMORY.DMP, the preserved and host copies match its hash, cdb and the bugcheck events agree, and Defender reports no detection | Failed 2026-12-08 (UTC, ctsRel-A): the guest bugchecked with 0xD1 and wrote and copied an 8,584,873,160-byte full-address-space Bitmap MEMORY.DMP. cdb and events 41/1001 agree on the code and all four parameters, but the parser then required a `DumpType` line that real cdb does not print (`DumpReaderOutputUnrecognized`). The parser was rewritten from this real output. Done 2026-12-09 (UTC, ctsRel-A, rerun): Passed. Bugcheck 0xD1 with identical parameters in cdb `.bugcheck`, `DUMP_HEADER64`, event 41 and event 1001; an 8,584,875,560-byte full-address-space Bitmap MEMORY.DMP (HeaderSize 0x44000, 0x1FFA7B pages, 99.997% of guest memory); guest and host copies share one SHA-256; no Defender detection; reboot confirmed 87.6 s after the trigger and recovery done in 373.9 s. The guest was then restored to its clean checkpoint |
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
- After a full run, update [recorded results](history/tooling-results.md) with the
  date, host and counts for both editions.
