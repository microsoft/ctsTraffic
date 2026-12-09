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
| `Clock.Tests.ps1` | `src\Clock.ps1` | Planning covers every declared VM and pins host, VM and guest identities; a missing VM or a plan whose hash or content does not match blocks. Failed W32Time queries block, while a stable unsynchronized host is allowed. Offset uses both host brackets, readiness needs offset plus uncertainty within tolerance, and wall/monotonic discrepancies over 32 ms block. Apply needs explicit `-Apply`, refuses guest or host time-policy drift, creates a one-shot claim before the first guest write, and leaves later guests unchanged after a failed immediate check. Unresolved, malformed or orphaned `.writing` claims block later applies and pre-traffic checks; the per-lab lock serializes operations. Evidence files are never overwritten, even under a caller `Continue` error preference, and relative plan and evidence paths resolve against the PowerShell location. The pre-traffic check needs a successful apply claim for the same plan. It reaches `Ready` with realistic setup and cleanup delays outside the back-to-back sample burst, and blocks with a specific reason on a stale sample, an excessive guest span, a host UTC step, a post-burst host identity or time-source change, a burst identity or time-zone mismatch, a broken session (cleanup still runs), an exceeded drift budget, a decision-age overrun, or a failed recheck after the Ready evidence write (persisted evidence becomes `Blocked`). All guests are mocked: real PowerShell Direct latency, DST conversion and live identities are not proven. |
| `BugcheckTest.Tests.ps1` | `src\BugcheckTest.ps1` | Plan mode is read-only and Blocked on a missing, unsigned or non-AMD64 NotMyFault or cdb, a hash that does not match `metadata.json`, missing exclusions, an invalid `guest.rootPath`, a clean checkpoint that is not recorded in the ownership journal or whose live Id differs from the record, an unresolved earlier attempt, or too little guest or host space (including a VM with other than one virtual disk). Attempt markers are created once and never overwritten. Prepare records the EULA receipt and driver state before and after each call, and an unexpected reboot leaves the attempt unresolved. Crash rechecks the EULA receipt and exe hash right before the trigger, runs the trigger once, supervises recovery in a child process with a deadline, and on timeout keeps partial files labeled and the outcome Unknown. Event 41 (decimal code, hex or decimal parameters) and event 1001 parsing, the cdb dump reader and complete-dump check (full address space only; .bugcheck and DUMP_HEADER64 must agree; a Complete dump must be at least guest memory, and a Bitmap dump at least its HeaderSize plus its page count and its pages at least 99% of guest memory; cdb truncation or corruption warnings and non-local extension repositories fail), the dump/event cross-check, evidence paths confined to the run folder, and Defender detection (full identity tuple) and log-continuity checks, all mocked. |
| `PilotCoordinator.Tests.ps1` | `src\PilotCoordinator.ps1` | The client starts only after recent server-listener evidence; stale or missing readiness prevents launch. The coordinator enforces enough server time for the client plus startup allowance and a safety margin, permits matching guest-local directories on distinct VMs, persists ordered worker events, and reports incomplete when either worker's result is incomplete. The production server and client pair passes with the production 30-second startup allowance. |
| `PilotCrash.Tests.ps1` | `src\PilotCrash.ps1` | Crash-event XML parsing and process-identity correlation, empty or truncated searches, changed boot, malformed events, query failure, and timed collection. Mocks do not establish guest crash-event semantics. |
| `PilotGuardianStop.Tests.ps1` | `src\PilotGuardianStop.ps1` | A local guardian receives a one-shot request only through its tracked, pinned process record and matching staged specification. Mocked transport checks validate receipts and retain uncertain outcomes without retry. |
| `PilotSystemDump.Tests.ps1` | `src\PilotSystemDump.ps1` | Configured dump-path comparisons identify new/changed candidates, retain removed files and reboot state as incomplete evidence, and reject changed paths or malformed inventories. Cleanup attempts one exclusive guest copy and verified host transfer per candidate, retains unknown outcomes without retry, and refuses mismatched guests or source/destination paths. Host transfers verify length and SHA-256. |
| `PilotRunCloseout.Tests.ps1` | `src\PilotRunCloseout.ps1` | Closeout enumerates expected traffic/guardian files, worker events, WER and system dumps; verifies guest and host transfers; writes a no-overwrite manifest; and records missing or unknown files as incomplete. It accepts matching local paths on distinct guest sessions, rejects aliased sessions or mismatched VM identities, refuses guest collection while workers are unsettled, and does not retry the same run directory. |
| `Prototypes.Tests.ps1` | `TestScripts\ctsTraffic_reliability_*.ps1` | The device profile and scenario template scripts fill every token, refuse to overwrite a file, refuse a missing directory or a bad VHDX path, and fail when no processor inventory is returned. |
| `Invoke-CtsReliabilityTests.ps1` | — | The runner. It is not itself under test; its output is checked by reading `summary.md` after each run. |

## Recorded results

Results and defects found are recorded in
[tooling test results](history/tooling-results.md). Latest full suite:
`20261206T062044Z` (`-ExcludeLive`), 663 passed and 0 failed in each
PowerShell edition.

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
