# Handoff to the AMD64 workstation

Entry point for the next machine. Written 2026-12-29 on the ARM64 laptop
`DESKTOP-BCUQIHL` (a real elevated Hyper-V host with the ARM64 lab). The last
pushed work was AMD64; this laptop produced almost all of the later work.
Branch `docs/windows-networking-reliability-plan`, base commit `4bd3a8c`.
Handoff commit: see `git log -1` on branch `docs/windows-networking-reliability-plan`; the handoff commit message begins with "reliability: ARM64 handoff".

Current state and lab facts: [STATUS](STATUS.md). Remaining steps and owner
decisions: [completion roadmap](completion-roadmap.md). Frozen slice contract:
[design/plan-reconciled.md](design/plan-reconciled.md) (S0-S17 plus amendments).
Code internals: [INTERNALS](../../TestScripts/Reliability/INTERNALS.md).

## a. Goal

- Reliable infrastructure that sets up, runs, verifies and collects data for
  any user-defined scenario that follows one versioned schema (`schemaVersion` 2).
- No baselines, thresholds, floors or ceilings: `thresholds` are opaque
  pass-through and are never evaluated; without them a run reports
  `collected, complete, no verdict`.
- Leak checking is warm-up, then collect after cool-down, then return the
  numbers; no leak verdict.
- About two example fixtures only (the G1B baseline and one multi-address
  scenario); they prove the infrastructure and are not deliverables.
- Architecture is a parameter. AMD64 is the default; ARM64 is tooling
  qualification only.

## b. Slice status

Remaining order: rest of S16 -> rest of S12 (S14 is closed; S8 is done offline; S10 and S11 are done, `caee9f7`; minimal S16 is done).

| Slice | What it is | State | Gate evidence | Open carry-forwards |
| --- | --- | --- | --- | --- |
| S0 | Contract and plan | Frozen | Contract frozen ([design/plan-reconciled.md](design/plan-reconciled.md)); sign-off recorded in session logs, not in repo | Status line and `cap=1` text refreshed as amendments 2026-12-29 |
| S1 | Lab `test.addresses`, `Get-CtsTestAddressPlan`, `addressPlanSha256`, caps, `lab.v1.json` `vm.count` 3 | Closed | `security-sdl` + Vault PASS ([roadmap](completion-roadmap.md#implementation-slice-status-2026-12-28-updated-2026-12-29-committed-in-ba0e414)) | none recorded |
| S2 | Test manifests, negative tables and fixtures from the spec | Closed | Roadmap records "Done"; `security-sdl` + Vault PASS recorded in session logs, not in repo | none recorded |
| S3 | Single schema (`Test-CtsScenarioSchema`, `Test-CtsScenario`); legacy presets moved to fixtures | Closed | `security-sdl` + Vault PASS | S3 advisories A1-A4 |
| S4 | `Resolve-CtsScenarioPlan` (address/instance expansion, argvTemplate, ports, firewall rule set, approvals preimage, arch checks), `CtsTrafficArguments.ps1` | Closed | `security-sdl` + Vault PASS | SEC-S4-02..10 |
| S5 | GuestConfig for N addresses; per-port and `-LL` firewall generation; N-aware compliance | Closed | `security-sdl` + Vault PASS | SEC-S5-07, -09, -13, -14, -15; V-A1 |
| S6 | Network tool plan `/2`, N-address apply, readiness V1-V6, per-pair reachability, I6 gates; caps raised to 24/64 | Closed | `security-sdl` + Vault PASS recorded in session logs, not in repo | SEC-S6-12..16; `-Endpoints` pilot path and mesh cap (moved to S10/S16) |
| S7 | Snapshot compare for N addresses | Closed | `security-sdl` + Vault PASS | S7-F4, F5 |
| S9a | G1B fixture, equivalence against `Get-CtsG1bBaselinePlan` (2-VM in-memory), 3-VM participant subset, arch parity | Closed | `security-sdl` + Vault PASS recorded in session logs, not in repo | D1-D9; D3 open for S10/S16 |
| S9b | Multi-address fixture (`ScenarioMultiAddress.Tests.ps1`) | Closed | Vault PASS, tests only; no security gate required (recorded in session logs, not in repo) | Vault advisories (low) in the ledger |
| S13 | Canonical JSON and safe-path/pinned-handle helpers | Closed | `security-sdl` + Vault PASS | S13-F2, F5, F6 |
| S15 | Launch boundary: semantic argument registry and `ConvertTo-CtsWindowsCommandLine` | Closed | `security-sdl` + Vault PASS recorded in session logs, not in repo | SEC-S15-01 (S16 entry condition), -02, -03; Vault O1 |
| S17 | ARM64 tool/architecture parameterisation (bugcheck path); enrollment deferred | Closed (offline) | `security-sdl` + Vault PASS | S17-F6, F7; no live ARM64 bugcheck |
| **S14** | Approval envelope, trusted-key verify, single-use ledger, `networkApply` binding | Closed (offline) | `security-sdl` PASS (SEC-S14-01..07 closed) + Vault PASS (recorded in session logs, not in repo) | See S14 detail below |
| S8 | Link-local resolver | Implemented (offline) | Reviewed offline; tests mocked only | Live link-local formats unverified; no send path yet (rest of S16) |
| S10 | Adapter and approval wiring | Done (offline), `caee9f7` | Committed | S9b advisory: cap the expanded instance count above 256; live G1B series not run since |
| S16 | Plan-driven runner | Minimal done; remainder not done | Implemented and reviewed; smoke runs live on AMD64 | Concurrent instances, link-local (including `fe80::1%1` zone parse), UDP, wildcard, warm-up/iterations, leak collection, `-Endpoints` mesh cap |
| S11 | Retire the legacy G1B builder | Done, `caee9f7` | Committed | Golden vectors kept |
| S12 | Independent validation | Offline part passed, INCONCLUSIVE | Full suite (pwsh 7.7.1): 9261 passed, 0 failed, 190 skipped, 25 not run; PS 5.1 guest smoke 46/0 (before the later lab root trust and G1B rehearsal fixes) | Live non-reachability, live replay and runner failure, opt-in scratch suites, ARM64, rest of S16 |

**Live proof (2027-01-02, AMD64 lab).** `smoke-2vm` and `smoke-3vm`, IPv4 and
IPv6, all `Succeeded`: RunIds `1da7c651-6437-4755-b9ba-af9d20ed068b`,
`fed782f5-1637-45e2-9fda-5e1cb80b6b4b`, `ef17d7dc-d431-4c06-ad1b-3abcf5dc4467`,
`49d06fa4-32c8-4df5-a80f-c865f13f3dd4`. The arm64 runner path and the live G1B
series were not run live.

**S14 detail.** Code is `src\ApprovalEnvelope.ps1` with the optional
`-ApprovalEnvelope` / `-ApprovalContext` seam on `Set-CtsTestNetwork`; tests are
`Tests\ApprovalEnvelope.Tests.ps1`. `security-sdl` raised SEC-S14-01 (Medium: the
seam trusted caller context), -02 (Medium: no input length cap), -03 to -05
(Low) and -07 (domain tag). The `security-sdl` re-review closed SEC-S14-01..05
and -07, and Vault passed the fixed code. Test counts: `ApprovalEnvelope` 694
plus 2 intentional skips (run `20270102T075818Z`, with the SEC-S14-06 tests),
`TestNetwork` 763. The full earlier mutation
harness for S14 was only partly rerun: the new-fix mutants (66) were all killed
except the equivalent ones; the older families were not rerun after the fixes.

SEC-S14-06 is now fail-closed: `cleanup` and `enrollment` are refused with code
`Subject` wherever an envelope can be verified or consumed, and the
caller-supplied `OperationSha256` parameter is removed. A targeted review of
that change passed (`security-sdl`, built-in security review, bug-hunter,
Vault), so S14 is closed for the offline scope. The AMD64 workstation has since
been enrolled for the smoke runs.

#### S16 approval obligations

Before `cleanup` or `enrollment` can be enabled, S16 must:

- build a typed operation object and hash it with canonical JSON under a fixed
  domain (`ctsReliability.cleanupOperation/1`,
  `ctsReliability.enrollmentOperation/1`);
- bind the host and `planSha256`; for cleanup, the target run/journal and the
  exact removals; for enrollment, the action, store path, current record digest,
  new key id, hash and epoch, key name, scope and ACL;
- execute only from the hashed in-memory object;
- keep first enrollment a separate, explicit owner step.

Minimal S16 made the approval gate mandatory on the `Set-CtsTestNetwork.ps1
-Apply` path and reads `HostLabRoot` and `EnrolledAuthorities` from the fixed,
ACL-checked runner config ([scenario runner](scenario-runner.md)).

**Per-slice notes.**

- **S10 (done, `caee9f7`):** the adapter takes architecture,
  `scenarioVersion` and watchdog from the plan and scenario, binds `planSha256`
  into the signed approval (`CTSG1B2`) and refuses another plan, run or
  architecture.
- **S16 (minimal done):** refuses plans with blockers, applies the approval
  envelopes, satisfies SEC-S15-01 and takes `-Architecture`. The
  [S16 approval obligations](#s16-approval-obligations) for `cleanup` and
  `enrollment` still apply. Not done: concurrent instances, link-local
  (including `fe80::1%1`; needs S8), UDP, wildcard listen, warm-up/iterations,
  leak collection, `-Endpoints` mesh cap.
- **S11 (done, `caee9f7`):** `Get-CtsG1bBaselinePlan`,
  `Assert-CtsG1bPresetFields`, the legacy fixture, presets and private check and
  their tests are deleted; the golden equivalence outputs remain committed
  vectors.
- **S12:** independent validation by Vault, then final `security-sdl`: dual-edition
  run, mutation and coverage audit, adversarial scenario and lab bytes,
  isolation matrix, docs update. The offline part passed; the result is
  INCONCLUSIVE until the open items in the S12 row above are done.

## c. Resume checklist (AMD64 workstation)

1. Clone or pull `docs/windows-networking-reliability-plan`; confirm the
   handoff commit is present.
2. Prerequisites: PowerShell 7.5 or later on the host (7.6 for the offline-admission
   launcher) and Pester 6 ([tooling tests](tooling-tests.md#how-to-run)). Windows
   PowerShell 5.1 is needed only for the opt-in `-IncludeGuestSmoke` step.
3. Run suites from the repository root, one file or a short list per call:

   ```powershell
   & TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1 -ExcludeLive -Path <array of files> -OutputDirectory $env:TEMP\x
   ```

   The runner runs PowerShell 7 only by default (`-IncludeGuestSmoke` adds a 5.1 parse step). Cautions found so far:

   - Run each Windows PowerShell 5.1 guest-smoke run alone (it only parses). Do not run several 5.1 processes
     in parallel (a TypeData load artifact was seen once).
   - A known flaky `Clock` test in `GuestConfig.Tests.ps1` reports `NotRun`.
   - The earlier cross-file state leak between `PilotProductionStopBoundary.Tests.ps1`
     and `PilotConnectedLaunch.Tests.ps1` is fixed (R4); the full run
     `20270101T203907Z` ran both in one process with no failures.
   - A stray probe script in `TestScripts\Reliability` breaks
     `EntryScripts.Tests.ps1`, which requires `Tests\<BaseName>.Tests.ps1` for
     every `src\*.ps1`.
   - The module export count is pinned at 76 in
     `G1bLiveSeriesAdapter.Tests.ps1` and `PilotConnectedLaunch.Tests.ps1`
     (verified against `CtsReliability.psm1`). New `src` libraries are
     dot-sourced, not exported.
4. Read the [contract](design/plan-reconciled.md) before changing any slice.

## d. Safety rules

- The machine that runs tests is a real elevated Hyper-V host. All tests are
  mocked or tripwired. Tests must never apply guest configuration or touch
  VMs, the firewall, the registry or `lab.local.json`.
- Never run host enrollment (`Register-CtsPilotConnectedHost`) until the final
  step, and only after the user approves the exact command, store path and key
  name.
- Wildcard listen addresses are allowed only when explicit (`listen: "any"`); ports are always specific.
- AMD64 is the default architecture; ARM64 is tooling qualification only;
  architecture is a parameter, never inferred.
- Never touch `wesp-test`, the golden VHDX or `lab.local.json`.
- Approval gates still apply under `--allow-all` / `--autopilot`.

## e. Process rules (Squad)

- Each code slice needs `forge` (author), an independent tester (never the
  author), `security-sdl` and Vault independent review. `security-sdl` is
  blocking on S4, S5, S6, S8, S14 and S15, and on S16 and S10 per the contract.
- Markdown prose is exempt from slice gates, but Vault checks it before commit
  (squad rule C20).
- Role charters are in the squad-core repository
  (`.squad\agents\<role>\charter.md`;
  `https://github.com/vishalmohan_microsoft/squad-core`, local path
  `C:\Users\khorton\source\repos\squad-core`). Clone it on the new machine.
- Agent session history from the laptop is not carried over. Every role starts
  fresh and must read the contract first.

## f. Carry-forward ledger

Severities are as the reviewers gave them; none is a blocker for the slice that
carries it unless marked as an entry condition. Details of S3, S7, S13 and S17
advisories are in the review logs, not preserved in the repository.

| Slice | ID | Description |
| --- | --- | --- |
| S4 | SEC-S4-02 | `Errors[].path` carries raw member names |
| S4 | SEC-S4-03 | A plan with blockers is returned, not thrown; the minimal S16 runner refuses it |
| S4 | SEC-S4-04 | `thresholds` are opaque |
| S4 | SEC-S4-05 | No numeric range cap on `extraArguments` |
| S4 | SEC-S4-07 | `hostLabRoot` appears in the plan |
| S4 | SEC-S4-08 (Low) | `Format-CtsMessageValue` leaves supplementary-plane Cf/Co/Cn (tag characters) raw |
| S4 | SEC-S4-09 | Alias accepts blank-looking characters and `[` |
| S4 | SEC-S4-10 | A user-supplied unresolved id `UDP-NOT-LAUNCHABLE` gives a duplicate blocker id |
| S5 | SEC-S5-13 | Failure text does not escape guest-sourced values |
| S5 | SEC-S5-14 | A broader forged prefix is accepted when the topology has no `AddressPlanSha256` |
| S5 | SEC-S5-15 | Blocked-item fatality is a denylist by item name |
| S5 | SEC-S5-09 | The guard is an accident guard, not a security boundary |
| S5 | V-A1 | Optional redundant re-check in `$assertVerified` |
| S5 | SEC-S5-07 | The `-LL` firewall rules are one per VM |
| S15 | SEC-S15-01 (Medium, **S16 entry condition**) | Add per-option value grammars (port ranges; enums for `-Pattern -IO -Verify -Protocol -Conn -Acc`; IP-literal-only for `-Listen -Target -Bind`, `*` only for an explicit wildcard) and cap repeats to the instance count. Implemented (registry version 2; fixed cap of 64 per address option, since the launch boundary does not know the instance count) and reviewed |
| S15 | SEC-S15-02 | Confine filenames to the run directory |
| S15 | SEC-S15-03 | Require an explicit `argumentPolicy` on every spec |
| S15 | Vault O1 | `PilotCommand.ps1:234-235` uses a plain `-join` for display strings (checked: present) |
| S6 | SEC-S6-12 | IPv6 canonical-text compare is pinned by a test |
| S6 | SEC-S6-13 | Ping `TtlExpired`/`Destination*` can be an ICMP error from a remote hop; I6-Route, G2 and G4 are the primary evidence |
| S6 | SEC-S6-14 | The guest does not know the management NIC |
| S6 | SEC-S6-15 | The culture gate reads `CurrentUICulture` |
| S6 | SEC-S6-16 | `Lab.ps1:28-29` header comment is stale |
| S6 | (note) | Mesh/IPv6 at 64 addresses can be very long (capped at 1024 pairs and 1800 s) |
| S10/S16 | (note, moved from S8) | The `-Endpoints` pilot path uses one pair at index 0 and skips the mesh cap |
| S16 | (carry-forward) | Check that a zoned link-local address such as `fe80::1%1` parses as intended |
| S9b | Vault advisory (low) | Port rules open on every scenario link of a listener VM (S5 design; document it) |
| S9b | Vault advisory (low) | The expanded instance count is not capped above the declared 256; add an `SCN-LIMIT` cap in S4/S10 |
| S9b | Vault advisory (low) | Wildcard auto-port ordering by scope (any/ipv4/ipv6) is deterministic and pinned; add it to the contract wording |
| S14 | SEC-S14-06 | Closed: `cleanup`/`enrollment` fail closed. Enabling them needs the [S16 approval obligations](#s16-approval-obligations) |
| S14 | Accepted residual | An administrator can pre-create or delete ledger files (no ACL or MAC); harden the ACL in S16 |
| S14 | Accepted residual | The epoch is equality-only (no monotonic advance) |
| S14 | Accepted residual | `attemptId` is a fresh GUID with no issuance registry |
| S14 | Accepted residual | PowerShell 7.0-7.4 lacks `ConvertFrom-Json -DateKind`; the host guard now requires 7.5+ (a prerelease of exactly 7.5.0 is rejected), so this only matters if the guard is bypassed |
| S14 | Accepted residual | Unknown members in store records and context are ignored |
| S14 | Accepted residual | `networkApply` is wired in `Set-CtsTestNetwork`; `run`, `firewall` and `binaryStage` are consumed by the minimal S16 runner (`cleanup` and `enrollment` are refused) |
| S14 | Accepted residual | `ExpectedEndpoint` and `MachineId` are caller-supplied on direct calls; the minimal S16 runner derives them from the live VM and host |
| S14 | Accepted residual | `HostLabRoot` and `EnrolledAuthorities` must come from fixed host configuration and the ACL-verified key store; the minimal S16 runner reads them from its ACL-checked config |
| S14 | Accepted residual | S14 should consume the S13 canonical helper (it does) rather than the C# `CanonicalJson` at `PilotHostAdmissionWrapper.ps1:~1542` (checked: present) |
| Other | S3 A1-A4, S7-F4/F5, S13-F2/F5/F6, S17-F6/F7 | Details in the review logs, not preserved in the repository |
| Other | PilotPreflight | `PilotPreflight.ps1` echoes raw paths in blocker text at about `:168-169` (scenario path) and about `:343` (snapshot drift path) |
| Other | README | Five broken `media/image*.emf` links in the top-level `README.md` (pre-existing, not ours) |

**Known Low issues (open).**

- Approvals have no expiry; replay protection relies on the admission store.
- `New-CtsG1bLiveAdapters` does not compare `-HostRunDirectory` with the signed value.
- Snapshot VM IDs are not compared with `Get-VM`.
- The G1B adapter does not check the guest binary's PE machine.
- `PollClient` can erase an observed client exit code if `Shutdown` fails.
- A torn journal line blocks `Cleanup`.
- `Get-CtsG1bParticipants` defaults to `arm64`.
- A hand-built guest root with a trailing backslash is rejected (fail closed).

**S9a differences D1-D9** between the (now retired) legacy G1B plan and the translated plan:

- Sanctioned: added `-Port` and `-Protocol` tokens, token order, watchdog
  budget, dropped `ExecutionUnsupported` blocker, six legacy client processes
  become one client instance with slots `S0..S5`, `scenarioVersion` bump.
- **D3** is supplied for the G1B series by the S10 adapter (S16 for generic runs): run, guest and artifact directories
  (`runs\baseline-<runId>`), per-process `-ConnectionFilename` and
  `-StatusFilename`, slot-to-process mapping, quiescence `onTimeout`
  behaviour, participant identity.
- **D8 is an observation:** the plan omits `status`, scope labels,
  measurements G1B-00..08, safety/stop policies, `binaryDeclaration`,
  `snapshotId`, quiescence flags and `onTimeout`, and participant `vmId`,
  `switchId`, `osBuild`, `vmName`.

## g. Queued non-slice items

- Relax the PowerShell 7.6 pin in `PilotOfflineAdmission.Tests.ps1` (about lines
  405 and 423, checked). The pin is in the dedicated launcher and only applies when
  the launcher is used: it requires `7.6.*` and was not run on a 7.7.1 host. The
  `Describe` at about line 511 is skipped (6 skipped) unless
  `$env:CTS_ADMISSION_SCRATCH` is set, so the normal sweep does not fail. Decision F
  (queued): minimum 7.6, Core only, record the actual version, keep the 5.1 pin. The
  relaxation must be proven on the ARM64 laptop (7.7.1).
- Hardening bundle (S4 -08/09/10, S5 -13/14/15, S15 -02/03 and the
  `PilotCommand` joins, S6 -13..16): do before S14/S16 consume the affected
  code, or fold into those reviews.
- Vault review of all Markdown edits, the link checker and the packet checker
  before commit, push or PR (squad rule C20).
- Phase 3B (PowerShell Direct versus WinRM) and second-operator runbook
  reproduction.
- AMD64 revalidation of everything (the non-elevated offline suite has run on
  AMD64, see [STATUS](STATUS.md#tests-offline-arm64-unless-noted); elevated and
  live validation have not). The AMD64 lab (2-VM IPv4, Steps 1-4) was
  done earlier on `2.0.4.0\x64`. The shakedown lab VMs `ctsRel-A/B/C` on the
  laptop are ARM64 guests and do not exist on the workstation: re-provision per
  [lab configuration](lab-configuration.md) with `lab.v1.json`. Live runs on
  the workstation use AMD64 guests.

## h. MUST be done on an ARM64 device

Scheduled for when the user returns to the ARM64 laptop `DESKTOP-BCUQIHL`.

- [ ] 1. **ARM64 live tooling qualification:** the first live traffic run of the
  slice-built runner (S16) with the `2.0.4.0` arm64 binary
  (`Releases\2.0.4.0\arm64\ctsTraffic.exe`, SHA256
  `B25DC19081F21248769B9125ABE645E31F3D2CAEC54FC6C34223E2E008694FA4`, verified
  against the repository copy), staged under `C:\ctsReliability`, on `ctsRel-A`
  (`f8753285-0811-40f0-8957-d16be193a1ff`), `ctsRel-B`
  (`50ad2cf5-ccd7-48a0-9166-15f706e5ac8b`) and `ctsRel-C`
  (`535de26c-90a6-4c34-a032-40fe2af8c5a8`). Needs S16 closed first and
  user-approved pool tags, IPv6 apply and live traffic.
- [ ] 2. **ARM64 NotMyFault / bugcheck capture, live check.** A signed ARM64
  NotMyFault exists; the `BugcheckTest.ps1` fix is S17 (closed offline). A live
  bugcheck run is unverified.
- [ ] 3. **Host enrollment** on whichever machine will run live traffic. Last
  step; show the exact command, store path and key name and get approval first.
  Enrollment is per host: the AMD64 workstation and the ARM64 laptop each need
  their own if both run live.
- [ ] 4. **Prove the `PilotOfflineAdmission` launcher pin relaxation** (decision F)
  on this laptop's PowerShell 7.7.1: the launcher requires `7.6.*` and has not been
  run on a 7.7.1 host. The six tests are skipped unless `$env:CTS_ADMISSION_SCRATCH`
  is set, which the launcher does.
- [ ] 5. **Optional host cleanup, only on the user's request,** of the accepted
  leftover Group 2 and 3 changes from the earlier accidental unmocked-test host
  application: page file fixed at 9216 MB; CrashControl `CrashDumpEnabled=1`
  and NMI; Windows Update `NoAutoUpdate=1` and `DODownloadMode=99`; High
  performance power plan and hibernate off; WinRM start type Automatic;
  `HKLM:\SOFTWARE\ctsReliability` marker, WER LocalDumps key and empty tools
  and dumps folders; `UtilizeSslTimeData=0`; stale time-sync marker. Group 1 was
  already reverted (evidence
  `C:\ctsReliability\postprov-20261228\revert-group1-report.md`; pre-incident
  snapshot `C:\ctsReliability\postprov-20261228\snapshots2\snap-20261228T210008Z`).
  Some prior values were only inferred.
- [ ] 6. **Decide what to do with the three running ARM64 lab VMs and
  `C:\ctsReliability`** meanwhile. Never touch `wesp-test`, the golden VHDX or
  `lab.local.json`.

Nothing else requires an ARM64 device. The rest of S16 (build) and the
hardening bundle can be done offline on the workstation; the open S12 items
also need live AMD64 runs (S10 and S11 are done).
