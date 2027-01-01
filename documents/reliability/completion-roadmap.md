# ctsTraffic Reliability Automation: Remaining Work

Updated: **2026-12-27** (base commit `4bd3a8c`, which includes the Step 5
hardening; plus uncommitted documentation edits). The ARM64 laptop has a 3-VM lab; the
AMD64 evidence below predates it. The branch is moving to an AMD64 workstation:
see [HANDOFF-amd64](HANDOFF-amd64.md) for finished, unfinished and
ARM64-only work, and [design/plan-reconciled.md](design/plan-reconciled.md) for the
frozen slice contract (S0-S17). The status text below was last refreshed
2026-12-29 except where marked 2026-12-27. The lab owner reframed the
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

## Where the project stands (2026-12-27)

| Area | Verified & completed | Still open |
| --- | --- | --- |
| Lab and snapshot (`AMD64`) | Provisioned 2-VM AMD64 lab (`ctsRel-A` / `ctsRel-B`, `4–8 GiB` Dynamic Memory, lab root `D:\ctsReliability` on that host), verified `IPv4 Ready/Isolated/Reachable`, `1000 ms` clock baseline, pool-tag tool (`SystemPoolTagInformation`), and complete snapshots (`New-CtsSnapshot`). | ARM64 3-VM lab is provisioned (see [STATUS](STATUS.md)); **3-VM** qualification on both architectures; `IPv6` live validation. |
| Unattended launch, custody & guardian | **Done on AMD64 (Steps 1–3B):** Host singleton enrollment + HKLM anti-rollback anchor, `CREATE_SUSPENDED` launch & job/creation-time pinning (`PilotSuspendedLaunch.ps1`), mutual-auth guest guardian (`PilotConnectedGuardian.ps1`), `PreLaunchAborted` & `StickyLoss` recovery, benign worker Gates 1a/1b/1c-i/1c-ii **PASSED**. | One-time host enrollment and verification on ARM64 guests & host (deferred; see Step 11 gate); complete Phase 3B WinRM vs PowerShell Direct comparison (or explicitly scope first release to PowerShell Direct). |
| Finite IPv4 workload | **Done on AMD64 (Step 3B Gates 2–3):** `2.0.4.0\x64\ctsTraffic.exe` (`9AC0F6A1...`) passed natural completion (`16/16`), `-TimeLimit` cutoff (`32/32`), setup rehearsal, and **`1,024 / 1,024` finite IPv4 pilot** (`0` errors, reconciled `Idle`). | Repeat on ARM64 (tooling qualification). |
| G1B example-scenario live runner & data collection | **Done on AMD64 2-VM IPv4 (Step 4 & Step 5 shakedown):** Persistent server (`CTRL_BREAK_EVENT` clean flush), `5 s` sampler (`0` missing samples), native `GetSystemTimes` quiescence, O(N) pool-tag indexing (`3.77 s`), bounded C# `Add-Type` artifact readers, `-TreatAbsentTagInCompleteSnapshotAsZero`, `-TimeLimit` `10053`/`ErrorNotAllDataTransferred` provenance, `WarmupAndAbort` cleanup rehearsal **PASS**, **3 valid clean-boot shakedown series** (`afc4ceb3`, `09b83ae0`, `4bbc652d`), `98/98` Medium-IL dual-edition tests + unanimous review **PASS**. | No checked-in driver for live gates exists today; the G1B plan builder and live adapter are G1B-specific and pin the architecture (see Step 7). See Steps 6–13. |
| Scenario schema and translation | A prose [scenario template](scenario-template.md) and the validator `Test-CtsScenario`. | **Plan, not done:** versioned machine-readable schema, generic scenario-to-plan translator, translation test suite (Steps 6–8). |
| Broader scenario matrix (Step 14) | Scenario catalog, IO model options (`iocp`, `rioiocp`, `ReadWriteFile`), verifier profiles, and lifecycle specs drafted. | Scenario design, **after** the infrastructure is reliable. |

## Delivery order and exit gates

Steps 1–5 are done on AMD64. Steps 6–10 are **implemented offline** (slices
S3/S4/S5/S6/S7/S9a/S9b); their live wiring (S10/S16) is pending. Steps 11–13 are
plan, not done. All come before any scenario-matrix work (Step 14).

| Step | Status | Summary & remaining work |
| --- | --- | --- |
| **1. Qualify the offline batch** | **DONE** | Dual-edition `pwsh 7.7.1` & `powershell 5.1` verified (dual-edition qualification was narrowed by decision G below (implemented in patch, unreviewed); historical figures from the earlier AMD64 qualification: `CtsReliability.psm1` `68` exports; `98/98` Medium-IL + `205/205` `absent-tag-zero-r2`; the `2,530/2,531` full 82-file baseline, run `20261224T044017Z`, with `16`/`15` skipped. Current: `CtsReliability.psm1` exports 77 functions and the offline sweep covers 96 test files; the 2026-12-29 sweep reports `0` failed in both editions, see [STATUS](STATUS.md)). The gated scratch suites await a rerun. |
| **2. Production launch & stop boundary** | **DONE (AMD64)** | Durable HKLM admission + `CREATE_SUSPENDED` + `PilotConnectedGuardian.ps1` + `PreLaunchAborted` + bounded C# artifact readers reviewed (`security-sdl`, `Vault`, `bug-hunter`, `security-review` all **PASS**). |
| **3. Live qualification & finite IPv4 pilot** | **DONE (AMD64 `2.0.4.0`)** | Gates 1a/1b/1c, Gates 2a/2b, and Gate 3 (`1,024 / 1,024` `Succeeded`) passed on `ctsRel-A`/`ctsRel-B`. Repeat on ARM64 as tooling qualification (Step 11). |
| **4. G1B example-scenario live series runner & rehearsal** | **DONE (AMD64 2-VM IPv4)** | Cleanup rehearsal (`486b5e60`) passed; persistent server `StoppedClean`, `0` missing samples, `S0..S5` quiescence, and `Noise0..2`/`PostCooldown` telemetry proven across 11 live 50-minute runs. |
| **5. Infrastructure shakedown evidence** | **DONE (AMD64; nothing pending approval)** | Collected 3 valid clean-boot `2.0.4.0\x64` series (`afc4ceb3`, `09b83ae0`, `4bbc652d`) and derived summary statistics (`Cmin=532`, `spread=90.73%`, `M=2`, Client `AfdB` `+16.39 MB` in `S3`). This is **infrastructure shakedown evidence**, not a calibration: the threshold proposal built from it is **archived, not needed, never approved, and nothing is wired into code**. No further series, recalibration or production-binary threshold lock is planned. See [goal1b-calibration](scenarios/goal1b-calibration.md). |
| **6. Versioned scenario schema** | **IMPLEMENTED OFFLINE (S3)** | A machine-readable, versioned scenario schema (`schemaVersion` 2): routable IPv4 and IPv6 address counts, optional explicit addresses with prefix length, ctsTraffic deployment layout, warm-up/cool-down, leak-data request, and optional thresholds. The validator `Test-CtsScenario` (exported) validates it through the internal `Test-CtsScenarioSchema`; execution is still reported as unsupported until the runner (S16) lands. The prose [scenario template](scenario-template.md) remains the human-readable form. |
| **7. Generic scenario-to-plan translator** | **IMPLEMENTED OFFLINE (S4/S5/S6/S9a); live wiring (S10/S16) pending** | The exported `Resolve-CtsScenarioPlan` (`ScenarioTranslator.ps1`) translates a schema-valid scenario to a plan; `Get-CtsG1bBaselinePlan` (`ScenarioPlan.ps1`) is still exported and is retired in S11 after the equivalence proof (S9a). Until S10, the legacy preset binds architecture to the preset version (v1 pinned to arm64, v2 to amd64; `ScenarioPlan.ps1:338`) and the live adapter hard-codes it (`G1bLiveSeriesAdapter.ps1` passes `-BinaryArchitecture 'amd64'` at lines 231 and 462 and uses the v2 path in its approval functions), although `ScenarioPlan.ps1` already takes `BinaryArchitecture`; S10 replaces this with an architecture parameter ("Option 1") so both architectures use the same schema, plan and approval logic. |
| **8. Translation test suite and example scenarios** | **IMPLEMENTED OFFLINE (S9a/S9b)** | Two example scenarios written purely against the schema (G1B clean baseline plus one different traffic shape, for example multi-address connectivity), with tests asserting each field affects the plan correctly and invalid fields are rejected. AMD64 behavior is pinned by these tests. |
| **9. Multi-address tooling** | **IMPLEMENTED OFFLINE (S1/S6/S7); link-local resolver (S8) not started; live wiring (S10/S16) pending** | Any number of routable addresses per family per NIC, with or without explicit values, in the lab definition, provisioning, `Set-CtsTestNetwork`, snapshot/inventory and firewall rules; link-local zone handling. |
| **10. IPv6 setup, then IPv4 + IPv6 validation** | **IMPLEMENTED OFFLINE (S6); live IPv6 apply and validation pending** | Plan and verify the test-NIC IPv6 addresses (plan hash approval before `-Apply`), then validate routable IPv4 x N, routable IPv6 x N and link-local together. IPv4 is verified first. |
| **11. Generic live runner/driver and ARM64 enrollment** | **PLAN** | A reviewed, checked-in driver for the live gates (none exists today) that runs any translated plan; one-time host enrollment (per host: each machine that runs live traffic needs its own); repeat the live gates on ARM64 as tooling qualification (no baselines; the ARM64-only items are in [HANDOFF-amd64](HANDOFF-amd64.md#h-must-be-done-on-an-arm64-device)). **Enrollment gate (owner decision C):** `Register-CtsPilotConnectedHost` is deferred until end-to-end runs are reproducible; before running it, show the exact command, the store path and the key name and obtain explicit approval. IPv4 live qualification on ARM64 (2-VM A-B) keeps the clean checkpoints untouched (decision D): re-stage and SHA-256-verify the binary in every guest after each revert. |
| **12. 3-VM topologies** | **PLAN** | A-B-C runs on ARM64, then on AMD64; the committed `lab.v1.json` has `vm.count = 2` (the working tree has `3`); owner decision 2026-12-28: that one file is raised to `3` (no variant copies; the local `lab.3vm.json` is retired) and AMD64 is revalidated against it later; see [topologies](topologies.md#link-and-address-model-decisions-owner-2026-12-28) and the docs list below. Provisioning compliance becomes N-address aware (existing clean checkpoints read as drifted once N > 1). |
| **13. Phase 3B and second-operator runbook** | **PLAN** | Direct vs WinRM comparison (or scope first release to PowerShell Direct) and second-operator runbook reproduction. |
| **14. Scenario design (later)** | **LATER** | Only after the infrastructure is reliable: owner-supplied scenarios (via the schema) (IPv6 and dual-family, Goal 1A `AV-DV-CORRECTNESS`, Goal 2 stress/recovery, Goal 3 churn, RIO / `ReadWriteFile` / UDP), run on final hardware where optional thresholds and long leak reruns can be supplied. |

### Decisions and work that cut across steps

- **Control channel:** PowerShell Direct is proven end-to-end on the local
  AMD64 Hyper-V lab. Phase 3B Direct vs WinRM comparison remains open (either
  run it in Step 13 or scope first release to PowerShell Direct).
- **One set of files (owner, 2026-12-28):** no variants or versions of config files; one lab definition and one scenario schema. The legacy G1B v1/v2 presets and `Get-CtsG1bBaselinePlan` are retired after an equivalence proof and G1B is converted into the schema (Steps 6-7). Acceptance mode is valid only when thresholds are supplied; thresholds stay opaque.
- **Multi-address / IPv6 rules (owner, 2026-12-28; Steps 9-10):** explicit addresses all-or-nothing per family, inside `192.168.L.0/24` and `fd00:L::/64` for now; link-local firewall via separate `-LL` rules; link-local observed not pinned; snapshot flatten-key change accepted with a one-time re-baseline; limits 24 IPv4 / 64 IPv6 per NIC; reachability diagonal (k<->k) by default, mesh opt-in; each link its own private switch, no cross-link routing.
- **ARM64 bugcheck (owner, 2026-12-28; slice S17, **closed**: security-sdl and Vault PASS, uncommitted):** signed ARM64 NotMyFault builds exist (`notmyfault64a.exe`, `notmyfaultc64a.exe`; Microsoft-signed; recorded hashes are in [tooling results](history/tooling-results.md#2026-12-28---arm64-follow-up-read-only-checks-and-offline-results)). This is the authoritative statement of the rule: `-Architecture amd64|arm64` (default `amd64`) selects the NotMyFault PE machine (`0x8664` or `0xAA64`; `metadata.json` `peMachine` `AMD64` or `ARM64`) and the guest check, and must equal the host architecture (`BugcheckTest.ps1:911-912`). The debugger (`cdb`) must be Microsoft-signed, match the host PE machine (or be AMD64 on an ARM64 host) and not be writable by a non-admin (`BugcheckTest.ps1:370-406`); ARM64 default candidates are `Debuggers\arm64\cdb.exe`, then `C:\Debuggers\cdb.exe`, else pass `-DebuggerPath`. No arm64 hash is pinned in code: hashes live in each build's `metadata.json` and the Authenticode, signer and PE checks are the anchors. No live ARM64 bugcheck has been run.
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
  (Implemented in patch, unreviewed: the launcher now requires Core >= 7.6 and
  keeps the 5.1 pin; the host minimum stays 7.5, not conflated with it. Tester-reported run on
  `97670ce` via the launcher under 5.1 and pwsh 7.7.1: 6 passed each; see
  [STATUS](STATUS.md). The rejection of 7.5 or a 7.6 prerelease was not run.)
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
  items 2-4 are **implemented in a patch, unreviewed** (status below; item 1
  classification is recorded in the tooling-tests table; item 5 is this
  documentation update):
  1. Classify every script as host-only or guest-executed in one
     source-of-truth table in [tooling-tests](tooling-tests.md#host-and-guest-script-classification).
  2. Raise `#Requires -Version` to 7.5 on pure host-only files and keep 5.1 on
     guest-executed files. **Implemented in patch, unreviewed:** 9 `src` files
     and 12 `Tests` files now require 7.5; the 8 dual files, 2 guest-only
     files and the 2 standalone `ctsTraffic_reliability_*.ps1` scripts declare
     `#Requires -Version 5.1`; the 32 mixed files (host code plus
     guest-executed blocks) keep their existing `#Requires` and are parsed
     whole under 5.1 by the gate test. Eight tests that pinned Pester
     `RequiredVersion 6.2.0` now require `ModuleVersion 6.0`.
  3. Host bootstrap guard `src\HostRequirements.ps1` (`Assert-CtsHostPowerShell`),
     **implemented in patch, unreviewed**. The minimum is 7.5, not the 7.4
     suggested earlier: `ApprovalEnvelope.ps1` uses `ConvertFrom-Json -DateKind`
     (PowerShell 7.5+) and fails closed on 7.0-7.4. The guard is called from
     `CtsReliability.psm1` (every entry script imports it) and from the test
     runner. Decision F pins only `PilotOfflineAdmission`'s launcher (7.6+),
     reconciled by relaxing that pin, not by conflating it with the host minimum.
  4. Test runner: host tests under `pwsh` 7 with Pester 6 only; opt-in
     `-IncludeGuestSmoke` adds a 5.1 step that parses the guest-executed files
     under `powershell.exe` (no Pester); `-PlanOnly` prints the plan.
     **Implemented in patch, unreviewed.**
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

### Implementation slice status (2026-12-28; updated 2026-12-29; nothing here is committed)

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
| **S14** | **Implemented and tested, NOT closed.** Approval envelope, trusted-key verify, single-use ledger, `networkApply` binding (`src\ApprovalEnvelope.ps1`; optional `-ApprovalEnvelope` / `-ApprovalContext` on `Set-CtsTestNetwork`; see [INTERNALS](../../TestScripts/Reliability/INTERNALS.md#approvalenvelope-s14-approval-gate)). Vault PASS on the pre-fix code; `security-sdl` returned NEEDS-ITERATION (SEC-S14-01 and -02 Medium; -03..-05 Low; -07). Fixes for 01-05 and 07 are applied; tests green: `ApprovalEnvelope` 678 (+2 skipped), `TestNetwork` 749, `EntryScripts` 64; `security-sdl` re-review and Vault re-check of the fixed code pending; S14 OPEN. Remaining: `security-sdl` re-review, Vault re-check of the fixed code, SEC-S14-06 (`cleanup`/`enrollment` operation digest is caller-supplied; S16 entry condition). |
| S8 | **Not started.** Link-local resolver; blocking `security-sdl`. Depends on S4, S6, S7 (all closed); ordered after S14. |
| S10 | **Not started.** Adapter and approval wiring (plan-bound architecture, version, watchdog; S6 preimage; replay rejections). After S8. |
| S16 | **Not started.** Plan-driven runner (roadmap Step 11). Must refuse plans with blockers, supply the S9a D3/D8 items, apply the S14 envelope, satisfy SEC-S15-01; link-local instances need S8. After S10. |
| S11 | **Not started.** Retire the legacy G1B builder; keep the golden vectors. After S10. |
| S12 | **Not started.** Independent validation. Last. |

Dependency order: S14 close, S8, S10, then S16 and S11, then S12.

Canonical JSON digests are computed over the unterminated value (no trailing
LF). A wildcard listen address is allowed only when explicit.

### Docs to update when `lab.v1.json` goes to 3

The file currently has `vm.count = 2` as committed; the working tree has `3`.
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
