# Reliability Scenario Template

Use one copy per scenario/campaign. A scenario defines **what workload to run,
what to track and analyze, and optionally what passes or fails** — kept
independent of any single machine's CPU, RAM, or disk layout.

This prose template is the human-readable form. The infrastructure is meant to
run **any** scenario that follows a **versioned machine-readable scenario
schema** with the fields below (routable IPv4/IPv6 address counts, optional
explicit addresses with prefix length, ctsTraffic deployment layout,
warm-up/cool-down, leak-data request, optional thresholds). That schema and a
generic scenario-to-plan translator are **implemented offline**
(S3/S4/S5/S6/S7/S9a/S9b); the G1B live adapter uses them (S10), a minimal
generic runner (S16) is done and the rest of S16 is pending (see the
[completion roadmap](completion-roadmap.md), Steps 6–8 and
[HANDOFF-amd64](HANDOFF-amd64.md)). `Test-CtsScenario` and
`Resolve-CtsScenarioPlan` are exported; the legacy G1B-specific builder was
retired in S11. Scenarios are authored by users; this
project does not hard-code them. G1B-CLEAN-BASELINE and one multi-address
scenario are used only as example fixtures to prove the infrastructure. The one
versioned schema is authoritative (no variants or versions of
it); this template and the legacy G1B v1/v2 presets are then to be retired or
generated from it. "Proven" below means shown live on the AMD64 2-VM IPv4 lab
only; ARM64 is tooling qualification, not yet run.

Thresholds, floors, ceilings and pass/fail rules are **optional**. The lab is
not final hardware, so none are calibrated or approved now. A scenario that
supplies none produces a run reported as `collected, complete, no verdict`.

Host and guest hardware (`CPU`, cores, caches, `RAM`, fixed storage, OS
build/architecture, NICs, routes, and drivers) are **discovered at runtime** by
`New-CtsSystemSnapshot.ps1` (`snapshot.json`) and bound to each run via
`snapshotId`, rather than being hardcoded in the scenario definition.

*(Legacy helper note: `TestScripts/ctsTraffic_reliability_populate_template.ps1`
can still stamp a scenario copy with `{{SYSTEM_CLASS}}`, `{{CAPTURED_AT_UTC}}`,
`{{HYPERVISOR}}`, `{{GUEST_IMAGE}}`, and `{{VHDX_PATH}}`; runtime hardware
facts belong in `snapshot.json` and per-device profiles from
`TestScripts/ctsTraffic_reliability_capture_device_profile.ps1`.)*

## 1. Scenario identity & runtime binding

- **Scenario ID / version:**
- **Goal** (`1A` | `1B` | `2` | `3`):
- **Schema version:** (planned; see the roadmap)
- **System class** (`desktop` | `server` — planning label only; never infers load): {{SYSTEM_CLASS}}
- **Author / captured at (UTC):** {{CAPTURED_AT_UTC}}
- **Target topology & roles** (e.g., `2-VM` A/B or `3-VM` A/B/C, switch type;
  each link is its own private switch and reachability is diagonal (address k to
  address k) unless a mesh is requested; see
  [topologies](topologies.md#link-and-address-model-decisions-owner-2026-12-28)):
- **Link pairing** (which VM pair uses which link and which role runs on each side):
- **ctsTraffic binary: architecture and SHA-256** (`amd64` | `arm64`; architecture
  is a parameter, never implied; the hash is verified in every guest):
- **Sequencing** (IPv4 first, then IPv4 + IPv6; list the stages this scenario uses):
- **Address plan** (required; the lab VMs always carry both families):
  - **Routable IPv4 addresses per interface (count):** `N4` (`>= 1`).
  - **Routable IPv6 addresses per interface (count):** `N6` (`>= 1`).
  - **IPv6 link-local use** (`configure/verify only` | `used for traffic`): link-local
    addresses are on-link between the peer VMs; state the interface/zone used.
  - **Explicit addresses (optional):** by default only the counts are given and
    the tooling derives the addresses. When needed, list each address and prefix
    length per VM and interface (for example `VM-A/NIC-AB: 192.168.1.1/24,
    192.168.1.11/24, fd00:1::1/64`). Tooling must accept any number of addresses,
    with or without explicit values, and block on duplicates, overlaps with the
    management subnet, wrong NICs and unexpected routes.
- **ctsTraffic deployment model** (how ctsTraffic runs on each role; for example
  one server listening on all addresses (`-listen:*`), one server instance per
  address, one client instance per target address, or both families concurrently;
  list instances, bound addresses/ports and the families each exercises):
- **IO model** (`-IO:iocp` | `-IO:rioiocp` | `-IO:ReadWriteFile` | `UDP`):
- **Target hypervisor / guest image / VHDX (if applicable):** {{HYPERVISOR}} / {{GUEST_IMAGE}} / {{VHDX_PATH}}
- **Runtime hardware & OS binding (`New-CtsSystemSnapshot.ps1`):** `snapshotId` (discovered at runtime: host/guest OS & build, architecture, CPU/cores/caches, RAM, storage, NICs, drivers, verifiers, dump settings)
- **Workload command/parameters** (role, `-Pattern`, `-Transfer`, `-Connections`, `-Iterations` / `-TimeLimit`, persistent server `yes/no`):
- **ctsTraffic verification mode** (`-Verify:data`, or `-Verify:connection` for declared Goal 2 stress only, with reason):
- **Fault / control-path schedule** (none, vNIC disconnect, adapter disable/reset, IP/route/neighbor churn):
- **Warm-up and cool-down** (numeric: warm-up iteration count or duration
  excluded from analysis; cool-down/quiescence duration or quiescence criteria
  before the final snapshot):
- **Leak-data request** (`yes` / `no`; if `yes`, data is collected after the
  warm-up and after the cool-down and returned as numbers with no leak verdict,
  see [leak detection](leak-detection.md)):
- **Optional thresholds** (work-rate tolerance, floors, ceilings; supplied only
  for later use on final hardware; `none` by default):
- **Remote control channel** ([options](remote-control-and-firewall.md)):
- **Expected behavior:**

## 2. Tracking & analysis profile (scenario-level)

Choose a preset and customize individual rows below so the scenario specifies
**exactly** what to collect and analyze (`none` = no extra tracking beyond
process custody/stdout; `light` = correctness/stress outputs + crash health;
`deep` = full G1B idle noise, quiescence, and memory/pool-tag leak series;
`custom` = explicit per-row selections below):

- **Tracking preset:** `none` | `light` | `deep` | `custom`

| Dimension | Track? (`yes` / `no`) | Exact options / filters / cadence | Optional pass / fail / analysis rule | Current status |
| --- | --- | --- | --- | --- |
| **Pre-run snapshot & drift check** | `yes` / `no` | `New-CtsSystemSnapshot.ps1` + `Compare-CtsSystemSnapshot.ps1`; pre/post `Set-CtsTestNetwork.ps1 -Verify` + `1000 ms` clock gate | Block on drift / external path / clock `> 1000 ms` (mandatory safety gate) | **Proven (AMD64 2-VM IPv4 only)** (2-VM IPv4) |
| **Custody, exit & graceful stop** | `yes` / `no` | HKLM anchor + `PilotConnectedGuardian.ps1`; stop mode: `natural` \| `TimeLimit` \| `CTRL_BREAK_EVENT` | Exit code bounded; fail closed on `StickyLoss` | **Proven (AMD64 2-VM IPv4 only)** (PS Direct) |
| **ctsTraffic stdout summary** | `yes` / `no` | Require `"Historic Connection Statistics"` banner (`SuccessfulConnections`, `NetworkErrors`, `ProtocolErrors`, bytes, time) | Missing summary is missing evidence (mandatory incident); unexpected errors fail only if the scenario supplies that criterion | **Proven (AMD64 2-VM IPv4 only)** |
| **Per-connection CSV (`-ConnectionFilename`)** | `yes` / `no` | Collect `*-connection.csv`? (If `no`, state reason per CSV policy); strict `-TimeLimit` burst attribution (`yes`/`no`, allow `10054`/`10053`/`ErrorNotAllDataTransferred` at cutoff?) | Count/bytes target; `0` integrity errors (`ErrorDataDidNotMatchBitPattern`) | **Proven (AMD64 2-VM IPv4 only)** |
| **Periodic status CSV (`-StatusFilename`)** | `yes` / `no` | `-StatusUpdate:<ms>` (e.g., `5000 ms`) | Track rate deltas / stalls over time | **Proven (AMD64 2-VM IPv4 only)** |
| **Client 5 s process polling** | `yes` / `no` | Poll interval (e.g., `5000 ms`); capture `privateBytes`, `handleCount`, `threadCount` (`steadyState` / `peak`) | Max allowed missing samples (`0` for G1B) | **Proven (AMD64 2-VM IPv4 only)** |
| **Quiescence gate (`S0..S5`)** | `yes` / `no` | `GetSystemTimes` CPU `< X%` for `settleSeconds`, `0` residual test-port connections, `timeoutSeconds` | Required before leak snapshots (`NotQuiescent` -> Inconclusive for data quality) | **Proven (AMD64 2-VM IPv4 only)** |
| **Idle noise baseline** | `yes` / `no` | Count & interval (e.g., `3 × 60,000 ms`, `Noise0..2`) | Sets per-metric noise spread `max - min` | **Proven (AMD64 2-VM IPv4 only)** |
| **User-mode process memory/handles (`G1B-04`)** | `yes` / `no` | Server `S0..S5` (`privateBytes`, `workingSetBytes`, `handleCount`, `threadCount`); Client `5 s` (`privateBytes`, `handleCount`, `threadCount`) | Numbers returned, no verdict; optional scenario-supplied thresholds (`noiseMultiple`, `absoluteFloor`, `relativeFloor`) | **Proven (AMD64 2-VM IPv4 only)** (Characterization) |
| **System memory & pool totals (`G1B-05`)** | `yes` / `no` | Full set (**Proven (AMD64 2-VM IPv4 only)**): `systemMemory.{committedBytes,availableBytes}`, `systemObjects.handleCount`, `poolTotals.{pagedBytes,nonPagedBytes}`; per-metric subsetting (**Step 6**) | Numbers returned, no verdict; optional scenario-supplied thresholds | **Proven (AMD64 2-VM IPv4 only)** (Characterization; subsetting **Step 6**) |
| **Kernel pool-tag tracking (`G1B-06`)** | `yes` / `no` | `Get-CtsPoolTagSnapshot` (`SystemPoolTagInformation`): `all-tags` (**Proven (AMD64 2-VM IPv4 only)**) \| `tag-filter: [...]` (**Step 6**); metrics: `pagedUsed`, `nonPagedUsed`, `pagedDiff`, `nonPagedDiff`; absent-tag-as-zero on complete snapshot (`yes`/`no`) | Numbers returned, no verdict; optional scenario-supplied floors / `thresholds.overrides` (`<Tag>.bytes` / `<Tag>.counts`) | **Proven (AMD64 2-VM IPv4 only)** (Characterization; `tag-filter` **Step 6**) |
| **Host & Hyper-V Dynamic Memory telemetry** | `yes` / `no` | Capture host CPU/free RAM + guest `DynamicMemoryEnabled`, assigned/demand bytes, `MemoryStatus` | Context for throughput spread & memory pressure | **Proven (AMD64 2-VM IPv4 only)** |
| **Crash dumps, reboot & hang detection** | `yes` / `no` | Boot-ID reboot/crash probe; `MEMORY.DMP` / WER collection; optional `KDNET` (`yes`/`no`) | Bugcheck or unexpected reboot is a mandatory incident: always reported, stops the run | Probe **Proven (AMD64 2-VM IPv4 only)**; scenario dump orchestration **Step 6** |
| **Verifiers & fault/churn validation** | `yes` / `no` | Profile (`NONE` \| `AV-DV-CORRECTNESS` \| `AV-DV-LOWRES` \| `AV-DV-STRESS`); post-stress `-Verify:data` check; churn operation/convergence audit | `0` unexpected verifier/bugcheck findings | **Step 6** |

*(Note: Currently the G1B example (preset v2) is the only scenario with the full
`deep` G1B profile, and the finite-pilot workflow uses the `light`
custody/stdout/CSV evidence profile (its `-Apply` is plan-only); wiring arbitrary
`none` / `custom` tracking toggles into `Scenario.ps1` / `ScenarioPlan.ps1` is
part of the schema and translator work (Roadmap Steps 6-7, implemented offline; minimal generic runner S16 done, rest pending); "**Step 6**" in the
table means that work.)*

## 3. Participating device profiles

| Device/profile ID | Role (host, DUT, peer, controller) | Profile file | Scenario-specific resources or settings |
| --- | --- | --- | --- |
|  |  |  |  |

## 4. Measurements and outcome

| Measurement | Source / unit | Result | Optional success criterion |
| --- | --- | --- | --- |
|  |  |  |  |

Mandatory incidents (bugcheck, unexpected reboot, monitoring loss, incomplete
evidence, isolation breach) are always reported and stop the run; see
[run outcomes](goals-and-scenarios.md#run-outcomes-mandatory-incidents-versus-optional-verdicts).
Every success criterion, if supplied, must be supported by a recorded
measurement. Define the measurement source and unit before the run. Numeric
thresholds are optional inputs: leave them unset when no explicit requirement
or final-hardware data exists, and the run reports `collected, complete, no
verdict`. Do not derive thresholds from lab pilot runs.

## 5. Safety and evidence

- **Stop conditions / recovery:**
- **Artifacts:** include ctsTraffic connection CSVs when connection success or
  recovery is measured; otherwise state why they are omitted.
