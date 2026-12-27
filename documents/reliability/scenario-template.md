# Reliability Scenario Template

Use one copy per scenario/campaign. A scenario defines **what workload to run,
what to track and analyze, and what passes or fails** — kept independent of any
single machine's CPU, RAM, or disk layout.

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
- **System class** (`desktop` | `server` — planning label only; never infers load): {{SYSTEM_CLASS}}
- **Author / captured at (UTC):** {{CAPTURED_AT_UTC}}
- **Target topology & roles** (e.g., `2-VM` A/B or `3-VM` A/B/C, switch type):
- **Address family & IO model** (`IPv4` | `IPv6`; `-IO:iocp` | `-IO:rioiocp` | `-IO:ReadWriteFile` | `UDP`):
- **Target hypervisor / guest image / VHDX (if applicable):** {{HYPERVISOR}} / {{GUEST_IMAGE}} / {{VHDX_PATH}}
- **Runtime hardware & OS binding (`New-CtsSystemSnapshot.ps1`):** `snapshotId` (discovered at runtime: host/guest OS & build, architecture, CPU/cores/caches, RAM, storage, NICs, drivers, verifiers, dump settings)
- **Workload command/parameters** (role, `-Pattern`, `-Transfer`, `-Connections`, `-Iterations` / `-TimeLimit`, persistent server `yes/no`):
- **ctsTraffic verification mode** (`-Verify:data`, or `-Verify:connection` for declared Goal 2 stress only, with reason):
- **Fault / control-path schedule** (none, vNIC disconnect, adapter disable/reset, IP/route/neighbor churn):
- **Remote control channel** ([options](remote-control-and-firewall.md)):
- **Expected behavior:**

## 2. Tracking & analysis profile (scenario-level)

Choose a preset and customize individual rows below so the scenario specifies
**exactly** what to collect and analyze (`none` = no extra tracking beyond
process custody/stdout; `light` = correctness/stress outputs + crash health;
`deep` = full G1B idle noise, quiescence, and memory/pool-tag leak series;
`custom` = explicit per-row selections below):

- **Tracking preset:** `none` | `light` | `deep` | `custom`

| Dimension | Track? (`yes` / `no`) | Exact options / filters / cadence | Pass / fail / analysis rule | Current status |
| --- | --- | --- | --- | --- |
| **Pre-run snapshot & drift check** | `yes` / `no` | `New-CtsSystemSnapshot.ps1` + `Compare-CtsSystemSnapshot.ps1`; pre/post `Set-CtsTestNetwork.ps1 -Verify` + `1000 ms` clock gate | Block on drift / external path / clock `> 1000 ms` | **Live-proven** (2-VM IPv4) |
| **Custody, exit & graceful stop** | `yes` / `no` | HKLM anchor + `PilotConnectedGuardian.ps1`; stop mode: `natural` \| `TimeLimit` \| `CTRL_BREAK_EVENT` | Exit code bounded; fail closed on `StickyLoss` | **Live-proven** (PS Direct) |
| **ctsTraffic stdout summary** | `yes` / `no` | Require `"Historic Connection Statistics"` banner (`SuccessfulConnections`, `NetworkErrors`, `ProtocolErrors`, bytes, time) | Fail on missing summary or unexpected errors | **Live-proven** |
| **Per-connection CSV (`-ConnectionFilename`)** | `yes` / `no` | Collect `*-connection.csv`? (If `no`, state reason per CSV policy); strict `-TimeLimit` burst attribution (`yes`/`no`, allow `10054`/`10053`/`ErrorNotAllDataTransferred` at cutoff?) | Count/bytes target; `0` integrity errors (`ErrorDataDidNotMatchBitPattern`) | **Live-proven** |
| **Periodic status CSV (`-StatusFilename`)** | `yes` / `no` | `-StatusUpdate:<ms>` (e.g., `5000 ms`) | Track rate deltas / stalls over time | **Live-proven** |
| **Client 5 s process polling** | `yes` / `no` | Poll interval (e.g., `5000 ms`); capture `privateBytes`, `handleCount`, `threadCount` (`steadyState` / `peak`) | Max allowed missing samples (`0` for G1B) | **Live-proven** |
| **Quiescence gate (`S0..S5`)** | `yes` / `no` | `GetSystemTimes` CPU `< X%` for `settleSeconds`, `0` residual test-port connections, `timeoutSeconds` | Required before leak snapshots (`NotQuiescent` -> Inconclusive) | **Live-proven** |
| **Idle noise baseline** | `yes` / `no` | Count & interval (e.g., `3 × 60,000 ms`, `Noise0..2`) | Sets per-metric noise spread `max - min` | **Live-proven** |
| **User-mode process memory/handles (`G1B-04`)** | `yes` / `no` | Server `S0..S5` (`privateBytes`, `workingSetBytes`, `handleCount`, `threadCount`); Client `5 s` (`privateBytes`, `handleCount`, `threadCount`) | Characterization only vs approved thresholds (`noiseMultiple`, `absoluteFloor`, `relativeFloor`) | **Live-proven** (Characterization) |
| **System memory & pool totals (`G1B-05`)** | `yes` / `no` | Full set (**Live-proven**): `systemMemory.{committedBytes,availableBytes}`, `systemObjects.handleCount`, `poolTotals.{pagedBytes,nonPagedBytes}`; per-metric subsetting (**Step 6**) | Characterization vs approved class thresholds | **Live-proven** (Characterization; subsetting **Step 6**) |
| **Kernel pool-tag tracking (`G1B-06`)** | `yes` / `no` | `Get-CtsPoolTagSnapshot` (`SystemPoolTagInformation`): `all-tags` (**Live-proven**) \| `tag-filter: [...]` (**Step 6**); metrics: `pagedUsed`, `nonPagedUsed`, `pagedDiff`, `nonPagedDiff`; absent-tag-as-zero on complete snapshot (`yes`/`no`) | Class floors + `thresholds.overrides` (`<Tag>.bytes` / `<Tag>.counts`) | **Live-proven** (Characterization; `tag-filter` **Step 6**) |
| **Host & Hyper-V Dynamic Memory telemetry** | `yes` / `no` | Capture host CPU/free RAM + guest `DynamicMemoryEnabled`, assigned/demand bytes, `MemoryStatus` | Context for throughput spread & memory pressure | **Live-proven** |
| **Crash dumps, reboot & hang detection** | `yes` / `no` | Boot-ID reboot/crash probe; `MEMORY.DMP` / WER collection; optional `KDNET` (`yes`/`no`) | Bugcheck or unexpected reboot fails run | Probe **Live-proven**; scenario dump orchestration **Step 6** |
| **Verifiers & fault/churn validation** | `yes` / `no` | Profile (`NONE` \| `AV-DV-CORRECTNESS` \| `AV-DV-LOWRES` \| `AV-DV-STRESS`); post-stress `-Verify:data` check; churn operation/convergence audit | `0` unexpected verifier/bugcheck findings | **Step 6** |

*(Note: Currently `G1B-CLEAN-BASELINE` v2 runs the full `deep` G1B profile and
`FinitePilot` runs the `light` custody/stdout/CSV profile; wiring arbitrary
`none` / `custom` tracking toggles into `Scenario.ps1` / `ScenarioPlan.ps1` is
part of Roadmap Step 6.)*

## 3. Participating device profiles

| Device/profile ID | Role (host, DUT, peer, controller) | Profile file | Scenario-specific resources or settings |
| --- | --- | --- | --- |
|  |  |  |  |

## 4. Measurements and outcome

| Measurement | Source / unit | Result | Success criterion |
| --- | --- | --- | --- |
|  |  |  |  |

Every success criterion must be supported by a recorded measurement. Define
the measurement source and unit before the run; mark unestablished numeric
thresholds as TBD and use pilot results or an explicit customer requirement to
set them before treating the scenario as pass/fail.

## 5. Safety and evidence

- **Stop conditions / recovery:**
- **Artifacts:** include ctsTraffic connection CSVs when connection success or
  recovery is measured; otherwise state why they are omitted.
