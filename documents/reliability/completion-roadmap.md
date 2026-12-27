# ctsTraffic Reliability Automation: Remaining Work

Updated: **2026-12-26** (base commit `6c75b76de2eced39776c9b590853be2fa5d65084`
plus uncommitted Step 5 `-TreatAbsentTagInCompleteSnapshotAsZero`, bounded C#
readers, `-TimeLimit` `10053`/`ErrorNotAllDataTransferred` provenance, and
updated status docs). The [readiness plan](end-to-end-readiness-plan.md)
remains the authority for gates and measurement IDs; [STATUS](STATUS.md) is the
current handoff.

## What completion means

An operator can capture and review a versioned host/guest snapshot, then
select a compatible workload preset or optionally characterize the system.
From that snapshot and an approved, immutable run definition, the tooling
performs setup, revalidates the lab, runs and monitors the workload unattended,
stops safely, collects evidence, and reports what happened. It retains the lab
for reuse and never treats an uncertain start or stop as permission to retry.
Unattended execution does not remove pre-run approval or approve any later
recovery action.

The first slice is two dedicated Hyper-V guests, TCP/IOCP duplex, IPv4 first,
with both verifiers off, no injected faults, and `-Verify:data`. There are three
different milestones: a **finite pilot** qualifies the runner and binary; **G1B
characterization** collects the evidence to set work and leak thresholds;
**G1B acceptance** applies approved thresholds to new runs. None is a substitute
for the next. The [scenario catalog](goals-and-scenarios.md) defines the wider
project.

**First release (lab-owner requirement):** qualify both AMD64 and ARM64, with
two- and three-VM topologies on each architecture. Drive provisioning,
participant roles, link selection, monitoring, stop and evidence collection
from the declared topology, not a fixed A/B pair.

## Where the project stands (2026-12-26)

| Area | Verified & completed | Still open |
| --- | --- | --- |
| Lab and snapshot (`AMD64`) | Provisioned 2-VM AMD64 lab (`ctsRel-A` / `ctsRel-B`, `4–8 GiB` Dynamic Memory, `C:\ctsReliability`), verified `IPv4 Ready/Isolated/Reachable`, `1000 ms` clock baseline, pool-tag tool (`SystemPoolTagInformation`), and complete snapshots (`New-CtsSnapshot`). | Provision & qualify **ARM64** Hyper-V lab on an ARM64 host (cannot run on AMD64 host), plus **3-VM** topology on both AMD64 and ARM64; fresh `IPv6` live workload validation. |
| Unattended launch, custody & guardian | **Done on AMD64 (Steps 1–3B):** Host singleton enrollment + HKLM anti-rollback anchor, `CREATE_SUSPENDED` launch & job/creation-time pinning (`PilotSuspendedLaunch.ps1`), mutual-auth guest guardian (`PilotConnectedGuardian.ps1`), `PreLaunchAborted` & `StickyLoss` recovery, benign worker Gates 1a/1b/1c-i/1c-ii **PASSED**. | Verify on ARM64 guests & host after `git pull`; complete Phase 3B WinRM vs PowerShell Direct comparison (or explicitly scope first release to PowerShell Direct). |
| Finite IPv4 workload | **Done on AMD64 (Step 3B Gates 2–3):** `2.0.4.0\x64\ctsTraffic.exe` (`9AC0F6A1...`) passed natural completion (`16/16`), `-TimeLimit` cutoff (`32/32`), setup rehearsal, and **`1,024 / 1,024` finite IPv4 pilot** (`0` errors, reconciled `Idle`). | Qualify the updated **production `ctsTraffic`** binary (AMD64 and ARM64) once ready. |
| G1B live series runner & analysis | **Done on AMD64 2-VM IPv4 (Step 4 & Step 5 readiness):** Persistent server (`CTRL_BREAK_EVENT` clean flush), `5 s` sampler (`0` missing samples), native `GetSystemTimes` quiescence, O(N) pool-tag indexing (`3.77 s`), bounded C# `Add-Type` artifact readers, `-TreatAbsentTagInCompleteSnapshotAsZero`, `-TimeLimit` `10053`/`ErrorNotAllDataTransferred` provenance, `WarmupAndAbort` cleanup rehearsal **PASS**, **3 valid clean-boot characterization series** (`afc4ceb3`, `09b83ae0`, `4bbc652d`), `98/98` Medium-IL dual-edition tests + unanimous review **PASS**. | Wait for production `ctsTraffic` binary to re-collect final calibration series, approve & wire `WorkTarget` / `WorkRateTolerance` / `LeakThresholds` into `g1b-clean-baseline.v2.json` & `ScenarioPlan.ps1`, run G1B Acceptance, and validate on ARM64 + 3-VM topologies. |
| Broader workload matrix (Step 6) | Scenario catalog, IO model options (`iocp`, `rioiocp`, `ReadWriteFile`), verifier profiles, and lifecycle specs drafted. | Deliberate scenario planning and implementation for IPv6 G1B, 3-VM meshes, 1A correctness (`AV-DV-CORRECTNESS`), Goal 2 stress/recovery, Goal 3 churn, RIO/`ReadWriteFile`, and UDP. |

## Delivery order and exit gates

| Step | Status | Summary & remaining work |
| --- | --- | --- |
| **1. Qualify the offline batch** | **DONE** | Dual-edition `pwsh 7.7.1` & `powershell 5.1` verified (`CtsReliability.psm1` `68` exports; latest `98/98` Medium-IL + `205/205` `absent-tag-zero-r2` + `2,530/2,531` full baseline). Re-run full offline suite on ARM64 after `git pull`. |
| **2. Production launch & stop boundary** | **DONE (AMD64)** | Durable HKLM admission + `CREATE_SUSPENDED` + `PilotConnectedGuardian.ps1` + `PreLaunchAborted` + bounded C# artifact readers reviewed (`security-sdl`, `Vault`, `bug-hunter`, `security-review` all **PASS**). |
| **3. Live qualification & finite IPv4 pilot** | **DONE (AMD64 `2.0.4.0`)** | Gates 1a/1b/1c, Gates 2a/2b, and Gate 3 (`1,024 / 1,024` `Succeeded`) passed on `ctsRel-A`/`ctsRel-B`. Repeat qualification on ARM64 + production `ctsTraffic` build. |
| **4. G1B live series runner & rehearsal** | **DONE (AMD64 2-VM IPv4)** | Cleanup rehearsal (`486b5e60`) passed; persistent server `StoppedClean`, `0` missing samples, `S0..S5` quiescence, and `Noise0..2`/`PostCooldown` telemetry proven across 11 live 50-minute runs. |
| **5. Calibrate, accept & first release** | **IN PROGRESS (AMD64 3/3 pre-hardening series done; Acceptance & ARM64 open)** | **Done:** Collected 3 valid clean-boot `2.0.4.0\x64` series (`afc4ceb3`, `09b83ae0`, `4bbc652d`) and derived provisional calibration stats (`Cmin=532`, `spread=90.73%`, `M=2`, Client `AfdB` `+16.39 MB` in `S3`). **Open (deferred per owner 2026-12-26):** (a) test & recalibrate with the production `ctsTraffic` binary; (b) approve and wire Acceptance thresholds; (c) provision & qualify **ARM64** (2-VM & 3-VM) and **AMD64 3-VM**; (d) close Phase 3B (`Direct` vs `WinRM` or scope first release to PS Direct) and second-operator runbook reproduction. |
| **6. Expand the workload matrix deliberately** | **OPEN (Planning next)** | Plan distinct scenario types and verification modes: IPv6 G1B baseline, 3-VM topologies, Goal 1A (`AV-DV-CORRECTNESS`), Goal 2 stress/recovery (`-Verify:connection` + post-stress `-Verify:data`), Goal 3 control-path churn, and RIO / `ReadWriteFile` / UDP. |

### Decisions and work that cut across steps

- **Control channel:** PowerShell Direct is proven end-to-end on the local
  AMD64 Hyper-V lab. Phase 3B Direct vs WinRM comparison remains open (either
  run it before closing Step 5 or scope first release to PowerShell Direct).
- **Lab paths & architecture:** `TestScripts\Reliability\lab.v1.json` uses
  `C:\ctsReliability` on host and guests and parameterizes `{arch}` (`amd64` /
  `arm64`) for ISO, golden image, and debugger MSI. On ARM64 hardware, supply
  the ARM64 Windows 11 ISO/SHA-256 and ARM64 debugger MSI via
  `Set-CtsLocalConfig.ps1` and verify `SystemPoolTagInformation` (`Get-CtsPoolTagSnapshot`)
  on the ARM64 build.
- **Production `ctsTraffic` vs `2.0.4.0`:** Pre-hardening `2.0.4.0` `-TimeLimit`
  teardowns produced occasional `10053`/`ErrorNotAllDataTransferred` cutoff bursts
  (handled via `Test-CtsG1bServerResetProvenance`) and 4 `10060` hangs in earlier
  diagnostic runs; Acceptance threshold locking is intentionally deferred until
  the updated production `ctsTraffic` binary is staged.
