# Reliability Automation Status

Last reviewed: **2026-12-26**, base `6c75b76de2eced39776c9b590853be2fa5d65084` on
`docs/windows-networking-reliability-plan` (which committed Step 3B, Step 4 G1B live
series adapter, and the Series 1 calibration-readiness fixes), plus uncommitted
Step 5 calibration-readiness hardening:
- **`-TreatAbsentTagInCompleteSnapshotAsZero` & `G1B06-01` metadata guard**
  (`src/G1bSnapshotQuiescence.ps1`, `src/G1bSeriesOrchestrator.ps1`,
  `src/G1bLiveSeriesAdapter.ps1`, and their `Tests\*.Tests.ps1`).
- **Timestamp-corroborated `-TimeLimit` `ErrorNotAllDataTransferred` server
  provenance, bounded artifact readers (`MaxArtifactBytes`/`MaxLineChars` +
  `MaxResets` CSV cap + `$protoAddrSet` filter), and compiled C#
  `Add-Type` readers (`CtsTrafficBoundedLineReader` & `CtsTrafficTcpSummaryReader`)**
  (`src/TrafficOutput.ps1`, `src/G1bLiveSeriesAdapter.ps1`,
  `Tests/TrafficOutput.Tests.ps1`, `Tests/G1bLiveSeriesAdapter.Tests.ps1`).

**Offline verification passed (`CtsReliability.psm1` `68` exports unchanged, `0` `D:` usage):**
- **`absent-tag-zero-r2` (`20261226T071940Z`, unelevated, Pester `6.2.0`):**
  `205/205 passed` (`0` failed/skipped) in both `pwsh` 7.7.1 and `powershell` 5.1;
  unanimous `PASS` (`Vault`, `bug-hunter`, `security-sdl`, `security-review`).
- **`r4` bounded readers + `-TimeLimit` `FIN` provenance (`2026-12-26`, Medium-IL
  unelevated via `explorer.exe` token duplication, Pester `6.2.0`):**
  `82/82 passed` (`TrafficOutput.Tests.ps1` `15/15` + `G1bLiveSeriesAdapter.Tests.ps1`
  `67/67`, `0` failed/skipped) in both `pwsh` 7.7.1 and `powershell` 5.1.29728.1003;
  unanimous `PASS` (`security-sdl` `F-1` closed, `Vault`, `bug-hunter`, `security-review`);
  `Agency review: not run (advisory)` (`agency 2026.12.19.1`, `No plugins installed`).
  Earlier `r1` full suite (`Invoke-CtsReliabilityTests.ps1`, default `Share`
  exclusion without `-ExcludeLive`) had `0` offline failures (`2464/2465 Passed`;
  3 pre-existing unelevated `Live`-tag HKLM registry checks in
  `GuestConfig.Tests.ps1` and `Inventory.Tests.ps1`).

**Live Step 5 Calibration (`ctsRel-A` `192.168.1.1` / `ctsRel-B` `192.168.1.2`, PowerShell Direct, `2.0.4.0\x64\ctsTraffic.exe` `9AC0F6A1...`) — `3` Valid Clean-Boot Series Collected (`validForCalibration = true`):**
- **Valid Series 1 (`afc4ceb3-4d0d-46e5-8034-346a1f0c888c`, `snap-20261226T083053Z`):**
  `validForCalibration = true`, `0` disqualifiers, `0` missing samples, `S0..S5` all
  `Quiescent`, `6,680` server ok (`5,850` measured client conns, `48× 10054`,
  `ProtocolErrors=0`), cleanly reconciled & unregistered.
- **Valid Series 2 (`09b83ae0-eb43-4bcc-8f5e-136ad031bdea`, `snap-20261226T222615Z`, on `10053`-proven code):**
  `validForCalibration = true`, `0` disqualifiers, `0` missing samples, `S0..S5` all
  `Quiescent`, `5,870` server ok (`4,637` measured client conns, `44× Net + 2× Proto = 46`,
  `StoppedClean`), cleanly reconciled & unregistered.
- **Valid Series 3 (`4bbc652d-4ab7-4f1c-95c5-d1aaa826545d`, `snap-20261226T232449Z`, on `10053`-proven code):**
  `validForCalibration = true`, `0` disqualifiers, `0` missing samples, `S0..S5` all
  `Quiescent`, `6,348` server ok (`5,302` measured client conns, `46× Net + 2× Proto = 48`,
  `StoppedClean`), cleanly reconciled & unregistered.
- **Prior invalid/diagnostic runs (retained & excluded per `goal1b-calibration.md`):**
  `cbfd56ad...` / `4cebfa0d...` / `fa8c5eb0...` / `7e8a2df0...` (ran before `10053`
  + C# reader fixes), `d0f83dcd...` / `ec6c2488...` / `f4c288c3...` (`311–313.5 s`
  `10060` + `NotQuiescent`), and `b52d0066...` (`+18.91 s` `10060`).
- **Retained lab state:** Cleanly unregistered (`HostEnrollment` absent, `0`
  processes, `0` port `4444` listeners, `IPv4 Ready`/`Isolated`/`Reachable`).
  **Step 5 Threshold Proposal ready for lab-owner approval (`m`, `k`, `M = 2`,
  independent class floors, and Client `AfdB` `S3` confirmation vs override)** before
  wiring Acceptance values or starting Step 6 planning.

Current handoff only; dated
evidence belongs in [tooling results](history/tooling-results.md). The
[readiness plan](end-to-end-readiness-plan.md) owns phases and gates; the
[completion roadmap](completion-roadmap.md) orders the remaining work.
Product design goals and component contracts are in the
[ctsTraffic architecture](../ctsTraffic_Architecture.md).

## Current lab

A **two-VM AMD64 lab (`ctsRel-A` / `ctsRel-B`) is provisioned and validated on
`DESKTOP-3QI97NR`** (`31.08 GiB` host RAM).

| Item | Current state |
| --- | --- |
| Host lab definition | `TestScripts\Reliability\lab.v1.json` (`labRoot: C:\ctsReliability`); pass `-LabDefinitionPath` explicitly if using another root |
| Host lab storage | `C:\ctsReliability` (`iso`, `golden`, `vms`, `snapshots`, `admission`, `runs`) |
| Guest lab directory | `C:\ctsReliability` inside each guest (`ctsRel-A`, `ctsRel-B`) |
| Guest image | Windows 11 Pro AMD64 `10.0.26100.9444` / `26300.9457` (`DynamicMemoryEnabled = True`, 4–8 GiB) |
| VM resources | Each guest: Generation 2, 4 vCPU, 4–8 GiB Dynamic Memory (`4 GiB` min/startup, `8 GiB` max); Secure Boot On |
| Management | Internal `ctsRel-Mgmt`; host `192.168.250.254/24`, A `.1`, B `.2`; PowerShell Direct active |
| Test link | Private `ctsRel-Private-AB`; A `192.168.1.1` / `fd00:1::1`, B `192.168.1.2` / `fd00:1::2` |
| Guest credential | `ctsadmin` stored locally in Windows Credential Manager as `ctsReliability/guest` |
| Staged binary | `C:\ctsReliability\tools\ctsTraffic.exe` (inside each guest; `2.0.4.0\x64`, `SHA256 = 9AC0F6A19DA355343133F658C6E5D0DC40919F9A13020F86621194C31CE20B12`) |
| Retained lab state | Cleanly unregistered (`HostEnrollment` absent, `0` leftover processes/listeners, `IPv4 Ready` / `Isolated` / `Reachable`) |

| VM | Current VM ID | Recorded `ctsReliability-clean` checkpoint ID |
| --- | --- | --- |
| `ctsRel-A` | `7aa740c8-6443-422e-a459-6e021308ef4a` | `f0b28e17-297f-4dd1-bdb4-eadaa366e302` |
| `ctsRel-B` | `fbf5720b-7f6e-4efa-92ec-dcc210f74f66` | `8c34c255-55b8-4126-87d9-3bcebc9522d6` |

These are identity records, not authorization to restore, replace or crash
either VM.

**Memory policy (`4–8 GiB Dynamic Memory`):** Host RAM (`~31 GiB`) prevented
booting two `8 GiB` static VMs concurrently (`0x800705AA`), so both VMs run
`4–8 GiB` Dynamic Memory (`10/10` telemetry points stayed at `4096 MiB` assigned
with `memoryStatus = OK` across all valid G1B calibration series).

## Completed vs remaining work

- **Done (AMD64 2-VM IPv4 over PowerShell Direct):**
  - **Steps 1–2 (Offline suite & custody primitives):** Host singleton store,
    HKLM anti-rollback anchor, `CREATE_SUSPENDED` section/PEB verification,
    mutual-auth guest guardian (`PilotConnectedGuardian.ps1`), `PreLaunchAborted`
    handling, and `CtsReliability.psm1` (`68` exports) dual-edition verified.
  - **Step 3B (Live qualification Gates 1–3):** Benign worker clean exit,
    bounded stop, heartbeat self-fence/denial, `2.0.4.0\x64` natural &
    `-TimeLimit` cutoffs, and `1,024 / 1,024` finite IPv4 pilot **PASSED**.
  - **Step 4 (G1B live series adapter & cleanup rehearsal):** `CTRL_BREAK_EVENT`
    persistent server, `5 s` sampler (`0` missing samples), native `GetSystemTimes`
    quiescence probe, O(N) pool-tag indexing, `WarmupAndAbort` cleanup rehearsal,
    bounded C# `Add-Type` artifact readers, `-TreatAbsentTagInCompleteSnapshotAsZero`,
    and `-TimeLimit` `10053`/`ErrorNotAllDataTransferred` provenance **PASSED**
    (`98/98` Medium-IL dual-edition; unanimous `PASS` across `security-sdl`,
    `Vault`, `bug-hunter`, `security-review`).
  - **Step 5 (Pre-hardening AMD64 characterization):** Collected **3 valid
    clean-boot series** (`afc4ceb3`, `09b83ae0`, `4bbc652d`; `validForCalibration = true`,
    `hostReconciled = true`, `S0..S5` all `Quiescent`, `0` missing samples) and
    computed provisional leave-one-out statistics (`Cmin = 532`, `spread = 90.73%`,
    `M = 2`, Client `AfdB +16.39 MB` in `S3`).
- **Remaining (ARM64 + Production `ctsTraffic` + Step 6):**
  1. **ARM64 machine verification:** Pull repo on ARM64 host, run offline suite
     in both PowerShell editions, provision ARM64 2-VM (and 3-VM) lab (`lab.v1.json`
     + ARM64 debugger MSI + pool-tag tool verification), and validate live
     custody/pilot/G1B execution on ARM64.
  2. **Production `ctsTraffic` calibration & Step 5 closure:** Stage the
     updated production `ctsTraffic` binary (with hardened `-TimeLimit` behavior),
     re-run 3 valid G1B calibration series per architecture/topology, approve and
     wire Acceptance thresholds (`WorkTarget`, `WorkRateTolerance`, `LeakThresholds`)
     into `g1b-clean-baseline.v2.json` / `ScenarioPlan.ps1`, run Acceptance,
     and close Phase 3B (`WinRM` vs PowerShell Direct comparison) + 3-VM topology
     + second-operator runbook verification.
  3. **Step 6 scenario-matrix planning & expansion:** Plan and implement the
     wider reliability matrix (IPv6 G1B baseline, 3-VM meshes, 1A correctness
     with `AV-DV-CORRECTNESS`, Goal 2 stress/recovery, Goal 3 control-path churn,
     and RIO / `ReadWriteFile` / UDP presets).

**Offline clock evidence replacement resilience:** `Write-CtsClockEvidence`
now retries transient sharing/lock/access-denied contention (`0x80070020`,
`0x80070021`, `0x80070005`) up to 5 attempts with bounded backoff
(`25`, `50`, `75`, `100` ms), revalidates both the `.writing` temporary
path and target path before every attempt, and preserves the `.writing`
file untouched on exhaustion so `Get-CtsClockClaims` continues to fail
closed on interrupted replacements. The 2-vs-5 guest burst test in
`Tests/Clock.Tests.ps1` now uses deterministic sample spacing. Historical
diagnostic artifacts under `D:\ctsReliability\validation\clock-fix` remain
unreferenced by production code; no WPR capture started.

**Path selection & DISM log note:** Scripts select the root through
`-LabDefinitionPath` (omitting it selects `TestScripts\Reliability\lab.v1.json`,
defaulting to `C:\ctsReliability`); a convenience `-LabRoot` option was
proposed, not implemented. Golden-image creation (`New-CtsGoldenImage.ps1`)
does not explicitly redirect DISM's own log path (`C:\Windows\Logs\DISM\dism.log`).
Check Insider build expiry before unattended multi-day testing.

## Next steps

1. Commit and push the uncommitted Step 5 hardening, test, and doc updates on
   `6c75b76` (`docs/windows-networking-reliability-plan`), then `git pull` on
   the ARM64 host.
2. On ARM64, run the offline dual-edition Pester suite, provision the ARM64
   2-VM (and 3-VM) lab (`lab.v1.json` + ARM64 ISO/debugger MSI), and verify
   `Get-CtsPoolTagSnapshot` plus live custody/pilot/G1B operation.
3. Once the updated production `ctsTraffic` binary is ready, collect 3 valid
   calibration series per architecture/topology, approve and wire Acceptance
   thresholds into `g1b-clean-baseline.v2.json` / `ScenarioPlan.ps1`, close
   Phase 3B (Direct vs WinRM) + second-operator runbook checks, and proceed
   to **Roadmap Step 6** scenario-matrix expansion.

Earlier reference-lab work, including successful finite pilots and crash
capture, remains historical. See [tooling results](history/tooling-results.md)
and [readiness history](history/readiness-log-2026-11.md); the prior STATUS
at source revision `749d3b36800dbf38c15bd58bb09757905a6e59ea` preserves its
older handoff details.
