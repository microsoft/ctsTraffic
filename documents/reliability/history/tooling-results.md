# Reliability Tooling Test Results

Status: **Historical record**. Moved unchanged from
[reliability tooling tests](../tooling-tests.md), which explains how to run
the tests. Record new results here.

## 2027-01-01 - Lows batch full run on the AMD64 lab host (`DESKTOP-3QI97NR`)

- **Full run (not elevated; `Invoke-CtsReliabilityTests.ps1 -IncludeGuestSmoke`,
  `Share` excluded; pwsh 7.7.1 / Pester 6.2.0; final run `20270101T203907Z`):**
  `9071` passed, `0` failed, `176` skipped, `2` not run. **Windows PowerShell 5.1
  guest smoke:** `45/45`.
- **Earlier runs (`20270101T185927Z`, `20270101T192834Z`):** each `9070` passed,
  `1` failed, with an intermittent access-denied on the final directory `Move`
  in `G1bSeriesOrchestrator`; it also fails on `c70dbd9`. A test-only retry fix
  was applied before the final run.

## 2026-12-27 - ARM64 host pickup (`DESKTOP-BCUQIHL`), new 3-VM lab, offline suite

Base `4bd3a8c` (`docs/windows-networking-reliability-plan`, even with origin);
documentation edits from this session are uncommitted. The prior AMD64 STATUS
is preserved at `4bd3a8c`.

- **Offline suite (pwsh 7.7.1 / Pester 6.2.0; unelevated run
  `20261228T034353Z`, `-ExcludeLive`):** `2480` passed, `0` failed, `166` skipped,
  `25` Live not run. **Windows PowerShell 5.1 (Pester 6.2.0 now installed for
  5.1):** `2418` passed, `64` failed, `164` skipped, `25` not run; all `64` are
  `PilotGuestReservation.Tests.ps1` (hard-coded pwsh Pester path), not ARM64.
  Earlier elevated run with scratch gates: gated Pilot suites `229` (pwsh) /
  `230` (5.1) passed, `0` failed; `PilotOfflineIntegrated` (`43`) has not run.
  Superseded earlier result: first 5.1 attempt ran nothing (Pester 5.7.1 only).
  `CtsReliability.psm1` exports `68` in both. No ARM64-specific failure seen.
- **After the `PilotGuestReservation.Tests.ps1` fix (run `20261228T053656Z`,
  unelevated, `-ExcludeLive`):** pwsh `2480`/`0`/`166`/`25`; 5.1 `2481`/`0`/`165`/
  `25` (passed/failed/skipped/not run). The file passes `63` with `1` skipped in
  both editions; Vault/security review PASS. Scratch-gated suites (including
  `PilotOfflineIntegrated`, `43`) remained skipped; opt-ins not enabled.
- **Lab:** old `ctsRel-A`/`ctsRel-B` (state unknown) deleted with approval
  (their disks and VM folders only). `Invoke-CtsLabProvision.ps1 -VmCount 3
  -Apply` (plan: 9 Create, 5 Keep, 0 Drift, 0 Collision; 34 steps succeeded;
  evidence `C:\ctsReliability\lab\provision-20261228T022229Z`). VM IDs:
  A `f8753285-0811-40f0-8957-d16be193a1ff`, B
  `50ad2cf5-ccd7-48a0-9166-15f706e5ac8b`, C
  `535de26c-90a6-4c34-a032-40fe2af8c5a8`; `ctsReliability-clean` checkpoints A
  `2318d9a2-6ef7-4d35-b0a2-b339117ff820`, B
  `b2487b91-4ffe-4979-8c9d-247295255ee2`, C
  `f572b96a-dc14-40f0-9eac-c8578e0f2e9c` (taken before the binary was staged).
  Memory 4 GiB start/min, 8 GiB max, dynamic. Debugger MSI cache refreshed to
  `10.0.29708.1000`.
- **Binary:** `Releases\2.0.4.0\arm64\ctsTraffic.exe`, `651,264` bytes, SHA256
  `B25DC19081F21248769B9125ABE645E31F3D2CAEC54FC6C34223E2E008694FA4`, staged to
  `C:\ctsReliability\tools\ctsTraffic.exe` in A, B, C over PowerShell Direct;
  guest hash equals host hash on all three.
- **Checks (3-VM copy of the definition with only `vm.count = 3`,
  `C:\ctsReliability\postprov-20261228\lab.3vm.json`):** clock
  `ReadyWithWarnings` for A, B, C (1000 ms tolerance; timing-candidate and
  freshness warnings only); `Set-CtsTestNetwork -AddressFamily IPv4` plan
  `NoChange`, `0` blockers, `Isolated`; system snapshot
  `snap-20261228T023756Z-DESKTOP-BCUQIHL` complete, `0` errors, `4` devices.
  IPv6 was not checked. Running with the repo `lab.v1.json` (`vm.count = 2`)
  blocks the network plan (G1/G2/G8/H2). Owner decision 2026-12-28: raise
  `lab.v1.json` itself to `3` and retire the local `lab.3vm.json` copy.

### 2026-12-28 - ARM64 follow-up (read-only checks and offline results)

- Read-only checks on the 3-VM lab passed: clock `ReadyWithWarnings` (offsets
  +117..+124 ms; `w32time` not externally validated); IPv4 verify
  Ready/Isolated/Reachable; snapshot complete, `0` errors (guest ctsTraffic
  `2.0.4.0`, SHA `B25DC190...4FA4` matches); pool-tag capture works on host
  build `29728` and guests `26300` (ctsRel-C capture pending).
- Offline: harness suites `39/0/0` in both editions after the owner-only
  scratch ACL (run `20261228T065928Z`); `PilotOfflineIntegrated`,
  `OfflineStore`, `OfflineCustody`, `OfflineExecutableCustody`,
  `OfflineActivationAnchor` and `PilotCustodyNative` passed in the gated run;
  the offline/admission/SupervisorRehearsal rerun (`ctsarm64-gated2`) is pending
  from the owner.
- Signed ARM64 NotMyFault found (Sysinternals `NotMyFault.zip`):
  `notmyfault64a.exe` SHA256
  `BFCD75703BFAB559D4ACEE3887078A3841E7530F49A631E72B02BB5730A0927F`,
  `notmyfaultc64a.exe` SHA256
  `E5D8A99B609BB7B5015A8E1F8CA901E68066EBE73E2C0C1C07B6D0D35821F2D5`; PE
  `0xAA64`, Microsoft-signed, Authenticode Valid. `-Architecture amd64|arm64`
  support was then implemented (slice S17, review pending; see the
  [roadmap](../completion-roadmap.md#decisions-and-work-that-cut-across-steps)).
- Later the same day: ctsRel-C pool-tag capture complete (`2152` rows, no
  errors). `Set-CtsTestNetwork -AddressFamily IPv6` plan returned `NoChange`
  (plan SHA256 `C4F4DD960D388E48A66DA60910EA8D34E8A12FB46E2BA84C239FE2574DE3F7B2`)
  because provisioning had already configured `fd00:L::V/64` on each test NIC.
  IPv4 and IPv6 verify both Ready, isolated, all 3 pairs reachable both ways;
  clock `ReadyWithWarnings` (A `-0.8`, B `-4.9`, C `+1.0` ms; same
  freshness-diagnostics warning); snapshot complete with the guest ctsTraffic
  `2.0.4.0` SHA matching. Evidence (local to the ARM64 host):
  `C:\ctsReliability\postprov-20261228\` (`net-verify2-*.json`,
  `clock-check2.json`, `snapshots2\`, `pool1\`).
- Offline suite (Vault): pwsh `7.7.1` `3085` passed, 3 load-artifact failures
  that passed on rerun; PS `5.1` `3087` passed, `0` failed. `PilotOfflineAdmission`
  (6 tests) cannot pass on this host (pins PowerShell `7.6.*`, lines ~405/423).
- Slice S7 (snapshot with N addresses, schema 2) implemented, review pending.
  Slice S1 gated PASS (`security-sdl`, Vault).

## 2026-12-26 - Step 5 calibration-readiness fixes (`r4`) and live calibration runs

**Uncommitted on top of `6c75b76de2eced39776c9b590853be2fa5d65084`
(`docs/windows-networking-reliability-plan`).** `D:` was not accessed;
`CtsReliability.psm1` (`2EF8F932...`, `68` exports) and all throwing live
refusals remain unchanged.

**1. `-TreatAbsentTagInCompleteSnapshotAsZero` & `G1B06-01` metadata guard (`absent-tag-zero-r2`):**
- **`src\G1bSnapshotQuiescence.ps1` (`11C91B0E...`), `src\G1bSeriesOrchestrator.ps1`
  (`5FBD6A2A...`), `src\G1bLiveSeriesAdapter.ps1` + `Tests\*.Tests.ps1`:**
  Added `Test-CtsG1bPoolTagsCaptureComplete` (requiring `status == 'Complete'`,
  `categoryStatus.poolTags == 'Complete'`, non-string enumerable `poolTags`, and
  `errors.Count == 0`) and opt-in `-TreatAbsentTagInCompleteSnapshotAsZero`
  (`$false` default) for `NtQuerySystemInformation(SystemPoolTagInformation)`
  live captures.
- **Offline verification (`20261226T071940Z`, unelevated, Pester `6.2.0`):**
  `205/205 passed` (`0` failed/skipped) in both `pwsh` 7.7.1 and `powershell` 5.1;
  unanimous `PASS` (`Vault`, `bug-hunter`, `security-sdl`, `security-review`).

**2. Timestamp-corroborated `-TimeLimit` `ErrorNotAllDataTransferred` provenance & `C#` bounded readers (`r4`):**
- **`src\TrafficOutput.ps1` (`21103F56...`) & `Tests\TrafficOutput.Tests.ps1` (`14C9785D...`):**
  Added lazy `Add-Type` C# `CtsTrafficBoundedLineReader` and separately guarded
  `CtsTrafficTcpSummaryReader` with pre-open `FileInfo.Length <= MaxArtifactBytes`
  (`268435456L`), `MaxLineChars` (`131072`/`8192`), and `65536` summary capture cap
  across `Get-CtsTrafficTcpSummary`, `Get-CtsTrafficTcpConnectionResults`, and
  `Get-CtsTrafficTcpStatus` (`18.35 MB` stdout + `1.99 MB` CSV benchmarked `0.39 s`
  PS 5.1 / `0.55 s` pwsh 7.7.1 vs `25.7 s` in PowerShell loop).
- **`src\G1bLiveSeriesAdapter.ps1` (`7201B094...`) & `Tests\G1bLiveSeriesAdapter.Tests.ps1` (`F1F33FC6...`):**
  Added `Test-CtsG1bServerResetProvenance` (corroborating `-TimeLimit`
  `ErrorNotAllDataTransferred` rows within `±2.0 s` of `10054` bursts, `<= SlotCount`
  clusters, `<= MaxSlotConnections` per burst, host-elapsed slot `-TimeLimit`
  windows, matching `Time-limit of <N> reached` banners, unique `(slotName, RemoteAddress)`
  claims, and `$protoAddrSet` / `MaxResets` streaming caps, supporting IPv4 and
  bracketed IPv6).
- **Offline verification (`r4`, Medium-IL unelevated via `explorer.exe` token
  duplication, Pester `6.2.0`):** `pwsh` `7.7.1` **82/82 passed** and `powershell`
  `5.1.29728.1003` **82/82 passed** (`TrafficOutput` `15/15`, `G1bLiveSeriesAdapter`
  `67/67`, `0` failed/skipped); unanimous `PASS` (`security-sdl` `F-1` closed,
  `Vault`, `bug-hunter`, `security-review`).

**3. Live Step 5 Calibration executions (`ctsRel-A` / `ctsRel-B`, PowerShell Direct, `2.0.4.0\x64\ctsTraffic.exe` `9AC0F6A1...`):**
- **`afc4ceb3-4d0d-46e5-8034-346a1f0c888c` (Clean-Boot Calibration Series 1, `snap-20261226T083053Z`):**
  **`validForCalibration = true`** (`CompletedCharacterization`, `0` disqualifiers,
  `0` missing samples, `S0..S5` all `Quiescent`, `6,680` server ok, `48× 10054`,
  `ProtocolErrors=0`, cleanly reconciled & unregistered).
- **`930e8723...` (`snap-20261226T060108Z`, pre-fix `6c75b76`):** `CompletedCharacterization`,
  failed `validForCalibration` solely on transient absent pool tags (confirmed `0`
  incomplete on replay with `-TreatAbsentTagInCompleteSnapshotAsZero`).
- **`cbfd56ad...` (`snap-20261226T092845Z`, pre-`r4`):** `6,680` ok, `6/6` quiescent,
  `47× 10054` + `1× ErrorNotAllDataTransferred` at `1425.697s` (`iter2` `-TimeLimit`);
  passes `Test-CtsG1bServerResetProvenance` on `r4`.
- **`4cebfa0d...` (`snap-20261226T123001Z`, pre-`r4` perf fix):** `7,229` ok, `6/6`
  quiescent, `46× 10054`, `ProtocolErrors=0`; tripped `StoppedUnattributed` on
  `25.7s` PS bounded-read loop (fixed in `r4`, `StoppedClean` verified in all 5
  subsequent runs).
- **`d0f83dcd...`, `ec6c2488...`, `f4c288c3...` (`snap-20261226T072800Z` / `T135704Z` / `T145818Z`):**
  Real `311–313.5 s` `10060` hangs causing `ResidualTestPortConnections=1`
  (`NotQuiescent` at `S2`/`S1`/`S0`) -> rightly disqualified (`validForCalibration = false`).
- **`b52d0066...` (`snap-20261226T155908Z`):** `8,780` ok, `6/6` quiescent,
  `StoppedClean`, `+18.91s` `TcpMaxDataRetransmissions` `10060` (`55558`) after
  `iter3` `-TimeLimit` -> rightly disqualified (`10060`).
- **`fa8c5eb0...` (`snap-20261226T165907Z`) & `7e8a2df0...` (`snap-20261226T175823Z`):**
  `8,790` / `9,028` ok, `6/6` quiescent, `0` missing samples, `StoppedClean`,
  `0` `10060` in CSV, tripped pre-`10053` provenance solely on `-TimeLimit` `10053`
  (`WSAECONNABORTED`) at exact cutoff bursts (`7e8a2df0` verified `True` on
  replay once `10053` + slot-teardown-window attribution were added).

**4. `-TimeLimit`-corroborated `10053` + slot-teardown-window attribution (`timelimit-10053`, uncommitted on `6c75b76`):**
- **`src\G1bLiveSeriesAdapter.ps1` (`4024EDF1...`) & `Tests\G1bLiveSeriesAdapter.Tests.ps1` (`EB5D424A...`):**
  Extended `Test-CtsG1bServerResetProvenance` to attribute `-TimeLimit`-corroborated
  `10053` alongside `ErrorNotAllDataTransferred` and `+18.9 s` `10054` retransmit
  tails within `[startedElapsedMs + timeLimitMs - 3000.0, endedElapsedMs + 22000.0]`
  (`<= MaxSlotConnections` per slot), tightened client pre-cutoff bound to
  `timeLimitSec - 0.5`, and preserved `Fix 3b` uncorroborated `10053` rejection.
- **Offline verification (Medium-IL unelevated via `explorer.exe` token
  duplication, Pester `6.2.0`):** `pwsh 7.7.1` **98/98 passed** (`83 + 15`) and
  `powershell 5.1.29728.1003` **98/98 passed** (`83 + 15`), `0` failed/skipped;
  unanimous `PASS` (`security-sdl`, `Vault`, `bug-hunter`, `security-review`).
- **Live Valid Clean-Boot Series 2 (`09b83ae0-eb43-4bcc-8f5e-136ad031bdea`, `snap-20261226T222615Z`):**
  **`validForCalibration = true`**, `0` disqualifiers, `0` missing samples, `S0..S5`
  `Quiescent`, `5,870` server ok (`4,637` measured client conns, `44× Net + 2× Proto = 46`,
  `StoppedClean`), reconciled & unregistered.
- **Live Valid Clean-Boot Series 3 (`4bbc652d-4ab7-4f1c-95c5-d1aaa826545d`, `snap-20261226T232449Z`):**
  **`validForCalibration = true`**, `0` disqualifiers, `0` missing samples, `S0..S5`
  `Quiescent`, `6,348` server ok (`5,302` measured client conns, `46× Net + 2× Proto = 48`,
  `StoppedClean`), reconciled & unregistered; retained lab re-verified `Ready`.
- **Step 5 Calibration Summary (`afc4ceb3` + `09b83ae0` + `4bbc652d`, 15 measured iterations):**
  - `Cmin = 532`, `Cmed = 1,070`, `Cmax = 1,409`, quantization floor `0.75%`;
    `Bmin = 575,648,847,452`, `Bmed = 1,154,691,607,686`; per-run spreads
    `29.40%` (`S1`), `90.73%` (`S2`), `77.58%` (`S3`).
  - Server leave-one-out (`M = 2` with independent class floors `4 MiB`/`32`/`16 MiB`/
    `64 MiB`/`5000`/`2 MiB`/`2048`): `0` flags across all 3 folds. Client leave-one-out:
    `0` flags in `S1`/`S2`; `S3` flags `AfdB.nonPagedUsed` (`+16.39 MB`, `4/5` intervals)
    and `poolTotals.nonPagedBytes` (`+19.73 MB`, `4/5`, `83%` from `AfdB`).

## 2026-12-25 - Series 1 calibration-readiness fixes

**Uncommitted on top of `57f04f1bb385360dcbd281678af4fc896385569a`
(`docs/windows-networking-reliability-plan`).** `D:` was not accessed;
`CtsReliability.psm1` (`68` exports) and all throwing live refusals remain unchanged.

- **`src\G1bSeriesOrchestrator.ps1` (`319111C1...`) & `Tests\G1bSeriesOrchestrator.Tests.ps1` (`04C3D540...`):**
  Popped a single trailing post-exit `'Missing'` client sample only on the exact
  `PollClient` tick where `exited=$true` and `exitCode=0` (preserving mid-run and
  non-zero exit `'Missing'` accounting), and added opt-in
  `-MaxExpectedTimeLimitServerResets` (`0` default) to accept bounded client
  `-TimeLimit` peer-reset exit counts when proven clean by live provenance.
- **`src\G1bLiveSeriesAdapter.ps1` (`FE7EFAEF...`) & `Tests\G1bLiveSeriesAdapter.Tests.ps1` (`89041261...`):**
  Aligned `connCsvGuest`/`statusCsvGuest` to `client-$SlotIndex-{connection,status}.csv`,
  propagated both server and client CSV/copy errors to `$State.errors`
  (`LiveArtifactCopyOrParseFailed`), accumulated `clientWorkCumulative`, replaced
  WMI CPU quiescence polling with native Win32 `GetSystemTimes`
  (`CtsReliability.G1bCpuTimeProbe::MeasureCpuPercent`), and enforced unconditional
  `server-stdout.txt` (`SuccessfulConnections > 0`, `ProtocolErrors == 0`,
  `NetworkErrors == serverExitCode`) + `server-connection.csv` (`10054`-only
  non-`Succeeded` rows) provenance validation across `serverExitCode == 0` and
  `> 0` (`UnexpectedServerNetworkOrProtocolErrors`, closing `CAL-1`).
- **`src\G1bSnapshotQuiescence.ps1` (`F6E0FF98...`) & `Tests\G1bSnapshotQuiescence.Tests.ps1` (`5ED8877C...`):**
  Pre-indexed `poolTags` once per snapshot into `Dictionary[string, object[]]`
  in `Get-CtsG1bLeakSeriesAnalysis` (`O(T*S)`, benchmarked `3.772 s` cold for
  `8,809` metrics across 6 series + 3 noise snapshots vs `~42 min` previously).
- **Offline verification (`20261225T031857Z`, unelevated `IsAdmin=False`, Pester `6.2.0`):**
  `pwsh` `7.7.1` **228/228 passed** and `powershell` `5.1.29728.1003` **228/228 passed**
  (`G1bSeriesOrchestrator` `47/47`, `G1bSnapshotQuiescence` `53/53`,
  `G1bLiveSeriesAdapter` `29/29`, `EntryScripts` `56/56`, `PilotConnectedLaunch`
  `32/32`, `TrafficOutput` `11/11`; `0` failed, `0` skipped, `0` offline leftovers).

## 2026-12-24 - Step 3B completion (PreLaunchAborted + Gates 2–3) and Step 4 (G1B Live Series Adapter + Cleanup Rehearsal + Series 1)

**Uncommitted on top of `57f04f1bb385360dcbd281678af4fc896385569a`
(`docs/windows-networking-reliability-plan`).** `D:` was not accessed;
`CtsReliability.psm1` (`68` exports) and all throwing live refusals remain unchanged.

**1. `PreLaunchAborted` custody hardening (`PilotHostAdmissionStore.ps1`, `PilotConnectedLaunch.ps1`, `PilotConnectedGuardian.ps1`):**
- Added `PreLaunchAborted` observation to `src/PilotHostAdmissionStore.ps1`
  (`B7D9DE4D...`) and deferred `$startIdOut`/`$childPinOut` assignment until
  after `BindOriginalChild` in `support/PilotConnectedGuardian.ps1` (`C3A1D25B...`)
  plus strict 6-key `ContainsKey` + `$null` and `ResultHmacSha256` checks in
  `src/PilotConnectedLaunch.ps1` (`9F6EE03D...`).
- **Offline verification (`20261224T005629Z`, unelevated `IsAdmin=False`, Pester `6.2.0`, `CTS_PILOT_INTEGRATED_SCRATCH` set):**
  `pwsh` `7.7.1` **176/176 passed** (`0` failed/skipped) and `powershell`
  `5.1.29728.1003` **176/176 passed** (`0` failed/skipped) across
  `PilotConnectedLaunch.Tests.ps1` (`32/32`), `PilotHostAdmissionStore.Tests.ps1`
  (`54/54`), `PilotHostAdmissionWrapper.Tests.ps1` (`47/47`), and
  `PilotOfflineIntegrated.Tests.ps1` (`43/43`), with unanimous `PASS`
  (`security-sdl`, `bug-hunter`, `Vault`).

**2. Live Step 3B completion (`ctsRel-A` `192.168.1.1` / `ctsRel-B` `192.168.1.2`, PowerShell Direct, `2.0.4.0\x64\ctsTraffic.exe` `9AC0F6A1...`):**
- **Epoch 63 & Gate 1c-ii (`PreLaunchAborted`):** Legitimately reconciled
  `52c2592c...` (`Epoch 63`, `Sequence=79`) from `ctsRel-B`'s verified HMAC
  null-child receipt (`4A8925B1...`), and proved live `PreLaunchAborted` +
  Server closeout recovery (`Epoch 64`, `RunId 19e61af9...`).
- **Gate 2a (`BinaryNatural`, `RunId 14ec9b5a...`):** `16/16` `Succeeded`, `0`
  errors, `ChildExitCode=0` on both guests, `0` port `4444` listeners.
- **Gate 2b (`BinaryCutoff`, `RunId bb20cf00...`):** Active `-TimeLimit` cutoff
  (`10,000 ms` client / `15,000 ms` server), `32` `Succeeded`, `0` data errors,
  `0` port `4444` listeners.
- **Gate 3 (`FinitePilot`, `RunId 02b9a7c7...`, `Epoch 68`):** Fresh snapshot
  `snap-20261224T013948Z-DESKTOP-3QI97NR` (`Complete=True`), IPv4
  `Ready`/`Isolated`/`Reachable`, `1000 ms` clock `ReadyWithWarnings`, setup
  rehearsal (`WorkloadStarted=False`), and finite IPv4 pilot (`-ServerExitLimit:1024`,
  `-Iterations:128`, `MonitorTimeoutMs=600000`) completed cleanly: `Outcome=Completed`,
  **`1,024 / 1,024` `Succeeded` (`0` network/data errors)**, `ChildExitCode=0`
  on both guests, `0` crashes, `0` port `4444` listeners, host store cleanly
  reconciled (`Sequence=131`) & unregistered, retained lab `Ready`/`Isolated`/`Reachable`.

**3. Step 4 offline implementation (`G1bLiveSeriesAdapter.ps1` + graceful `CTRL_BREAK_EVENT` stdout capture):**
- Added opt-in `-CreateNewProcessGroup`, `-StdoutPath`, `-StderrPath` to
  `src/PilotSuspendedLaunch.ps1` (`B1007C8E...`) and `support/PilotConnectedGuardian.ps1`
  (`1D80B2EF...`), opt-in `-IntervalJitterToleranceMs` (`0` default) to
  `src/G1bSnapshotQuiescence.ps1` (`D7792320...`) and `src/G1bSeriesOrchestrator.ps1`
  (`B0BE9F1E...`), and created `src/G1bLiveSeriesAdapter.ps1` (`CB56F2C8...`) +
  `Tests/G1bLiveSeriesAdapter.Tests.ps1` (`C16C747A...`).
- **Full 82-file suite (`build-step4`, `20261224T044017Z`, unelevated `IsAdmin=False`, Pester `6.2.0`, `-ExcludeLive`):**
  - `pwsh` `7.7.1`: **2,530 passed, 0 failed**, `16` skipped, `25` NotRun (`1,748.0 s`, exit `0`).
  - `powershell` `5.1.29728.1003`: **2,531 passed, 0 failed**, `15` skipped, `25` NotRun (`1,778.7 s`, exit `0`).
- **Final Step 4 targeted rerun (`20261224T062616Z`, pinned `CB56F2C8...` / `C16C747A...`):**
  `pwsh` `7.7.1` **168/168 passed** and `powershell` `5.1.29728.1003` **168/168 passed**
  (`G1bLiveSeriesAdapter` `19/19`, `G1bSeriesOrchestrator` `41/41`,
  `G1bSnapshotQuiescence` `52/52`, `EntryScripts` `56/56`), with unanimous `PASS`
  (`security-sdl`, `security-review`, `bug-hunter`, `Vault`) and `0` offline leftovers.

**4. Step 4 live cleanup rehearsal & Characterization Series 1 (`ctsRel-A` / `ctsRel-B`):**
- **Cleanup Rehearsal (`WarmupAndAbort`, `RunId 486b5e60...`):** `rehearsalPassed=True`,
  `clientStopped=True`, `serverStopped=True`, `0` surviving processes, `0` port
  `4444` `Listen` sockets, `blockedRestartDenied=True`, reconciled `Idle`.
- **Characterization Series 1 (`RunId 9a523d78-e4df-4d44-aade-b933123e1138`, `Epoch 3`, `snap-20261224T063509Z-DESKTOP-3QI97NR`):**
  - Executed `Noise0..Noise2` + `1` warmup + `5×300 s` measured `ctsTraffic`
    iterations (`7,163` TCP connections, `~7.72 TB` duplex verified traffic, `0`
    protocol errors, `0` crashes/reboots, graceful `CTRL_BREAK_EVENT` server
    stop `serverSummaryStatus=Present`, `serverProcess.privateBytes` `+16,384 B`,
    `handleCount +0`, Dynamic Memory steady at `4 GiB` with `1.50–1.76 GiB` demand).
  - Stopped fail-closed with **`seriesOutcome=Failed`**, **`validForCalibration=False`**
    (`S5NotQuiescent` WMI CPU `0–7%` interrupting `60s <5%` window, `1` post-exit
    `'Missing'` sample per slot, `clientCumulativeWork=0`, and `serverExitCode=48`
    from 8×6 client `-TimeLimit` `10054` resets; `Get-CtsG1bLeakSeriesAnalysis`
    also took ~42 min O(T²)). Store `f0b50e02-2e19-4a2b-8d3e-b242eb449d6e`
    (`FrozenSequence=20`, `EligibleForReconciliation=true`, `OutstandingLaunches=[]`)
    and `C:\ctsReliability\runs\baseline-9a523d78-e4df-4d44-aade-b933123e1138`
    remain preserved (`0` surviving guest processes, `0` port `4444` listeners).

## 2026-12-23 - Slice 3B-2 connected guardian/supervisor & Step 3B live Gate 1 qualification

**Uncommitted on top of `57f04f1bb385360dcbd281678af4fc896385569a`
(`docs/windows-networking-reliability-plan`).** `D:` was not accessed;
`CtsReliability.psm1` (`68` exports) and all throwing live refusals remain unchanged.

**1. Slice 3B-2 implementation & offline verification (`support/PilotConnectedGuardian.ps1`, `src/PilotConnectedLaunch.ps1`, `Tests/PilotConnectedLaunch.Tests.ps1`):**
- `support/PilotConnectedGuardian.ps1` (`3CC2A3A4...`) + `src/PilotConnectedLaunch.ps1`
  (`76EFF03F...`) + `Tests/PilotConnectedLaunch.Tests.ps1` (`E8BA5FB3...`):
  wired host-wide singleton enrollment (`HKLM:\SOFTWARE\ctsReliability\HostEnrollment`
  for `RequireMachineScope=$true`; `HKCU:\Software\ctsReliability-Test\...` for
  offline tests), pure-CLR `GuardianDeadlineMonitor` / `PilotConnectedDeadlineMonitor`,
  separate nonce-bound Server/Client probes, independent host monotonic watchdog,
  `PilotSelfJob.cs` confinement prior to `Enter()`, stage-bound `-Channel Direct`
  approvals, ancestor-pinned locked-in-memory guest staging, `guardian-secret.bin`
  zeroing/truncation before child launch, and `ResultHmacSha256`-sealed
  `guardian-result.json` closeout recovery.
- **Full 81-file suite (`build-3b2`, `20261223T113152Z`, unelevated `IsAdmin=False`, Pester `6.2.0`, `-ExcludeLive`):**
  - `pwsh` `7.7.1`: **2,500 passed, 0 failed**, `16` skipped, `25` NotRun (`1,456.8 s`, exit `0`).
  - `powershell` `5.1.29728.1003`: **2,501 passed, 0 failed**, `15` skipped, `25` NotRun (`1,626.2 s`, exit `0`).
- **Final Slice 3B-2 targeted rerun (`20261223T211942Z`, pinned `3CC2A3A4...` / `76EFF03F...` / `E8BA5FB3...`):**
  - `pwsh` `7.7.1`: **28 passed, 0 failed, 0 skipped** (`119.7 s`, exit `0`).
  - `powershell` `5.1.29728.1003`: **28 passed, 0 failed, 0 skipped** (`146.6 s`, exit `0`).
  - Independent reviews: unanimous `PASS` (`security-sdl`, `security-review`, `bug-hunter`, `Vault`); `0` offline scratch/CNG/registry leftovers.

**2. Live Step 3B qualification (`ctsRel-A` `192.168.1.1` / `ctsRel-B` `192.168.1.2`, PowerShell Direct, `RequireMachineScope=$true`):**
- **Phase 0 (Pass):** Hardened `C:\ctsReliability\{runs,tools}` ACLs on host/guests, staged `benign-worker.exe` (`DCBE9963...`, `LinkCount=1`), captured `snap-20261223T192454Z-DESKTOP-3QI97NR` (`Complete=True`), verified IPv4 (`Ready`/`Isolated`/`Reachable`), `1000 ms` clock (`ReadyWithWarnings`, `28.57 ms`), and `Get-CtsPilotLiveBinary` for both binaries.
- **Gate 1a & 1b & 1c-i (Pass):** Benign clean exit (`RunId 5073df8b...`, `ChildExitCode=0`), bounded stop + cross-process restart denial + signed reconciliation (`RunId f0e9cbe3...`, `ChildExitCode=1`), and guest `GuardianDeadlineMonitor` `LeaseExpired` self-fence (`RunId da40bbf3...`, `3000 ms` lease -> `ChildExitCode=1`).
- **Gate 1c-ii (Pass on post-launch & mid-setup; Halted fail-closed at `Epoch 63` `Use`-without-`ChildBound`):**
  - Post-launch `WatchdogLost` (`MonitorTimeoutMs=15000`, `RunId 2e700742...`) & mid-setup (`MonitorTimeoutMs=5500`, `RunId b4818b47...`) both blocked across separate `pwsh` process reopen and reconciled cleanly to `Idle`.
  - Mid-`SpendAndLaunch` `WatchdogLost` (`MonitorTimeoutMs=6700`, `Epoch 63`, `RunId 87936e59-e19b-4104-86bc-f31aac2b07bb`): Server (`ctsRel-A`, `PID 4504`) recovered cleanly via `ResultHmacSha256` (`ChildBound` + `PositiveExit=1`), while Client (`ctsRel-B`) hit `WatchdogLost` after `Use` (`Start=7a0a2d3a...`) + `Claim` during `ClientProbe` before `SpendAndLaunch` (`ChildProcessId=null`, HMAC `4A8925B1...`). Store `52c2592c-4e78-4706-b3c2-f374904c5042` (`AnchorSequence=77`, `EligibleForReconciliation=false`) and `C:\ctsReliability\runs\pilot-d41d3d9d44284e63846313ac387553b7` remain preserved fail-closed (`0` guest processes, `0` port `4444` listeners); **Gate 2**, **Gate 3**, and **Step 4** were **Not run**.

## 2026-12-23 - Step 3B Dynamic Memory policy and connected primitive hooks

**Uncommitted on top of `57f04f1bb385360dcbd281678af4fc896385569a`
(`docs/windows-networking-reliability-plan`).** `D:` was not accessed;
`CtsReliability.psm1` exports and all throwing live refusals remain unchanged.

**1. 4–8 GiB Dynamic Memory policy & provisioning (`TestScripts/Reliability/` & `documents/reliability/`):**
- `lab.v1.json`, `src/Lab.ps1`, `src/Provision.ps1`, `Tests/Lab.Tests.ps1`
  (`95` tests), `Tests/Provision.Tests.ps1` (`80` tests),
  `lab-configuration.md`, `STATUS.md`: added `dynamicMemoryEnabled: true`,
  `minimumMemoryGB: 4`, `startupMemoryGB: 4`, `memoryGB: 8` max ceiling with
  StrictMode-safe checks, integral type/bounds validation, 4-field Hyper-V
  memory drift checks, static compatibility override, and `S-1-5-83-0` /
  `CREATOR OWNER` ACLs when creating a new `vhdx\vms` directory.
- **Live lab prep & binary staging (`C:\ctsReliability`):** Restored
  `ctsRel-A` and `ctsRel-B` to `ctsReliability-clean` (after remediating
  host `C:\ctsReliability\vhdx\vms` ACLs), configured `4–8 GiB` Dynamic
  Memory, captured `snap-20261222T232612Z-DESKTOP-3QI97NR` (`Complete = True`),
  verified IPv4 `Ready` / `Isolated` / `Reachable` and `1000 ms` clock
  `ReadyWithWarnings` (`-8.26 ms` / `-52.98 ms`), and staged + verified via
  `Get-CtsPilotLiveBinary` `C:\ctsReliability\tools\ctsTraffic.exe`
  (`2.0.4.0` x64, `606,208` bytes, SHA-256
  `9AC0F6A19DA355343133F658C6E5D0DC40919F9A13020F86621194C31CE20B12`).

**2. Connected primitive hooks (`TestScripts/Reliability/`):**
- `src/PilotHostAdmissionWrapper.ps1` & `Tests/PilotHostAdmissionWrapper.Tests.ps1`
  (`47` tests): persisted non-exportable `CngKey` authority signers with
  protected `Security Descr` ACL verification (`New`/`Open`/`Remove-CtsPilotPersistedAuthoritySigner`),
  DPAPI-persisted `StoreEnrollment` recovery across host restarts
  (`Open-CtsPilotHostAuthorityBinding`), and exact 11-key
  `ConvertTo-CtsPilotConnectedHostUseReceipt` projection.
- `src/PilotGuestReservation.ps1` & `Tests/PilotGuestReservation.Tests.ps1`
  (`64` tests: `63P/0F/1S`): inert cross-process receipt provisioning
  (`New-CtsPilotGuestReservationConnected`) and single-attempt
  `New-CtsPilotGuestReservationGuardConnected` creating an exclusive
  `reservation.attempt` marker on disk before claim.
- `src/PilotSuspendedLaunch.ps1` & `Tests/PilotSuspendedLaunch.Tests.ps1`
  (`46` tests): pure-CLR `ResumeArbitrator` with lock-free 3-state
  `atomicPhase` (`0=Open`, `1=ResumeCommitted`, `2=WatchdogLost`) single-CAS
  publication outside `PreResumeGate` (aborting before `ResumeThread` on
  concurrent timer firing, closing `SEC-3B1-01`) and post-resume
  `RequestStop` ownership on retained original handles.
- `src/PilotTransportAuth.ps1` & `Tests/PilotTransportAuth.Tests.ps1`
  (`39` tests): `New-CtsPilotBridgedRenewalChallenge` synchronizing exact
  `(RenewalId, CurrentDeadlineTicks, CandidateDeadlineTicks)` across
  `PeerAuthSession` and `PilotGuestReservationGuard`.

**Offline verification (`Invoke-CtsReliabilityTests.ps1 -ExcludeLive`,
unelevated `IsAdmin=False`, Pester `6.2.0`, `CTS_ADMISSION_SCRATCH` unset):**
- **Full 80-file suite (captured prior to the `PilotSuspendedLaunch`
  `atomicPhase` concurrency fix):**
  - `pwsh` `7.7.1` (`20261223T080210Z`): **2,484 passed, 0 failed**, `16`
    skipped, `25` NotRun (`Live`/`Share`), `1,391.4 s`, exit `0`.
  - `powershell` `5.1.29728.1003` (`20261223T080210Z`): **2,485 passed,
    0 failed**, `15` skipped, `25` NotRun (`Live`/`Share`), `2,041.6 s`,
    exit `0`, `0` CLR crashes, `0` custody blocks.
- **Post-concurrency-fix rerun (`Tests/PilotSuspendedLaunch.Tests.ps1`,
  current working-tree contents pinned at `4F785087...`):**
  - `pwsh` `7.7.1` (`20261223T091814Z`): **46 passed, 0 failed, 0 skipped** (`8.9 s`, exit `0`).
  - `powershell` `5.1.29728.1003` (`20261223T091814Z`): **46 passed, 0 failed, 0 skipped** (`7.9 s`, exit `0`).
- **Cleanliness:** `0` items under `C:\ctsReliability\cts-pilot-scratch`,
  `0` test keys under `HKCU:\Software\ctsReliability-Test`, `0` test CNG
  keys, and `0` surviving child processes.

## 2026-12-22 - Roadmap Step 3A offline authority, suspended-launch, and transport primitives

**Uncommitted offline implementation on top of `2a578e475ba92440b7e4a28cc2a064333fda3a3b`
(`docs/windows-networking-reliability-plan`).** Zero Hyper-V, VM, PowerShell
Direct, or live traffic contact; `D:` was not accessed; `CtsReliability.psm1`
exports and all throwing live refusals remain unchanged.

**Files added (`TestScripts/Reliability/`):**
- `src/PilotHostAdmissionWrapper.ps1` & `Tests/PilotHostAdmissionWrapper.Tests.ps1`
  (`39` tests): out-of-band Registry/DPAPI anti-rollback anchor (`HKLM` with
  `Global\` mutex and `LocalMachine` DPAPI for `RequireMachineScope`;
  `HKCU:\Software\ctsReliability-Test\Anchor\*` with `Local\` mutex and
  `CurrentUser` DPAPI for unelevated testing), atomic `RegCreateKeyExW`
  protected-ACL key creation, full registry ancestor ACL checks, pre-mutation
  `Pending` intent serialization across `PilotHostAdmissionStore` operations,
  `EnrollmentReceipt` pinning, `AbandonedMutexException` fail-closed release,
  ECDSA-P256 signed reconciliation verification (`Boolean`-or-throw), and
  pre-write `Pending` rollback plus committed-`Reconcile` crash settlement.
- `src/PilotSuspendedLaunch.ps1` & `Tests/PilotSuspendedLaunch.Tests.ps1`
  (`41` tests): immutable `LaunchSpec` and `BindingSnapshot`, single-owner
  `SuspendedSession` calling `CreateProcessW(..., CREATE_SUSPENDED)`,
  parent/child bitness gating (`64->64`, `64->32` WOW64; `32->64` rejected),
  `NtQueryVirtualMemory(MemoryMappedFilenameInformation)` +
  `QueryFullProcessImageNameW` + `PEB` `ProcessParameters` checks, pre-resume
  `PilotOriginalProcessHandle` duplication, exclusive `ResumeThread == 1` gating,
  and fail-closed abort retaining `RetainedOriginalHandle` on
  `TerminationUnconfirmed`.
- `src/PilotTransportAuth.ps1` & `Tests/PilotTransportAuth.Tests.ps1`
  (`32` tests): per-guardian 32-byte CSPRNG secrets, mutual challenge-response
  authentication with constant-time MAC checks and directional monotonic
  sequence framing, guest-issued single-use renewal challenges with locally
  anchored deadlines, overflow-checked conservative `Get-CtsPilotLeaseBound`,
  and Step 3 enrollment manifest validation (`LiveActivationAuthorized = $false`).

**Full 80-file dual-edition offline verification (`Invoke-CtsReliabilityTests.ps1 -ExcludeLive`,
unelevated `IsAdmin=False`, Pester `6.2.0`, `CTS_ADMISSION_SCRATCH` unset,
captured prior to the `PilotHostAdmissionWrapper` `Reconcile` recovery fix
and 8 added regression cases):**
- **`pwsh` `7.7.1` (`20261222T204341Z`):** **2,404 passed, 0 failed**, `16`
  skipped, `25` NotRun (`Live`/`Share`), `1,350.2 s`, exit `0`, `0` custody blocks.
- **`powershell` `5.1.29728.1003` (`20261222T204341Z`):** **2,405 passed, 0 failed**,
  `15` skipped, `25` NotRun (`Live`/`Share`), `1,505.8 s`, exit `0`, `0` CLR
  crashes, `0` custody blocks.
- **Step 3A 3-file pre-fix subtotal (identical in both editions):** **104 passed,
  0 failed, 0 skipped** (`PilotHostAdmissionWrapper` `31P/0F`,
  `PilotSuspendedLaunch` `41P/0F`, `PilotTransportAuth` `32P/0F`).
- **Step 2 5-file subtotal (identical in both editions):** **256 passed, 0 failed,
  7 skipped** (`PilotCustodyNative` `56P/6S`, `PilotGuestReservation` `53P/1S`,
  `PilotHostAdmissionStore` `52P`, `PilotOriginalProcessHandle` `44P`,
  `PilotProductionStopBoundary` `51P`).

**Post-recovery-fix verification (`Tests/PilotHostAdmissionWrapper.Tests.ps1`,
current working-tree contents, unelevated `IsAdmin=False`, Pester `6.2.0`):**
- **`pwsh` `7.7.1`:** **39 passed, 0 failed, 0 skipped** (`8.87 s`).
- **`powershell` `5.1.29728.1003`:** **39 passed, 0 failed, 0 skipped** (`9.42 s`).
- **Step 3A 3-file current subtotal (112 total):** `PilotHostAdmissionWrapper`
  (`39P/0F`), `PilotSuspendedLaunch` (`41P/0F`), `PilotTransportAuth` (`32P/0F`).
- **Coverage limits & live debt:** elevated `-RequireMachineScope` (`HKLM` /
  `Global\`), injected Win32 `TerminationUnconfirmed` / `ExecutionUnknown`
  faults, `[pscustomobject]` vs `ProvisionReceipt`/`Hashtable` manifest receipt
  note, and connected Step 3B lab execution remain outside this offline run.
  `0` items remain under `C:\ctsReliability\cts-pilot-scratch`, `0` test
  registry keys under `HKCU:\Software\ctsReliability-Test`, and `0` surviving
  child processes.

## 2026-12-21 - Roadmap Step 2 offline primitives and internal wiring

Base `dadf44f5e3eb0239eda2f6bc0f2474130f8f4e0a` on
`docs/windows-networking-reliability-plan`; all Step 2 changes remain uncommitted
for human review. No commit, push, Hyper-V, VM, PowerShell Direct or live traffic
operation was performed, and the D: drive was not accessed.

Five new internal source libraries and five independently authored test files
cover protected native custody, original process handles, durable host admission,
exclusive create-time guest reservation claims and supervised stop/evidence
composition. [Internal contracts and Step 3 debt](../../../TestScripts/Reliability/INTERNALS.md#step-2-offline-primitives-and-internal-wiring)
describe the trusted-root, local anti-rollback and caller-supplied authority
boundaries. The module export list and all three live refusals are unchanged.

**Focused verification of the first reviewed snapshot:** the five test files run together in one fresh process
per edition. Both PowerShell 7.7.1 and Windows PowerShell 5.1.29728.1003 ran
unelevated (`IsAdmin=False`), using Pester 6.2.0:

| File | Passed per edition | Skipped per edition |
|---|---:|---:|
| PilotCustodyNative | 56 | 6 |
| PilotGuestReservation | 53 | 1 |
| PilotHostAdmissionStore | 52 | 0 |
| PilotOriginalProcessHandle | 44 | 0 |
| PilotProductionStopBoundary | 49 | 0 |
| Total | 254 | 7 |

All counts have zero failures. Skips cover three elevated-owner cases, two
symbolic-link privilege cases, one normalized-ACE setup limitation, and one
non-deterministic exact-clock listener equality case. Exact equality and native
error/disposal fault coverage limits are not runtime passes. The new APIs are
absent at the base, so no behavioral fail-before run is claimed.

The installed Pester 5.7.1 was incomplete (missing its `Pester.ps1` companion);
its initial container failures occurred before product execution. No download
or installed-module repair was made. Both editions instead pin the already
installed manifest:
`C:\Users\khorton\OneDrive - Microsoft\Documents\PowerShell\Modules\Pester\6.2.0\Pester.psd1`.
Use that same version for reproducibility; do not silently select the broken
5.7.1 installation.

Focused verification is stored per-edition alongside the full-suite NUnit XML
and JSON summaries. Every final run recorded zero remaining owned scratch
directories and zero owned child processes. Step 2 scratch was outside
`ctsReliability` and TEMP, with environment restoration and cleanup in `finally`.

**Full 77-file normal-runner verification**, `-ExcludeLive`, Pester 6.2.0,
both editions unelevated, on snapshot
`8C1D9840BC09F3CB1012CEF0108ADF541142FCC03BCD402841CC990787AF9DB1`:

| Edition | Passed | Failed | Skipped | NotRun | Seconds |
|---|---:|---:|---:|---:|---:|
| PowerShell 7.7.1 | 2293 | 5 | 16 | 25 | 1258.1 |
| Windows PowerShell 5.1.29728.1003 | 2214 | 86 | 14 | 25 | 1440.8 |

Both discovered all 77 files. Excluded Live/Share cases account for NotRun.
The five new test files still contributed 254 passed / 7 skipped in each full
run; that does not make the complete suite green. No CLR crash was observed.
Core's native child exit zero was not a passing Pester result; Desktop returned
custody refusal exit 4. Core's five failures came from nested harness processes
selecting incomplete Pester 5.7.1 despite the outer 6.2.0 pin.

Desktop first failed the integrated closed-supervisor-input CLAIM probe:
`ClaimAttempted=False` while the exact `STARTUPREJECT|Writer` was pending.
The semantic assertion preceded final report/original-actor reconciliation,
so no complete case report or actor-pin/positive-exit inventory was retained.
The resulting custody latch explains downstream failures; these are not 86
independently established product defects. The missing CLAIM observation is
not yet diagnosed, and accepting an ordinary refusal would erase the intended
fault-injection coverage.

**Cleanup and nested harness resolution (`2026-12-22`):**
After confirming zero surviving actor/fixture child processes and operator
authorization to clear the preserved scratch, the nested Pester dependency
forwarding and integrated refusal-probe diagnostic/custody-ordering fixes were
implemented in the test harness (`Tests/Invoke-CtsReliabilityTests.ps1`,
`Tests/PilotHarnessContracts.Tests.ps1`, `Tests/TestRunner.Tests.ps1`,
`Tests/PilotOfflineIntegrated.Tests.ps1`, and `Tests/PilotOfflineHost.Tests.ps1`):
- Loaded Pester `>= 5.0` manifest/version is captured from the caller and
  forwarded explicitly into child edition and nested test invocations,
  eliminating broken installed `Pester 5.7.1` resolution while keeping the
  minimum-`5.0` fallback when no caller Pester module is loaded.
- `PilotOfflineIntegrated.Tests.ps1` (closed-stdin `RefusalPending`,
  `HelloRefusalPending`, and `HelloBlockedRace` cases) validates all 6
  original actor pins (`Assert-ActorExited`) before running semantic
  assertions and captures `Writer`/fixture diagnostics.

**Full 77-file offline verification (`Invoke-CtsReliabilityTests.ps1 -ExcludeLive`,
unelevated `IsAdmin=False`, Pester 6.2.0, identical pre-race-fix snapshot):**
- **Windows PowerShell `5.1.29728.1003` (`20261222T090607Z`):** **2,301 passed,
  0 failed**, 15 skipped, 25 NotRun (`Live`/`Share`), `1,498.6 s`, exit `0`,
  `0` CLR crashes, `0` custody blocks.
- **PowerShell `7.7.1` (`20261222T095506Z`):** **2,300 passed, 0 failed**,
  16 skipped, 25 NotRun (`Live`/`Share`), `1,302.2 s`, exit `0`, `0` custody
  blocks *(an earlier `20261222T090607Z` `pwsh` pass hit 1 transient
  `Directory.Move` `Access denied` in `G1bSeriesOrchestrator.Tests.ps1:459`;
  the unchanged snapshot passed 2,300/2,300 on rerun)*.
- **Step 2 5-file breakdown (identical in both editions, 256 passed, 7 skipped, 0 failed):**
  `PilotCustodyNative.Tests.ps1` (`56P/0F/6S`), `PilotGuestReservation.Tests.ps1`
  (`53P/0F/1S`), `PilotHostAdmissionStore.Tests.ps1` (`52P/0F/0S`),
  `PilotOriginalProcessHandle.Tests.ps1` (`44P/0F/0S`), and
  `PilotProductionStopBoundary.Tests.ps1` (`51P/0F/0S`, including the two
  exited-server client-rejection regressions and two supervisor-expiry tests).
- **Harness & integrated suites (identical in both editions):**
  `PilotHarnessContracts.Tests.ps1` (`23P/0F`), `TestRunner.Tests.ps1` (`1P/0F`),
  `PilotOfflineIntegrated.Tests.ps1` (`43P/0F`), `PilotOfflineHost.Tests.ps1` (`19P/0F`).

**Subsequent `RefusalPending` race fix (`PilotOfflineIntegrated.Tests.ps1`):**
Deferring `Receiver`/`Requester` `OBSERVED` frames until `Writer` issues its
`CLAIM` attempt (and stopping `STARTUPREJECT` deferral if a startup-forward
failure latches) prevents wire `HELLO` from racing ahead of `CLAIM` under CPU
load. Re-running `Tests/PilotOfflineIntegrated.Tests.ps1` unelevated on the
current working tree passed **43 passed, 0 failed, 0 skipped** in both
PowerShell `7.7.1` (`443.6 s`) and Windows PowerShell `5.1.29728.1003` (`429.4 s`).
- **Scratch cleanliness:** `0` items remaining under `C:\ctsReliability\cts-pilot-scratch`,
  `0` surviving child processes, owned test scratch removed cleanly after exit
  verification. The module export list and all three live refusal paths remain
  unchanged; Step 3 live-host/guest qualification remains separate.

## 2026-12-21 - Full 72-file offline test-suite reliability fixes (dual-edition green)

**Uncommitted offline fixes on top of `5e5f924774980be6e93a944b0a7f639af4eda5cc`
(`docs/windows-networking-reliability-plan`).** Paths below are relative to
`TestScripts/Reliability`. Zero Hyper-V/VM/PowerShell Direct contact;
`ExecutionUnsupported` on `-Apply` and all finite-pilot refusal stubs
remain untouched; `D:` was not touched on this host.

**Files modified (8 files):**
- `offline/Invoke-PilotOfflineIntegratedFixture.ps1`: replaced
  `FileStream.WriteAsync`/`FlushAsync` in `Send-CtsIntegratedActor` (which
  invoked blocking `FlushFileBuffers` on unread anonymous child stdin pipes
  under .NET Framework 4.8 / Windows PowerShell 5.1) with non-blocking
  `[CtsReliability.PilotOfflineIntegratedProbe]::BeginEvidenceWrite(...)`,
  tracked timed-out writes in `$pendingActorWrites`, and drained them
  boundedly during 3-phase `finally` teardown after actor termination and
  before `Process.Dispose()`.
- `offline/PilotReservationCustody.ps1`: eliminated internal `throw`
  control flow in Windows PowerShell 5.1 class methods (`ReadEvidence` /
  `Reserve`) that triggered a `0xE0434352` CLR unwind crash during
  multi-file Pester runs, added `MarkUnknown()` and `$null` guards before
  dereference, isolated `$fixtureIssuer` exceptions locally, and preserved
  the sticky `Unknown` and single-`CommandAst` invariants.
- `src/Clock.ps1`: added bounded 5-attempt retry (`25`, `50`, `75`, `100`
  ms) in `Write-CtsClockEvidence` for transient `[IO.IOException]` /
  `[UnauthorizedAccessException]` (walking `.InnerException`) with HResults
  `0x80070020`, `0x80070021`, `0x80070005`; revalidates both `$temporary`
  and `$fullPath` via `Assert-CtsClockValidationEvidencePath` before each
  attempt; preserves the `.writing` file untouched on failure so
  `Get-CtsClockClaims` continues to fail closed on interrupted claims.
- `Tests/PilotOfflineIntegrated.Tests.ps1`: updated white-box probe
  anchors for `BeginEvidenceWrite`, added `Send-CtsIntegratedActor`
  stalled-write and broken-pipe regression tests, reused `$image`, and
  registered the stall probe immediately after process start.
- `Tests/Clock.Tests.ps1`: made the 2-vs-5 guest pre-traffic burst test
  deterministic (`@(80, 80, 0)`) and added 3 `Write-CtsClockEvidence`
  retry (using deterministic `Mock Assert-CtsClockValidationEvidencePath`
  synchronization), `.writing` preservation, and non-retryable-error
  regression tests.
- `Tests/PilotOfflineExecutableCustody.Tests.ps1`: added opt-in `-Skip`
  on `Describe` when neither `CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE` nor
  `CTS_PILOT_INTEGRATED_CUSTODY_BLOCK` is set.
- `Tests/PilotCoordinator.Tests.ps1`: isolated the unloaded-`Hyper-V`
  split-layout check into a clean same-edition child process when earlier
  tests in the shared Pester process have already autoloaded `Hyper-V`,
  with `$started`-guarded `finally` process cleanup.
- `Tests/PilotReservationCustody.Tests.ps1`: added 4-stage issuer-throw
  regression coverage under both `Stop` and `Continue`.

**Offline verification (`Invoke-CtsReliabilityTests.ps1 -ExcludeLive`,
unelevated `IsAdmin=False`, Pester 6.2.0):**
- **Full 72-file suite (captured prior to the final deterministic
  test-cleanup and `PS1` comment-banner edits on the three test files
  re-verified below):**
  - `pwsh` 7.7.1: **1,894 passed, 0 failed**, 159 skipped, 25 NotRun
    (`Live`/`Share` only), exit code `0` (`371.4 s`).
  - `powershell` 5.1.29728.1003: **1,895 passed, 0 failed**, 158 skipped,
    25 NotRun (`Live`/`Share` only), exit code `0` (`520.1 s`), **0 CLR
    crashes**.
  - Targeted opt-in `PilotOfflineIntegrated.Tests.ps1` (owned scratch,
    captured on the same pre-cleanup snapshot): **43/43 passed** in both
    `pwsh` 7.7.1 and `powershell` 5.1 (`0` flush stalls).
- **Post-edit targeted rerun of all 3 updated test files
  (`Clock.Tests.ps1`, `PilotCoordinator.Tests.ps1`,
  `PilotOfflineIntegrated.Tests.ps1` with owned scratch, current
  working-tree contents):**
  - `pwsh` 7.7.1: **281 passed, 0 failed, 0 skipped**, exit code `0`
    (`541.41 s`).
  - `powershell` 5.1.29728.1003: **281 passed, 0 failed, 0 skipped**,
    exit code `0` (`623.81 s`).
- Scratch cleanliness after verification: `0` leftover items under
  `C:\ctsReliability\cts-pilot-scratch`.

## 2026-12-21 - Stage 4 offline G1B snapshot, quiescence, leak characterization, and series orchestrator

**Uncommitted offline implementation; unanimous 4/4 R4 reviewer PASS.**
Base commit: `bd4fafc6d83a37f4e55d1c9e9f5115c9b35976ca` on branch
`docs/windows-networking-reliability-plan`. Paths below are relative to
`TestScripts/Reliability`. Zero Hyper-V/VM/PowerShell Direct contact;
`ExecutionUnsupported` on the live planner/runner remains untouched;
`D:` was not touched on this host (all test scratch stayed under
`C:\ctsReliability\cts-pilot-scratch` and cleaned to `0` items).

**Files added/modified (7 Stage 4 files, frozen R4 manifest SHA-256
`FF6C9FDAC5DF00343427407FCB07EB0387E6E7F414D0BA723CFDDB980287FE01`):**
- `CtsReliability.psm1` (76 lines; +5 exports: `New-CtsG1bSnapshotBundle`,
  `Invoke-CtsG1bIdleNoiseSchedule`, `Test-CtsG1bQuiescence`,
  `Get-CtsG1bLeakSeriesAnalysis`, `Invoke-CtsG1bOfflineSeries`).
- `src/G1bWatchdog.ps1` (247 lines; +`AbortStop` event with 9-value
  `abortReason` allowlist).
- `src/G1bSnapshotQuiescence.ps1` (1,523 lines, new: signed
  `PagedDiff`/`NonPagedDiff` snapshot bundles, fixed-anchor 3×60 s idle
  noise schedule with `IntervalOverrun` detection, continuous quiescence
  gate with exit-code and observation-gap checks, characterization and
  approved-threshold leak analysis with `AvailableBytes` decrease, client
  `G1B-04` steady-state and peak trends, unit-qualified
  `<Tag>.bytes`/`<Tag>.counts` overrides, and ordinal tag tracking).
- `src/G1bSeriesOrchestrator.ps1` (1,883 lines, new: `PlanOnly` default,
  `-Apply` strict approval gate, 100% handle-relative Win32
  `G1bSecureArtifactStore` using `ntdll!NtCreateFile`,
  `ntdll!NtSetInformationFile(FileRenameInformation=10)` with
  `ReplaceIfExists=FALSE` and architecture-minimum zeroed struct sizing,
  fixed 44-char temp leaf naming, `SetFileInformationByHandle(FileDispositionInfo=4)`,
  protected owner+SYSTEM+Administrators DACLs, canonical GUID path checks,
  and same-handle read-back SHA-256 verification; step-driven client
  polling, 5 s sampling, `G1bWatchdog` stop ladder, `try/catch/finally`
  partial closeout, non-self-referential `closeout.json`, and provenance
  split keeping `validForCalibration = $false` on synthetic runs).
- `Tests/G1bWatchdog.Tests.ps1` (462 lines, 47 tests),
  `Tests/G1bSnapshotQuiescence.Tests.ps1` (1,087 lines, 52 tests),
  `Tests/G1bSeriesOrchestrator.Tests.ps1` (1,388 lines, 41 tests).

**Unelevated verification (`IsAdmin=False`, Pester 6.2.0):**
- Stage 4 G1B suites (3 files): **140 passed, 0 failed, 0 skipped** in
  both `pwsh` 7.7.1 and `powershell` 5.1.29728.1003 (`G1bSeriesOrchestrator`
  41/41 also verified on 32-bit WOW64 `powershell` 5.1).
- Targeted 9-file qualification (`Clock`, `G1bSeriesOrchestrator`,
  `G1bSnapshotQuiescence`, `G1bWatchdog`, `PilotReservationCustody`,
  `PilotRunner`, `PoolTag`, `ScenarioPlan`, `TrafficOutput`):
  - `pwsh` 7.7.1 (R4): **522 passed, 0 failed, 0 skipped, 1 NotRun**
    (Live/Elevated `PoolTag` test).
  - `powershell` 5.1: passed **519/519** (`1` Live `NotRun`) on R3; on R4,
    all Stage 4 files passed (`140/140`) before a pre-existing single-process
    PS 5.1 CLR crash (`0xE0434352`) inside `PilotReservationCustody.Tests.ps1`
    when chained after `G1bWatchdog.Tests.ps1` (`PilotReservationCustody`
    alone and `G1bSeriesOrchestrator + PilotReservationCustody` passed; Run 2
    also reproduced the pre-existing intermittent `Clock.Tests.ps1:2968`
    failure).
- Full 72-file offline suite (`Invoke-CtsReliabilityTests.ps1 -ExcludeLive`,
  measured at R3):
  - `pwsh` 7.7.1: **1,877 passed, 10 failed, 148 skipped, 25 NotRun**
    (`Live`/`Share` only). **0 failures in Stage 1 or Stage 4 files.** All
    10 failures are pre-existing non-Stage-1/non-Stage-4 issues:
    `PilotOfflineExecutableCustody.Tests.ps1:13` (9 fails when
    `CTS_PILOT_CUSTODY_TEST_SCRATCH_BASE` is unset) and
    `PilotCoordinator.Tests.ps1:917` (1 fail because earlier test files in
    the same Pester process autoloaded `Hyper-V`).
  - `powershell` 5.1: single-process 72-file run hit the same pre-existing
    CLR crash (`0xE0434352`, exit `4`) after file 50
    (`PilotRebootRecovery.Tests.ps1`).

**Independent review history:**
- Plan gate (`rubber-duck`, 2 reviews — cap reached): 14 findings folded
  into the implementation contract.
- Review R1: 14 confirmed findings remediated; R2: Vault PASS, 5 remaining
  findings (`SEC-S4-01`, `BH-S4-R2-01..04`) remediated and regression-tested
  in R3 (unanimous 4/4 R3 PASS; R3 manifest SHA-256
  `9F6770E789933B2202D43EC2B36DBE9CFF29DB2BA9F819926607E53631556CA5`).
- Review R4 (post-review no-write check `7/7`): closed all 3 R3 advisory
  items (`R4-01` `RenameHandleRelative` min `FILE_RENAME_INFORMATION` struct
  size + zero-init for 1-char leaf names; `R4-02` fixed 44-char temp leaf
  name for 204..240-char leaf names; `R4-03` `CheckListener`
  `$clientDeadlineMs` guard before `StartClient`) with 3 new regression
  tests. Verdicts: **Vault PASS** (`pwsh` 7 + 64-bit & 32-bit WOW64 PS 5.1),
  **`bug-hunter` PASS** (0 new bugs; verified PS 5.1 `LongPathsEnabled=0`),
  **`security-sdl` PASS** (`SEC-S4-01` preserved, SHA-256 verified),
  **`security-review` PASS** (0 vulnerabilities). **Agency Review: not run
  (advisory; no plugins installed).**

**Remaining notes (no open Stage 4 defects):**
1. Spec/size-growth note: `G1bSnapshotQuiescence.ps1` (1,523 lines) and
   `G1bSeriesOrchestrator.ps1` (1,883 lines) grew beyond initial pre-review
   size estimates due to the 14 `rubber-duck` requirements and the Win32
   handle-relative `G1bSecureArtifactStore` required to close `SEC-S4-01`.
2. Live-validation debt: synthetic offline runs keep
   `validForCalibration = $false`; live G1B execution, calibration
   thresholds, and durable guardian integration remain separate authorized
   gates.

## 2026-12-21 - Stage 1 h271 offline harness correctness fixes

**Uncommitted offline fixes; unanimous 4/4 R3 reviewer PASS.** All six
confirmed `h271` defects (`VLT-02`/`BH-04`, `VLT-03`, `BH-01`, `BH-03`,
`BH-05`, `BH-06`) were fixed across 11 modified files
(`Invoke-CtsReliabilityTests.ps1`, `PilotHarnessFixture.ps1`,
`PilotTrackedProcessFixture.ps1`, `PilotGuardianStop.Tests.ps1`,
`Invoke-PilotOfflineIntegratedFixture.ps1`, `PilotOfflineHost.Tests.ps1`,
`PilotHarnessContracts.Tests.ps1`, `PilotOfflineIntegrated.Tests.ps1`,
`PilotGuardian.Tests.ps1`, `PilotJob.Tests.ps1`,
`PilotSupervisorRehearsal.Tests.ps1`), pinned by `stage1-r3.patch`
(SHA-256 `364C6B136263701F1809104D7F265CB3557F2AAC0941C690A32C3318077A4685`).
Unelevated Build qualification (`IsAdmin=False`, Pester 6.2.0): Pass 1
(default `TEMP`) passed **26 passed, 0 failed, 98 skipped** in both
`pwsh` 7.7.1 and `powershell` 5.1.29728.1003; Pass 2 (owned scratch) passed
**124/124** in `pwsh` 7.7.1, while `powershell` 5.1.29728.1003 passed
**82/82** across the 6 harness/host suites and exited `4` (**83 passed, 41
failed**) after `PilotOfflineIntegrated.Tests.ps1` hit the pre-existing
`Invoke-PilotOfflineIntegratedFixture.ps1:538` (`Actor input flush stalled.`)
custody latch (with **14/14** targeted `PilotOfflineIntegrated` regression
cases verified separately in `powershell` 5.1). Unanimous 4/4 R3 review
passed (`Vault`, `bug-hunter`, `security-sdl`, `security-review`). **Agency
Review: not run (advisory; no plugins installed).** Zero lab/VM contact;
`-Apply` remains disabled (`ExecutionUnsupported`).

## 2026-12-18 - Finite IPv4 offline harness handoff

**Blocked; carry these six correctness fixes into the next offline
iteration.** Review scope: base `552f54698f42e29f275870c84e870a520349f70f`
through `b306eccb8b08ad82563e34e5ddd5119916f0665f` plus the tested `h271`
harness overlay. Paths below are relative to `TestScripts/Reliability`.

| ID | Confirmed defect | Next-iteration acceptance check |
|---|---|---|
| VLT-02 (also BH-04) | `Tests/Invoke-CtsReliabilityTests.ps1:94-113`: without integrated scratch, an actor-capable test host can exit without a custody marker or completion summary and the runner still starts the next edition. | In both edition orders, simulate markerless host loss with inert controls. The runner must preserve evidence, report unconfirmed custody, and not start the next edition. A marker-backed failure is a separate case. |
| VLT-03 | `Tests/PilotHarnessFixture.ps1:17`: unconditional setup in affected suites rejects ordinary Windows `TEMP` outside the protected D: scratch root. | With default `TEMP` and no opt-in, unaffected tests run and protected-scratch cases explicitly skip. With validated owned scratch, those cases run; neither mode silently redirects writes or weakens the path guard. |
| BH-01 | `offline/Invoke-PilotOfflineIntegratedFixture.ps1:759-788`: after a forward fails, the relay can drop a committed start it has not yet recorded and then suppress that role's matching stop. | With the original supervisor live and the stop window open, force a forwarding fault before the relay records a committed client start. Route its matching one-shot stop without resuming ordinary forwarding or admitting a new start. Preserve identity and cutoff checks. |
| BH-03 | `offline/Invoke-PilotOfflineIntegratedFixture.ps1:795-801`: a writer claim send can fail while the supervisor publishes `STARTUPREJECT`, leaving the exact refusal unread. Admission still fails closed. | Force the send failure with the refusal pending. Retain the exact refusal if it is received within the existing budget; otherwise report that it was not proven. No admission or journal append. |
| BH-05 | `Tests/PilotOfflineHost.Tests.ps1:118-139,354-383`: a signalled host handle with unsettled redirected output can still lead to scratch deletion and another actor launch. | Exercise a drain timeout with the original host already exited. Unless custody is independently proven, preserve scratch, signal uncertainty, and block further actor launches. |
| BH-06 | `Tests/PilotGuardianStop.Tests.ps1:10-23`: teardown can act on the caller's global process registry if setup fails before installing the case registry. | Fail setup before registry installation with an inert caller-owned registry. Verify teardown leaves it and its entries untouched. On successful setup, clean up only the exact registry the case installed. |

Vault verified these dispositions against the frozen source. The earlier
server-exit fence defect (VLT-01) and cutoff loss snapshot defect (BH-02)
are closed. The new blockers were established by source review, not by
failing runs of the listed acceptance checks.

The affected and focused selections had **456 passes / 2 skips** in
PowerShell 7 and **457 passes / 1 skip** in Windows PowerShell 5.1, with no
failures. Those totals include all 18 OfflineHost cases per edition. The
separate harness contracts passed **6/6 per edition**. Both editions ran
unelevated with Pester 6.2.0, excluding Live and Share; the skips reflect
unsupported-token coverage and a Desktop-only encoding case. The seven
selected Clock cases passed in each edition. A controlled sharing failure
blocked readiness and preserved evidence; the historical intermittent clock
replacement failure was not reproduced and its cause remains unresolved.

Local evidence: `D:\cts-pilot-scratch\h271-20261219T010159Z\evidence.txt`,
`evidence-index.json`, and the linked `h270` results. The snapshot manifest
SHA-256 is `ED7606D1650ED5593A66B753585CC1749BF9162FF8FB72FB6D259A564AA5FE5B`.
No lab contact occurred. Keep `-Apply` disabled. Fixes, independent
regressions, dual-edition requalification, and independent re-review are
pending; this handoff is not approval for production activation or a live run.

## 2026-12-15 - Standalone offline host and journal

The standalone process uses an existing-only scratch journal and keeps
mock coordinator and journal I/O off the deadline loop. The fixture
verified flush/readback before mock release, decision and closeout with
both adapters held, interruption at three write barriers, and refusal
when a replacement process presented the original pin, including at exact
genesis. The host checks lease freshness before enqueue and records a mock
submission only after successful insertion. Deadline reports retain the
preceding reducer input rather than a later handoff clock sample.

The final Pester 6.2.0 selection passed **37/37 per harness** (18 host and
19 private supervisor tests) in Windows PowerShell 5.1.26736.16002 and
PowerShell 7.6.11, with Live and Share excluded. Both harnesses launched
Windows PowerShell 5.1 host children. Paired probes reproduced an expired
handoff and incorrect initialization exit on the original revision, then
reproduced incorrect client stop records and the false previous-step
sample on the intermediate revision. The corrected cases verify no enqueue
at the tested expiry, exit `6` with the journal unchanged when initialization
fails, and truthful submission and deadline evidence.

Evidence: session `offline-host-tranche1-r3-pin.json` pins the five reviewed
files against `1beea5bf6e298f82b47e97b5442862c6462c60ed`; the linked
`offline-host-r3-runbook` indexes exact commands, hashes, and reports.
Vault and bug-hunter closed the fixture findings; both static security
reviews passed. Agency Review did not run because its plugin was unavailable
(CLI `2026.12.11.10`).

This is a trusted, VM-free local fixture. The final freshness check is not
atomic with enqueue, and enqueue is not proof of receipt or execution.
Neither authenticated IPC nor production custody, guardian enforcement,
kernel disk stalls, or power-loss durability was tested. No VM contact,
workload execution, or settings changes occurred. `-Apply` remains disabled.

## 2026-12-15 - Offline supervisor admission model

The private, manually stepped model exercises mock journal readback before
dispatch and final start, one-use Ready tokens, observation-time leases,
restart refusal, and stop/evidence classification. One atomic snapshot of
latched loss facts determines both the abort reason and stop availability.
The model is not loaded by the production module and `-Apply` still refuses
execution.

The final focused Pester 6.2.0 suite passed **19/19 per edition** in
PowerShell 7.6.11 and Windows PowerShell 5.1.26736.16002, excluding Live
and Share. The same suite against the preceding model returned **18 passed /
1 failed** in each edition: a simulated split read misclassified stop
availability. The previous paired run reproduced six behavioral failures in
observation freshness, the Ready handshake, and combined losses, then passed
all 17 cases after correction. The unchanged legacy/v2 refusal cases
separately passed **2/2 per edition**.

Evidence: session `unattended-pilot-validation\offline-supervisor-core-r3-pin.json`
pins the three reviewed files against `d6750326b3a67862a99938d507be16f34378ac28`
and lists the exact commands and reports. Vault closed BH-01 through BH-04
and verified the before/after evidence. Both static security reviews passed.
Agency Review did not run because its plugin was unavailable (CLI
`2026.12.11.10`).

The snapshot is atomic, not lock-free; internal collection contention can
delay a step. The tests simulate ordering, not real thread scheduling or
wall-clock response bounds. They do not establish production process
isolation, authenticated IPC, journal durability, live guest fencing, or stop
delivery. No VM contact, traffic, candidate execution, or settings changes.

## 2026-12-15 - Offline supervisor rehearsal

The local fixture exercises journal admission, append/flush/reread before a
simulated launch permit, permit invalidation on abort, and decision and
closeout deadlines with stalled mock workers. The corrected harness orders
hold signals using the pre-update sample and bounds completion using a
separate post-update sample. This includes scheduling delay and is not a
hard real-time guarantee.

Pester 6.2.0 reported **24/24 passed per edition** in PowerShell 7.6.11 and
Windows PowerShell 5.1.26736.16002. The focused run used
`Invoke-CtsReliabilityTests.ps1 -Edition pwsh,powershell -ExcludeLive`
with `-Path` set to `PilotSupervisorRehearsal.Tests.ps1` and no
`-IncludeShare`. Both local-junction tests detected writes through a
redirected path on r1 and passed on the corrected source. On r2 the isolated
late-return test failed in both editions: the input sample was on time but
the harness incorrectly accepted completion after a delay of 827 ms
(PowerShell 7) or 816 ms (Windows PowerShell).

Evidence: session `unattended-pilot-validation\validation-rehearsal-r3.json`
pins the seven files against `0a6996db21dbd0ff229b8b7bde3f146f377ff343`
and lists the archived before/after reports. Vault and bug-hunter closed
BH-01 and BH-02. Both static security reviews found no confirmed
vulnerabilities. Agency Review was not run because the plugin was
unavailable (CLI `2026.12.11.10`).

This validates only trusted, stable local fixtures. It does not establish
production path custody, power-loss durability, live guardian stop or
artifact retrieval. No VM contact, traffic, or settings changes occurred.
The finite runner still refuses `-Apply`.

## 2026-12-15 - Finite pilot unattended launch guard

The internal finite runner now refuses legacy and v2 `-Apply` with the
terminating `ExecutionUnsupported` error before definition lookup, lab contact,
reservation, evidence writes, or worker dispatch. Plan-only use is unchanged.
There is no production bypass; the independent host supervisor and durable
attempt interlock are not implemented.

The same runner tests returned **59 passed / 2 failed per edition** on base
`0a6996db21dbd0ff229b8b7bde3f146f377ff343`. Only the two new legacy/v2 refusal
regressions failed. The corrected selection returned **148/148 passed per
edition** (runner, command, coordinator, scenario, and scenario plan). Used
Pester 6.2.0 in Windows PowerShell 5.1.26736.16002 and PowerShell 7.6.11 with
`-ExcludeLive` and no `-IncludeShare`. The mock that reaches the dormant
execution path is scoped to Pester; the refusal tests exercise the real guard.

Evidence: session artifacts `unattended-pilot-validation`,
`review-input-guard\pin.json`, `validation-20261215T184325525Z.json`,
`BeforeGuard\20261215T184325Z`, and `AfterGuard\20261215T184350Z`. Four-file
tracked diff hash `2e6761197c87dd0b96c3c298d9746f5ce64e697a`. Vault and both
static security reviews passed; no new correctness candidates were reported.
Agency Review was not run because its plugin was unavailable. No VM contact,
traffic, settings change, or live validation was performed.

## 2026-12-15 - Finite IPv4 pilot split-path validation

The internal finite runner accepts v2 approval with explicit, token-bound
host and guest run directories. Capacity, reservation, event/clock records,
and host closeout follow the defined host path; workers, exact workload argv
and guest artifacts stay guest-local. Unversioned C: approvals remain valid
for C: definitions, including case-only variations that retain canonical
paths. A D: definition cannot fall back to a legacy approval.

Pester 6.2.0 ran from a Windows PowerShell 5.1 parent with
`Invoke-CtsReliabilityTests.ps1 -Edition pwsh,powershell -ExcludeLive`, exact
file selectors, and no `-IncludeShare`. Both PowerShell 7.6.11 and Windows
PowerShell 5.1.26736.16002 reported **227/227 passed** across 15 selected
suites. The same runner tests on the rejected R2 source returned **56 passed
/ 3 failed** in each edition; all three failures were the legacy root-casing
rejections. For the original split, R2 recorded **177 passed / 10 failed**
against the committed baseline and **223/223 passed** after per edition.
Seven baseline failures were from missing split interfaces; three were
behavioral. Mocked stop/closeout confirmed that an unproven exit does not
allow ordinary guest artifact collection. This does not establish a hard
deadline for live remoting, stop, or evidence transfer.

Evidence: session artifacts `finite-pilot-offline-validation`,
`review-input-r3\pin.json`, `validation-r3-20261215T181612134Z.json`,
`BeforeR3\20261215T181612Z`, and `AfterR3\20261215T181632Z`. Base
`254c2e750016404ee0462f5501478467edae4301`; 18-file tracked diff hash
`7e12d894a1a5fe331d14aa28908b3426b980d1fd`. Vault and bug-hunter closed
BH-01; Vault verified the isolated mismatched-token regression. Both static
security gates passed with no confirmed vulnerabilities. Agency Review was
not run because the plugin was unavailable (CLI `2026.12.11.10`).

Local release records establish that the candidate is tracked, not that its
SHA-256 is tied to a trusted build or that its runtime options and defaults
match the pilot. Those checks, bounded live stop and escalation, and
operator approval remain open. No VM contact, live tests, candidate execution,
settings changes, commits, or pushes occurred.

## 2026-12-15 - Offline G1B planner and stop model

The AMD64 v2 planner separates D: host evidence from C: guest workload paths.
The pure watchdog keeps active deadlines across `W`, validates event payloads
before state advancement, and emits due force on a correlated late graceful
acknowledgment without crediting it. At the inclusive unknown cutoff, even
valid acknowledgments or exit proof cannot override `StopUnknown`. The planner
still blocks execution; no live adapter or capture-bound calibration was tested.

Used `Invoke-CtsReliabilityTests.ps1 -Edition pwsh,powershell -ExcludeLive`
with exact `-Path` selectors and no `-IncludeShare`, from a Windows PowerShell
5.1 parent with the installed module path prepended for the child processes.
Pester 6.2.0 ran in PowerShell 7.6.11 and Windows PowerShell 5.1.26736.16002.
The exact rejected round-two watchdog with round-three tests returned **24
passed / 6 failed per edition**: two valid acknowledgments were wrongly
rejected at force, and four malformed payloads were wrongly accepted at the
unknown cutoff. The corrected selection returned **80/80 passed per edition**:
30 watchdog, 37 scenario planner, and 13 scenario tests. Both runs excluded
`Live` and `Share`; this was not the full suite.

Evidence in the session artifacts under `g1b-offline-validation`:
`BeforeStopR3\20261215T174716Z`, `AfterStopR3\20261215T174816Z`,
`pin-stop-r3-20261215T174815866Z.json`, and `review-input-r3\pin.json`.
Pinned base: `e306d4e91e6a46c40639334328267e596d3f6511`; scoped tracked Git
diff hash: `4cba2be9bc531cf632e154790523936f7f6f0d41`. The pin separately
records all six raw SHA-256 values, including the three untracked files.

Vault verified the before/after evidence and closed VLT-003 and
BH-G1B-R2-01. VLT-001/002 and BH-G1B-R1-01/02/03 remained closed;
BH-G1B-R1-04 was withdrawn. No new bug-hunter candidates were reported.
The independent SDL review and built-in static security scan passed with
no confirmed vulnerabilities in scope. Agency Review was not run:
`agency plugin list` did not show the required plugin (CLI `2026.12.11.10`).

The finite IPv4 pilot is a separate, blocked draft in the session artifacts.
No VM contact, traffic, binary execution, settings changes, staging, commit,
or push occurred during the offline batch.

## 2026-12-14 - Post-restart network and clock baseline

The operator authorized the read-only post-restart verification stage. Ran
from `TestScripts\Reliability` at
`e306d4e91e6a46c40639334328267e596d3f6511`. Both running VM IDs matched the
ownership journal before PowerShell Direct guest access.

```powershell
$lab = 'D:\ctsReliability\lab.v1.json'
$out = 'D:\ctsReliability\validation\post-restart-20261215T0201449442467Z'
.\Set-CtsTestNetwork.ps1 -AddressFamily IPv4 -Verify -LabDefinitionPath $lab -EvidencePath "$out\network-ipv4.json"
.\Set-CtsTestNetwork.ps1 -AddressFamily IPv6 -Verify -LabDefinitionPath $lab -EvidencePath "$out\network-ipv6.json"
.\Set-CtsGuestClock.ps1 -PreTrafficCheck -ToleranceMilliseconds 1000 -LabDefinitionPath $lab -EvidencePath "$out\clock-baseline.json"
```

Both address families returned `Ready`, `Isolated`, and bidirectionally
`Reachable` on the Private test switch. Management reachability passed on the
Internal switch. Off-lab route lookups found no route without sending
off-lab packets; this does not establish absence of host-mediated relays.

Clock status was `Ready` with no warnings. Verified guest `ctsRel-A` reported
**-10.445 ms** relative to the host (65 ms uncertainty); `ctsRel-B` reported
**+1.388 ms** (67 ms uncertainty). The host reported `Local CMOS Clock`,
unsynchronized. That was diagnostic only; the result does not establish
external UTC accuracy or replace the clock check at actual pilot release.

| Evidence in `$out` | SHA-256 |
| --- | --- |
| `identity.json` | `D9B79CB94C4062167D5C460FCF48D07D4896BA0FB98A80CCD4A71342B12BA6B0` |
| `network-ipv4.json` | `71B713185977366D49F77FCFB1567529D32BD2D37259E33B746586BF7784ED13` |
| `network-ipv6.json` | `F5ECDF01A953B27417EFB0583BD8AF4EE1FC1BCA095A5344A303BB6C725E1AE9` |
| `clock-baseline.json` | `D0269C4ADA34D017743AFE8679E8EACC58BC4C8DB110CEE6CD347C5F6408233B` |

No clock write, resync, settings change, checkpoint operation or workload
was performed by this verification. No pilot approval was granted.

## 2026-12-14 - Clock baseline final recheck correction

The final Hyper-V recheck now retains a completed burst, its raw candidates
and its warnings under the setup-pinned VM ID on failure. The target is
unverified, `passed` is false, and the result cannot release traffic. The
clock threshold, cleanup/persistence status and legacy behavior are unchanged.

The same `Clock.Tests.ps1 -ExcludeLive` selection ran with Pester 6.2.0 in
PowerShell 7.6.11 and Windows PowerShell 5.1.26736.16002. Both editions reported
**204 passed / 1 failed before**, **205 passed / 0 failed after**. The only
Before failure was the missing target record in the new three-VM final-recheck
regression. This round did not rerun the other test files or the full suite.

Evidence: `D:\ctsReliability\validation\clock-policy\tester-round4`,
`pin-20261215T010701153Z.json`, `Before\20261215T010702Z`,
`After\20261215T010838Z`. Source base `749d3b36800dbf38c15bd58bb09757905a6e59ea`;
six-file Git binary diff hash `3526de4e743f22b9dcd8afac9c6415ea2e102c82`.

Security-sdl and Vault passed; the built-in security scan reported no
vulnerabilities. VLT-004/BH-R3-001 closed. Vault verified that BH-R4-001
describes omitted derived topology-level freshness metrics on a result whose
final identity is unverified, not loss of required raw diagnostics or a
baseline contract violation. No confirmed bug-hunter candidates remain.
Agency Review was not run because its plugin was unavailable. No live lab
validation, clock changes, traffic, commit, or push was performed.

## 2026-12-14 - Clock baseline round-three correction and re-review

The grouped baseline-only correction preserves earlier completed bursts if a
later guest's burst fails, reports uncertain session rollback or teardown as
`Unknown`, and records warning-only final timing diagnostics after cleanup and
the first readiness write. A changed warning result triggers at most one
replacement. The inclusive 1000 ms comparison and legacy apply remain separate.

The same four offline test files ran before and after with Pester 6.2.0 on
PowerShell 7.6.11 and Windows PowerShell 5.1.26736.16002. Each edition reported
**316 passed / 10 failed before**, **325 passed / 1 failed after**. Nine new
cases failed before and passed after; two controls passed in both. After counts:
Clock 204/204, EntryScripts 56/56, PilotRunner 39/39, PilotCoordinator 26/27.
The same D: TestDrive versus C: guest guardian path fixture failed in both
revisions. Older intermittent `File.Replace` failures remain unexplained.

Evidence: `D:\ctsReliability\validation\clock-policy\tester-round3`,
`pin-20261215T005423393Z.json`, `Before\20261215T005423Z`,
`After\20261215T005649Z`. Source base `749d3b36800dbf38c15bd58bb09757905a6e59ea`;
six-file Git binary diff hash `b446a96d6990433dcd5280aa928c13dc1b2dfac6`.

Security-sdl passed; the built-in scan identified no vulnerabilities. Agency
Review was not run because the required plugin was unavailable. Vault closed
VLT-001 through VLT-003 and the original BH-R2-001 trigger. Vault blocked
VLT-004/BH-R3-001: when the final Hyper-V recheck fails, the current result is
non-dispatchable, but it drops the completed burst and warnings for that
target. The separately reported loss of an aborted setup observation and
timing changes during the bounded final evidence replacement were not contract
violations. No live verification, changes to clock settings, or traffic ran.

## 2026-12-14 - Clock baseline round-two recovery and re-review

The interrupted follow-up revision survived locally. The independent tester
corrected a regression assertion to compare UTC instants rather than the
edition-specific JSON timestamp representation. The finalized run used the
existing `Invoke-CtsReliabilityTests.ps1` with `-ExcludeLive`, the Clock,
EntryScripts, PilotRunner and PilotCoordinator test files, and D:-backed
scratch and output. A Windows PowerShell parent exposed the installed Pester
module to both children without an install or a persistent module-path change.

Both PowerShell 7.6.11 and Windows PowerShell 5.1.26736.16002 with Pester 6.2.0
reported **311 passed / 4 failed before** (round-one product plus the finalized
regressions) and **314 passed / 1 failed after**. The middle-only, last-only and
none-available candidate cases fail before and pass after. The first-only case
passes both. The unchanged D: TestDrive versus C: guest guardian path fixture
fails both; the combined selection is not entirely green. An earlier attempt
with the old assertion also observed one legacy drift-test timing failure;
the finalized selection did not reproduce it. This does not resolve the older
intermittent `File.Replace` failure.

Evidence: `D:\ctsReliability\validation\clock-policy\tester-round2`,
`pin-20261215T001517804Z.json`, `Before\20261215T001538Z`,
`After\20261215T001801Z`. Source base `749d3b36800dbf38c15bd58bb09757905a6e59ea`;
six-file Git binary diff hash `05f7f5e382189d4785ba442612b141f68f219b65`.

The built-in security scan reported no confirmed vulnerability. Security-sdl
passed the static gate after completing previously missing coverage. Agency
Review was not run: the required plugin was not available. Vault closed
VLT-001/BH-R1-001, but blocked on VLT-002/BH-R2-002 (uncertain session cleanup
status, including setup rollback), VLT-003/BH-R2-003 (final age/drift timing
warnings), and BH-R2-001 (loss of earlier guest evidence after a later guest
fails). These are evidence-contract defects, not confirmed traffic bypasses.
No live clock or network check, clock write, resync, or workload was performed
for this revision.

## 2026-12-14 - Clock baseline policy supersession

Keith Horton approved the read-only **1000 ms reported-offset baseline**:
compare absolute offset without conservative uncertainty; transient timing
inconsistency and unavailable measurement warn, but unavailable must not be
reported as aligned. A confirmed offset above 1000 ms remains a policy block.
Healthy external NTP is not required for isolated-lab deployment or management.
Age/span, monotonic and drift diagnostics must not recreate the old precision
barrier. Identity, guest configuration, transport and atomic evidence-write
failure semantics, and legacy apply/claim protections, remain in force.
See [current policy](../deliverables/clock-alignment.md#validation-only-workflow).

This supersedes the earlier baseline requirements and resync-wrapper proposal,
not the recorded outcomes below. Earlier passes/failures are not reclassified.
Implementation and validation results will be recorded separately; this
decision alone is not a new successful observation or workload authorization.

## 2026-12-14 - Clock baseline implementation and focused validation

Implemented on `docs/windows-networking-reliability-plan`, base
`749d3b36800dbf38c15bd58bb09757905a6e59ea`, without committing or switching.
The planless entry check and finite-pilot release explicitly select
`Baseline`/1000 ms. Direct module callers must select `-Policy Baseline`;
the default and plan-bound/apply operations remain `Legacy`.
The result distinguishes `ReadyWithWarnings`, unavailable timing with null
offset/pass fields, confirmed out-of-tolerance blocking, and Unknown write
failures. Independent verified VM/guest identity evidence remains required even
without usable timing. Raw timing candidates are retained.

An independent tester authored the regression changes. Final focused results
were identical in PowerShell **7.6.11** and Windows PowerShell
**5.1.26736.16002**, using existing Pester **6.2.0**:

| Selection | Before (base product + new tests) | After |
| --- | --- | --- |
| Combined four files | 294 passed, 14 failed | 307 passed, 1 failed |
| `Clock.Tests.ps1` after | — | 189/189 passed |
| `EntryScripts.Tests.ps1` after | — | 53/53 passed |
| `PilotRunner.Tests.ps1` after | — | 39/39 passed |
| `PilotCoordinator.Tests.ps1` after | — | 26/27 passed |

Thirteen discriminating regression failures became passes. The remaining
failure occurred both before and after: the unchanged coordinator matching-path
layout fixture places its TestDrive on D:, while guest layout validation
requires C:. It was not suppressed or fixed as part of this clock change.
This is a focused result, **not an entirely green suite or a full-suite rerun**.
It also does not explain the earlier intermittent `File.Replace` failure.

Final evidence:
`D:\ctsReliability\validation\clock-policy\tester\Before\20261214T232711Z`
and `...\After\20261214T232909Z`; `final-pin.json` in their parent pins loaded
source/test hashes. The evidence helpers invoke the existing test runner with
`-ExcludeLive`, the four combined `-Path` selectors, both `-Edition` values and
D:-backed `-OutputDirectory`/TEMP/TMP. The first raw evidence rounds are retained:
their additional new-test failure was an overly strict external-health status
assertion, corrected to verify accepted readiness and retained Unavailable
diagnostics. The final before fixture also avoids failing merely because the
old API lacks the new Policy parameter.

Both-edition parser checks of the three changed product scripts and
`git diff --check` passed. No live clock check, resync, clock write, VM or host
configuration change, trace, workload, package installation, commit or push was
performed for this policy implementation. Required independent reviews are
reported separately in the implementation handoff, not inferred from tests.

First stable review round: bug-hunter and Vault independently identified the
same **Medium** correctness/evidence defect (BH-R1-001/VLT-001). Candidate-array
attachment inside selection could be bypassed by `continue`, losing rejected
raw samples and warnings when only a non-first sample was usable. A different
implementation worker owns the correction; the tester adds permutation and
real-file persistence coverage and corrects a standalone routing fixture to use
1000 ms. No security vulnerability was reported by the built-in security scan.
Security-sdl was **INCONCLUSIVE** because its first review did not finish full
source coverage, not because of a confirmed security defect. Agency Review was
**not run**: CLI `2026.12.11.10` is installed, but the required review plugin and
guideline configuration are absent; no installation was authorized/performed.
These are not passing gates. The corrected frozen diff requires re-review.

## 2026-12-14 - Relative clock alignment measurement

The operator asked how closely the host and guests can align before
considering a change to the 100 ms goal. The prior readiness failures
stopped at host NTP health before measuring guests; they did not establish
that guest offsets exceeded 100 ms.

The existing read-only `Get-CtsGuestClockPlan -Definition <D-drive definition>
-ToleranceMilliseconds 100` API collected diagnostic observations without
requiring healthy external synchronization. Its normal best-of-three
selection, timestamp-consistency checks, guest time-source verification and
uncertainty calculation were retained. No readiness gate was mocked,
changed or declared passed, no clocks were set, and no new resync or
ctsTraffic workload was run.

Ten rounds were planned. Nine complete rounds produced these selected
observations over approximately 94 seconds:

| Guest | Valid selected observations | Estimated guest-minus-host offset range (ms) | Median offset (ms) | Uncertainty range (ms) | Largest absolute offset plus uncertainty (ms) |
| --- | --- | --- | --- | --- | --- |
| ctsRel-A | 9 | -5.461 to +1.691 | -0.053 | 64 to 69 | 72.461 |
| ctsRel-B | 9 | -10.437 to +2.677 | -2.411 | 65 to 69 | 78.437 |

The tenth round threw "Clock sample timestamps are inconsistent; offset is
unknown." Collection stopped at that failure, without retries or replacement
samples. No bound is claimed for that round, and its origin was not
established. Each valid row reflects the best of three exchanges for its
guest, not every exchange or a simultaneous guest-to-guest measurement.

All 18 valid selected observations satisfied the existing **host-relative**
100 ms numerical comparison, including the conservative uncertainty budget.
The offset estimates themselves were within approximately 11 ms of the
host. That is evidence that 100 ms relative alignment is feasible in this
short observation window, not proof of sustained accuracy under workload,
sub-millisecond actual error, guest-to-guest 100 ms accuracy, or accuracy
against external UTC. Host synchronization still reported Unsynchronized;
the actual pre-traffic gate remains blocked.

Raw per-round plans and `relative-clock-summary.json` are under
`D:\ctsReliability\validation\relative-clock`. The summary explicitly records
`diagnosticOnly: true`, `workloadApproval: false`, nine completed plans and
the rejected tenth round. No tolerance or goal was changed.

## 2026-12-14 - Fresh D-drive lab provisioning and verification

The operator selected a fresh lab on the current host and approved the
existing two-VM configuration, with **all host lab storage on D:** rather
than C:. The official ISO URL, published SHA-256 and debugger source were
supplied privately; no token or internal source path is recorded here.
A host-local definition was created at `D:\ctsReliability\lab.v1.json`.
Every setup invocation below supplied that definition explicitly. The
operator stored a new guest credential through the credential entry script.

Media results:

- ISO: `D:\ctsReliability\iso\win11-amd64.iso`, 9,047,330,816 bytes;
  verified SHA-256
  `BD4307DF32BC8AF33B39CCECB1174AEB345386630F89A2B86C7A4E36B55EA650`.
- Debugger: cached under `D:\ctsReliability\cache\dbg`, AMD64 MSI
  `10.0.29708.1000`; Authenticode status Valid, Microsoft publisher.
- Golden image: `D:\ctsReliability\vhdx\golden-win11-amd64.vhdx`,
  16,244,539,392 bytes, read-only, `Test-VHD` True; Windows 11 Pro AMD64
  `10.0.26300.9457`, image index 6. VHDX SHA-256:
  `F386CF2686B8B9B8778933A17EF1032BCD785C6E718127DCBB54ECD27E635BB3`.

The existing scripts were exercised, not replaced with manual provisioning:

```powershell
.\TestScripts\Reliability\New-CtsGoldenImage.ps1 -LabDefinitionPath D:\ctsReliability\lab.v1.json -Apply -LogPath D:\ctsReliability\logs\golden-image\build.jsonl
.\TestScripts\Reliability\Invoke-CtsLabProvision.ps1 -LabDefinitionPath D:\ctsReliability\lab.v1.json -Apply
.\TestScripts\Reliability\Invoke-CtsLabProvision.ps1 -LabDefinitionPath D:\ctsReliability\lab.v1.json
```

Golden-image and provisioning invocations used process-local TEMP/TMP under
`D:\ctsReliability\scratch`. Caller-side DISM parameter defaults were also
supplied during image creation, but the expected D: DISM logs were not
created: the Windows-managed `C:\Windows\Logs\DISM\dism.log` was updated at
the image-apply time. This does not satisfy complete tool-log redirection;
explicit parameter plumbing remains a follow-up. No host
`C:\ctsReliability` directory was created. Shared Windows logs were not
removed or moved.

Provisioning completed successfully. Evidence directory:
`D:\ctsReliability\lab\provision-20261214T222445Z`.
Both VMs are running with 4 vCPU, static 8 GiB and Secure Boot On.
Each guest was configured, received the debugger, restarted once, verified
and given a recorded `ctsReliability-clean` checkpoint.

| VM | VM ID | Clean checkpoint ID |
| --- | --- | --- |
| ctsRel-A | `3fdb0afb-69cf-4bbd-833b-a328ae0d0ab6` | `ec8bbac1-9304-4b45-bdde-b9a5d89eeb79` |
| ctsRel-B | `a9b62da3-ae29-410e-933f-3ab8d32754cc` | `fdc1cb45-4de6-4605-9060-b8de8a804d38` |

Fresh read-only verification:

| Check | Result | Evidence under `D:\ctsReliability` |
| --- | --- | --- |
| Provisioning idempotence | Unblocked; 9 Keep, 0 Create, 0 Drift, 0 Collision | `lab\fresh-provision-idempotence.json` |
| Guest configuration | 19/19 Compliant on each guest | `lab\fresh-verify-ctsRel-A.json`, `lab\fresh-verify-ctsRel-B.json` |
| Unrelated resources | All pre-existing VM/switch IDs retained | `validation\fresh-lab\host-resource-audit.json` |
| Snapshot | Complete; schema and manifest/hash checks pass | `snapshots`, capture timestamp `20261214T223146Z` |
| IPv4 isolation/readiness/reachability | Ready, Isolated, both directions Reachable | `validation\fresh-lab\network-IPv4-20261214T224108172Z.json` |
| IPv6 isolation/readiness/reachability | Ready, Isolated, both directions Reachable | `validation\fresh-lab\network-IPv6-20261214T224124209Z.json` |
| Initial standalone 100 ms clock gate | Blocked before guest sampling: host Local CMOS Clock | `validation\fresh-lab\clock-100ms-20261214T224153457Z.json` |
| Clock gate after one approved host resync | Blocked: unhealthy host synchronization | `validation\fresh-lab\clock-after-resync-20261214T224400696Z.json` |

Network verification used `Set-CtsTestNetwork.ps1 -Verify`, separately for
IPv4 and IPv6, with the D: definition and new evidence files. It applied no
network changes and performed only the documented route/management/ICMP
reachability checks, not a ctsTraffic workload.

The operator explicitly approved one `w32tm /resync /rediscover` against the
already configured `time.windows.com,0x9` peer. The command reported
"The computer did not resync because no time data was available."
Its exit code was 0, which was not treated as proof of success.
Subsequent read-only evidence named the peer and a recent sample but still
showed leap indicator 3, stratum 0, state Unset and last sync error 1.
The host remains untrusted for the 100 ms gate. No peer/service settings
were changed, and no retry was performed.

Separately, later offline Clock-only runs with D: scratch passed 171/171 in
both editions; selected apply cases passed 7/7 in each. Earlier real atomic
replacement failures remain unexplained, so these passes do not clear
intermittency. There was no product/test patch. Diagnostic artifacts live
under `validation\clock-fix`; the source-probe helper has an unresolved
diagnostic error-handler finding, not a confirmed product vulnerability.
The diagnostic security scan reported no vulnerability candidates, while
broader SDL/Vault review remained incomplete or blocked. No system-wide WPR
trace started. That investigation did not modify the provisioning code and
was not used as a claim of workload readiness.

No ctsTraffic workload, deliberate crash, checkpoint restore, legacy guest
clock apply or source-code change occurred. Further host time remediation,
system-wide tracing and actual workload execution remain separately gated.

## 2026-12-14 - Documentation assessment and non-live checks

Source revision: `749d3b36800dbf38c15bd58bb09757905a6e59ea`.
All 32 tracked/nonignored Markdown documents were examined. The current
execution host differs from the reference lab host in STATUS; none of the
lab root, local configuration, ownership journal, golden image or
`ctsRel-*` VMs/switches is present here. Historical approvals were not reused.

The existing test runner was used with `-ExcludeLive`, with results written
outside the repository to this Copilot session's `files` directory:

| Scope | PowerShell | Pester | Passed | Failed | Skipped | Not run | Evidence directory relative to session files |
| --- | --- | --- | --- | --- | --- | --- | --- |
| All 53 test files | 7.6.11 | 6.2.0 | 1463 | 1 | 1 | 25 | `cts-tests\20261214T213502Z` |
| Clock-only recheck | 7.6.11 | 6.2.0 | 169 | 2 | 0 | 0 | `cts-clock-recheck\20261214T214203Z` |
| All 53 test files | 5.1.26736.16002 | 6.2.0 | 1463 | 1 | 1 | 25 | `cts-tests-winps-local\20261214T214249Z` |

Commands (from the repository root, with `<session-files>` expanded to the
session's artifact directory):

```powershell
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1 -ExcludeLive -OutputDirectory <session-files>\cts-tests
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1 -Edition pwsh -ExcludeLive -Path .\TestScripts\Reliability\Tests\Clock.Tests.ps1 -OutputDirectory <session-files>\cts-clock-recheck
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1 -Edition powershell -ExcludeLive -OutputDirectory <session-files>\cts-tests-winps-local
```

Windows PowerShell initially could not discover Pester 5 or later. An
existing Pester 6.2.0 installation loaded successfully by absolute manifest
path. For the completed Windows PowerShell run, its module-parent directory
was prepended to `PSModulePath` inside a Windows PowerShell parent process
before invoking the runner; setting it only in the PowerShell 7 parent did
not make the nested Windows PowerShell runner discover the module. No
machine-wide module path, repository registration or installation was
changed. A session-local Pester 5.7.1 restore from the configured Microsoft
feed failed; no replacement package was installed.

The PowerShell 7 full-suite failure was
`Pre-traffic readiness over a sample burst.blocks an accumulated burst of 5 guests that 2 guests complete in time (2 guests)`:
`Write-CtsClockEvidence` failed at `Clock.ps1:1282` with
`File.Replace`: "Unable to remove the file to be replaced." The clock-only
recheck also failed that scenario and
`blocks a burst time source change and closes every opened session`, with
the same replacement error. The Windows PowerShell full-suite failure was
`UTC clock plan and apply safeguards.handles successful apply evidence safely`,
which returned `Unknown` instead of `Ready`; its underlying cause is
unresolved. A separate 100-replacement probe in session-local temporary
files passed; this does not explain or clear the clock failures. No source
fix was attempted. The baseline is not green.

Selected non-live cases passed in both full-suite runs: golden image
21, provisioning 66, guest configuration 109 (1 excluded live case),
lab/topology 67 and test network 177. All 118 tracked PowerShell files
parsed without syntax errors in both editions.

Read-only entry-point checks:

```powershell
.\TestScripts\Reliability\Invoke-CtsLabProvision.ps1
.\TestScripts\Reliability\New-CtsGoldenImage.ps1
```

The provisioning plan in both editions reported nine `Create` items,
zero `Keep`, `Drift` or `Collision`, and blocked on the missing golden image.
It proposed the Internal management switch, Private AB switch, host
management address, two disks, two VMs and two clean checkpoints.
Golden-image planning stopped because no ISO is cached. Evidence:
`cts-provision-plan.json` and `cts-plan-only-state.json` in session files,
session `b136e26d-08bd-4a48-8be0-b016ddf2a9cf`.

VM/switch IDs and lab-root presence were unchanged across planning. No
`-Apply`, live-tagged tests, guest operations, checkpoint restores, host
configuration changes or ctsTraffic workload were run. Live image creation,
provisioning, configuration, per-family isolation and clock validation on
the selected target host remain unverified by this session.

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
