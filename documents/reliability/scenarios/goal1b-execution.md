# G1B-CLEAN-BASELINE — Execution Proposal (watchdog, stop, runner slice, clock gate)

Status: **Design record for the G1B example fixture; the original offline-only
slice has been implemented and run.** The 100-minute watchdog and bounded stop
design were approved on 2026-12-14. The live series runner and its adapter
exist (`TestScripts\Reliability\src\G1bLiveSeriesAdapter.ps1`:
`Invoke-CtsG1bLiveSeries`, `Invoke-CtsG1bLiveFailureCleanupRehearsal`, the
server/client/sampler/stop/closeout helpers) and were exercised on the AMD64
2-VM IPv4 lab; current state and evidence are in [STATUS](../STATUS.md) and
the [completion roadmap](../completion-roadmap.md) (Steps 4-5), not in this
document. Wording below such as "proposed", "not implemented" or "offline
model" describes the design as it was first written and is historical unless
a section says otherwise. No approval here authorizes lab contact or traffic;
each live run needs its own approval. The document describes how to reach **one live example-scenario series** to
prove the infrastructure (the series definition is archived in
[goal1b-calibration](goal1b-calibration.md#characterization-run-set); that
document is a shakedown record, not a gate). It adds no threshold and no
verdict. The G1B-specific runner and adapter described here are fixtures for
the planned generic live runner/driver; the architecture pin is described once, in
[roadmap Step 7](../completion-roadmap.md#delivery-order-and-exit-gates). The workload, `S0`-`S5` and quiescence
definitions stay as in [the scenario](goal1b-clean-baseline.md) and
[leak detection](../leak-detection.md).

Evidence read for this proposal: `ScenarioPlan.ps1`, `PilotRunner.ps1`,
`PilotCoordinator.ps1`, `Clock.ps1`, `INTERNALS.md`, `README.md`,
[STATUS](../STATUS.md), [clock alignment](../deliverables/clock-alignment.md)
and `ctsTraffic.cpp` (`wmain`, `CtrlBreakHandlerRoutine`).

## 1. Persistent-server watchdog (offline model)

### What the plan's 62 minutes is, and is not

`timingSubtotalMs = 2 x 60000 + 6 x (300000 + 300000) = 3,720,000 ms`
(62 min): the idle-noise span, six client caps and six quiescence caps. It
omits listener startup, client dispatch/exit confirmation, snapshot capture,
stop and margin. It is a lower bound on server lifetime, **not** a watchdog.

### Derivation (all times worst-case, from server start)

| Component | Basis | Arithmetic | Seconds |
| --- | --- | --- | --- |
| Server startup and listener readiness | Existing worker `StartupTimeoutSeconds` (30 s) | 1 x 30 | 30 |
| Idle noise-floor spacing | 3 snapshots, 60,000 ms apart = 2 intervals | 2 x 60 | 120 |
| Client slots (1 warm-up + 5 measured) | Per slot: cap 300 s + 30 s startup + 30 s exit margin (the coordinator's own client allowance) | 6 x (300 + 30 + 30) | 2,160 |
| Quiescence waits | Bounded at 300 s each by the leak-detection gate | 6 x 300 | 1,800 |
| Snapshot capture points | 3 noise + `S0`-`S5` = 9 points; per point 2 VMs sequentially at 60 s each (the default guest-operation timeout used by `Test-CtsGuestClock`; **not a measured capture time**) | 9 x 2 x 60 | 1,080 |
| **Worst-case work** | | 30 + 120 + 2,160 + 1,800 + 1,080 | **5,190** (86.5 min) |
| Stop grace | 30 s graceful wait + 30 s forced stop (section 2) | 30 + 30 | 60 |
| **Worst-case through stop** | | 5,190 + 60 | **5,250** (87.5 min) |
| Margin | Finite pilot ratio is 810,000 / 720,000 = 1.125 (12.5%); 12.5% of 5,190 = 649 s. Round the total up to a whole 100 minutes | 6,000 - 5,250 = 750 >= 649 | 750 |
| **Proposed watchdog `W`** | | | **6,000** (`6,000,000 ms`, 100 min) |

`W` is 1.61x the 3,720 s subtotal (6,000 / 3,720). The final post-cooldown
snapshot happens after the stop and is outside `W`. The clock gate and
preflight run before the server is released and are outside `W`. All captured
numbers are provisional: series 1 records real capture and stop times so
later series (and the scenario version) can tighten them; `W` is never
loosened to hide a hang.

### Who starts and enforces it

Three independent layers; each is bounded and each leaves evidence.

1. **In-process cap (graceful):** the persistent server gets
   `-TimeLimit:6000000` (the pilot already uses a server `-TimeLimit` as its
   watchdog). `wmain` treats expiry as a normal end: it prints
   `Time-limit ... reached`, writes the final status and the historic summary,
   and exits with the error count. It is a **watchdog bound**, not the only
   route to a summary: in `ctsTraffic.cpp` the time limit only controls the
   timeout banner; the final status and historic statistics are printed after
   `broker->Wait` returns for any reason, and the console handler's
   `Shutdown` signals the same `CtrlCHandle` event the broker waits on
   (`ctsSocketBroker.cpp` `Wait`, `ctsConfig.cpp` `Shutdown`). So a delivered
   console break probably also reaches the summary, but that is source
   reading only: whether a break reaches a guardian-hosted child, and whether
   the summary is actually captured, are separate rehearsal questions (section
   2). The cap is what guarantees a bounded, normally graceful end if the
   runner cannot deliver a break. It changes the server argument vector, so the
   draft preset's exact `serverArguments` assertion changes and the scenario
   gets `scenarioVersion` 2.
2. **Host runner deadline (authoritative):** the G1B runner (new, on the host)
   owns a monotonic `Stopwatch` started at server launch (not wall clock; the
   clock gate does not detect later steps). Forced-stop deadline =
   `launch + W + 30 s`, so the in-process cap normally fires first and keeps
   its summary. The runner also applies a **budget gate** before each phase:
   it starts the next client only if `W` minus elapsed covers the remaining
   worst-case work **and** the 60 s stop reserve; otherwise it stops the series as
   `BudgetExhausted` rather than running into the expiry mid-iteration.
   Per-client deadline = client launch + 360 s (forced client stop at expiry).
3. **Dead-man:** the server runs under the existing guardian (kill-on-close
   job with heartbeat). If the runner dies or stops pulsing, heartbeat loss
   stops the child. The guardian has no lifetime cutoff of its own (see
   `INTERNALS.md`), so it is not the watchdog, only the backstop.

Note `Invoke-CtsPilotCoordinatedWorkers` checks the server cap only against
**one** client (`client + startup + 30 s`); it cannot validate six sequential
clients, so the G1B runner needs its own invariant: `W` exceeds the sum above.

### On expiry

Latch `WatchdogExpired` at `W` and admit no more workload. If a stop ladder is
already active, preserve its phase and deadlines. Otherwise let the in-process
cap act, issue a single forced-stop intent at or after `W + 30 s` if the
tracked process still has no exit proof, and report `StopUnknown` by
`W + 60 s` if exit remains unproven. At the cutoff it is too late to issue a
new intent. The offline model emits intents for the tracked server only; a
future adapter must validate ownership, enforce deadlines and handle any
running client separately. It must not replay intents from an older state.

An expired series is invalid even if exit is later proven. A future runner
must preserve post-abort evidence and logs, mark the series invalid, and never retry in the same run directory.

## 2. Server stop procedure (design; implemented in the live adapter)

### Normal end (after `S5` and its quiescence gate)

1. Confirm the last client exited, its exit code was recorded, and the final
   quiescence check and `S5` capture completed.
2. **Graceful request:** deliver a console break to the server process.
   `CtrlBreakHandlerRoutine` handles it and calls `Shutdown(Rude)`, which
   signals the event the broker waits on, so source reading suggests `wmain`
   continues to the final status and historic summary. Two separate
   questions remain **unverified** and are rehearsal items: whether a
   guardian-hosted child without a console receives the break, and whether
   the summary is actually captured in stdout on that path.
   Wait at most 30 s for exit.
3. **Forced stop** if still running: stop the tracked PID while its original
   handle is pinned (existing helper), then wait at most 30 s for exit.
4. If neither step proves exit, outcome `StopUnknown`: do not retry, do not
   start another series, and retain available evidence for offline analysis.
   No attending operator or backup is assumed. The future adapter must enforce
   the [unattended launch block and evidence policy](../remote-control-and-firewall.md#loss-of-monitoring-or-control).

### Stop outcomes and verification

| Outcome | Condition |
| --- | --- |
| `StoppedClean` | Exit proven after acknowledged graceful dispatch, exit code recorded, final summary present |
| `StoppedGraceful-NoSummary` | Exit proven after acknowledged graceful dispatch, summary absent |
| `StoppedForced` | Exit proven after acknowledged forced dispatch |
| `StoppedUnattributed` | Exit proven, but dispatch evidence does not establish a stop method |
| `StoppedBeforeForce` | Exit proven without an issued stop intent |
| `StopUnknown` | Exit unproven at the cutoff, or tracked identity lost; no retry |

A dispatched-request acknowledgment is not exit evidence, and a stop category
does not attest that the request caused the exit. A missing acknowledgment
alone does not suppress the next distinct step while identity remains pinned.

Verification, reusing existing pieces: the guardian completion receipt and
process handle show exit and exit code; the listener check
(`Assert-CtsPilotServerPortFree`-style, port 4444) shows 0 listeners; test-port
TCP connections are observed and the residual recorded; the final
post-cooldown snapshot (leak workflow step 6) is then taken and the reboot
anchors are rechecked. A series that ended in a `Stopped*` state other than
`StopUnknown` can still be **valid** only if every validity rule in the
archived calibration document holds; a forced stop after `S5` does not invalidate
data already captured, but the stop type is recorded.

### Logs and summaries

- Collect, with SHA-256 and verified host copy (existing closeout): server
  connection CSV, status CSV, stdout, stderr, command record, guardian
  receipts, plus the per-client set, WER and system dumps (originals kept).
- Partial files after a forced stop are retained and flagged `partial`.
- **Missing stays missing:** a summary that cannot be parsed
  (`Get-CtsTrafficTcpSummary`) is written as `summary: null`, status
  `missing`, with the reason. It is never `0` for connections or bytes. The
  server summary is cumulative over the whole series (one process lifetime),
  so per-iteration work comes from the client summaries and CSVs, and the
  server summary is only a cross-check. A missing server summary alone does
  not fail the series; a missing client summary makes that iteration's G1B-03
  evidence missing, as already defined.

## 3. Minimum slice to run ONE series (original design; implemented)

### What the finite pilot already does (`Invoke-CtsFinitePilotRun`)

Approval matching (`Test-CtsPilotApprovedPlan`), fresh-snapshot check, VM-ID
bound sessions, input/preflight review (`Test-CtsPilotRunReview`), capture
baselines (WER, system dump, reboot, crash context), server-port-free check,
exclusive run-directory reservation, before/after pool-tag capture, live
Windows Update recheck, pinned workers under guardians, server-then-client
coordination, reboot and crash peer-stop, the read-only 1000 ms baseline clock check at server
release (`BeforeServerDispatch`), and verified closeout including WER/system
dump collection. The live status of the integrated clock guard and of the finite pilot is
recorded in [STATUS](../STATUS.md) and the history, not here.

### Reuse vs new

| Need | Reuse | New / changed |
| --- | --- | --- |
| Approval, snapshot freshness, review, baselines, sessions, layout | Mostly reusable; they are pilot-shaped (`-FinitePilot`, `pilot-<token>` layout, one client spec) | A G1B approval bound to the resolved plan (run ID, snapshot and binary SHA-256, all seven argument vectors, `W`); review/layout variants for `baseline-<id>` |
| Guest launch, credentials, binary pin, guardian | Reusable (worker/guardian/process helpers; credential target `ctsReliability/guest`) | Split "start server once" from "run client N": the coordinator couples one server and one client |
| Server readiness, listener check | Reusable | Re-check listener before each client |
| Reboot and crash watchers, closeout, dump collection | Reusable | Run across the whole series, not one run |
| Clock gate | Planless `Test-CtsGuestClock -Policy Baseline -ToleranceMilliseconds 1000` | Warning/unavailable evidence follows the approved baseline (section 4); no host resync prerequisite |
| Pool-tag snapshots | `Get-CtsPoolTagSnapshot` | Full `S` bundle: pool totals, committed/available, handles, server-process private bytes/handles/threads, TCP states, cumulative work |
| Idle capture (3 x 60 s) | None | Monotonic scheduler plus capture of the same bundle |
| Warm-up and five clients | Client process spec/worker | Series state machine with six result slots and distinct paths (plan already provides slots) |
| Quiescence gate | `Get-CtsPilotLiveUpdate`-style guest probe pattern only | Evaluator: clients exited, no test-port connections other than listeners (including `TIME_WAIT`), CPU < 5% for 60 s, 300 s timeout, `not quiescent` marking |
| 5 s counter sampling (client and system) | None | Sampler start/stop with missing-sample counts |
| Watchdog, stop ladder, outcome states | Forced-stop helper, port check | Sections 1 and 2 |

### Implementation sequence (original plan; done on AMD64)

Each batch is independently testable offline with mocks, in both PowerShell
editions; no batch contacts the lab or starts a process on a guest.

1. **Timing and budget model (offline v2):** pure function deriving `W`, phase deadlines
   and the budget gate from the plan; scenario v2 with the server `-TimeLimit`;
   planner exposes watchdog/stop fields and splits the two blockers from
   `ExecutionUnsupported` (which remains). Tests: the arithmetic above,
   invariant failure when any term grows, budget-gate refusals.
2. **Clock baseline integration:** section 4 with mocked
   `Test-CtsGuestClock`. Tests: inclusive 1000 ms boundary, warning and
   unavailable evidence, confirmed excess blocking, and preserved identity and
   evidence-write failure handling. No automatic resync or retry.
3. **Snapshot and quiescence engine:** `S` bundle builder, idle scheduler,
   quiescence evaluator over fake sessions. Tests: missing is missing, timeout
   marks `not quiescent`, no CPU/connection data is never "quiescent".
4. **Server lifecycle controller:** the pure reducer models stop deadlines,
   intent and exit evidence. Start/readiness integration and the adapter to
   guardian/process helpers were added later in `G1bLiveSeriesAdapter.ps1`. Unknown start/stop must never
   be retried.
5. **Series orchestrator and result writer:** state machine over injected
   steps and a fake clock; failure injection (watchdog expiry, client
   overrun, non-quiescent, stop unknown, reboot). Plan-only by default;
   `-Apply` requires the approval object.
6. **Closeout and approval integration:** evidence manifest with SHA-256,
   `partial` and `missing` markers, approval object, documentation. Review
   gate (code and security review) before any live step.
7. **One approved live example series** (infrastructure proof), only after batches
   1-6 pass and the current live baseline clock result has been reviewed,
   including any warnings or unavailable alignment. Review its evidence
   before series 2-3 are requested separately.

Historical note: `ExecutionUnsupported` stays in the finite-pilot runner
(`PilotRunner.ps1`: `-Apply` is refused there); the G1B live series is run
through `Invoke-CtsG1bLiveSeries`. With `-Apply`, it and
`Invoke-CtsG1bLiveFailureCleanupRehearsal` require `-SnapshotBytes` (the
original `snapshot.json` bytes) and `-RunId` (the run you intend to execute),
and refuse an approval that does not match the re-derived plan. The rehearsal
always requires both. The threshold (`Acceptance`) blockers are not a completion gate:
thresholds are optional scenario-supplied inputs and nothing is calibrated now.

## 4. Clock baseline: approved 2026-12-14

The [current baseline policy](../deliverables/clock-alignment.md#validation-only-workflow)
supersedes the former 100 ms uncertainty/drift budget and proposed host
resync-with-retry wrapper. Healthy external NTP is not required for this
isolated lab. Do not implement that wrapper as a prerequisite.

At server release, run one read-only planless check at **1000 ms** with a new
evidence path. Compare the absolute reported offset only, without uncertainty
or drift additions. Current `Ready` or `ReadyWithWarnings` may release work after
the other gates pass. Preserve warnings and explicitly unavailable alignment;
unavailable is never a successful measurement. A confirmed offset over 1000 ms
blocks. Timing inconsistency, age/span or monotonic diagnostics must not revive
the earlier precision barrier. Identity, guest policy, transport and atomic
evidence-write failures remain blocking or Unknown as appropriate.

The legacy clock apply and its `Unknown` claim stay untouched. No host resync,
clock write, retry-until-pass or source/configuration change is authorized by
this baseline. A delayed release requires a fresh check and new evidence, not
replay of a saved result. This point-in-time check does not guarantee alignment
over the series. Proposed: an end-of-series read-only observation, retained as
evidence rather than retroactively relabeling missing start-time measurements.

## 5. Live-approval boundaries (policy)

Everything below needs **fresh Keith approval for that run** and is never
inherited from an earlier approval, a prior `Ready`, or a pilot approval.

| Action | Approval rule |
| --- | --- |
| Any lab contact (Hyper-V queries, PowerShell Direct, snapshot recapture) | Per run; read-only still counts |
| Recapture of the reference snapshot (planner needs a current one with the Application Verifier scan marker) | Separate approval, before the run is planned |
| Host `w32tm /resync` or time-source changes | Not required by baseline; separate explicit approval if ever requested |
| Starting the server or any client (traffic), including warm-up | Approval of exact argument vectors, binary SHA-256, new run directory, `W` and the stop policy; one series per approval |
| Forced stop and recovery | Pre-approved inside the run only for the watchdog/stop path; any restore, reboot, or checkpoint use is separate |
| Retrying an uncertain start or stop | Never automatic; fresh approval and a new run directory |
| Series 2, 3, and any extra run after an invalid series | Separate approval each, after the previous series' evidence is reviewed |
| Server stop rehearsal (Ctrl-Break behavior, summary on forced exit) | Separate approval (live process) |

## Decisions and remaining approvals

The offline approval covers `W = 6,000,000 ms`, the v2 server `-TimeLimit`,
and the graceful-then-bounded-forced stop design. The 60 s-per-VM capture
bound is provisional. The clock baseline uses the approved read-only 1000 ms
policy in section 4; no NTP settle bound or resync wrapper is needed.

Complete the remaining offline runner integration before requesting a live
stop rehearsal, including Ctrl-Break delivery and stdout summary collection.
Each rehearsal and characterization series needs separate live approval;
none is approved by the offline model or the standalone clock result.
