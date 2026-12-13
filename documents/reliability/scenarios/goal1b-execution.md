# G1B-CLEAN-BASELINE — Execution Proposal (watchdog, stop, runner slice, clock gate)

Status: **Proposed; nothing here is approved, implemented, or authorizes lab
contact or traffic**. It proposes how to clear the planner blockers
`ServerWatchdogUnresolved` and `ServerStopProcedureUnresolved` of
`Get-CtsG1bBaselinePlan` and how to reach **one live characterization series**
for the runs in [acceptance calibration](goal1b-calibration.md#characterization-run-set).
It adds no acceptance threshold. The workload, `S0`-`S5` and quiescence
definitions stay as in [the scenario](goal1b-clean-baseline.md) and
[leak detection](../leak-detection.md).

Evidence read for this proposal: `ScenarioPlan.ps1`, `PilotRunner.ps1`,
`PilotCoordinator.ps1`, `Clock.ps1`, `INTERNALS.md`, `README.md`,
[STATUS](../STATUS.md), [clock alignment](../deliverables/clock-alignment.md)
and `ctsTraffic.cpp` (`wmain`, `CtrlBreakHandlerRoutine`).

## 1. Persistent-server watchdog (Proposed)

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
   it starts the next client only if `W` minus elapsed is at least the
   remaining worst-case work; otherwise it stops the series as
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

1. Forced stop of the server (and any running client) via the tracked,
   handle-pinned PID. 2. Record `outcome: WatchdogExpired`, the elapsed
   time and phase. 3. Take a capture marked `post-abort` if the guest is
   reachable; do not attempt further iterations. 4. Collect all logs
   (section 2). 5. The series is **invalid** (never a pass, never a leak
   result), is retained and excluded from derivation. 6. No retry in the same
   run directory; a repeat is a new run with new approval.

## 2. Server stop procedure (Proposed)

### Normal end (after `S5` and its quiescence gate)

1. Confirm no client process is running and the last client exit code is
   recorded.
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
   start another series, retain the VMs untouched and escalate to the operator.

### Stop outcomes and verification

| Outcome | Condition |
| --- | --- |
| `StoppedClean` | Exit observed within the graceful wait, exit code recorded, final summary present |
| `StoppedGraceful-NoSummary` | Exit observed after the graceful request, summary absent |
| `StoppedForced` | Exit observed only after the forced stop (always `summary` missing unless it was already in stdout) |
| `StopUnknown` | No proof of exit; series cannot claim clean completion |

Verification, reusing existing pieces: the guardian completion receipt and
process handle show exit and exit code; the listener check
(`Assert-CtsPilotServerPortFree`-style, port 4444) shows 0 listeners; test-port
TCP connections are observed and the residual recorded; the final
post-cooldown snapshot (leak workflow step 5) is then taken and the reboot
anchors are rechecked. A series that ended in a `Stopped*` state other than
`StopUnknown` can still be **valid** only if every validity rule in the
calibration document holds; a forced stop after `S5` does not invalidate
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

## 3. Minimum slice to run ONE series (Proposed)

### What the finite pilot already does (`Invoke-CtsFinitePilotRun`)

Approval matching (`Test-CtsPilotApprovedPlan`), fresh-snapshot check, VM-ID
bound sessions, input/preflight review (`Test-CtsPilotRunReview`), capture
baselines (WER, system dump, reboot, crash context), server-port-free check,
exclusive run-directory reservation, before/after pool-tag capture, live
Windows Update recheck, pinned workers under guardians, server-then-client
coordination, reboot and crash peer-stop, the 100 ms clock gate at server
release (`BeforeServerDispatch`), and verified closeout including WER/system
dump collection. Per STATUS, the integrated clock guard has not passed live,
and the finite pilot has not run with it.

### Reuse vs new

| Need | Reuse | New / changed |
| --- | --- | --- |
| Approval, snapshot freshness, review, baselines, sessions, layout | Mostly reusable; they are pilot-shaped (`-FinitePilot`, `pilot-<token>` layout, one client spec) | A G1B approval bound to the resolved plan (run ID, snapshot and binary SHA-256, all seven argument vectors, `W`); review/layout variants for `baseline-<id>` |
| Guest launch, credentials, binary pin, guardian | Reusable (worker/guardian/process helpers; credential target `ctsReliability/guest`) | Split "start server once" from "run client N": the coordinator couples one server and one client |
| Server readiness, listener check | Reusable | Re-check listener before each client |
| Reboot and crash watchers, closeout, dump collection | Reusable | Run across the whole series, not one run |
| Clock gate | `Test-CtsGuestClock -ToleranceMilliseconds 100` | Host resync wrapper (section 4) |
| Pool-tag snapshots | `Get-CtsPoolTagSnapshot` | Full `S` bundle: pool totals, committed/available, handles, server-process private bytes/handles/threads, TCP states, cumulative work |
| Idle capture (3 x 60 s) | None | Monotonic scheduler plus capture of the same bundle |
| Warm-up and five clients | Client process spec/worker | Series state machine with six result slots and distinct paths (plan already provides slots) |
| Quiescence gate | `Get-CtsPilotLiveUpdate`-style guest probe pattern only | Evaluator: clients exited, no test-port connections other than listeners (including `TIME_WAIT`), CPU < 5% for 60 s, 300 s timeout, `not quiescent` marking |
| 5 s counter sampling (client and system) | None | Sampler start/stop with missing-sample counts |
| Watchdog, stop ladder, outcome states | Forced-stop helper, port check | Sections 1 and 2 |

### Proposed implementation sequence

Each batch is independently testable offline with mocks, in both PowerShell
editions; no batch contacts the lab or starts a process on a guest.

1. **Timing and budget model:** pure function deriving `W`, phase deadlines
   and the budget gate from the plan; scenario v2 with the server `-TimeLimit`;
   planner exposes watchdog/stop fields and splits the two blockers from
   `ExecutionUnsupported` (which remains). Tests: the arithmetic above,
   invariant failure when any term grows, budget-gate refusals.
2. **Clock gate wrapper:** section 4 with an injected `w32tm` runner and mocked
   `Test-CtsGuestClock`. Tests: attempt counting, settle, evidence per attempt,
   block after 3.
3. **Snapshot and quiescence engine:** `S` bundle builder, idle scheduler,
   quiescence evaluator over fake sessions. Tests: missing is missing, timeout
   marks `not quiescent`, no CPU/connection data is never "quiescent".
4. **Server lifecycle controller:** start once, readiness, watchdog, stop
   ladder and outcomes with mocked guardian/process helpers. Tests: each
   outcome, unknown start/stop never retried.
5. **Series orchestrator and result writer:** state machine over injected
   steps and a fake clock; failure injection (watchdog expiry, client
   overrun, non-quiescent, stop unknown, reboot). Plan-only by default;
   `-Apply` requires the approval object.
6. **Closeout and approval integration:** evidence manifest with SHA-256,
   `partial` and `missing` markers, approval object, documentation. Review
   gate (code and security review) before any live step.
7. **One approved live series** (characterization run 1), only after batches
   1-6 pass and the live clock gate has passed once. Review its evidence
   before series 2-3 are requested separately.

Remaining blocker after batch 6: `ExecutionUnsupported` clears only when the
runner exists; calibration blockers stay until approved values exist.

## 4. Clock gate: host guard implemented; resync wrapper pending

Why: the host's special poll interval is 16,384 s (4.55 h) while the guard
requires the last good sync age to be at most `min(2 x poll, 2048)` =
2,048 s. A sample is fresh only about 2,048 / 16,384 = 12.5% of the time, so
the gate will usually find the host stale. STATUS also records `Hold` about
12 minutes after a one-time resync. The read-only host guard now accepts
`Sync` or `Hold` on `time.windows.com,0x9` with error 0, a fresh sample, and
an absolute phase offset of at most 100 ms. It records the state, age,
offset and whether `Hold` was accepted.

The runner's resync-with-retry wrapper is **not implemented**. Before live
work, the planned automation (not the operator) runs up to **3 attempts**:

1. Record host `w32tm` source and verbose status (evidence for the attempt).
2. Run `w32tm /resync` on the host; record output and exit code.
3. Settle wait: poll host health (no `-RequireHealthy`) until the read-only
   guard reports healthy (`Sync` or accepted `Hold`), or the settle bound
   expires. The proposed bound of 120 s per attempt, polled every 10 s, has
   not been validated. Recommendation below.
4. If the host is healthy, run the read-only `Test-CtsGuestClock` check at
   100 ms with a new evidence path (evidence files are create-only), at the
   release barrier as today.
5. Pass only on a current `Ready`. Otherwise start the next attempt.

Rules: the guest threshold stays **100 ms** (`abs(offset) + uncertainty +
500 ppm x decision age`); it is never raised, skipped or retried silently. A
failure after 3 attempts **blocks the run**, with all attempt evidence kept
and the reason reported; no traffic is started. The legacy clock apply and its
`Unknown` claim stay untouched. The wrapper is only for the gate before the
server is released; a delay between `Ready` and release requires a fresh
attempt. Resync changes host time state, not configuration, but it is a host
action and is a live approval item (section 5). Limitation: the gate is
point-in-time; over a series of up to 100 min the 500 ppm model allows up to
500e-6 x 6,000 s = 3 s of relative drift. Proposed: an end-of-series
read-only clock sample (no resync) recorded as evidence only.

## 5. Live-approval boundaries (Proposed)

Everything below needs **fresh Keith approval for that run** and is never
inherited from an earlier approval, a prior `Ready`, or a pilot approval.

| Action | Approval rule |
| --- | --- |
| Any lab contact (Hyper-V queries, PowerShell Direct, snapshot recapture) | Per run; read-only still counts |
| Recapture of the reference snapshot (planner needs a current one with the Application Verifier scan marker) | Separate approval, before the run is planned |
| Host `w32tm /resync` (up to 3 attempts) | Named in the run approval, with the attempt cap |
| Starting the server or any client (traffic), including warm-up | Approval of exact argument vectors, binary SHA-256, new run directory, `W` and the stop policy; one series per approval |
| Forced stop and recovery | Pre-approved inside the run only for the watchdog/stop path; any restore, reboot, or checkpoint use is separate |
| Retrying an uncertain start or stop | Never automatic; fresh approval and a new run directory |
| Series 2, 3, and any extra run after an invalid series | Separate approval each, after the previous series' evidence is reviewed |
| Server stop rehearsal (Ctrl-Break behavior, summary on forced exit) | Separate approval (live process) |

## Decisions Keith must make

1. **Watchdog `W` = 6,000,000 ms.** Recommend approving the derivation and
   the three layers, with the 60 s-per-VM capture bound labelled
   provisional and revised after series 1.
2. **Add the server `-TimeLimit:W` and bump the scenario to v2.** Recommend
   yes: it gives an in-process watchdog bound with a graceful end and a
   normally printed summary, independent of whether a console break can be
   delivered to the guardian-hosted server (not the only path to a summary).
3. **Stop ladder and unverified Ctrl-Break.** Recommend accepting forced stop
   as a valid stop (summary `missing`, CSVs and stdout partial retained) and
   rehearsing the graceful request once, separately approved, before series 1.
4. **Clock settle bound.** Recommend an operator-attended read-only
   observation of time-to-healthy after one approved resync to fix the settle
   number; until then keep 120 s x 3 and accept that it may block.
5. **First slice order.** Recommend batches 1-6 offline first, then the first
   live step being a standalone clock gate pass, then series 1.
