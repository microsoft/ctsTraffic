# ctsIoPatternT refactor plan

## Current state and next action

**Proposal, not an implemented design.** Planning baseline: commit
`4468b8085b6ac58c531596216f10e812287174ea`, inspected 2026-12-06.
All project changes belong only in
`C:\Users\khorton\source\repos\ctsTraffic_refactor`.
No implementation, build, unit-test execution, or network testing has started.

The immediate deliverable is an opt-in, policy-composed `ctsIoPatternT` that
coexists with the legacy engine in one executable. Legacy remains the default
and the comparison baseline. Replacing or deleting the legacy implementation
is a later decision, not part of this milestone.

The [behavior contract](ctsIoPattern_BehaviorContract.md) required by the
[behavior-specification prerequisite](ctsIoPatternT_BehaviorSpecificationPlan.md)
is complete (source inspection only; nothing built or run), independently
challenged, and this roadmap is reconciled with it. Decided 2026-12-06: Q3
(map new internal errors to the existing external codes and text) and Q7
(TCP-first milestone; UDP stays legacy-only). Next: plan batch 1. The other
open questions are decided before the batches that depend on them (contract
§14). The contract owns recovered legacy behavior and policy
contracts; this document owns the proposed design,
implementation sequence, coverage requirements, and future product work.
The existing [architecture](ctsTraffic_Architecture.md) and
[code flow](ctsTraffic_CodeFlow.md) remain descriptions of the current product;
update their affected sections when implementation changes those facts.

## Architecture findings

The relevant flow is configuration -> broker -> socket state -> socket ->
pattern factory -> pattern task -> IO functor -> pattern completion.
The pattern decides **what** work to issue; SendRecv IOCP, ReadWrite IOCP,
and RIO decide **how** to execute it. Keep that boundary.

| Concern | Current owner and source |
| --- | --- |
| Pattern selection | `ctsTraffic\ctsIOPattern.cpp:97`, `ctsIoPattern::MakeIoPattern` |
| Per-connection ownership and ISB notifications | `ctsTraffic\ctsSocket.cpp:184`, `SetIoPattern` and `InitiateIsbNotification` (updates the ISB under the socket lock; never initiates IO); `ctsTraffic\ctsSocket.h`, `SocketReference` |
| Task orchestration and completion | `ctsTraffic\ctsIOPattern.cpp:251`, `InitiateIo`; `:364-534`, `CompleteIo` |
| Shared payload, receive buffers, RIO registrations | `ctsTraffic\ctsIOPattern.cpp`, `InitOnceIoPatternCallback`, `CreateRecvBuffers`, `CreateSendBuffers`, `CreateNewTask` |
| Byte budget, handshake, completion, shutdown | `ctsTraffic\ctsIOPatternState.hpp`, `ctsIoPatternState` |
| Payload direction, concurrency, segment switching | `ctsTraffic\ctsIOPattern.cpp`, Pull, Push, PushPull, and Duplex implementations |
| Rate and burst timing | Base `ctsIoPattern`: initialized in the constructor (`ctsTraffic\ctsIOPattern.cpp:221-223`), applied in `CreateNewTask` (`:589-675`). Only payload sends are paced. |
| Statistics, connection ID, TCP details | `ctsTraffic\ctsIOPattern.h`, `ctsIoPatternStatistics` |
| UDP framing and timers | `ctsTraffic\ctsIOPatternMediaStream.cpp`; MediaStream server implementation in `ctsIOPattern.cpp` |
| RIO capacity consumer | `ctsTraffic\ctsRioIocp.cpp:513`, `GetRioBufferIdCount` |
| Protocol-error classification | `ctsTraffic\ctsSocketState.cpp:222-245` (calls `IsProtocolError`); helpers on legacy `ctsIoPattern` |

Important starting constraints:

- `ctsIOPatternT.h` currently declares another `ctsIoPattern` and
  `ctsIoStatus` (`:28`, `:35`). The new protocol header also overlaps names from the legacy
  state/header, including enums and error constants. They cannot simply be
  included together in a coexistence translation unit.
- `ctsIOPatternT.h` is not compiled by any project, so its defects are
  latent: `InitiateIo` is declared but not defined (`:63`); it uses a
  nonexistent `current_bytes` (`:96`) and snake_case members (`:99`, `:117`);
  it names the wrong rate-policy type (`:132`); and it lacks `PrintTcpInfo`,
  `SetParent`, `SetIdealSendBacklog`, `GetRioBufferIdCount` and
  `IsProtocolError`. The shell does not implement the complete task lifecycle.
- All four buffer-policy specializations are empty
  (`ctsIOPatternBufferPolicy.hpp:38-72`). Allocation, task leasing,
  verification, control buffers, and RIO cleanup still need implementation.
  Legacy rules to reproduce: the shared send buffer is created once per
  process (`INIT_ONCE`); shared buffers with verification is a FAIL_FAST
  (`ctsIOPattern.cpp:226-228`); receive free-list exhaustion is a FAIL_FAST
  (`:716-718`); the RIO send-ID pool is sized `0x1000000 / minBuffer + 1`
  (`:61`); and `GetRioBufferIdCount` must be answerable before the first
  lease (`ctsRioIocp.cpp:513`).
- Legacy `CompleteIo` ordering (`ctsIOPattern.cpp:364-534`): capture whether
  the state was MoreIo (`:367`); return buffers and RIO IDs on every outcome;
  dispatch the action; update global byte counters, including control and UDP
  bytes (`:505-521`); call the derived `CompleteTaskBackToPattern` only for
  `NO_ERROR`, a non-None action and a captured MoreIo state; on completion,
  `UpdateLastError(NO_ERROR)` then `EndStatistics` (`:527-531`).
- Protocol and rate-limit policy unit-test projects already exist. These
  are useful starting assets, not evidence that the composed engine works.
  Client, Server, Duplex, and legacy state suites characterize the old engine.
- Actual legacy IO entry points rely on the caller holding the socket lock;
  `AcquireIoPatternLock` reacquires that same lock for callbacks. The draft
  template's private critical section (`ctsIOPatternT.h:126`, `m_cs`) would
  add a second lock with no defined order; batch 1 removes it. Do not copy the
  architecture document's broad locking description without reconciling source.
- The draft protocol policy differs from legacy state: MAXUINT-based error
  values (`ctsIOPatternProtocolPolicy.hpp:45-51` versus `ctsIOPattern.h:46-50`);
  `GetLastError` returns 0 while running (`:242`), losing the
  running-versus-succeeded distinction; no "DONE" content check (legacy
  compares it at `ctsIOPatternState.hpp:438`); UDP does not start in MoreIo
  (legacy `ctsIOPatternState.hpp:108-114`); the pended flag is cleared in
  different places (`:346`); server reset tolerance differs (`:422-440` versus
  legacy `ctsIOPatternState.hpp:276-283`); and it adds ZeroByteXfer and
  NoConnectionGuid concepts (`:365`, `:557`, `:660`).
- The draft rate policy uses a different algorithm
  (`ctsIOPatternRateLimitPolicy.hpp:70-115`). Legacy checks each quantum
  before adding bytes, skips idle quanta and carries over-budget bytes forward
  (`ctsIOPattern.cpp:589-675`). No draft implements burst.
- None of these differences is an accepted behavior change merely because it
  appears in a new header; see the contract's Q1 (open) and Q3 (decided:
  map to existing external codes).

## Proposed design

### One runtime boundary, compile-time internals

Extract a minimal common pattern interface. Keep legacy `ctsIoPattern` as the
legacy engine behind it; make `ctsIoPatternT` implement the same interface,
not inherit the legacy engine's buffers, protocol state, or pacing machinery.
Remove the duplicate interface declaration from the draft template header.

Use one shared `ctsIoStatus` definition in the extracted interface header.
Keep the existing legacy names intact; place the new protocol policy's
overlapping enums/constants/helpers in `ctsTraffic::details::pattern` and
qualify their uses in the new policy and its tests. Keep the existing public
policy class names where they do not collide. Translate internal policy errors
at the engine boundary rather than changing legacy status consumers.
The batch-1 compile check includes both header families and exercises the
legacy object through the common interface; constructing a working template
engine belongs to batch 4, not an artificial stub in batch 1.

The common contract must cover `InitiateIo`, `CompleteIo`, statistics and TCP
detail output, callback registration, last error, parent/lock association,
ideal-send-backlog updates, and RIO buffer-ID capacity. Preserve exception
contracts and the lifetime of every returned `ctsTask`.
Keep existing static legacy helpers available to their current tests; ensure
engine-independent error classification is shared by production consumers.

The socket holds the common interface. Its factory selects the engine, then
selects a concrete template composition once per connection. Virtual dispatch
is confined to this engine boundary, not added between individual policies.
Do not rename the entire legacy hierarchy just to make the new engine fit.

### Policy responsibilities

Treat these as composition responsibilities, not a requirement for a new file
or framework for every row. Extend the existing policy headers where they fit.

| Member/type | Sole responsibility | Explicitly not its responsibility |
| --- | --- | --- |
| `Stats` | Existing TCP/UDP statistics representation, sole owner of the connection identifier, start/end accounting | Selecting traffic direction or owning protocol state |
| Protocol policy | Client/server transport sequencing, total/in-flight/completed byte budget, terminal state, first-error rules | Buffer allocation, pacing, traffic direction |
| Traffic policy | Push/Pull direction, PushPull segments, Duplex directional budgets, receive slots, send backlog; non-mutating request, then `NotifyIssued(task)` after successful acquisition | Handshake, shutdown, payload verification |
| Buffer policy | Shared send payload, shared/private receive storage, control-message storage reserved at construction, role-carrying task leases and recycling, optional RIO registrations/capacity (including registering the connection-ID storage borrowed from `Stats`) | Protocol progress or transfer statistics |
| Verification policy | Real byte-pattern validation or a compile-time no-op; expected receive-pattern progress | Allocation mode or protocol framing validation |
| Pacing policy | No pacing, existing rate limiting, or existing burst delay | Timers/IO execution, protocol/control-message scheduling |

`ctsIoPatternT` coordinates these members: get the next protocol step, obtain
a non-mutating traffic request for payload work, acquire its buffer resources
with the task's role (payload, connection ID, completion message or FIN
receive), apply the selected pacing behavior, and then account for the issued
task: Traffic `NotifyIssued(task)` and Protocol `NotifyIssued(task)` with the
task actually built. Its length is `min(protocol remaining bytes, sampled
buffer size, traffic ceiling)`, which may be shorter than requested. No
acquisition means no traffic, pacing or offset state change. Control storage
is reserved at construction, so control acquisition cannot return
no-resource after the protocol has set its pended flag. The connection ID has
one owner, `Stats`; the buffer policy borrows it (and registers it under
RIO). Declare `Stats` before the buffer policy so RIO deregistration precedes
destruction of that storage (contract §4, §9). Completion validates
the result, updates the responsible policies/statistics, and returns resources
exactly once on every applicable success/error path.
Commit accounting only for a task that was actually acquired and issued; the
call order provides this, without a transaction framework.

Obligations recovered from legacy (contract §3, §6, §13):

- Pacing is applied by the IO model, not the pattern: only SendRecv and the
  UDP server honor `m_timeOffsetMilliseconds`; ReadWrite and RIO ignore it.
  Rate parity across all TCP models needs decision Q2.
- Burst is base-class logic today (`ctsIOPattern.cpp:221-222`, `:661`). The
  pacing policy row above owns it; it may be a separate burst policy type.
- The template must not add new ways to return None while no IO is
  outstanding and the pattern is still running; legacy records that as a
  `MAXINT` connection error (contract P3). Legacy itself reaches that state
  because it reduces the send backlog by the *completed* byte count
  (`ctsIOPattern.cpp:831`, `:884`, `:1074`; contract P4 and the worked example
  in contract §3). Before enabling Push, Pull or Duplex in the template, the
  user chooses a separately tested correction or a documented compatibility
  exception (decision Q4c). Parity comparisons need not reproduce the stall;
  the legacy failure is characterized separately.
- The exactly-once completion requirement depends on the IO executor. The
  SendRecv executor can lose a delayed task (P1) or drop it without
  `CompleteIo` when `SetTimer` throws (P1b). Executor repair is out of
  batch 1 and is a separate prerequisite before template delayed sends are
  enabled (decisions Q4a, Q4b).

Use concrete selected policy types consistently; do not make a template
parameter ambiguously mean a tag in one place and an instantiated policy in
another. Keep policy APIs narrow and validate supported compositions at compile
time. Avoid building a general-purpose policy registry.

Before policy implementation, batch 1 must write down the shared call contract:
construction inputs and member destruction order; traffic request shape and
issue notification; role-carrying buffer acquisition, no-resource result
(payload only) and lease identity; issue/accounting
commit point; completion validation and error ordering; resource return on
success, failure, or cancellation; statistics ownership; and callback/ISB
serialization. Give that same contract and observable failure cases to the
implementation and independent test authors. This is a design sketch, not
unused production skeleton code.

Select structural choices from resolved configuration: engine, transport/role,
traffic pattern, RIO versus ordinary buffers, receive allocation, verification,
and pacing. Disabled capabilities have no active implementation or resource
initialization in that composition; they are not merely hidden behind
per-task configuration checks. Only valid combinations are instantiated.
Runtime values remain runtime values. Preserve the existing sampling semantics
of randomized transfer sizes, buffer sizes, rate ranges, and shutdown choice;
do not accidentally resample a per-connection value or freeze a per-task one.
Legacy sampling points:

| Setting | Sampled | Source |
| --- | --- | --- |
| Transfer size | Once per pattern | `ctsIOPatternState.hpp:74` |
| Buffer size | Per task | `ctsIOPattern.cpp:559` |
| Rate | Once per pattern | `ctsIOPattern.cpp:223` |
| Shutdown type | At the "DONE" transition | `ctsIOPatternState.hpp:447` |
| Maximum and minimum buffer | Once per process | `ctsIOPattern.cpp:60-61` |

### Compatibility and lifetime invariants

- Preserve the wire format, connection-ID exchange, completion message,
  shutdown behavior, `ctsTask` representation, and IO-functor contracts.
  `None` means no task available now, not necessarily connection completion.
- Distinguish running, completed, and failed explicitly. A last-error value of
  zero alone is not proof of completion. Preserve first-error and benign
  late-completion behavior: `UpdateLastError` changes the error only while it
  is still `MAXINT` (`ctsIOPattern.h:344-365`); a late receive error is
  ignored (`ctsIOPattern.cpp:446-449`); a late non-receive completion after
  CompletedTransfer is a FAIL_FAST (`ctsIOPatternState.hpp:411-415`,
  `:484-488`), believed unreachable over TCP by construction (inference;
  decision Q5). Map new internal errors to the existing externally
  observed codes and text during the comparison milestone.
- Preserve the socket-owned serialization domain. Policies are called under
  that lock; callbacks use the same domain. Introduce no second pattern lock
  or callback lock inversion.
- Payload buffers, connection-ID storage, completion storage, and RIO
  registrations outlive every referencing task. Never concurrently reuse a
  RIO buffer ID. Deregister before freeing its backing storage, including
  partial-construction failure. Drain/cancel asynchronous activity before
  destroying its owners. Legacy exceptions to note, not copy: the UDP server
  never returns its connection-ID buffer (contract P7), and
  `m_rioConnectionId` points into a derived-class member destroyed before
  the base class (P9).
- No-verify still validates protocol framing and byte counts. Shared receive
  storage remains incompatible with data verification. Shared send payload
  does not remove the need for writable per-connection control storage.
- Preserve statistics start/end boundaries, payload versus control accounting,
  connection IDs, final error classification, and TCP-detail reporting.
  (The zero-byte rewrite in legacy `PrintStatistics` is dead code, contract
  P5; do not treat it as behavior to reproduce.)

### Opt-in and milestone scope

Proposed option: `-PatternEngine:legacy|template`, with `legacy` as default.
Parse and validate it in `ctsConfig`, show it in help and resolved settings,
and select the engine at the existing factory boundary. Do not overload
`-Pattern`, which already chooses traffic behavior. Reject unsupported template
combinations at startup with a clear error; never silently fall back.

The configuration matrix is constrained by existing startup validation, not
the Cartesian product of every option. Preserve those existing restrictions.

| Combination | Required behavior |
| --- | --- |
| Omitted engine option | Select legacy with existing defaults. |
| Template with UDP/MediaStream in the first milestone | Reject explicitly; keep explicit legacy UDP behavior unchanged. |
| Unimplemented template combination during staged delivery | Reject before creating connections; remove the rejection only when its implementation and tests land. |
| TCP data verification with `PrePostRecvs > 1` | Preserve existing rejection; do not broaden supported receive ordering as part of this refactor. |
| Shared receives with data verification | Invalid policy/configuration combination; normal CLI verification choices already select compatible buffer settings. |
| Rate limit together with burst delay | Preserve existing rejection. |
| Burst count without delay, delay without count, or zero burst values | Preserve existing rejection. |
| Positive rate yielding less than one byte per configured period | Preserve existing rejection. |
| Unknown engine value or pre-existing invalid protocol/pattern/IO option combination | Reject with a clear startup error. |

Source for existing restrictions: `ctsTraffic\ctsConfig.cpp`,
`ParseForIoPattern`, `ParseForRateLimit`, `ParseForShouldVerifyBuffers`, and
the validation in `Startup`, including the `PrePostRecvs` check.

Recommended first comparison milestone: **all four TCP patterns, both roles,
all three existing TCP IO models, verification/buffer modes, rate/burst modes,
and graceful/hard shutdown**. Stage delivery within that scope, but do not
call the TCP milestone complete while one of those supported configurations
is unimplemented. Because legacy ReadWrite and RIO do not apply send delays
(contract P2), rate/burst parity is defined only for SendRecv until decision
Q2 says whether those combinations are rejected, implemented, or left
matching legacy.

UDP MediaStream remains legacy-only in that first milestone, with template
selection explicitly rejected. Its timers, rendering/jitter, out-of-band tasks,
and different completion semantics merit a subsequent migration. This is a
proposed sequencing boundary, not a reduction of the eventual replacement goal.

## Implementation batches

Each row is a coherent, independently testable change scope; split a row
further if necessary to retain that property. Add tests alongside each batch,
not in one final testing phase. Product code and regression tests have different
authors; each code batch receives the applicable independent checks before
delivery. Do not use this planning document as authorization to run builds,
traffic, or mutate shared machines.

| Order | Change and primary files | Exit condition |
| --- | --- | --- |
| 1 | Extract the common interface/types, isolate names as specified above, record the policy call contract, and remove the draft template's private critical section in favor of the existing socket-lock association. Give the template the interface members it lacks (`PrintTcpInfo`, `SetParent`, `SetIdealSendBacklog`, `GetRioBufferIdCount`, `IsProtocolError`). Touch `ctsIOPattern.h`, `ctsIOPatternT.h`, `ctsIOPatternProtocolPolicy.hpp`, `ctsSocket.{h,cpp}`, affected factory/consumer/test declarations, and project entries as required. Legacy defects found in the contract are not fixed in this batch; in particular, repair of the SendRecv executor for the single-slot `SetTimer` overwrite (P1) and the `SetTimer` exception leak (P1b) is a separate prerequisite before template delayed sends (decisions Q4a, Q4b). | Both header families coexist in one translation unit; the executable and affected tests build; all existing behavior still routes to legacy and existing suites pass. The implementation and test authors have the same policy contract. No nonfunctional template option is exposed. |
| 2 | Finish and unit-test buffer/verification policies, including control storage and RIO ownership, in/alongside `ctsIOPatternBufferPolicy.hpp`. | Deterministic buffer/verification tests cover ownership and failure paths; production-supported policy combinations compile. |
| 3 | Align and complete protocol and pacing policies using the existing protocol/rate test projects; include burst behavior and preserve legacy error/timing contracts. | State transitions and pacing boundaries are covered, including cancellation/late completion and quantum edge cases. Any deliberate divergence is separated from the refactor and explicitly decided. |
| 4 | Compose the task lifecycle in `ctsIOPatternT.h` with the first TCP Push/Pull traffic specialization. Add the option, validation, help/settings, and factory dispatch in `ctsConfig.{h,cpp}` and the factory. Template rate/burst delayed sends on SendRecv stay rejected until the P1/P1b executor prerequisite is resolved (Q4a, Q4b); P4 handling (Q4c) is decided before Push/Pull is enabled. | A complete template TCP connection works through the production interface; supported combinations are explicit, others reject; deterministic legacy/template scenarios agree. Verify the socket-only locking path. Once authorized, run a bounded mixed-engine Push/Pull loopback smoke test in both peer directions before expanding to more traffic policies. Without it, live interoperability remains unverified. |
| 5 | Add PushPull and Duplex traffic policies, ISB-driven and fixed concurrency, and complete ordinary/RIO integration. | The entire proposed TCP milestone surface is available and has unit/integration coverage; legacy remains the default. |
| 6 | Automate the bounded comparison matrix, run authorized correctness/performance validation, and update architecture/code-flow/usage documentation. | The acceptance criteria below are demonstrated with identified binaries, configurations, commands, results, and remaining limitations. |

## Test and comparison strategy

Use the existing Visual Studio native C++ MSTest framework and
`ctsTraffic.sln`. Extend Client/Server/Duplex scenario coverage to run against
both factory choices without duplicating whole suites. Add focused buffer and
template-composition tests where existing projects do not own that behavior.
Keep existing legacy expectations intact.

| Layer | Required coverage |
| --- | --- |
| Header/composition | Include legacy and template headers together; instantiate each supported policy shape; exercise the common interface. Use counting policy types through the real template parameters to check orchestration and disabled calls; combine that with concrete no-op policy tests and registration counts from test fakes supplied through the existing `rioFunctions` function table to check actual selected resources. Those RIO fakes still need authoring. Do not equate fake-policy composition tests alone with production-policy coverage. |
| Buffers and verification | Shared/private storage; writable control buffers; payload offsets and wraparound; short receives; corruption; free-list exhaustion/recovery; distinct in-flight RIO IDs; exact recycling; registration failure partway through construction and cleanup order. |
| Protocol | Both TCP roles; connection ID and completion sizes; partial payload completions; no progress/early FIN; excess data; in-flight limits; graceful/hard shutdown; expected server reset cases; first error; completion after success/failure; running versus completed. Preserve UDP legacy regression coverage. |
| Traffic | Push/Pull role reversal; PushPull segment boundaries and partial segments; Duplex independent directional budgets and odd-total rounding; fixed preposts and ISB changes; legal pipelining/completion orders; no-task periods and resumption. Do not assume verified receive completions may be reordered without checking the existing contract. |
| Pacing | Existing fake QPC clock; no-op mode; before/at/after quantum boundaries; buffers larger than a quantum; long idle gaps; low rates and numeric bounds; burst count/delay; no pacing of receives or control tasks. Configuration tests verify rate/burst mutual exclusion. |
| Whole engine | Repeated initiate/complete scripts; success, transport failure, corruption, partial completion, teardown with work pending; statistics/error results; bounded constructor/allocation failure injection using existing APIs/fakes. Exercise callback reentry and ISB/completion overlap through existing socket APIs in a bounded integration fixture, with an external timeout to detect hangs; source-check that the template uses only the socket lock. A passing stress run is not proof of deadlock freedom, and no new lock-inspection seam is required. |
| Configuration | Default legacy; explicit choices; invalid values; unsupported combinations; reported selected engine; randomized settings sampled at the correct lifetime. |
| Live compatibility | Legacy/legacy, template/legacy, legacy/template, template/template peers; Push, Pull, PushPull, Duplex; SendRecv IOCP, ReadWrite IOCP, RIO; supported verification/allocation/pacing/shutdown/concurrency settings. |

For deterministic comparisons, give both engines equivalent resolved settings,
clock inputs, buffer-size sequences, payload bytes, and completion schedules.
Compare semantic task records: action, length, offsets, tracked/control role,
delay, terminal status, error, and counters. Normalize addresses, generated
GUIDs, opaque RIO ID values, and timestamps; separately assert their identity,
uniqueness, content, and lifetime requirements. Never compare raw pointer values.
Do not demand identical real-network completion ordering or timestamp values.

The legacy implementation is a compatibility oracle, not the only correctness
oracle. Policy tests also assert independent invariants so the refactor does
not merely reproduce an existing mistake. Record discrepancies explicitly;
keep unrelated fixes out of the refactor unless separately agreed.

Existing legacy tests do not cover nonzero rate or burst, PushPull, the
Duplex odd-total split, RIO and buffer leasing, or the MediaStream client
pattern; the statistics tests have a single `Default` case; and
`g_unitTestQpcTimeMs` is used only by the rate-policy test (contract §10).
Characterize those legacy behaviors before relying on them as a comparison
oracle. Also add bounded cases for: a second delayed send while a timer is
pending, a reset during RequestFin, a "DONE" message split across receives,
random shutdown sampling, and None returned with no IO outstanding. Parity
comparisons need not reproduce the P4 backlog stall; characterize that legacy
failure separately (decision Q4c).

Existing rate tests bind the simulated clock to
`ctl::ctTimer::g_unitTestQpcTimeMs`; reuse that mechanism instead of sleeping.
Keep test configuration isolated/reset between cases. Account for process-wide
`INIT_ONCE` legacy buffers when choosing fixture sizes and test-process layout.
Do not introduce a production abstraction solely for tests without a product
need or explicit approval.

For future authorized validation, build through the solution entry point,
starting with x64 Debug and Release, and run the affected MSTest DLLs using the
installed Visual Studio test runner. Record exact commands/tool versions and
then broaden to dependent socket/state/statistics and UDP regression suites.
Restore dependencies only if required by a missing-dependency failure.
Use existing compiler warnings-as-errors and configured analysis settings.
No new test framework or toolchain change is part of this refactor.

Treat `TestScripts\ctsTraffic_acceptance_test.cmd` and
`ctsTraffic_io_validation.cmd` as scenario references, not unattended runners:
the former launches a debugger, pauses, and has RIO calls after an early
`goto :eof`; the latter defaults to a 30-minute, high-concurrency traffic run.
Create bounded, noninteractive comparison automation rather than assuming
these scripts exercise every listed mode safely.
The current reusable CI workflow builds/uploads artifacts; explicitly add test
execution for new coverage rather than equating a CI build with passing tests.

## Acceptance criteria

- One executable supports both engines, legacy by default, with unambiguous
  reported selection and early rejection of unsupported template combinations.
- All supported template compositions build and have focused policy tests
  plus production-interface lifecycle tests. Unit tests require no live peer.
- Deterministic comparisons agree on required semantics; every intended
  difference has its own explicit decision and tests.
- Mixed-engine peers interoperate without wire-format changes; all TCP IO
  models in the milestone are exercised, including RIO resource lifecycle.
- Existing legacy, socket, statistics, and UDP behavior remains covered and
  passing. All new tests actually execute; unrun scenarios remain unverified.
- Measured throughput, CPU cost, per-connection memory, and binary size are
  reported for representative equivalent runs. Define acceptable regression
  limits before measurements; compile-time composition alone is not proof of
  a performance improvement.
- Architecture/code-flow/usage documents describe the implemented state.
  The legacy engine is neither removed nor made non-default in this milestone.

## Subsequent product work and decisions

| Item | Proposed disposition / decision point |
| --- | --- |
| First milestone boundary | **Decided 2026-12-06:** TCP-first as defined above. UDP stays legacy-only, with template selection rejected; the common interface still carries UDP's out-of-band callbacks, Abort and FatalAbort. UDP migration remains part of the eventual replacement effort. |
| Template API and concrete policy names | Finalize narrow signatures and constructor/lifetime ordering in batch 1; retain existing naming conventions where practical. |
| Pacing and protocol differences in the draft headers | Preserve legacy observable behavior for comparison; make any intentional behavior correction a separately decided change. |
| Performance acceptance limits | Agree on representative hardware/workloads and tolerances before live performance validation. No measurements have been taken. |
| UDP migration | Follow with client/server media policies, timer/callback cancellation, framing, jitter/frame accounting, and peer compatibility tests before claiming complete replacement. |
| Default switch and removal | Decide only after comparison evidence, UDP coverage, and a separately agreed rollout/rollback plan. |
