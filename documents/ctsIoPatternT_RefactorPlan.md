# ctsIoPatternTcp refactor plan

## Current state and next action

**Status.** One status-code set exists, in `ctsIOPatternInterface.h`
(`MAXINT` running, `MAXINT-1..-5` protocol errors, `uint32_t`), with one
`IsProtocolError` and one `BuildProtocolErrorString`. It supersedes the
2026-12-12 split between legacy and template codes; statements below that keep
two sets are historical.

**Template-only runtime (current work).** The legacy I/O pattern engine is removed.
The template TCP/UDP engine is the only runtime path; `-PatternEngine` is removed
and rejected as an unknown argument. For historical comparison or rollback, use
the shipped `Releases\2.0.4.0` binary (x64, x86 and ARM64), not a topic-branch
engine option. The fresh two-VM Phase 2 rerun, matched performance benchmarks,
and final reliability/performance suite remain release gates; the latter suite
has not yet been defined. The [deleted-test inventory](ctsIoPattern_LegacyTestRemoval.md)
lists the retired legacy-only tests and why they were removed.
File and line citations to removed files in the dated sections below refer to the
pre-removal tree.

**Handoff (2026-12-29, latest; supersedes the dated handoffs below where they conflict).**
Branch `user/khorton/iopattern_refactor` (pushed to `origin`; tip includes `b8efbbb`
"Lifecycle fixes", then the owner's `.filters` commit `6fbcba7`) now contains everything that was staged on the
temporary branches `padding_cleanup`, `udp_services_template`, `confirmed_bugfixes`,
`simplify_contracts` and `udp_static_services` (merge commit `ec04d5a`), plus the owner-decision
fixes OW-22, OW-23, OW-25 (trim) and OW-27 and the OW-29 measurement. Those temporary branches,
`merge_to_refactor`, and the `ctsTraffic_padding` worktree are deleted; only `master` and
`iopattern_refactor` remain locally. Verification of the final tree:

- Four-flavor build (`Release`/`Debug` x `x64`/`Win32`, `/W4 /WX`): exit 0.
- Before the last shard rewrite: full x64 and Win32 MSTest sweeps passed; the acceptance baseline passed
  60/60 per mode and the overnight matrix ran 846 cases with 0 failed.
- After the last shard rewrite (`WorkThreadInfo` in `vector<unique_ptr<...>>`, `Init()` publish-then-spawn
  ordering, `PostShutdownSentinel()` returning `void`) and the owner's const edits: four-flavor build,
  `ctsThreadIocpBaseUnitTest` on all four flavors (36 Release, 37 Debug), acceptance `-Smoke`
  (6 PASS + 1 PASS_TRANSFER_ONLY), and localhost UDP MediaStream runs on the normal threadpool and on the shard
  (details in `UDP_Receive_Sharding.md`), all with client and server exit 0.
- **NOT re-run after the last shard rewrite (OW-50):** the full x64/Win32 unit sweeps and the overnight
  matrix. **Not verified:** pacing timing (needs a non-CDB run).

Decisions recorded in this update: **OW-25's later `ctCoalescingWork` helper is dropped** (the queue is
already minimal; see OW-25). New items: OW-50 (final sweeps), OW-51 (shard spawn-failure test).
The documented remaining work is OW-9..OW-20, OW-28, OW-30a..c, OW-33, OW-35..OW-41, OW-44, OW-47, OW-48,
OW-50, OW-51, and the two-VM lab and benchmark workstreams. Legacy retirement is implemented; its release gates remain open.
`documents\ctsIoPatternT_PickUpLater.md` has the same list grouped by kind.

**Topic validation scope:** ARM64 is now in scope alongside existing x64/Win32
validation. The 2024 `CppBuildToolsUpgrade` assessment is historical and is not
proof of current topic validation; no ARM64 results are claimed.

**Handoff (2026-12-28, Workstream 2b Phases 0/1/3/4/5 PASS; Phase 2 triaged, harness fixes `fb08bba`/`883fb26` committed on `ctsRel-A`/`ctsRel-B` against `05e2fa6`).** The target is
`C:\Users\khorton\source\repos\ctsTraffic_refactor`, branch
`user/khorton/iopattern_refactor`. **Workstream 1** (UDP phase 6 production
hookup + Stage T offline prep) is complete and verified across all four build
configurations (`Debug`/`Release` × `x64`/`Win32`): 0 compiler/linker/MSBuild
warnings, 0 `/analyze` warnings in new files, 23/23 MSTest DLLs × 4 configs =
**3,296/3,296 passing tests** (824/824 per config, 0 failed, 0 skipped), and
`TestScripts\ctsTraffic_AclCompatibilityTest.ps1` passing on both Windows
PowerShell 5.1 and PowerShell 7. Full Squad Review Gate + Targeted Re-Review
Gate passed unanimously (`vault`, `security-sdl`, `security-review`), closing
UDP ConnectionId NUL-termination/bounded-formatting (`SEC-W1-01`), non-positive
QPF & `PrintJitterUpdate` `_TRUNCATE` hardening (`SEC-W1-02`), and single-flight
`ctsSocketState::ThreadPoolWorker` self-deadlock prevention (`BH-W1-01`).

**Workstream 2a** (localhost loopback validation) passed **42/42 paired runs**
plus **6/6 negative config checks**: UDP phase 7 matched `legacy`/`template`
Release & Debug runs (0 dropped/errors, finite jitter CSVs, live Q22 fix
`SenderQpf=10000000` vs legacy `655360000000`), TCP `-RateLimit` pacing parity
within `<0.3%` across `iocp`/`ReadWriteFile`/`RioIocp` plus `-BurstCount`/
`-BurstDelay` cadence, and 24/24 supplemental RIO (G13) & `ReadWriteFile`
Push/Pull/Duplex Release & Debug acceptance runs.

**Workstream 3a** (isolated x64 AddressSanitizer build & loopback fault tests)
compiled cleanly (`/fsanitize=address`, 0 warnings/errors) and passed **15/15
`template/template` runs** (7 TCP Duplex/UDP controls + 8 mid-stream hard-kill
and `-TimeLimit:2000` teardown fault cases across `iocp`/`ReadWriteFile`/
`RioIocp`/UDP) with **0 ASan findings, 0 crashes, and 0 hangs**.

**Workstream 2b (Two-VM lab `ctsRel-A`/`ctsRel-B` @ `05e2fa6`, 2026-12-28):** Guest setup,
`GuestConfig` (including `svchost.exe` and `ctstraffic_verifier.exe` WER
`LocalDumps`), IFEO `ctstraffic_verifier.exe` (`0x816431E7`), and preflight
passed (**Phase 0**); the Two-VM Duplex pilot passed (**Phase 1**); **Phase 3**
(`TestScripts\ctsTraffic_TwoVmPhase3to5.ps1`) passed **18/18** (TCP `-ListenCompat`
vs `2.0.4.0` `12/12` across 4 patterns × `iocp`/`rioiocp`/`readwritefile`, live
ISB `34`/`32` escalations to `4 MiB` `2/2`, `ctsAcceptEx` churn `4/4`); **Phase 4**
passed **11/11** (`6/6` clean UDP MediaStream + jitter CSV/QPF with `3` template
+ `3` legacy Q22 fix, `1/1` Hyper-V vNIC startup disconnect `FATALABORT`, `2/2`
mid-stream vNIC disconnect/reconnect, `2/2` post-outage TCP `iocp` & UDP
recovery); and **Phase 5** passed **174/174** (`48/48` deterministic + `126/126`
randomized 30-min chaos across `ReleaseVerifier`, `Debug`, `Release`, and
`Asan`, `0` crashes/hangs/WER dumps, `Cleanup=CONFIRMED`). **Phase 2**
(`ctsTraffic_DuplexVm.ps1 -Mode All`) passed **3/3** `LeaseRehearsal`, **3/3**
`Smoke`, **18/18** `Baseline`, and **1/18** `Failure` (`0` crashes/hangs/bugchecks;
the `05e2fa6` run hit **12** `Read-StressTail` `65536`-byte polling-cap
truncations, **5** `Unexpected product error log entry` failures driven by
`RIOSend (10060)` timeouts [`7` rows with `10060` total; `10053` is accepted by
`$abortCode`], and **3** `ctsIOPattern found data corruption` log entries across
`2` truncated rows: `2` in `ReleaseVerifier` Row 5 + `1` in `Release` Row 6 —
diagnosed via `pktmon` as `Read-StressTail` triggering `FORCED_STOP` /
`TerminateProcess` on `ctsRel-A`, causing `afd.sys 10.0.26100.8036` to drop a
queued `RIOSend` while sending subsequent `RIOSend`s before `RST`; harness fixes
committed in `fb08bba` and `883fb26`).

**Next action:** A fresh Phase 2 (`-Mode All`) rerun on `ctsRel-A`/`ctsRel-B`
against the updated harness (`fb08bba` / `883fb26`) is required before rollout;
the prior failure was harness-only, and phases 0/1/3/4/5 passed. Then run
**Workstream 3b** (matched performance benchmarks). Aggregate pacing parity
passed; precise pacing timing remains unverified and needs a non-CDB run. Open TCP/UDP pre-existing
product bugs and review findings remain deferred to **Workstream 5** (the very
end). Do not push without explicit authorization.

**Earlier TCP validation status (2026-12-20).** The template TCP engine
`ctsIoPatternTcp` was historically selectable with `-PatternEngine:template`; it is now
the only runtime path and the shipped 2.0.4.0 binary is the comparison baseline. The work is in
`C:\Users\khorton\source\repos\ctsTraffic_refactor` (branch
`user/khorton/iopattern_refactor`), with that earlier implementation and
validation pinned to `bef4e90` (tree `04407729d99a83dd5a190f3156e89fcdb3c6f5cc`). Q11, Q12 and
the Q24/Q25 work described below are committed in `4b32f04`. Source file:line
citations in historical sections refer to `4fa7a1c` unless stated otherwise.

**Validation handoff.** Keith Horton confirmed on 2026-12-20 that functional
and regression validation passed across all flavors. Do not rerun it just to
refresh this plan. The saved 2026-12-18 `full-validation-20261218` package
and its `source.json` pin the same tree. Its `unit-matrix.json` records
3,172 passing tests across Debug and Release on x64 and Win32;
`acceptance-matrix.json` records the x64 ACK and Compatibility acceptance
and supplemental runs, including Application Verifier. That package does
not itself establish the full all-flavor claim or verify pacing timing.
`stress-matrix.json` records two-VM preflight blocked on
`FileInfo.GetAccessControl`; no Stage T workloads ran in that attempt.
The raw Dec 18 package claims were not independently verified at this sign-off.
Keith deferred lab preflight on 2026-12-20, not the Stage T exit criteria.

**Done:**

- Batches 1-6: Buffer, Verification, Rate-limit, Protocol and Pattern
  policies, the composed engine, the common interface and factory, and
  `ctsConfig` handling (contract §9 and §11).
- Stage K (default 60 s TCP keep-alive), stage E (executor repairs Q4a/Q4b,
  ReadWrite/RIO pacing Q2, D1), the `-RateLimit` range fix, the
  `CTS_FAIL_FAST_*` rollout, and the `ctPerformanceCounter` move-assignment fix.
- Historical Phase G runs G0-G12 passed. G13 was not run because the RIO block
  was unreachable in that batch; see the validation handoff above for the
  later evidence and its scope.
- Post-parity items PP1-PP14 decided for the template engine only (see the
  table below); PP1 and PP2 are done, PP10 is done, PP11 (per-receive
  verification offsets) is done.
- UDP engine plan phases 1-4: contract §8 and Q11-Q26, the UDP framing,
  frame-accounting, schedule, status, client-media and server-media policies,
  and the `ctsIOPatternUdpClient`/`ctsIOPatternUdpServer` engines over fake
  services, with `MSTest\ctsIOPatternUdpUnitTest`. The UDP template is wired in the factory, config and `ctsTraffic.vcxproj`;
  it is now the only runtime engine; the former selection option is removed.
- Decided with code changes: Q12 (40 bytes is the minimum UDP frame size,
  enforced at config for both engines), Q11 (stale UDP comments deleted),
  Q24 (the template TCP and UDP engines report a zero-byte success as a
  failure; legacy unchanged), Q25 (design requirement: destroy a UDP engine
  outside the socket lock; legacy avoids the hazard by construction).
- Decided with no code change: Q13 (no rate or burst on UDP server sends),
  Q14 (no global `TcpStatusDetails` for UDP), Q17-Q21 (reproduce legacy), Q22
  (decode the offsets the legacy sender writes; an intended difference), Q23
  (keep the one-period first-frame delay), Q26.

**Rules:** run the full Phase G gate (12 runs) only at milestones, not per
change. Process: never build or test per item; finish all edits of a batch
first (syntax-only `/Zs` checks between edits if needed), then run ONE
four-config build and unit-test cycle (Debug and Release, x64 and Win32, one
configuration at a time) at the end of the batch. That cycle is only the build
plus unit tests (vstest); never run the acceptance or functional script
(`ctsTraffic_acceptance_test.cmd`, the G runs) unless khorton or the
coordinator asks Tester, at a significant milestone. Legacy is not modified except where a decision says so
(Q12 config minimum, Q11 comments).

**Deferred:** the remaining post-parity items (PP3-PP9, PP12-PP15 kept as
recorded) are revisited after legacy removal.

The [UDP engine plan](#udp-engine-plan) records the UDP phases and their evidence.

**Engine rollout decision (2026-12-13).** Deploy same-engine peer pairs.
Compare the shipped legacy binary and template/template on matched workloads. The only
approved mixed-version exception is an older released TCP client connecting
to a template server’s explicitly configured `-ListenCompat` endpoint. That
is a wire-compatibility check, not mixed-engine parity or approval for other
mixed deployments. Keep the shipped legacy binary as the historical comparison
and rollback baseline; the template is now the only topic runtime path.
The opt-in TCP milestone is historical; legacy is removed. The final production
gate is a reliability and performance test suite; that suite has not yet been defined.

### Remaining work and exit criteria (grouped execution order, 2026-12-21)

Remaining work is grouped into five workstreams to minimize build, test, and
review cycles. Per Keith Horton (2026-12-21), open TCP product bugs and review
findings are moved to **Workstream 5** (after all `ctsTraffic` updates and
the legacy-retirement release gates are complete).

| Workstream | Grouped scope and exit criteria |
| --- | --- |
| **1. Offline code & test-harness prep** *(Done — 2026-12-21)* | **(1a) UDP phase 6 production hookup:** implemented production `ctsIOPatternUdpServices.{h,cpp}` (`.cpp`-scoped singleton & `thread_local` self-wait guard) and threadpool `ctsIoPatternUdpTimer`, added UDP headers/sources to `ctsTraffic.vcxproj`/filters, wired `ctsIoPatternUdpClient`/`ctsIoPatternUdpServer` into `ctsIOPatternFactory.cpp`, enabled `-PatternEngine:template` for UDP/MediaStream in `ctsConfig.cpp`, enforced two-phase Q25 outside-lock `Shutdown()` and single-flight `ctsSocketState::ThreadPoolWorker` (`BH-W1-01`), and hardened UDP `ConnectionId` NUL-termination/`%.36hs` (`SEC-W1-01`) + QPF/jitter formatting (`SEC-W1-02`). **(1b) Stage T offline prep:** fixed PowerShell 5.1/7.0/7.1+ ACL read & atomic directory creation across `ctsTraffic_DuplexStress.ps1`, `ctsTraffic_AcceptancePeer.ps1`, `ctsTraffic_DuplexGuestSetup.ps1`, and `ctsTraffic_DuplexVm.ps1` (verified by `ctsTraffic_AclCompatibilityTest.ps1` on PS 5.1 & pwsh 7), and added concurrent `ctsSocketUnitTest` & `ctsSocketStateUnitTest` teardown/timer race tests. *Verified:* 4-config build (0 warnings), 3,296/3,296 MSTest passes, unanimous Squad review PASS. |
| **2. Live loopback & two-VM lab validation** *(2a Done; 2b Phases 0/1/3/4/5 PASS; Phase 2 triaged, harness fixes `fb08bba`/`883fb26` committed; fresh rerun required before rollout)* | **(2a) Loopback sweep *(Done)*:** 42/42 paired runs + 6/6 negative config checks passed (UDP phase 7 `legacy`/`template` Release & Debug + jitter CSV + live Q22 fix, TCP `-RateLimit` `<0.3%` parity + `-BurstCount`/`-BurstDelay` timing, and 24/24 RIO G13 & `ReadWriteFile` Push/Pull/Duplex Release & Debug). **(2b) Two-VM lab (`ctsRel-A`/`ctsRel-B` @ `05e2fa6`, 2026-12-28):** Phase 0 guest setup/IFEO/WER/preflight **PASS**; Phase 1 Two-VM pilot **PASS**; Phase 3 (`ctsTraffic_TwoVmPhase3to5.ps1`) **18/18 PASS** (TCP `-ListenCompat` vs `2.0.4.0` `12/12` across 4 patterns × `iocp`/`rioiocp`/`readwritefile`, live ISB `34`/`32` escalations to `4 MiB` `2/2`, `ctsAcceptEx` churn `4/4`); Phase 4 **11/11 PASS** (`6/6` clean UDP MediaStream + jitter CSV/QPF with `3` template + `3` legacy Q22 fix, `1/1` Hyper-V vNIC startup disconnect `FATALABORT`, `2/2` mid-stream vNIC disconnect/reconnect, `2/2` post-outage TCP `iocp` & UDP recovery); Phase 5 **174/174 PASS** (`48/48` deterministic + `126/126` randomized 30-min chaos across `ReleaseVerifier`, `Debug`, `Release`, and `Asan`, `0` crashes/hangs/WER dumps, `Cleanup=CONFIRMED`); Phase 2 (`ctsTraffic_DuplexVm.ps1 -Mode All`) **3/3** `LeaseRehearsal`, **3/3** `Smoke`, **18/18** `Baseline` PASS, **1/18** `Failure` (**12** `Read-StressTail` `65536`-byte polling-cap truncations, **5** `Unexpected product error log entry` failures driven by `RIOSend (10060)` timeouts [`7` rows with `10060` total; `10053` is accepted by `$abortCode`], and **3** `ctsIOPattern found data corruption` log entries across `2` truncated rows: `2` in `ReleaseVerifier` Row 5 + `1` in `Release` Row 6 — diagnosed via `pktmon` as `Read-StressTail` triggering `FORCED_STOP` / `TerminateProcess` on `ctsRel-A`, causing `afd.sys 10.0.26100.8036` to drop a queued `RIOSend` while sending subsequent `RIOSend`s before `RST`; harness fixes committed in `fb08bba` and `883fb26`, fresh Phase 2 rerun required before rollout after the next branch merge). |
| **3. ASan & performance validation** *(3a Done — 2026-12-21; 3b remaining)* | **(3a) x64 AddressSanitizer *(Done)*:** isolated x64 ASan build compiled cleanly (0 warnings/errors) and passed 15/15 `template/template` loopback runs (7 TCP Duplex/UDP controls + 8 mid-stream hard-kill & `-TimeLimit:2000` teardown fault cases across `iocp`/`ReadWriteFile`/`RioIocp`/UDP, AppVerifier disabled) with 0 ASan errors, 0 crashes, and 0 hangs. **(3b) Performance benchmarks *(remaining)*:** agree on hardware, workloads, explicit `-MsgWaitAll`, and regression tolerances, then run matched same-engine benchmarks recording throughput, CPU cost, per-connection memory, and binary size. Keep Q9 (per-IO `OVERLAPPED` allocation) and Q10 (RIO send-ID lookup) deferred unless measured results justify them. |
| **4. Rollout approval, legacy retirement & final docs** | Legacy implementation and `-PatternEngine` are removed; template is the only runtime path. The explicit per-epoch shared-buffer lifecycle remains in `ctsIOPattern.cpp`, and `ctsIOPatternState.hpp` retains shared error/completion definitions only. Historical comparison/rollback is `Releases\2.0.4.0`. Review TCP and UDP correctness, Stage T reliability and performance evidence together; run final regression and `-ListenCompat` compatibility checks, and update remaining architecture, code flow and wire documentation. |
| **5. Final open-bug & review-finding triage** *(deferred to end)* | Investigate and disposition the [remaining Stage 1 TCP loopback finding](#known-issues-from-tcp-duplex-loopback) (RIO small-buffer automatic-depth `WSAEFAULT`, OW-30b, still open); `ReadWriteFile` server rude-shutdown `ERROR_NETNAME_DELETED` (OW-30) is fixed by OW-4. Its ReadWriteFile-specific two-VM rerun remains recommended missing evidence, not an open bug or rollout blocker. Other items: ReadWriteFile control-message fragmentation (OW-19), the latent TCP Q24 zero-byte success path (`ctsIOPatternTcp.h`), pre-existing UDP server missing `EndStatistics()` on successful completion (`BH-W1-02`, leaving `m_endTime == 0` / `BitsPerSecond [0]` in both legacy and template), `ctsIOTask` typed-accessor adoption/SAL cleanup, minor `TestScripts` fixes (`-CaseId` comma splitting, KeepAlive idle-timing check, loopback bind), the pre-existing intermittent `ctsSocketBrokerUnitTest` Release failure, and optional post-parity cleanup (PP3-PP9, PP12-PP15). |

**Post-commit threadpool, rundown & `ctsAcceptEx` follow-up (implemented):**
- **Safe generic `ctl::ctThreadIocp` for synchronous `drain()` callers:** `ctThreadIocp` retains Win32's default process threadpool when `_ptp_env == nullptr`, backs its callbacks with shared `State` + `ctRundownCounter`, calls `DisassociateCurrentThreadFromCallback(instance)` before decrementing the rundown counter, and enforces a `_DEBUG`-only header-only `State`-owned SRW-locked intrusive doubly-linked active-callback list (`ActiveCallbackNode` / `ScopedActiveCallback` / `IsCurrentThreadInCallback()`) fail-fast guard in `ctl\ctThreadIocp.hpp` (no TLS, no `.cpp`) so calling `drain()` or destroying a `ctThreadIocp` from inside its own `IoCompletionCallback` fails fast instead of deadlocking while still allowing cross-object teardown.
- **Single-hot-TP fully asynchronous `Closing` in `ctsTraffic`:** `ctRundownCounter::CloseAsync` (trivially destructible), `ctThreadIocp::close_async`, `ctsSocket::ShutdownAsync`, `ctsIoPatternMediaStreamClient::StopUnderLock`/`DrainShutdown`, and `ctsSocketState::FinishClosing` execute `Closing` asynchronously without blocking any threadpool worker; `pSocketStateTpEnvironment` is collapsed back into the single `pTpEnvironment`.
- **Header `static`-variable & shared-buffer lifecycle cleanup:** `ctl\ctTimer.hpp` QPF `INIT_ONCE` state moved into `ctl\ctTimer.cpp` (preserving `CTSTRAFFIC_UNIT_TESTS` `g_unitTestQpcTimeMs` override), `ctsTraffic\ctsMediaStreamProtocol.hpp` `g_udpDatagramStartString` converted to `inline constexpr`, and process-wide shared IO buffers converted to the explicit per-epoch `InitializeIoPatternSharedBuffers()` / `ShutdownIoPatternSharedBuffers()` / `ctsIoPatternSharedBuffersGuard` lifecycle in `ctsTraffic\ctsIOPattern.{h,cpp}` (transactional `VirtualAlloc` per epoch, RIO writable vs non-RIO `PAGE_READONLY`, `VirtualFree` strictly after `broker->Shutdown()` & `ShutdownFunctors()`, fail-fast if accessed uninitialized; planned to move into its own `.cpp` in Workstream 4 when retiring legacy `ctsIoPattern`).
- **`ctsAcceptEx` pathological-load resilience:** accept capacity is never permanently lost — target-count replenishment (per-listener outstanding count, fresh per-`AcceptEx` context, completion fast-path repost plus a coalesced round-robin `pTpEnvironment` pump) replaces long-lived accept slots; transient synchronous `AcceptEx` errors repost immediately, non-transient errors and thrown exceptions block only that listener for an exponential backoff (100 ms – 5 s, threadpool timer) and never fail `Start()`; completions skip expired waiters with queue fallback, and posting stops while `c_maxQueuedAcceptedConnections` accepted sockets are queued unconsumed.
- **Overnight architectural simplification, lifecycle hardening & local loopback validation (2026-12-26, implemented & locally verified):**
  - **Zero-TLS header-only `ctThreadIocp`:** deleted `ctl\ctThreadIocp.cpp` (removed from `ctsTraffic.vcxproj` and all 6 `MSTest` projects) and replaced `thread_local` callback tracking with a `State`-owned SRW-locked intrusive doubly-linked list in `ctl\ctThreadIocp.hpp` (distinct from `ctsIOPatternUdpServices.cpp`'s debug-only timer-depth guard).
  - **Pure-virtual interfaces:** converted all remaining stubs on `ctsIoPatternInterface` (`RegisterCallback`, `ClearCallback`, `SetParent`, `StopUnderLock`, `DrainShutdown`) and `ctsIoPatternUdpTimer::Disarm()` to pure virtual (`= 0`) across all engines and test fakes. *(Superseded 2026-12-29: the UDP timer, sink, observer and services are now C++20 concepts with template parameters and static `Services::X(...)` calls, and `Disarm()` is `DisarmPermanently()`; see OW-32 and the UDP engine plan. `ctsIoPatternInterface` stays pure virtual.)*
  - **Truly non-blocking `ctsSocket::ShutdownAsync()`:** collapsed shutdown flags into `ShutdownState { Open, Draining, Drained }` + `m_shutdownCv`; timer/pattern drain runs inline (cancel-pending waits never need another `pTpEnvironment` thread, covered by `ShutdownAsync_FromSaturatedBoundedPoolDrainsTimersWithoutDeadlock`) and only IOCP rundown is asynchronous via `close_async`. (An earlier off-pool `m_asyncDrainWork`/`NeedsTimerDrain()` design was removed as unnecessary.)
  - **Explicit per-epoch ownership & multi-epoch reset hygiene:** moved `ctsConfig` `CtrlCHandle` (`g_ctrlCEvent`) and QoS handle (`g_qosHandle`) to RAII with signal-only `Shutdown()` and idempotent `Cleanup()` (`g_ctrlHandlerRundown` drain outside `g_shutdownLock`); collapsed functor states (`Uninitialized`/`Stopped` → `Inactive`) across `ctsAcceptEx`, `ctsSimpleAccept`, `ctsRioIocp`, and `ctsMediaStreamServer` *(2026-12-29: Init/Shutdown of all four functors are now once-only and single-threaded and fail fast on concurrent use; the lifecycle condition variables were removed; see OW-22)*; fixed single-value `g_*High` range resets (`ParseForBuffer`/`Transfer`/`RateLimit`, `ParseForIoPattern`, `Startup`/`Cleanup`) eliminating Debug STL `uniform_int_distribution` multi-epoch assertions.
  - **`ctl\` / `ctsPerf\` / `ctsTraffic\` hardening:** `ctThreadIocp_shard` preallocated buffers + bounded GQCSEx/PQCS retry + post-join `m_iocp.reset()` *(2026-12-29: the PQCS retry loop was replaced by the sentinel chain, OW-23)*; `ctThreadpoolQueue` `Flat` allocation-free off-lock abort *(2026-12-29: the `Flat`/`Growable` policies and waitable results were removed; the class is a non-template single-slot queue, OW-25)*; non-movable `ctEtwReader`/`ctPerformanceCounter` (`std::unique_ptr` in `ctsPerf`) + `ctEtwRecord` copy deletion & `RefreshTraceEventInfoPtr()` + null/`<4`-sample guards; `g_randomLock` around `g_randomTwister`; `c_maxAwaitingEndpoints = 4096` in `ctsMediaStreamServer`; `noexcept` Win32/TP callbacks; stale `ctThreadPoolTimer.hpp` removed from `ctsPerf.vcxproj`; repo-local `.github\copilot-instructions.md` created and precondition/postcondition/state-transition comments enriched across 15 core files.
  - **Local loopback validation (NO VMs, NO HKLM edits):** all 4 PE flavors 0 compile/link warnings & 0 errors (noting pre-existing hardcoded `<EnablePREfast>true</EnablePREfast>` in `Release|Win32`), 0 new `/analyze` warnings, **937/937** MSTest PASS in both `Release|x64` & `Debug|x64` (23 DLLs), **180/180** baseline `ctsTraffic_acceptance_test.cmd` PASS (`RELEASE`/`DEBUG`/`RELEASE+AppVerifier`), **204/204** overnight `ctsTraffic_acceptance_test.cmd overnight` PASS across all 6 flavors (`x64`/`x86` × `Release`/`Debug`/`Verifier`), plus all 11 standalone loopback PowerShell suites (`IsbVerification`, `AcceptExChurnStress`, `ShutdownChaosStress` 36/36, `KeepAliveRuntime` 54/54, `PacingRuntime` 24/24, `RateLimitConfig` 72/72, `KeepAliveConfig` 66/66, `DuplexStress` AppVerifier local baseline 6/6, and offline suites). Two-VM lab (`Workstream 2b` cross-machine) and performance benchmarks (`Workstream 3b`) remain pending explicit authorization.

Builds, test execution, live traffic, lab operations, and publication still
require their applicable authorization. Refresh acceptance at runtime-affecting
milestones, not for this Markdown update.

The [behavior contract](ctsIoPattern_BehaviorContract.md) owns recovered
legacy behavior and policy contracts; this document owns the design,
implementation sequence, coverage requirements and future product work. The
[architecture](ctsTraffic_Architecture.md) and
[code flow](ctsTraffic_CodeFlow.md) describe the current product; update their
affected sections when implementation changes those facts.

### Static-analysis review guidance

- Keep IO counts, protocol decisions, and Win32/Winsock statuses separate
  even when they have the same underlying type. Zero outstanding IO permits
  finalization; it does not imply success. Read the count under the socket
  lock. For setup failures before any task completes, test the status that
  reaches the parent, not just the executor's call to `CompleteState`.
- Snapshot related options together when a policy is constructed. Do not
  reload an optional setting from global configuration after validating a
  different copy. The template burst policy captures both count and delay.
- Use named aggregate members when positional values obscure intent, such
  as a listener's `RequireAck`. Forward forwarding references across helper
  boundaries with `std::forward`; default an empty destructor.
- Check declarations and call sites before accepting an internal-linkage
  suggestion for an executor entry point. The configuration selects these
  functions from another translation unit. Keep suppressions local; a
  throwing-static-initialization suppression is not proof that startup
  cannot fail.

## Architecture findings

> **Historical (superseded by legacy removal).** This section and the design,
> batch, decision-log and backlog sections below record how the engines were
> built alongside the legacy engine. The legacy engine no longer exists; none of
> their "keep legacy" or "legacy unchanged" statements is a current requirement,
> and their file citations may name deleted files. The single status-code set
> supersedes the 2026-12-12 split.

The relevant flow is configuration -> broker -> socket state -> socket ->
pattern factory -> pattern task -> IO functor -> pattern completion.
The pattern decides **what** work to issue; SendRecv IOCP, ReadWrite IOCP,
and RIO decide **how** to execute it. Keep that boundary.

| Concern | Current owner and source |
| --- | --- |
| Pattern selection | `ctsTraffic\ctsIOPattern.cpp:97`, `ctsIoPattern::MakeIoPattern` |
| Per-connection ownership and ISB notifications | `ctsTraffic\ctsSocket.cpp:184`, `SetIoPattern` and `InitiateIsbNotification` (updates the ISB under the socket lock; never initiates IO); `ctsTraffic\ctsSocket.h`, `SocketReference` |
| Task orchestration and completion | `ctsTraffic\ctsIOPattern.cpp:251`, `InitiateIo`; `:364-534`, `CompleteIo` |
| Shared payload, receive buffers, RIO registrations | `ctsTraffic\ctsIOPattern.{h,cpp}`, `InitializeIoPatternSharedBuffers`, `ShutdownIoPatternSharedBuffers`, `ctsIoPatternSharedBuffersGuard`, `ctsIoPatternAccessSharedBuffers`, `CreateRecvBuffers`, `CreateSendBuffers`, `CreateNewTask` |
| Byte budget, handshake, completion, shutdown | `ctsTraffic\ctsIOPatternState.hpp`, `ctsIoPatternState` |
| Payload direction, concurrency, segment switching | `ctsTraffic\ctsIOPattern.cpp`, Pull, Push, PushPull, and Duplex implementations |
| Rate and burst timing | Base `ctsIoPattern`: initialized in the constructor (`ctsTraffic\ctsIOPattern.cpp:221-223`), applied in `CreateNewTask` (`:589-675`). Only payload sends are paced. |
| Statistics, connection ID, TCP details | `ctsTraffic\ctsIOPattern.h`, `ctsIoPatternStatistics` |
| UDP framing and timers | `ctsTraffic\ctsIOPatternMediaStream.cpp`; MediaStream server implementation in `ctsIOPattern.cpp` |
| RIO capacity consumer | `ctsTraffic\ctsRioIocp.cpp:513`, `GetRioBufferIdCount` |
| Protocol-error classification | `ctsTraffic\ctsSocketState.cpp:222-245` (calls `IsProtocolError`); helpers on legacy `ctsIoPattern` |

Important starting constraints:

- `ctsIOPatternTcp.h` currently declares another `ctsIoPattern` and
  `ctsIoStatus` (`:28`, `:35`). The new protocol header overlapped names from the legacy
  state/header, including enums and error constants; batch 2 moves those names into
  `ctsTraffic::details::pattern`, so the protocol header and the legacy headers now
  compile together. `ctsIOPatternTcp.h` still uses the moved names unqualified;
  batch 4 qualifies them. Since slice 2d the protocol header includes legacy
  `ctsIOPattern.h` (U1), so `ctsIOPatternTcp.h`, which includes the protocol
  header, gets legacy `ctsIoStatus` and `ctsIoPattern` and its own definitions
  of them (`ctsIOPatternTcp.h:28-35`) would be redefinitions; batch 4 renames or
  removes them in the new header (legacy stays unchanged).
- `ctsIOPatternTcp.h` is not compiled by any project, so its defects are
  latent: `InitiateIo` is declared but not defined (`:63`); it uses a
  nonexistent `current_bytes` (`:96`) and snake_case members (`:99`, `:117`);
  it names the wrong rate-policy type (`:132`); and it lacks `PrintTcpInfo`,
  `SetParent`, `SetIdealSendBacklog`, `GetRioBufferIdCount` and
  `IsProtocolError`. The shell does not implement the complete task lifecycle.
- Batch 1 implements the buffer policy (`ctsIOPatternBufferPolicy.hpp`:
  receive storage, task leasing, control buffers, RIO registration and cleanup)
  and the verification policy (`ctsIOPatternVerificationPolicy.hpp`), per
  contract §9.3-§9.4. The shared-buffer INIT_ONCE accessor stays in legacy until
  batch 4. **Superseded (OW-33b):** the shared buffers no longer use `INIT_ONCE`; they use the explicit per-epoch
  `InitializeIoPatternSharedBuffers()` / `ShutdownIoPatternSharedBuffers()` lifecycle (see the Workstream summary above). Legacy rules reproduced: the shared send buffer is created once per
  process (`INIT_ONCE`); shared buffers with verification is a FAIL_FAST
  (`ctsIOPattern.cpp:226-228`); receive free-list exhaustion is a FAIL_FAST
  (`:716-718`); the original RIO send-ID pool was sized
  `0x1000000 / minBuffer + 1`; and `GetRioBufferIdCount` must be answerable before the first
  lease (`ctsRioIocp.cpp:513`).
- The explicit-depth fix supersedes the send-ID sizing part of PP13 for
  both engines. Positive `-PrePostSends` caps payload send registrations
  and leases at that count, independent of `-Buffer` (fixed or ranged).
  `-PrePostSends:0` retains the existing automatic ISB sizing.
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
  template's private critical section (`ctsIOPatternTcp.h:126`, `m_cs`) would
  add a second lock with no defined order; batch 4 removes it. Do not copy the
  architecture document's broad locking description without reconciling source.
- The draft protocol policy differs from legacy state: MAXUINT-based error
  values (`ctsIOPatternProtocolPolicy.hpp:45-51` versus `ctsIOPattern.h:46-50`);
  `GetLastError` returns 0 while running (`:242`), losing the
  running-versus-succeeded distinction; no "DONE" content check (legacy
  compares it at `ctsIOPatternState.hpp:438`); UDP does not start in MoreIo
  (legacy `ctsIOPatternState.hpp:108-114`); the pended flag is cleared in
  different places (`:346`); server reset tolerance differs (`:422-440` versus
  legacy `ctsIOPatternState.hpp:276-283`); and it adds ZeroByteXfer and
  NoConnectionGuid concepts (`:365`, `:557`, `:660`). *The error values, the
  running-versus-succeeded distinction and the ZeroByteXfer/NoConnectionGuid
  concepts were resolved 2026-12-09 in slice 2d (U1: legacy codes directly);
  the "DONE" check and the server reset outcome in slice 2e. Pended clearing
  was not observable and keeps the draft's placement (U7).
  UDP was removed in slice 2c (U2).*
- The draft rate policy uses a different algorithm
  (`ctsIOPatternRateLimitPolicy.hpp:70-115`). Legacy checks each quantum
  before adding bytes, skips idle quanta and carries over-budget bytes forward
  (`ctsIOPattern.cpp:589-675`). No draft implements burst. *Resolved
  2026-12-08 by Q1: the rate policy was rewritten to reproduce legacy; the
  line citations here describe the draft at the pinned commit. Burst was
  added in batch 2 as a legacy-exact pacing specialization (U5).*
- None of these differences is an accepted behavior change merely because it
  appears in a new header; see the contract's Q1 (decided: exact legacy) and
  Q3 (decided: map to existing external codes; refined by U1: the policy uses
  the legacy codes directly).

## Proposed design

### One runtime boundary, compile-time internals

Extract a minimal common pattern interface. Keep legacy `ctsIoPattern` as the
legacy engine behind it; make `ctsIoPatternTcp` implement the same interface,
not inherit the legacy engine's buffers, protocol state, or pacing machinery.
Remove the duplicate interface declaration from the draft template header.

Use one shared `ctsIoStatus` definition in the extracted interface header.
Keep the existing legacy names intact; place the new protocol policy's
overlapping enums/constants/helpers in `ctsTraffic::details::pattern` and
qualify their uses in the new policy and its tests. Keep the existing public
policy class names where they do not collide. Translate internal policy errors
at the engine boundary rather than changing legacy status consumers.
The batch-5 compile check includes both header families and exercises the
legacy object through the common interface; the template engine is composed
and tested standalone in batch 4, before it is wired in.

The common contract must cover `InitiateIo`, `CompleteIo`, statistics and TCP
detail output, callback registration, last error, parent/lock association,
ideal-send-backlog updates, and RIO buffer-ID capacity. Preserve exception
contracts and the lifetime of every returned `ctsTask`.
Keep existing static legacy helpers available to their current tests; ensure
engine-independent error classification is shared by production consumers.

The socket holds the common interface. Its factory selects the engine, then
selects a concrete template composition once per connection. Virtual dispatch
is confined to this engine boundary, not added between individual policies.
TCP and UDP are separate engine classes behind that interface (decided
2026-12-10; see "UDP migration" below); `ctsIoPatternTcp` is the TCP engine only.
It was named `ctsIoPatternT` (`ctsIOPatternT.h`, `ctsIOPatternTUnitTest`) until
2026-12-10; commits and documents before then use that name.
Do not rename the entire legacy hierarchy just to make the new engine fit.

### Policy responsibilities

Treat these as composition responsibilities, not a requirement for a new file
or framework for every row. Extend the existing policy headers where they fit.

| Member/type | Sole responsibility | Explicitly not its responsibility |
| --- | --- | --- |
| `Stats` | Existing TCP/UDP statistics representation, sole owner of the connection identifier, start/end accounting | Selecting the Pattern or owning protocol state |
| Protocol policy | Client/server transport sequencing, total/in-flight/completed byte budget, terminal state, first-error rules | Buffer allocation, pacing, the Pattern |
| Pattern policy (named after `-Pattern`) | Push/Pull direction, PushPull segments, Duplex directional budgets, receive slots, send backlog; non-mutating request, then `NotifyIssued(task)` after successful acquisition | Handshake, shutdown, payload verification |
| Buffer policy | Shared send payload, shared/private receive storage, control-message storage reserved at construction, role-carrying task leases and recycling, optional RIO registrations/capacity (including registering the connection-ID storage borrowed from `Stats`) | Protocol progress or transfer statistics |
| Verification policy | Real byte-pattern validation or a compile-time no-op; expected receive-pattern progress | Allocation mode or protocol framing validation |
| Pacing policy | No pacing, existing rate limiting, or existing burst delay | Timers/IO execution, protocol/control-message scheduling |

`ctsIoPatternTcp` coordinates these members: get the next protocol step, obtain
a non-mutating Pattern request for payload work, acquire its buffer resources
with the task's role (payload, connection ID, completion message or FIN
receive), apply the selected pacing behavior, and then account for the issued
task: Pattern `NotifyIssued(task)` and Protocol `NotifyIssued(task)` with the
task actually built. Its length is `min(protocol remaining bytes, sampled
buffer size, Pattern ceiling)`, which may be shorter than requested. No
acquisition means no Pattern, pacing or offset state change. Control storage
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

- Pacing is applied by the IO model, not the pattern: SendRecv, ReadWrite,
  RIO and the UDP server honor `m_timeOffsetMilliseconds`. Before stage E,
  ReadWrite and RIO ignored it; stage E implemented it (Q2, decided
  2026-12-10).
- Burst is base-class logic today (`ctsIOPattern.cpp:221-222`, `:661`). The
  pacing policy row above owns it; it may be a separate burst policy type.
  Batch 2 added it as `ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitBurst>`
  (U6). The engine still decides which sends reach it: legacy paces only
  payload sends, and skips pacing when the RIO send-ID pool is exhausted
  (batch 4). The factory picks Throttle when the rate budget is positive,
  otherwise Burst when `BurstCount` is set, otherwise no pacing (batch 5).
- The template must not add new ways to return None while no IO is
  outstanding and the pattern is still running; legacy records that as a
  `MAXINT` connection error (contract P3). Legacy itself reaches that state
  because it reduces the send backlog by the *completed* byte count
  (`ctsIOPattern.cpp:831`, `:884`, `:1074`; contract P4 and the worked example
  in contract §3). The template corrects it: a completed send reduces the
  backlog by the task's issued length (Q4c, decided 2026-12-10; contract §11).
  Parity comparisons need not reproduce the stall;
  the legacy failure is characterized separately.
- The exactly-once completion requirement depends on the IO executor. Before
  stage E the SendRecv executor could lose a delayed task (P1) or drop it
  without `CompleteIo` when `SetTimer` threw (P1b). Stage E repaired both
  (decisions Q4a, Q4b, 2026-12-10): `ctsSocket::SetTimer` never overwrites a
  pending task (a second one throws; D1 bounds the depth at one), and the
  executor returns the task through `CompleteIo` when `SetTimer` throws.

Use concrete selected policy types consistently; do not make a template
parameter ambiguously mean a tag in one place and an instantiated policy in
another. Keep policy APIs narrow and validate supported compositions at compile
time. Avoid building a general-purpose policy registry.

Before policy implementation, write down the shared call contract (it travels
with every batch):
construction inputs and member destruction order; Pattern request shape and
issue notification; role-carrying buffer acquisition, no-resource result
(payload only) and lease identity; issue/accounting
commit point; completion validation and error ordering; resource return on
success, failure, or cancellation; statistics ownership; and callback/ISB
serialization. Give that same contract and observable failure cases to the
implementation and independent test authors. This is a design sketch, not
unused production skeleton code.

Select structural choices from resolved configuration: engine, transport/role,
Pattern (`-Pattern`), RIO versus ordinary buffers, receive allocation, verification,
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
is unimplemented. Before stage E, ReadWrite and RIO did not apply send delays
(contract P2); stage E implemented them (Q2, decided 2026-12-10), so rate/burst
parity covers all three TCP IO models.

UDP MediaStream remains legacy-only in that first milestone, with template
selection explicitly rejected. Its timers, rendering/jitter, out-of-band tasks,
and different completion semantics merit a subsequent migration. This is a
proposed sequencing boundary, not a reduction of the eventual replacement goal.

## Implementation batches

Each row is a coherent, independently testable change scope; split a row
further if necessary to retain that property. Add tests alongside each batch,
not in one final testing phase. Product code and regression tests have different
authors; each batch receives one independent plan review and one code review
before delivery, not one per slice (decided 2026-12-10). Do not use this planning document as authorization to run builds,
traffic, or mutate shared machines.

Order (consolidated 2026-12-10): 3+4, then E, then 5+6, then T last. Row S
has no dependencies and may run in parallel with 3+4 or E, but lands before
5+6. The refactor is not done until row T passes; earlier batches are not held
for it (decided 2026-12-10).

| Order | Change and primary files | Exit condition |
| --- | --- | --- |
| 1 | Finish and unit-test the Buffer and Verification policies in/alongside `ctsIOPatternBufferPolicy.hpp`: shared/private payload storage, control storage reserved at construction, role-carrying leases and recycling, RIO registrations and capacity (including the borrowed connection-ID storage), and real versus no-op verification. Build against the written policy call contract; no engine or product wiring. | Deterministic Buffer/Verification tests cover ownership, recycling, exhaustion, RIO registration/deregistration order and partial-construction failure; every production-supported combination compiles. |
| 2 | Align and complete the Protocol and pacing policies using the existing protocol/rate test projects; add burst; preserve legacy error/timing contracts. Move the Protocol policy's names that collide with legacy into `ctsTraffic::details::pattern` and qualify its tests. | State transitions and pacing boundaries are covered, including cancellation/late completion and quantum edge cases. Any deliberate divergence is separated from the refactor and explicitly decided. **Done 2026-12-09 (slices 2a-2e); deferred items are listed below this table.** |
| 3+4 | **Done 2026-12-10 (one pass, row S folded in).** (3) Add the Pattern policies (named after `-Pattern`): Push, Pull, PushPull and Duplex, with ISB-driven and fixed concurrency, written against the engine's call contract; a completed send reduces the send backlog by its issued length (Q4c), and an ISB update triggers no IO (Q8). (4) Compose the task lifecycle in `ctsIOPatternTcp.h` from the real policies: remove the draft's private critical section and rely on the caller's socket lock, and fix the draft's latent defects, including qualifying its uses of the Protocol names that batch 2 moved into `ctsTraffic::details::pattern` and removing its `ctsIoStatus`/`ctsIoPattern` definitions (`ctsIOPatternTcp.h:28-35`), which collide with legacy `ctsIOPattern.h` now that the protocol header includes it (slice 2d). Test the engine standalone with scripted initiate/complete sequences; it is not yet reachable from the product. Slices within the pass stay independently testable. | Isolated Pattern policy tests cover role reversal, segment boundaries, Duplex budgets and odd totals, slots/backlog (including the P4 correction), no-task periods and resumption; composed-engine tests cover the lifecycle, error ordering, exactly-once lease return and statistics for every supported TCP composition; legacy remains the only product path. |
| S | **Done 2026-12-10 in batch 3+4.** Extracted the shared INIT_ONCE accessor and sizing formulas without changing legacy behavior (deferred from batch 1). Both engines still share one backing buffer; `RioSendPoolSize()` now sizes their per-connection RIO send-ID pools separately from backing-storage initialization. | Unit tests cover shared initialization and the explicit RIO registration count in both engines. |
| E | **Done 2026-12-10 (deferred items are listed below this table).** **Executor stage (decided 2026-12-10; before batch 5; changes legacy too).** In the shared executors: repair the SendRecv single timer slot (P1, Q4a) and return the task through `CompleteIo` when `SetTimer` throws (P1b, Q4b); implement `m_timeOffsetMilliseconds` pacing in the ReadWrite and RIO executors (P2, Q2). Separate, tested commits. Added 2026-12-10 by the user: D1 (in both IO patterns, not the executors): no further Send is returned while a delayed Send is outstanding, which keeps byte-stream order for data verification and changes legacy (contract §14). D1 bounds the timer depth at one, so `ctsSocket` keeps one pending task and a second `SetTimer` throws (decided 2026-12-10, replacing a due-time ordered queue). | The socket tests cover rejecting a second timer while the pending callback still runs once; scripted executor tests cover selected task returns, and process cases cover ReadWrite/RIO pacing. 24 existing tests were updated to the D1 rule. See [Stage 1 coverage](#stage-1-rechecks-and-focused-tcp-coverage) for exactly-once and cancellation limits. |
| 5+6 | **One pass (consolidated 2026-12-10).** (5) Stitch into the product: extract the common interface and one shared `ctsIoStatus`, make legacy `ctsIoPattern` and `ctsIoPatternTcp` implement it (including `PrintTcpInfo`, `SetParent`, `SetIdealSendBacklog`, `GetRioBufferIdCount`, `IsProtocolError`), give `ctsTask` typed buffer accessors (`const char* SendBuffer() const` and `char* RecvBuffer()`, each failing fast on a mismatched `m_ioAction`, over the single existing buffer pointer, so the one const cast lives in `ctsTask` and new code sees const send buffers; executors still pass a non-const `WSABUF.buf` to Winsock), hold it in `ctsSocket`, and add `-PatternEngine` parsing, validation, help/settings and factory dispatch in `ctsConfig.{h,cpp}` and the factory. **Status notes (2026-12-12):** (a) *Deviation:* the `ctsTask` accessors exist and fail fast, but executors and verification still read `m_buffer` directly; adoption is deferred because existing tests build tasks with no `m_ioAction` and would FAIL_FAST, and the `const_cast` in the Buffer policy's `SendBufferForApi()` (RIO registration) and `ctsTask::SetSendBuffer` remain (contract §9.3). (b) The factory's `IsTcpRateLimited()` deliberately draws no random sample (U4); so that the no-pacing selection still consumes the sample legacy draws (`ctsIOPattern.cpp:238`), `ctsIOPatternRateLimitPolicy<DontThrottle>` now draws and discards `GetTcpBytesPerSecond()` at construction (BH1), like the Burst policy. (c) Config-time rejects (template only): `-Pattern:MediaStream`/`NoIoSet`, and a shared receive buffer with data verification (BH2/BH3); the factory FAIL_FASTs remain as backstops. (d) Include hygiene (BH4): `ctsSocket.h` no longer includes `ctsConfig.h` (the lock spin count is set in the `ctsSocket` constructor; dependents include it themselves); `ctsIOPatternTcp.h` no longer includes legacy `ctsIOPattern.h`. (6) Build the same-engine comparison matrix, run authorized correctness/performance validation, and update architecture/code-flow/usage documentation. | Both header families coexist in one translation unit; all existing suites pass with legacy as default; a complete template TCP connection works through the production interface; unsupported combinations reject; the acceptance criteria below are demonstrated with identified binaries, configurations, commands, results, and remaining limitations. |
| T | **Teardown stress (added 2026-12-10).** Stress the cancellation and destruction of `ctsSocket` objects and everything behind them (`ctsSocketState`, the broker, the IO executors, the timer slot, and both pattern engines with their policies), which historically has been the hardest path to get right. Destruction can begin with IO pended, with a delayed send waiting on its timer, after one socket call fails while others are pended, or at a random moment when the broker shuts down. Two parts: (1) a process-level stress script under `TestScripts\` that runs many connections (hundreds) across SendRecv IOCP, ReadWrite IOCP and RIO; Push, Pull and Duplex; legacy and template engines; and paced (`-RateLimit`, `-BurstDelay`, so timers are pending) and unpaced runs, with data verification, and ends each run through the controlled shutdown at a seeded random time (`-TimeLimit`, Ctrl-C/Ctrl-Break to the client in its own process group) or by killing or time-limiting the peer mid-transfer; (2) a unit-level race test in `ctsSocketUnitTest` that drives `SetTimer`, timer callbacks, `Shutdown` and destruction concurrently across many sockets with seeded random timing. Optionally run part 1 under Application Verifier (Heaps, Handles, Locks, Threadpool), which needs elevation. | Every run exits within a watchdog timeout (no hang) with no crash, fail-fast, Debug assert or Windows Error Reporting dump; aborted connections report an expected error; each pending timer task and every pended IO completes exactly once; seeds and commands are logged so any failure can be replayed; Debug and Release, for a time budget agreed before the run. |

Deferred from stage E (recorded when row E closed, 2026-12-10):

- No unit harness covers the RIO executor's timer path (`m_pendingTimers`,
  context deletion); only the pacing script's `rioiocp` cases exercise it.
- No unit test covers ReadWrite resuming a delayed task on an open socket;
  the pacing script's `readwritefile` cases cover it.
- The executor pass that schedules a delayed Send stops there (SendRecv exits
  its loop, ReadWrite sets `ioDone`, RIO breaks out of its loop), so that pass
  posts no new receive until the timer fires or another IO completes. Other
  in-flight IO still completes and re-enters `InitiateIo`, which can post
  receives; D1 holds back only Sends. SendRecv did this before stage E;
  ReadWrite and RIO now match it. Consider continuing to post receives in that
  pass.
- Timer callbacks now run under the socket lock (`ctsSocket.cpp`); the comment
  on `ctsSocket::CompleteState` ("don't hold any locks when calling back into
  the parent") describes only its own scope, since callers may hold the socket
  lock. Reworded 2026-12-12.
- On RIO send-ID exhaustion the template engine returns an untracked None and
  legacy a tracked one (contract §11); confirmed 2026-12-12: not observable, documented in §11.
- `ctsSocketBrokerUnitTest` failed three tests and hung once in Release, then
  passed 20/20 on rerun; it does not use stage E code. Investigate as an
  existing intermittent failure.

Deferred from batch 2 (recorded when row 2 closed, 2026-12-09):

- Batch 4: qualify `ctsIOPatternTcp.h`'s uses of the names moved into
  `ctsTraffic::details::pattern` and remove its colliding `ctsIoStatus` and
  `ctsIoPattern` definitions (row 3+4). Burst caller obligations: only payload
  sends reach the pacing policy, never Recv or control sends, and a send
  skipped because the RIO send IDs are exhausted is not counted. The temporary
  completion driver in `ctsIOPatternProtocolPolicyUnitTest` is replaced by the
  composed engine's `CompleteIo`, with the engine-level differential. The
  engine must not call the Protocol policy's `CompletedTask` for a failed
  completion once `UpdateLastError` returns a value other than running
  (legacy `ctsIOPattern.cpp:453-458` at `89603a9`); after a tolerated server
  reset in RequestFin the policy is already completed, and a further
  `CompletedTask` would fail fast where legacy completes normally. Batch 4
  tests this, or `CompletedTask` tolerates that call. Before the engine posts
  the 4-byte completion-status Recv, it guarantees a buffer of at least 4
  bytes at offset 0 (the "DONE" `memcmp` relies on it), or the policy adds a
  fail-fast check. Data corruption must always fail the connection (U8): the
  engine reports a TCP buffer-verification failure so that it always ends the
  transfer and surfaces `c_statusErrorDataDidNotMatchBitPattern`, whatever
  success or error was recorded before (for example through the Protocol
  policy's `UpdateLastPatternError(CorruptedBytes)`); the temporary test
  driver (`DispatchCompletion`) and `D9_FailedCompletedTaskSkipsBufferVerification`
  change with it, since they report corruption through `UpdateLastError` as
  legacy does (BH2E-12). Optionally, the engine asserts or traces when
  CorruptedBytes arrives after the policy has completed (SDL2E-4); legacy reports it with
  `UpdateLastError(c_statusErrorDataDidNotMatchBitPattern)`
  (`ctsIOPattern.cpp:486-489` at `89603a9`), which does nothing once any
  result is recorded. Legacy `PrintStatistics` (`ctsIOPattern.h:446-452` at
  `89603a9`) calls `UpdateLastPatternError(TooFewBytes)` after completion when
  the last error is 0 and no bytes moved; legacy's last error stays 0 there.
  Batch 4 decides whether the template mirrors that call, because in the
  template it would now move CompletedTransfer to ErrorIoFailed (V2E-6).
- Batch 5: the factory picks the Protocol role tag from
  `ctsConfig::IsListening()` at construction (Q6), picks Throttle when the rate
  budget is positive and burst otherwise, and keeps legacy's random-sample
  consumption (U4).
- Batch 3: ISB (legacy `ctsIOPatternState.hpp` ideal send backlog) belongs to
  the Pattern policy.
- Not unit-tested (no death-test harness): the legacy and template fail-fast
  paths, including a late Recv completion after the transfer completed
  (contract §10, §12).

## Test and comparison strategy

Use the existing Visual Studio native C++ MSTest framework and
`ctsTraffic.sln`. Extend Client/Server/Duplex scenario coverage to run against
both factory choices without duplicating whole suites. Add focused buffer and
template-composition tests where existing projects do not own that behavior.
Keep existing legacy expectations intact.

**Every template class built for the new engine has MSBuild unit tests** in
the batch that introduces or changes it, following the existing pattern: one
native C++ MSTest project per component under `MSTest\<Component>UnitTest\`
(`.vcxproj`, `.vcxproj.filters`, `packages.config` and one test `.cpp`, as in
`MSTest\ctsIOPatternProtocolPolicyUnitTest\`), added to `ctsTraffic.sln`. A
policy that already has a project (Protocol, rate limit) extends that
project. This covers the Buffer, Verification, Protocol, pacing (including
burst) and Pattern policies and the composed `ctsIoPatternTcp` engine. A batch
is not complete until its tests build in the solution and run.

| Layer | Required coverage |
| --- | --- |
| Header/composition | Include legacy and template headers together; instantiate each supported policy shape; exercise the common interface. Use counting policy types through the real template parameters to check orchestration and disabled calls; combine that with concrete no-op policy tests and registration counts from test fakes supplied through the existing `rioFunctions` function table to check actual selected resources. Those RIO fakes still need authoring. Do not equate fake-policy composition tests alone with production-policy coverage. |
| Buffers and verification | Shared/private storage; writable control buffers; payload offsets and wraparound; short receives; corruption; free-list exhaustion/recovery; distinct in-flight RIO IDs; exact recycling; registration failure partway through construction and cleanup order. |
| Protocol | Both TCP roles; connection ID and completion sizes; partial payload completions; no progress/early FIN; excess data; in-flight limits; graceful/hard shutdown; expected server reset cases; first error; completion after success/failure; running versus completed. Preserve UDP legacy regression coverage. |
| Pattern | Push/Pull role reversal; PushPull segment boundaries and partial segments; Duplex independent directional budgets and odd-total rounding; fixed preposts and ISB changes; legal pipelining/completion orders; no-task periods and resumption. Do not assume verified receive completions may be reordered without checking the existing contract. |
| Pacing | Existing fake QPC clock; no-op mode; before/at/after quantum boundaries; buffers larger than a quantum; long idle gaps; low rates and numeric bounds; burst count/delay; no pacing of receives or control tasks. Configuration tests verify rate/burst mutual exclusion. |
| Whole engine | Repeated initiate/complete scripts; success, transport failure, corruption, partial completion, teardown with work pending; statistics/error results; bounded constructor/allocation failure injection using existing APIs/fakes. Exercise callback reentry and ISB/completion overlap through existing socket APIs in a bounded integration fixture, with an external timeout to detect hangs; source-check that the template uses only the socket lock. A passing stress run is not proof of deadlock freedom, and no new lock-inspection seam is required. |
| Teardown stress | Row T: many concurrent connections ended by controlled shutdown (`-TimeLimit`, Ctrl-C/Ctrl-Break) or peer failure at seeded random times, with IO pended and delayed sends pending, for every TCP IO model, pattern and engine; a unit-level race of `SetTimer`, timer callback, `Shutdown` and destruction. Pass means no hang, crash, fail-fast or assert, and exactly-once completion. |
| Configuration | Default legacy; explicit choices; invalid values; unsupported combinations; reported selected engine; randomized settings sampled at the correct lifetime. |
| Live traffic comparison | Legacy/legacy and template/template on matched workloads; Push, Pull, PushPull, Duplex; SendRecv IOCP, ReadWrite IOCP, RIO; supported verification/allocation/pacing/shutdown/concurrency settings. |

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
oracle. Also add bounded cases for: a reset during RequestFin, a "DONE"
message split across receives, random shutdown sampling, and None returned
with no IO outstanding (a second delayed send while a timer is pending is
covered by stage E: `ctsSocketUnitTest` `SetTimer_*`). Parity
comparisons need not reproduce the P4 backlog stall; characterize that legacy
failure separately (decision Q4c).

Existing rate tests bind the simulated clock to
`ctl::ctTimer::g_unitTestQpcTimeMs`; reuse that mechanism instead of sleeping.
Keep test configuration isolated/reset between cases. Account for the explicit
per-epoch shared buffers (`InitializeIoPatternSharedBuffers()` /
`ShutdownIoPatternSharedBuffers()` / `ctsIoPatternSharedBuffersGuard`) when
choosing fixture sizes and test-process layout.
Do not introduce a production abstraction solely for tests without a product
need or explicit approval.

For future authorized validation, build through the solution entry point,
starting with x64 Debug and Release, and run the affected MSTest DLLs using the
installed Visual Studio test runner. Record exact commands/tool versions and
then broaden to dependent socket/state/statistics and UDP regression suites.
Restore dependencies only if required by a missing-dependency failure.
Use existing compiler warnings-as-errors and configured analysis settings.
No new test framework or toolchain change is part of this refactor.

For a short end-to-end repro, use the internal debug level
`-ConsoleVerbosity:6` on both peers and save each console stream separately
with its arguments and exit code. The trace shows protocol state transitions
and I/O results (for example, whether the client actually called
`shutdown(SD_SEND)`). Level 6 is intentionally not listed in public help.
Keep the connection count and duration small; do not use it for long stress
or performance runs.

Treat `TestScripts\ctsTraffic_acceptance_test.cmd` and
`ctsTraffic_io_validation.cmd` as scenario references, not unattended runners:
the former launches a debugger, pauses, and has RIO calls after an early
`goto :eof`; the latter defaults to a 30-minute, high-concurrency traffic run.
Create bounded, noninteractive comparison automation rather than assuming
these scripts exercise every listed mode safely.
The current reusable CI workflow builds/uploads artifacts; explicitly add test
execution for new coverage rather than equating a CI build with passing tests.

### Phase G: functional acceptance gate (added 2026-12-12)

The historical G0-G13 procedure and results below are retained as evidence
for their tested builds. For the later ACK/Compatibility and supplemental
validation, see the [validation handoff](#current-state-and-next-action).
The functional gate does not close row T or verify pacing timing.

**Hard gate.** Functional acceptance is required at significant
runtime-affecting milestones. When a milestone needs fresh acceptance, use
the historical matrix below as the baseline: all 12 runs (six flavors for
each engine) must pass. Unit tests and the lockstep differential do not
replace functional acceptance over live sockets.

**When to run it.** Keith confirmed all-flavor functional and regression
passes for the pinned `bef4e90` tree. See the
[validation handoff](#current-state-and-next-action) for the narrower scope
of the saved evidence. Do not rerun accepted validation just to refresh the
plan. Pacing timing and row T teardown stress still need their own evidence.
Between milestones, each fix gets the unit tests plus a short targeted smoke
run when it touches runtime behavior.

1. **Prerequisite.** The user commits and pushes the current work (the waves,
   PP10, PP11 and the config rules). Every flavor is built from that commit.
2. **Each run** is the complete `TestScripts\ctsTraffic_acceptance_test.cmd`
   (server and client roles, all cases) for one flavor and one engine. The
   legacy runs use the default engine (or `-PatternEngine:legacy`) and prove the
   refactor broke nothing; the template runs add `-PatternEngine:template`.
3. **Environment.** An interactive session with live sockets (loopback; the
   cases target `localhost`) and `cdb.exe` on `PATH`. The debugger is
   `C:\debuggers\cdb.exe`, an AMD64 build, which also debugs x86 targets.
   **Elevation is not known to be required:** `ctsTraffic.exe -help` was
   verified to launch under `C:\debuggers\cdb.exe` in a non-elevated session.
   Confirm on the first full run whether the script needs elevation, and record
   the answer here. The `ctsTraffic.exe` under test must be on `PATH` or in
   the current directory. Run `server` in one console and `client` in another,
   started together (the client waits 5 seconds per case), as
   `ctsTraffic_acceptance_test.cmd server` and
   `ctsTraffic_acceptance_test.cmd client`. The optional second argument
   `debug` lowers the connection count from 100 to 1 for a trial run. Run
   files accumulate in the current directory, so use a fresh directory per run.
4. **Current TCP acceptance.** The batch retains the same 60 active cases
   per peer. Run `server ack` and `client ack` for the current template build,
   then `server compat` and `client compat` for the current server and the
   checked-in x64 2.0.4.0 client. The compatibility server uses `-ListenCompat`;
   the released client receives no template arguments. Set
   `CTS_ACCEPTANCE_EXE` to the current executable in both consoles. In the
   AppVerifier flavor, point it at `ctsTraffic_verifier.exe`: both current
   peers run under AppVerifier, never the released client. Keep each run's
   output in a separate directory outside the tracked tree.

**Flavors (6).**

| Flavor | Binary | Notes |
| --- | --- | --- |
| F1 Debug x64 | `x64\Debug\ctsTraffic.exe` | |
| F2 Release x64 | `x64\Release\ctsTraffic.exe` | |
| F3 Debug x86 | `Debug\ctsTraffic.exe` (Win32) | |
| F4 Release x86 | `Release\ctsTraffic.exe` (Win32) | |
| F5 Release x64 + Application Verifier | copy of F2 named `ctstraffic_verifier.exe` | |
| F6 Release x86 + Application Verifier | copy of F4 named `ctstraffic_verifier.exe` | |

**Step 0: Win32 build and unit tests (checked 2026-12-12).** Only x64 has been built and tested
in this refactor: the Debug and Release x64 solution builds and every unit-test
pass in this document are x64. The Win32 output folders (`Debug\`, `Release\` at
the solution root) contain only stale binaries from 2026-12-08 and 2026-12-09,
built before most of this work (`Release\` holds 3 unit-test DLLs, `Debug\` 17,
against 22 in `x64\Release`), so they must not be used. Before **any**
acceptance run, build the solution for Debug and Release Win32 from the
committed tree and pass all unit-test DLLs for both
(`vstest.console /Platform:x86`); fix any Win32-only
failure first (for example the 32-bit `size_t` receive-pool guard, contract
P12, has never run on a 32-bit target). Release Win32 also needs the BSCMAKE
setting (`BrowseInformation=false`) that was applied on 2026-12-13, which has
not been built either. Record the result in row G0 below.

**Debugger bitness.** The script invokes plain `cdb.exe` from `PATH`, with no
architecture selection. The debugger in use is `C:\debuggers\cdb.exe` (AMD64);
an x64 `cdb.exe` debugs both x64 and x86 (WOW64) targets, whereas an x86
`cdb.exe` debugs only x86 targets, so keep `C:\debuggers` first on `PATH` for all
flavors; record the cdb path and version in the notes column.

**Application Verifier (F5, F6).** The user has **already configured** the
Application Verifier settings for the image name `ctstraffic_verifier.exe`.
Those settings are the user's: the runs must not change, reset or delete them.
The script hardcodes `ctsTraffic.exe` in every
`cdb.exe` command line (client and server branches), so the exe name cannot be
passed as an argument or variable: make a script copy that replaces it, for
example `(Get-Content ctsTraffic_acceptance_test.cmd) -replace
'ctsTraffic\.exe','ctstraffic_verifier.exe' | Set-Content
ctsTraffic_acceptance_test_verifier.cmd` (written outside `TestScripts\`), copy the Release `ctsTraffic.exe` to
`ctstraffic_verifier.exe` in the run directory (with its PDB, for readable
stops), and run the copy. The same copy takes the template edit below.
**Primary check that Application Verifier is active:** `verifier.dll` appears
in the module-load output of `cdb.exe` when the process is launched under the
debugger (the cdb load messages or the `lm` list). A run whose cdb output has
no `verifier.dll` does not count and must be redone. Secondary, read-only
checks: the Application Verifier UI or `appverif -export log` lists the image
and its enabled layers, and the registry key
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution
Options\ctstraffic_verifier.exe` (the `Wow6432Node` path for x86) shows
`GlobalFlag` and `VerifierFlags`; neither replaces the `verifier.dll` check.
**A verifier stop or break counts as a failure**
(cdb stops at the break instead of printing PASSED, so a run that waits at a
`VERIFIER STOP` message or a debugger prompt is a failed run); record the stop
code and stack in the failures column.

**Recommended order (least rework).** (0) Build Win32 and pass its unit tests
(G0). (1) Run all legacy flavors first as the baseline, cheapest first: F2, F1, F4,
F3, then the verifier flavors F5, F6; a legacy failure is a script, environment
or pre-existing defect and must be understood before any template run is
judged. (2) Then the template runs in the same order, so a difference between
engines can be read against its legacy twin. (3) Fix, rebuild and rerun every
run on every affected flavor if a defect is found in the product; a fix
invalidates earlier passes for the flavors it can affect, so rerun all 12 after
a product change unless the change is shown to be confined.

**How the engine is passed (script read 2026-12-12).** The script has no engine
switch, no environment variable and no pass-through of extra arguments, and
`ctsTraffic.exe` has no environment-variable or settings-file source for
`-PatternEngine`. Every case is a literal `cdb.exe ... ctsTraffic.exe <options>`
line, so the template run needs a script edit: add `-PatternEngine:template`
to every `ctsTraffic.exe` command line, both the server and the client branches
(about 20 lines in the 10 test blocks). Do this in a copy, for example
`ctsTraffic_acceptance_test_template.cmd`, so the committed script stays the
legacy baseline; the only difference between the two runs must be that option.
Per flavor the script copies are therefore: the original (legacy), a template
copy, and, for F5/F6 only, the same two with the exe name replaced (see
Application Verifier).
The server and client must both use the same engine for every run. A small
follow-up is to give the script an optional engine argument or a `%CTS_EXTRA%`
variable appended to each line; that is a script change and needs its own
decision.

**What the script covers (all TCP).**

| In scope | Detail |
| --- | --- |
| Patterns and IO | `push`, `pull`, `pushpull`, `duplex` with `-io:iocp` and `-conn:ConnectEx`; `duplex` also with `Connect` and `ConnectByName` (6 combinations; 100 connections each, 1 with `debug`) |
| Cases per combination (10) | data verification with one pended send (`-PrePostSends:1`); `-PrePostSends:0` (ISB-controlled sends); `-verify:connection -PrePostRecvs:3`; randomized buffers `-Buffer:[32768,98304]`; `-RateLimit:10000` at console verbosity 6; `-shutdown:rude` (RST); `-BurstCount:2 -BurstDelay:150`; one 10 GB transfer with `-MsgWaitAll:on`; one 10 GB transfer with `-verify:connection -MsgWaitAll:off -PrePostRecvs:3`; the mismatched-transfer-size case that must fail (expected failure codes 1 and 2 per pattern) |
| Template-specific paths this exercises | per-receive verification offsets with MsgWaitAll on (the WaitAll policy; only the explicit `-MsgWaitAll:on` case) and off (the queued policy with `-PrePostRecvs:3`; the `-verify:connection` cases do not use the 2N pool), `-RateLimit` and `-BurstDelay` pacing, the RST path, mismatch errors (contract §11 ERR rows), randomized buffer sizes |

| Not in scope | Detail |
| --- | --- |
| UDP | The script has no UDP case (`ctsTraffic_test_max_udp_tput.cmd` is separate). UDP with `-PatternEngine:template` is selectable; the factory builds the template UDP client and server (`ctsIOPatternFactory.cpp`), so a UDP case can be added to the template run. |
| RIO | The `rioiocp` block follows a `goto :eof` and never runs, so RIO is **not covered** by this gate under either engine. RIO functional coverage needs its own run (enable the block or a copy of it); record the decision in the results table. |
| `-io:readwritefile` | Not in the script (it is not covered by this gate; `-MsgWaitAll:on` with it is rejected by the template at config). |
| Engine-specific edge cases | Hung or pending teardown (row T) and performance. |

**Supplemental functional acceptance:**

| Gap | Test and pass criteria |
| --- | --- |
| RIO and ReadWriteFile | Run Push, Pull and Duplex over loopback with each same-engine pair. Include RIO explicit sends and default ideal-send-backlog sends. Assert endpoint success, expected transfer totals, and no data errors in the connection logs. Start with Release x64, then run the supplemental cases across the recorded build flavors. |
| Pacing on those executors | Use the rate, burst and verified Duplex cases in `TestScripts\ctsTraffic_PacingRuntimeTest.ps1` as the workload reference. Explicitly select each engine at both ends; the existing pacing script alone uses the default engine. Check that transfers complete without data errors and that observed pacing matches each engine's documented rate and burst behavior. Use status and connection CSVs for aggregate evidence; measure precise send timing outside the debugger and verifier. |
| Template multi-receive data verification | Use Duplex, `-Verify:data`, `-PrePostRecvs:4`, and uneven sizes including a short final receive. For IOCP and RIO run explicit `-MsgWaitAll:on`, `:off`, and omitted; for ReadWriteFile run omitted and check that explicit `:on` fails before traffic starts. Check the effective policy in the settings banner and verify bytes and error counts. For legacy comparisons use a supported receive depth. |
| TCP behavior and option regressions | Run the existing keep-alive and rate-limit config scripts against the current binary; use the existing keep-alive runtime script for timeout/probe behavior rather than inferring it from a successful transfer. Retain the protocol and verification unit cases for deterministic short/zero-byte completion and transfer errors. |
| Template UDP | Phase 5 lockstep testing passed; phase 7 matched legacy/legacy and template/template loopback acceptance passed. See the current handoff for the separate two-VM UDP evidence and remaining lab/benchmark work. |

Nothing in this script is expected to fail or be skipped under the template
engine: all cases are TCP, and none uses an option the template rejects
(`-MsgWaitAll:on` is used only with `iocp`, and the rate and delay values are
far inside the config ceilings). Cases that do not give `-MsgWaitAll` run with it
on under legacy (always) and off under template (its default is on only with
`-verify:data` and `-PrePostRecvs` > 1; the script's data cases use one receive), so
the two engines differ in that flag for those cases; the explicit `on` and `off`
cases pin it.

**What pass means.** Every case prints `PASSED` and none prints `TEST FAILED`
or stops at `PAUSE`. The script itself only inspects exit codes: in the last case, `EXPECTED_ERROR=1` (the client for every pattern, and the server for push) requires the exit code to equal the connection count, and `EXPECTED_ERROR=2` (the server for pull, pushpull and duplex) requires any non-zero exit code. Also read each case's `*_errors.log` and `cdb` output: no
crash, fail-fast, break-in, assert or unexpected error text, and the legacy and
template runs show the same error codes for the expected-failure case. A pass
that only reaches the end without `PAUSE` but has a `cdb` exception is a fail.
Note: the `%ERRORLEVEL%` printed inside the parenthesised blocks is expanded
when the block is parsed, so the number in a `TEST FAILED` line can be stale;
rely on the PASSED/FAILED line and the logs, not the printed number.

**Historical results.**

| # | Flavor | Engine | Date | Result | Failures | Notes (cdb path/version, verifier confirmed) |
| --- | --- | --- | --- | --- | --- | --- |
| G0 | Step 0: Win32 Debug and Release build, all unit tests `/Platform:x86` | n/a | 2026-12-12 | PASS | none | Win32 Release and Debug solution builds succeeded; `vstest /Platform:x86`: Release 641/641, Debug 641/641. Exes built from the tree at 869fb45 plus two small uncommitted edits (`ctsIOPatternVerificationPolicy.hpp` 1 line, `ctsRioIocp.cpp` 1 line) |
| G1 | F2 Release x64 | legacy | 2026-12-12 | PASS | none | 60/60 PASSED server, 60/60 client, 0 TEST FAILED, 15:48. cdb `C:\debuggers\cdb.exe` 10.0.29547.1002 AMD64 |
| G2 | F1 Debug x64 | legacy | 2026-12-12 | PASS | none | 60/60 + 60/60, 16:04 |
| G3 | F4 Release x86 | legacy | 2026-12-12 | PASS | none | 60/60 + 60/60, 16:07 |
| G4 | F3 Debug x86 | legacy | 2026-12-12 | PASS | none | 60/60 + 60/60, 16:02 |
| G5 | F5 Release x64 + AppVerifier | legacy | 2026-12-12 | PASS | none | 60/60 + 60/60, 22:02. verifier.dll confirmed: `ModLoad: ... C:\WINDOWS\System32\verifier.dll` and `AVRF: ctstraffic_verifier.exe: ... flags 0x816431E7: application verifier enabled` in every one of the 120 cdb launches; no VERIFIER STOP |
| G6 | F6 Release x86 + AppVerifier | legacy | 2026-12-12 | PASS | none | 60/60 + 60/60, 23:26. verifier.dll and the AVRF enabled line in all 120 launches (WOW64 loads it twice, 240 AVRF lines); no VERIFIER STOP |
| G7 | F2 Release x64 | template | 2026-12-12 | PASS | none | final binaries (HEAD 869fb45 + uncommitted working tree, new MsgWaitAll default); 60/60 + 60/60, 15:36; `PatternEngine: template` in all 120 launches |
| G8 | F1 Debug x64 | template | 2026-12-12 | PASS | none | same build state; 60/60 + 60/60, 15:58 |
| G9 | F4 Release x86 | template | 2026-12-12 | PASS | none | same build state; 60/60 + 60/60, 16:18 |
| G10 | F3 Debug x86 | template | 2026-12-12 | PASS | none | same build state; 60/60 + 60/60, 16:05 |
| G11 | F5 Release x64 + AppVerifier | template | 2026-12-12 | PASS | none | same build state; 60/60 + 60/60, 22:10; verifier.dll and AVRF enabled in all 120 launches; no VERIFIER STOP |
| G12 | F6 Release x86 + AppVerifier | template | 2026-12-12 | PASS | none | same build state; 60/60 + 60/60, 22:19; verifier.dll and AVRF enabled in all 120 launches (240 AVRF lines under WOW64); no VERIFIER STOP |
| G13 (optional) | RIO block enabled, either engine | | | | | not run (RIO block is unreachable in the script; needs its own decision) |

Run notes (2026-12-12). G1-G6 (legacy) ran on the earlier build of the same tree; G7-G12 (template) ran on the final binaries (HEAD 869fb45 plus the uncommitted working tree), with the template engine's `-MsgWaitAll` default now off unless `-Verify:data` and `-PrePostRecvs>1` and the IO function is not `readwritefile`; explicit values are honored (the script's `-msgwaitall:on` and `-msgwaitall:off` cases pass them explicitly). Server and client ran together, hidden, one run at a time, from fresh directories under `%TEMP%\ctsG\Gn-engine` (outside the tree) with script copies (template copy: `-PatternEngine:template` added to every `ctsTraffic.exe` line; verifier copies use `ctstraffic_verifier.exe`); every server and client exit code was 0 and no `cdb` exception, break-in or verifier stop was seen. **The directory holding the exe must be on `PATH`**: with the exe only in the current directory, `cdb.exe ... ctsTraffic.exe` fails with Win32 error 2, so the first attempt was discarded and the runs put the run directory on `PATH`. **Elevation:** this session was already elevated, so whether the script needs elevation was not determined. On the failure `PAUSE` the runs would not hang (stdin was empty). In the last (mismatch) case the template server reports `Protocol Error: Too Much Data Transferred` where legacy prints `ErrorTooMuchDataTransferred`; the counts and error classes match (a cosmetic text difference).

When the gate is exercised, a failure in a template run that its legacy twin
does not show is a refactor defect to fix first, not a script defect to work
around.

### Two-VM Duplex stress pilot

Keep this suite as a regression test after the refactor. Use the short pilot
after changes to Duplex I/O, cancellation, or teardown, and the full matrix
when those changes warrant overnight validation.

`TestScripts\ctsTraffic_duplex_stress.cmd -ExecutionTarget TwoVm -Flavor All -List`
shows the opt-in template TCP RIO Duplex matrix without contacting the lab. On
`ctsRel-A` and `ctsRel-B`, run preflight with the pinned build and lab inputs,
then a short `-Mode Baseline -Row 5 -BaselineConnections 1` pilot. Full `-Mode
All` runs Release, Debug, and Release with Application Verifier. After the
lease-loss safety rehearsal, each flavor schedules smoke, six controls, then
six fault runs. Unexpected counts, nonzero exits, timeouts, and ctsTraffic
crashes fail the affected run, not the schedule. The runner collects evidence
(including a process dump on a crash), confirms cleanup on both guests, and
continues without retrying that run. A guest bugcheck stops the suite and leaves
the guest untouched for investigation. An unclassified reboot, lost guest
contact, or unconfirmed cleanup also blocks launches; see `GuestIncidents`
and `StopReason`. The runner saves its JSON and peer evidence in the `RunId`
subfolder of the configured `-EvidenceRoot`. Per-peer `Logs` lists the
available log paths.
The supervisor JSON includes `FieldDescriptions`, an in-file guide to the
run, row, workload, peer, and connection total fields.
`Runs` lists attempts in execution order with the verdict, counts, and
process outcome for each peer.
Smoke is identified as `Phase: Smoke` even when its settings come from row 5.
The supervisor JSON's `Workloads` array groups each server with every client
that targeted it, by server worker ID, including failed rows and replacement
clients. Each workload includes a `Result` even if it did not pass the runner's
checks. The result reports each peer's connection totals, process outcome,
and observed exit code separately from the workload verdict. `BUGCHECK` means
an observed peer was interrupted by a confirmed guest blue-screen reboot;
a plain reboot or lost contact is not enough to assign that outcome.
A timeout means the watchdog expired, not that a hang was proven. The report does not grade
whether a particular pacing timer was pending or canceled at teardown.
Each workload identifies the flavor, row, and recorded phase. Older
requests omit phase and server worker ID when those values weren't recorded.
Lease rehearsals
are listed separately under `Rehearsals`; unmatched clients are listed under
`UnpairedClients` rather than assigned to a server by guesswork. Each peer entry includes its
guest `Executable` and `Arguments`, any collected exit receipt, and the host
paths of available logs. `ConnectionTotals` reports successes, total failures,
and the network/protocol error breakdown from the peer's final connection-log
summary. It is `null` if no unique summary is available; this is not a zero
count. A recorded command without a receipt does not prove that the process
started. This
matrix is a subset of Stage T. Preserve evidence and reconcile uncertain
cleanup on both guests before retrying.

After provisioning the dedicated lab, run `TestScripts\ctsTraffic_DuplexGuestSetup.ps1`
from Windows PowerShell on the host with `-LabDefinitionPath`, `-ServerVMId`,
and `-ClientVMId`. It sets `RemoteSigned` at `CurrentUser` scope for the guest
test accounts when Windows is using its default `Restricted` policy, then
checks the policy in fresh shells. Setup also protects the guest lab root and
its `runs` staging directory: it removes writable grants for Authenticated Users,
preserves other ACL entries, refuses unexpected writable principals, and verifies
that the worker account can create, read, and remove a staging file. It does not
override explicit execution policies, change debugger or host ACLs, or rewrite
existing evidence. Preflight checks both guest staging ACLs and debugger
protection, and reports `Restricted` or `AllSigned` as a blocker for unsigned
workers. Preflight does not change ACLs or execution policy.

The supervisor checks its local controller heartbeat every five seconds and
reports progress every five minutes. A missing or temporarily locked heartbeat
does not renew the 60-second controller lease. Guest workers wait on the CDB
and test process handles, and wake for changes to heartbeat or diagnostic files.
CDB holds the test process at its initial break until the worker has captured
the process identity and checked job ownership. This covers very short clients
that might otherwise exit before a handle can be acquired.
The verifier lane launches `ctstraffic_verifier.exe` for the verifier policy, but
CDB loads symbols under the original PE name, `ctsTraffic.exe`. The runner still
requires proof that CDB loaded the matching private PDB from the staged path.
The controller waits for guest completion receipts to recycle client slots;
process exit alone does not establish that the job is empty or that evidence
was collected. File notifications are hints, with bounded fallback reads.
Listener readiness and cleanup retain bounded 100 ms checks. Product status
sampling remains at 100 ms for fault evidence, not for supervisor liveness.

Normal guest lease renewals are five minutes, or 150 seconds for clients with
a configured lifetime of up to 120 seconds, with 30 seconds of grace. Hard
deadlines can end a worker earlier. The lease-loss rehearsal uses a shorter
15-second lease to exercise the same stop path without waiting minutes.

**Phases 3–5 Two-VM orchestrator (`TestScripts\ctsTraffic_TwoVmPhase3to5.ps1`),
IFEO defaults, and ASan runtime dependencies (2026-12-28):**

- **AppVerifier IFEO profile (`ctstraffic_verifier.exe` only):**
  `VerifierDlls=vrfcore.dll vfbasics.dll vfcuzz.dll`, `GlobalFlag=0x100`,
  `VerifierFlags=2170827239` (`0x816431E7`), `PageHeapFlags=0x3`,
  `DelayFreeSizeMB=64` (never configured for `ctsTraffic.exe`). Both guests
  also enable WER `LocalDumps` (`DumpType=2`, `DumpCount=10`) on `ctsTraffic.exe`,
  `ctstraffic_verifier.exe`, and `svchost.exe`.
- **ASan guest deployment (`clang_rt.asan_dynamic-*.dll` + `vcruntime140*.dll`):**
  Clean Windows 11 Pro lab guests lack the VC++ Redistributable, while
  `clang_rt.asan_dynamic-x86_64.dll` imports `vcruntime140.dll` and
  `vcruntime140_1.dll` (`clang_rt.asan_dynamic-i386.dll` imports `vcruntime140.dll`).
  `Test-TwoVmBuildProvenance` and the stage `build-manifest*.json`
  `runtime_dependencies` stage `vcruntime140*.dll` (from
  `VC\Redist\MSVC\<ver>\{x64,x86}\Microsoft.VC145.CRT\`) alongside
  `clang_rt.asan_dynamic-*.dll` so guest `Asan` runs load cleanly without
  `0xC0000135` (`STATUS_DLL_NOT_FOUND`), with
  `ASAN_OPTIONS=abort_on_error=1:handle_segv=1:detect_leaks=0:symbolize=1`
  scoped to `Asan` workers only.
- **Phases 3–5 live run (`05e2fa6`, 2026-12-28):** Phase 3 (`18/18` PASS: TCP
  `-ListenCompat` vs `2.0.4.0` `12/12`, live ISB `34`/`32` escalations to
  `4 MiB` `2/2`, `ctsAcceptEx` churn `4/4`), Phase 4 (`11/11` PASS: `6/6` clean
  UDP MediaStream + jitter CSV/QPF with `3` template + `3` legacy Q22 fix,
  `1/1` Hyper-V vNIC startup disconnect `FATALABORT`, `2/2` mid-stream vNIC
  disconnect/reconnect, `2/2` post-outage TCP `iocp` & UDP recovery), and
  Phase 5 (`174/174` PASS: `48/48` deterministic + `126/126` randomized chaos
  across `ReleaseVerifier`, `Debug`, `Release`, and `Asan`, `0` crashes/hangs/WER
  dumps).

### Two-VM Network & Kernel Diagnostics Playbook

How to isolate and prove transport/kernel vs. `ctsTraffic` bugs when stress runs
surface data mismatches or unexpected socket timeouts (`05e2fa6` findings on
`ctsRel-A` / `ctsRel-B`, Windows 11 Build `26300`, `afd.sys 10.0.26100.8036`):

1. **Isolation matrix before touching product code:**
   - Separate **steady state** (`-TimeLimit` graceful run) from **abrupt process
     termination** (`FORCED_STOP` / `Stop-Process -Force` mid-stream).
   - Separate **server vs. client** (`Server=Verifier` + `Client=Release` vs.
     `Server=Release` + `Client=Verifier`).
   - Compare **`template` vs. unmodified `legacy`** and **`rioiocp` vs. `iocp`**.
   - Keep `pktmon` overhead in mind: capturing full packets (`--pkt-size 0`)
     can change timing; use `--log-mode circular --file-size 256` filtered to
     `-p <port> -t TCP` across short retries.
2. **Simultaneous dual-VM `pktmon` + `etl2pcap` wire verification:**
   - Capture both peers (`pktmon start --capture --comp nics --pkt-size 0|128 --log-mode circular --file-size 256`),
     convert with `pktmon etl2pcap`, and align payload bytes against the
     64 KiB `uint16_t` `0x0000..0x7fff` pattern (`ctsIOPattern.cpp`).
3. **Observed failure patterns (2026-12-28):**
   - **RIO `TerminateProcess` send-drop (`ctsIOPattern found data corruption`):**
     Under `-IO:rioiocp -PrePostSends:8 -Buffer:[32768,65536]`, killing the
     server mid-stream reproduced corruption in both `template` and unmodified
     `legacy` (`Server=Verifier` + `Client=Release` also hit it; steady-state
     and `iocp` had `0`). `pktmon` proved `ctsRel-A` sent valid contiguous
     bytes through `0xdbfd` (`rel=2,309,197`), then during `Stop-Process` sent
     `36,797` + `57,922` valid bytes starting at pattern offset `0x5f24` at the
     **same next TCP sequence number** before `RST` — dropping a `33,575`-byte
     `RIOSend` inside `afd.sys` rundown while `ctsRioIocp`'s locked
     `InitiateRequest()` cannot skip a send and continue.
   - **Failure-mode `RIOSend (10060)` (`WSAETIMEDOUT`) after missed `RST+ACK` and
     suppressed follow-up `RST`s:**
     Dual-VM `pktmon` on port `45960 <-> 54966` (all `50 MB / 50 MB` payload +
     `DONE` + `ACK!` completed) showed `ctsRel-B` transmitted `[RA]` (`RST+ACK`)
     at `+1.501s`, `ctsRel-A` never received `[RA]`, and `ctsRel-B` received
     all 6 server retransmissions of `b'ACK!'` (`+1.712s .. +11.039s`) while
     emitting **zero** follow-up `RST`s, causing `ctsRel-A` to abort with
     `10060` after `19.1s`. `netsh wfp show filters` on `ctsRel-B` (`2,116`
     items) showed **0** WFP TCP/Stealth `BLOCK` filters (only `Port Scanning
     Prevention Filter` on `FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4/V6`), indicating
     `tcpip.sys` closed-port `RST` throttling / vSwitch burst drop rather than a
     WFP firewall rule; `$abortCode` in `ctsTraffic_DuplexStress.ps1` now
     accepts `10060` in Failure mode (`883fb26`), while `Baseline` stays strict.

## Acceptance criteria

- The [Phase G functional acceptance gate](#phase-g-functional-acceptance-gate-added-2026-12-12)
  is satisfied at significant runtime-affecting milestones. Use the 12-run
  baseline when fresh acceptance is needed; retain the accepted evidence for
  the pinned tree in the [validation handoff](#current-state-and-next-action).
  Functional acceptance does not verify pacing timing or close row T.
- One executable supports both engines, legacy by default, with unambiguous
  reported selection and early rejection of unsupported template combinations.
- All supported template compositions build and have focused policy tests
  plus production-interface lifecycle tests. Unit tests require no live peer.
- Deterministic comparisons agree on required semantics; every intended
  difference has its own explicit decision and tests.
- Both same-engine peer pairs complete matched traffic tests. All TCP IO
  models in the milestone are exercised, including RIO resource lifecycle.
- Existing legacy, socket, statistics, and UDP behavior remains covered and
  passing. All new tests actually execute; unrun scenarios remain unverified.
- The row T teardown stress passes for both engines: no hang, crash,
  fail-fast or assert when sockets are cancelled and destroyed with IO and
  delayed sends pending. Because `ctsSocket::Shutdown()`,
  `ctsSocketState::Shutdown()`, and `ctsSocketBroker` teardown were modified,
  Stage T explicitly includes **high-concurrency randomized abrupt-shutdown
  chaos stress** before rollout approval:
  - Spin up **hundreds to thousands of concurrent connections** (e.g.,
    256–2,000+ sockets across TCP `iocp`, `ReadWriteFile`, `RioIocp` in
    Push/Pull/Duplex with pacing/burst timers, and multi-connection UDP
    MediaStream with active start/renderer/send timers).
  - Repeatedly interrupt client and/or server processes on **randomly chosen
    short timers** (e.g., randomized 50 ms–3,000 ms windows using `-TimeLimit`,
    console Ctrl-C/`CTRL_BREAK_EVENT` graceful-abort signals, and asymmetric
    peer kills) across dozens of rounds so `ctsSocket` and its children are
    destroyed mid-`Creating`, mid-`Connecting`, mid-`InitiatingIo`, mid-timer
    callback, mid-IO completion, and mid-`Closing`.
  - Pass across **Debug, Release, Release + Application Verifier
    (PageHeap/Locks/Handles), and x64 AddressSanitizer** (ASan separately with
    AppVerifier disabled) with zero deadlocks/hangs, zero crashes/AVs, zero
    fail-fasts/asserts, zero verifier/ASan errors, and bounded clean exit.
- Measured throughput, CPU cost, per-connection memory, and binary size are
  reported for representative equivalent runs. Define acceptable regression
  limits before measurements; compile-time composition alone is not proof of
  a performance improvement.
- Architecture/code-flow/usage documents describe the implemented state.
  The legacy engine is neither removed nor made non-default in this milestone.

## Subsequent product work and decisions

### Template TCP completion wire modes

**Revised 2026-12-17.** Select the template TCP completion handshake by
server endpoint: `-Listen` for ACK clients, `-ListenCompat` for older clients.
One process can host both endpoints with AcceptEx. New template clients
always use ACK and have no compatibility option. Do not negotiate or fall
back automatically. Compatibility preserves the old framing, not the
legacy `ctsIOPattern` engine.

- **ACK (default):** After both sides finish payload I/O, the server sends
  `DONE` (four ASCII bytes). The client validates it and sends `ACK!`
  (four ASCII bytes). The server
  counts success only after it reads and validates that `ACK`; a local send
  completion alone is not proof of delivery. A valid `ACK` can establish
  delivery even if the local `DONE` send reports `10054`. A missing,
  malformed, or timed-out `ACK` cannot pass. A silent peer is bounded by the
  existing workload timeout; this handshake adds no per-message timer.
  After validating the client's `ACK!`, the server returns `ACK!`, then
  waits for the client's FIN or RST. A graceful client sends the first FIN
  after sending `ACK!` and reads the returned `ACK!` before the server FIN.
  A rude client waits only for the returned `ACK!` before resetting, so a
  local ACK send completion is never used as proof that the server received
  it. The server does not actively close
  the connection and therefore avoids taking the normal `TIME_WAIT` role.
- **Compatibility (explicit):** The server sends `DONE` and does not wait for
  an application-level `ACK`. It accepts `WSAECONNRESET` (`10054`) on the
  pending `DONE` send only after all payload I/O has completed. This is a
  compatibility success, not proof of `DONE` delivery. Resets during payload
  I/O and other errors on the `DONE` send still fail. After a successful
  `DONE` send, the server posts one final receive for FIN or RST, independent
  of payload receive depth.

See the [wire protocol](ctsTraffic_WireProtocol.md) for byte-level framing.
Record the mode of each endpoint in the settings output. Cover valid ACK, missing or
invalid ACK, rude shutdown ordering, no fallback on mode mismatch, and the
narrow Compatibility reset exception. Replay the two-VM RIO Duplex row 2 in
both modes; check both peers' counts and exit codes.

| Item | Proposed disposition / decision point |
| --- | --- |
| AddressSanitizer (ASan) validation | After the Release x64 + Application Verifier Duplex stress pass, build a separate x64 `ctsTraffic` configuration with AddressSanitizer enabled. Run the template-to-template Duplex controls and teardown fault cases with Application Verifier disabled on both peers. Keep ASan reports and run logs separate from the Application Verifier results. This is a follow-up check for memory errors, not a performance baseline. |
| First milestone boundary | TCP-first as defined above. The UDP template was historically selectable via `-PatternEngine:template`; it is now the only runtime engine and that option is removed. The common interface still carries UDP's out-of-band callbacks, Abort and FatalAbort. |
| Template API and concrete policy names | Finalize narrow signatures and constructor/lifetime ordering as each policy batch lands; retain existing naming conventions where practical. |
| Pacing and protocol differences in the draft headers | Preserve legacy observable behavior for comparison; make any intentional behavior correction a separately decided change. |
| Performance acceptance limits | Agree on representative hardware/workloads and tolerances before live performance validation. No measurements have been taken. |
| UDP migration | UDP uses separate client and server engines, apart from `ctsIoPatternTcp`. TCP and UDP share only the common interface (batch 5) and the policies that genuinely apply to both, such as Buffer and statistics. Each engine therefore contains only the code its protocol needs: TCP carries no media framing, timers or frame callbacks; UDP carries no Pattern policy (Push/Pull/PushPull/Duplex), ideal send backlog, connection-ID handshake or "DONE" framing. This mirrors historical legacy, where the MediaStream client and server were separate classes (`ctsTraffic\ctsIOPatternMediaStream.cpp`). `ctsIoPatternTcp` is not given UDP partial specializations or `if constexpr` protocol branches. Consequence for post-parity cleanup: once the common interface allows it, the TCP engine can drop or no-op `SetParent` and `RegisterCallback` (PP1, PP2). [UDP engine plan](#udp-engine-plan) phases 1-7 are complete, including framing, frame accounting, client/server media policies, lockstep, production hookup and matched live acceptance; template is now the only runtime path. |
| Per-IO OVERLAPPED allocation in `ctThreadIocp` | Every IOCP request allocates a `ctThreadIocpCallbackInfo` (OVERLAPPED plus `std::function`) under the socket lock (`ctl\ctThreadIocp.hpp:147-157`, `ctl\ctThreadIocp_shard.hpp` (`new_request`; line numbers drifted after the 2026-12-29 rewrite)) and frees it on the completion thread after the callback (`ctThreadIocp.hpp:197-199`), in both engines. Consider options that avoid the per-IO allocation and free, for example reusing the OVERLAPPED of an IO that just completed for the next request on the same socket, or a fixed per-socket pool sized to the pattern's maximum outstanding IO; keep `cancel_request` and the inline-failure paths correct, and avoid a `std::function` heap allocation. Measure first; this is an executor change outside the policy batches, decided separately (contract §14 Q9). |
| RIO send-ID lookup | `ReturnSendId` binary-searches the sorted RIO send pool on every RIO send return. Consider carrying the pool index in the task, or a pre-sized hash map. Measure first (contract §14 Q10). |
| `FAIL_FAST_IF_MSG` on hot paths, solution-wide | In this WIL version, `FAIL_FAST_IF_MSG` tests its condition inside a non-inlined call. Every passing check therefore costs a call that evaluates the message arguments and blocks optimization; `FAIL_FAST_MSG` and `FAIL_FAST_IF` do not. Batch 1 adds an inline replacement macro and uses it in the buffer policy. The Release x64 disassembly of the test DLL confirms the gain: `FailFast_IfMsg` calls fell from 784 to 0, each passing check is now a compare and branch, and `.text` shrank by 944 bytes (static evidence; no runtime benchmark was run). **Done 2026-12-08:** the macro is `CTS_FAIL_FAST_IF_MSG` in `ctl\ctFailfast.hpp`. At `RESULT_DIAGNOSTICS_LEVEL_FAIL_FAST >= 5` (Debug) it forwards to WIL, so Debug keeps the condition text; Release uses the inline form. 83 sites were converted (72 in `ctsTraffic`, 11 in `ctl`). `ctThreadIocp` has no fail-fast checks, and the SendRecv/ReadWrite IOCP functors use only `FAIL_FAST_MSG`, so none of them needed a change; `ctsRioIocp.cpp` did. By decision, the 5 conditional `THROW_*_MSG` uses (4 `THROW_HR_IF_MSG`, 1 `THROW_IF_WIN32_BOOL_FALSE_MSG`; all cold) are unchanged. Release x64 `FailFast_IfMsg` call sites across `ctsTraffic.exe`, `ctsPerf.exe` and the 17 MSTest DLLs: 262 at `4fa7a1c`, then 129, 69, 23 and 0 after the four commits in turn; total `.text` is 3,744 bytes smaller (static evidence; no runtime benchmark). Each check stays; only its form changes. |
| `ctPerformanceCounterDataAccessor` move assignment (ctsPerf only) | Not reachable today: the only user is the `m_accessor` member of `ctPerformanceCounterCounterImpl`, which is constructed in place and never move-assigned. Fixed defensively in `ctl\ctPerformanceCounter.hpp`: the move-assignment operator now returns early on self-assignment and calls `clear()` (which releases held `IWbemObjectAccess` pointers) before taking over `rhs`'s members, leaving `rhs` empty. The copy operations are deleted and the move constructor starts from empty members, so no other special member needed a change. No unit test: no test project covers `ctPerformanceCounter`, and the class needs live WMI. Not yet compile-checked. |
| Default `-MsgWaitAll` with `-Verify:data` and `-PrePostRecvs` > 1 (template) | **Status: implemented; built and unit-tested (Debug and Release, x64 and Win32: 645 of 645 each).** Design (template engine only): `-MsgWaitAll` defaults to OFF; the default is ON only when ALL of `-Verify:data`, `-PrePostRecvs` > 1 and an IO function other than `-io:ReadWriteFile` hold; an explicit `:on`/`:off` is always honored (`:on` with ReadWriteFile stays rejected). Code: `ParseForMsgWaitAll` records whether the option was given and does the rejection; `ApplyMsgWaitAllDefault()` runs right after `ParseForPrePostRecvs` (the values it needs are parsed by then, so argument order does not matter). Banner: the `(MsgWaitAll defaulted off: ReadFile cannot pass MSG_WAITALL)` note appears only when MsgWaitAll was unspecified, template, ReadWriteFile, `-Verify:data` and `-PrePostRecvs` > 1 (the case where the default would otherwise be on); no default-versus-explicit marker. Help text (`-MsgWaitAll`, `-PrePostRecvs`, `-Verify`), contract §11 rows and the architecture doc state the rule. Tests (`ctsConfigUnitTest`): `MsgWaitAll_TemplateDefaultMatrix` (template x iocp/rioiocp/ReadWriteFile x verify data/connection x `-PrePostRecvs` 1/4 x unspecified/on/off: option, banner policy line, note), `MsgWaitAll_TemplateDefaultDoesNotDependOnArgumentOrder`, `MsgWaitAll_LegacyDefaultIsStillAlwaysOn`, `MsgWaitAll_TemplateHonorsOffAndDefaultsOffForReadWriteFileOnOtherwise`, `Banner_NotesMsgWaitAllDefaultedOffOnlyForUnspecifiedReadWriteFile`. A template run with `-io:iocp` and no `-MsgWaitAll` does not pass MSG_WAITALL unless the rule applies; legacy always does, so **cross-engine performance and acceptance comparisons must give `-MsgWaitAll` explicitly**. **Decided 2026-12-13: legacy is not changed.** Legacy's `MsgWaitAll` (always on, even after `:off`, regardless of verify or receive depth) differs from this design; legacy is the Phase G baseline and is being replaced, and legacy rejects `-Verify:data` with `-PrePostRecvs` > 1, so the default-on case never reaches it. Code: `g_msgWaitAllDefaultedOff` and `g_msgWaitAllSpecified` in `ctsConfig.cpp`; the banner is in `PrintSettings`. |
| Default TCP keep-alive (stage K, existing legacy behavior) | **Decided 2026-12-09:** a separate stage, independent of the policy batches, scheduled after the 2e commit and before slice 3ab. Today keep-alive is off unless `-Options:keepalive` (system default timers) or `-KeepAliveValue:<ms>` is given (`ctsTraffic\ctsConfig.cpp:902`, `:976-992`, `:5061-5097` at `89603a9`); with neither, a TCP connection whose only outstanding IO is a Recv waits forever if the peer's RST is lost (TCP never retransmits an RST). This is the leading explanation for the rarely reported Duplex "hang" (no `-RateLimit` or burst; not reproduced). Keep-alive probes are answered by any live peer, so idle periods from `-RateLimit` or burst never end a healthy connection; only an unresponsive peer is detected. Change: default `KeepAliveValue` to 60000 ms for TCP on both client and server (the existing code sets a 1-second probe interval, so a dead peer is detected after about 60 s plus the system's probe count); keep `-Options:keepalive` meaning system defaults; add an explicit way to turn keep-alive off: both `-KeepAliveValue:0` and `-KeepAliveValue:off` (decided 2026-12-09, consistent with the existing options; `:0` is rejected today); accepted server sockets already get the setting, because both accept paths call `SetPreBindOptions` on the accepted socket, which applies keep-alive (`ctsSimpleAccept.cpp:220`, `ctsAcceptEx.cpp:299-301`, `ctsConfig.cpp:4949` at `89603a9`), so tests confirm the new default reaches them; update the help text and settings printout. Process: forge plans, rubber-duck reviews, tester writes tests first, full review. Applies to both engines alike, so it doesn't affect their comparison. **Implemented (`4b30278`) and validated 2026-12-10:** Debug and Release x64 build; all 409 unit tests pass in each; `TestScripts\ctsTraffic_KeepAliveConfigTest.ps1` passes 44/44 (22 cases × 2 builds); `TestScripts\ctsTraffic_KeepAliveRuntimeTest.ps1` (Release, ETW-corroborated loopback probes, elevated) passes 18/18, including the 60000 ms default on ConnectEx, ConnectByName, AcceptEx and accept, and no probes with `:off`/`:0`; code review found no defects. Changes: default 60000 ms for TCP client and server, the implicit server `-Options:keepalive` default removed; `:0`/`:off` (any case) disable keep-alive and are rejected together with `-Options:keepalive`; `-conn:ConnectByName` now sets `SO_UPDATE_CONNECT_CONTEXT` after connecting, as the `WSAConnectByName` documentation requires (keep-alive already took effect there in testing; this follows the documented contract); help text, settings printout and README updated. |
| Post-parity cleanup of `ctsIoPatternTcp` | **Recorded 2026-12-10.** Items PP1-PP14 were each decided 2026-12-13 for the template engine only (legacy untouched); the code comments say `PPn decision`. Contract §11 row "Post-parity decisions PP1-PP9, PP12-PP14". Not on this list because they are user-visible: the legacy error codes and text (Q3/U1, covered by the row below) and the MAXINT running-state convention. **Interface:** PP1 and PP2 **done:** `SetParent` and `RegisterCallback` are non-pure no-ops in `ctsIoPatternInterface`, and the template engine no longer stores `m_parentSocket`/`m_callback`; PP3 **kept:** `GetRioBufferIdCount` stays `size_t` (it sizes a `std::vector` in the RIO executor). **Ordering, all kept as invariants (unobservable in the product, they keep the lockstep differential deterministic):** PP4 member order (`GetTransferSize` before `GetTcpBytesPerSecond`, U4); PP5 `GetBufferSize()` before the RIO resource check (moving the delayed-Send hold ahead would change the random draws under `-Buffer` ranges); PP6 the server's `GenerateConnectionId` after the policies sample their settings. **Legacy quirks, all kept (U7):** PP7 `wasMoreIo` via `Protocol::IsCurrentStateMoreIo` (the protocol state also reflects an error that already ended the transfer, which the task's buffer type cannot; switching would change which late completions are counted in the statistics); PP8 a failed Recv after completion still calls `CompletedTask` (it releases the receive's in-flight bytes); PP9 the process-wide `TcpStatusDetails` counters include control bytes (P8; user-visible; kept as the conservative option and **flagged to the user**); PP10 **done 2026-12-13 for the template engine:** removed the two redundant calls, the engine destructor's `EndStatistics` (`m_stats` is destroyed with the engine, so ending it was unobservable) and the `m_started` guard (`SetConditionally` already keeps the first start); kept: the stage calls in `InitiateIo` (SendCompletion/RecvCompletion/Graceful/Hard/RequestFin: they end the statistics as early as possible and the first call wins), the end in `CompleteIo` when the protocol completes or fails, and `PrintTcpInfo`'s end (guards a connection that never completed); no observable behavior change, legacy untouched; two Tester pins changed because they asserted the destructor's end (`PP10_DestructorEndsStatisticsThatWereNotEnded` -> `PP10_DestructorDoesNotEndStatistics`, `PP10_DestructorOfAnEngineThatNeverStartedEndsButDoesNotStart` -> `PP10_DestructorOfAnEngineThatNeverStartedChangesNothing`; they observe the member from inside its destructor); formerly **deferred 2026-12-12:** existing tests pin start-once, end at SendCompletion, end on failure and `PrintTcpInfo` ending, but not the destructor, the individual RecvCompletion/Graceful/Hard/RequestFin stage calls, the Abort/FatalAbort paths, or `PrintStatistics` output when the connection never completed; Tester must add those pins first, and the plan must say which calls are redundant). **Legacy limitations that could be lifted (*behavior*):** PP11 **done 2026-12-12 for the template engine** (per-receive verification offsets, config gated on `-PatternEngine`; contract §11 "PP11"; legacy keeps the limit; `ctsIOPatternVerificationPolicy.hpp`, `ctsConfig.cpp`; **revised 2026-12-13:** no byte copy of out-of-order completions: a held receive keeps its slot leased until resolved, the receive pool is 2 x `-PrePostRecvs` with `-Verify:data` (e.g. 16 MB for `-Buffer:1048576 -PrePostRecvs:8`), a ring of that capacity replaces the deque, and an exhausted pool posts fewer receives until a resolution lets the executor's `InitiateIo` loop catch up; **2026-12-13 addenda:** with `-MsgWaitAll` on (explicit, or the template default: on only with `-Verify:data`, `-PrePostRecvs` > 1 and an io function other than `-io:ReadWriteFile`) a second policy `ctsIoPatternVerifyDataWaitAll` stamps offsets at post time and verifies each completion at once, with no queue and no 2N pool; the queued policy remains for `-MsgWaitAll:off`; the template engine rejects `-MsgWaitAll:on` with `-io:ReadWriteFile` (ReadFile cannot pass MSG_WAITALL; legacy accepts and ignores it); the banner prints receive-buffer bytes and the policy via `ctsIoPatternReceivePoolSlots` in `ctsIOPatternInterface.h`; contract §11 rows "-MsgWaitAll verification policy", "-MsgWaitAll:on with -io:ReadWriteFile" and "Start-of-test banner"; Release x64 `BrowseInformation` was turned off in `ctsTraffic.vcxproj` because BSCMAKE hit its internal limit with the extra engine instantiation); PP12 **kept:** the Duplex `MAXLONG` per-IO cap (`ctsIOPatternPatternPolicy.hpp`, `CapAtMaxLong`; the signed range Winsock and file-IO lengths must respect; lifting it only matters for buffers above 2 GB); PP13 **kept:** the row S shared-buffer and RIO send-ID sizing formulas (`ctsIOPatternBufferPolicy.hpp`; the process-wide buffers are shared by both engines); PP14 **kept:** the exact legacy rate algorithm (Q1), so `-RateLimit` paces identically on both engines (**flagged to the user**; see also the burst row above). **Test scaffolding:** PP15 the `ProtocolPolicy` template-parameter seam and the `Statistics()`/`Protocol()` accessors; keep them while tests use them. |
| Legacy removal | Follow the engine rollout decision above. Agree on rollout and rollback before removing legacy. |
| TCP-only Protocol policy (U2) | **Decided 2026-12-09 (U2):** batch 2 removed the draft's UDP specialization of `ctsIoPatternProtocolPolicy` and its unit tests, because the first milestone was TCP-only and that draft was not aligned with legacy. The proposed follow-up specialization is superseded by the separate UDP client/server engines in the [UDP engine plan](#udp-engine-plan). There is no UDP specialization of the TCP Protocol policy and no extra phase. |
| `-BurstCount`/`-BurstDelay` one-send offset (existing legacy behavior) | **Decided 2026-12-09 (U5, option A):** legacy counts down from BurstCount and delays the send that brings the counter to 0 (`ctsTraffic\ctsIOPattern.cpp:657-674`), so with BurstCount N the delayed sends are N, 2N, 3N… The first burst therefore has N-1 sends, and with N = 1 even the first send waits. The help text (`ctsTraffic\ctsConfig.cpp:2944-2952`) describes N sends and then a delay. Batch 2 makes the template's burst behavior match legacy so tests can compare the two. Afterwards, a separate commit fixes the offset in the template only, so the delayed sends are N+1, 2N+1…; it records the intentional difference in contract §11 and changes the matching tests to expect it. Legacy stays unchanged. The same change corrects the help text, which also says the delay follows "completing" the sends, while both engines start it when the send is requested; the help text is shared, so it should state legacy's behavior as well as the template's. **Implemented 2026-12-12 (batch 5+6 wave 2):** template policy, help text, tests and contract §11.
| Restore the template's own protocol error codes | **Done 2026-12-12 (user-approved).** The template again has its own `ctsTraffic::details::pattern::ctsIoPatternError` (`NotProtocolError`, `NoConnectionGuid`, `ZeroByteXfer`, `TooManyBytes`, `TooFewBytes`, `CorruptedXfer`), distinct new MAXUINT-based status codes, and its own error-text and classification helpers in `ctsIOPatternInterface.h`; `ctsIOPatternProtocolPolicy.hpp` no longer includes `ctsIOPattern.h` (it still takes the CompletedTask result enum from `ctsIOPatternState.hpp`; a fully independent outcome type is a possible follow-up of about 140 test edits). Decision on the value relationship: the new codes are new values; the shared `IsProtocolError` accepts both the legacy MAXINT range and the new range, and `BuildProtocolErrorString` renders both. Legacy stays unchanged. See contract §11 "Template error codes (ERR)". **Also done 2026-12-12 (LEG), revised 2026-12-13:** the template Throttle policy no longer saturates at run time; `-PatternEngine:template` rejects `-RateLimit` above 2^40 bytes/second at config time (`c_templateMaxBytesPerSecond`), which with the 1-hour delay ceiling makes the policy's plain `int64_t` arithmetic overflow free (legacy accepts any rate and has signed-overflow UB; contract §11 "Pacing overflow"). **Also done 2026-12-12 (user-approved):** template-only config-time ceiling of 1 hour on a single send delay (`-BurstDelay`, and the worst-case `-RateLimit` send delay); no run-time clamp (contract §11 "Send delay ceiling"). |
| `-RateLimit:[low,high]` range is broken (existing legacy bug) | **Done 2026-12-08 (commit `7804dc5`).** `ParseForRateLimit` calls `ReadRangeValues(value, g_rateLimitLow, g_rateLimitLow)` (`ctsTraffic\ctsConfig.cpp:1845` at `e31b57c`, before the fix), so the high value overwrites the low one and `g_rateLimitHigh` stays 0. The effects: every connection runs at the high value instead of a random rate in the range (`GetTcpBytesPerSecond`, about `:4714`); the range check `high < low` in `ReadRangeValues` compares the variable with itself, so an inverted range is accepted; and the settings printout reports a single rate (about `:5390`). The fix passes `g_rateLimitHigh` as the second output; `TestScripts\ctsTraffic_RateLimitConfigTest.ps1` runs `ctsTraffic.exe` once per case (24 cases) to check the accepted and rejected forms. It changes the rate that legacy uses for range inputs, so it is a separate, independently reviewed commit. It is not part of a policy batch; legacy and the template read the same config, so the fix doesn't affect their comparison. The fix also rejects a range whose low value is negative and whose high value is positive (only some connections would be paced while the checks that need a positive low value are skipped), and rejects any configured rate whose product with `-RateLimitPeriod` would overflow a 64-bit integer. A range entirely at or below zero and single negative values are still accepted. Remaining known issue (not fixed; `ctsTraffic\ctsIOPattern.cpp` is outside this change): the legacy pacing code multiplies by the number of skipped quanta (`quantumsSkippedSinceLastSend * TcpBytesPerSecondPeriod` and `m_bytesSendingPerQuantum * quantumsSkippedSinceLastSend`, about `:611-616`) without an overflow check, and the template rate policy reproduces the same multiplies (`ctsIOPatternRateLimitPolicy.hpp`, about `:91-94`). A near-limit rate can therefore overflow at run time in both engines alike, which doesn't affect comparing them. For example, `-RateLimit:92233720368547758` with the default 100 ms period overflows after 1,001 skipped quanta (about 100 seconds without a send). |

## UDP engine plan

Decision of record (2026-12-10, "UDP migration" row above): UDP gets its own
engine, separate from `ctsIoPatternTcp`. Evidence and open questions Q11-Q21
are in the behavior contract, §8 "Detailed legacy UDP behavior" and §14.
Historical note: before phase 6, UDP was legacy-only at runtime; `-PatternEngine:template` with UDP was
rejected at config (`ctsConfig.cpp:3420-3441`), and nothing in this plan
touches the factory or config until its final phase.

### Engine classes and interfaces

- **Decision (Forge, 2026-12-13): two classes, `ctsIoPatternUdpClient<Clock>` and
  `ctsIoPatternUdpServer<Clock>`**, both `final`, both implementing
  `ctsIoPatternInterface` through a shared non-template base
  `ctsIoPatternUdpBase` (`ctsIOPatternUdpBase.h`: statistics, status, Buffer
  policy, completion preamble, parent and callback). The roles share almost no
  behavior (the client receives, renders and re-sends START; the server paces
  sends), so a role template parameter as in `ctsIoPatternTcp` would add
  branches without sharing code. `Clock` defaults to the production QPC clock;
  tests inject a fake clock. The engines are templated on a `Services` type satisfying the
  `ctsIoPatternUdpServicesType` concept (so there are no virtual calls on the frame path). `Services` is a
  **stateless set of static members** (timer type, socket lock, counters, printers) that is never
  instantiated: engines call `Services::X(...)` and take no `Services&` argument. Tests substitute a fake whose
  state is static and reset per test (a `FakeServices` scope guard). The constructors take only the shared
  buffers and settings, so no engine code reads `ctsConfig` except through `Services`.
- Interface use: `InitiateIo`/`CompleteIo` as in TCP;
  `RegisterCallback` and `SetParent` are **used** (the client's timers send
  START, Abort and FatalAbort out of band, and lock through the parent);
  `SetIdealSendBacklog` and `GetRioBufferIdCount` are trivial (UDP ignores
  ISB and RIO); `PrintStatistics` prints UDP statistics, `PrintTcpInfo` is a
  no-op. The wording in `ctsIOPatternInterface.h` that says only legacy uses
  the callback and parent is updated in the hookup phase (comment only).
- Status codes: the UDP engine reuses the legacy `c_statusError*` codes and
  text (U1) rather than adding values.

### Policy decomposition

Shared with TCP (reused as is):

- Interface `ctsIOPatternInterface.h` and its error text helpers.
- Buffer: `ctsIoPatternSharedBuffers`/`ctsIoPatternBufferRole` for the receive
  slots and the server's frame payload buffer (the verification pattern is
  the same). UDP uses no RIO and no send-ID pool.
- Statistics: `ctsUdpStatistics` through the shared statistics wrapper
  (start/end-once semantics).
- Verification of payload (`VerifyBuffer` equivalent): the connection-ID
  verification of TCP does not apply; payload verification is a UDP-owned
  adapter over the shared pattern generator (Q15 aside).

UDP-only (new headers under `ctsTraffic\`, all in
`ctsTraffic::details::pattern` unless noted):

| Policy / header | Responsibility | Pure? |
|---|---|---|
| `ctsIOPatternUdpFramingPolicy.hpp` (`ctsIoPatternUdpFraming`) | Header constants; encode and parse of Data and ID headers; datagram validation; START recognition; frame-to-datagram splitter that reproduces `ctsMediaStreamSendRequests` sizing | yes |
| `ctsIOPatternUdpFrameAccountingPolicy.hpp` (`ctsIoPatternUdpFrameQueue`) | Circular frame queue, `FindSequenceNumber`, per-datagram recording, `RenderHead` outcome (success, dropped, duplicate), time in flight and jitter | yes |
| `ctsIOPatternUdpTimerPolicy.hpp` (`ctsIoPatternUdpSchedule<Clock>`) | Renderer wheel offset, due-time computation, the "schedule only when more than 2 ms away" rule, start-timer period; injectable clock | yes |
| `ctsIOPatternUdp.h` | Seams (C++20 concepts): `ctsIoPatternUdpTimerType`, `ctsIoPatternUdpCallbackSinkType`, `ctsIoPatternUdpFrameObserverType`, `ctsIoPatternUdpServicesType` | declarations |
| `ctsIOPatternUdpStatusPolicy.hpp` (`ctsIoPatternUdpStatus`, `ctsIoPatternUdpTransferTotals`) | First-status-wins completion state, legacy action-status table, in-flight/confirmed byte totals | yes |
| `ctsIOPatternUdpClientPolicy.hpp` (`ctsIoPatternUdpClientMedia<Clock>`) | START resend, renderer timer loop, receive classification, frame recording, Abort and FatalAbort generation, `Stop` (closes P6/Q20) | needs seams |
| `ctsIOPatternUdpServerPolicy.hpp` (`ctsIoPatternUdpServerMedia<Clock>`) | NotStarted/IdSent/IoStarted machine and frame offsets | yes, given a clock |
| `ctsIOPatternUdpBase.h`, `ctsIOPatternUdpClient.h`, `ctsIOPatternUdpServer.h` | Engine classes composing the policies behind `ctsIoPatternInterface` | needs seams |
| production `ctsIOPatternUdpServices` and `ctsIoPatternUdpTimer` | Threadpool timer whose `CancelAndWait` leaves nothing pending; weak-parent lock guard with the legacy empty-guard behavior; `ctsConfig` counters and printers | no |

### Phases

1. **Study and contract** (done): contract §8 and Q11-Q26. Decided: Q11 (stale
   UDP comments deleted from `ctsIOPattern.h`) and Q12 (the minimum UDP frame
   size is 40 bytes, enforced at config with help text and tests; an
   intended config behavior change that applies to the legacy engine too).
2. **Interfaces and pure policies** (framing, frame accounting, schedule with
   injectable clock, seams), with MSTest unit tests.
3. **Client media policy and server media policy** (done)
   against fake clock and fake timer; unit tests for every legacy path
   (all-lost stream, late timers, out-of-range sequence numbers, duplicate
   frames, final frame, Stop).
4. **Engine classes** `ctsIoPatternUdpClient`/`ctsIoPatternUdpServer`
   (done) over fake services; the production timer and
   services belong to the hookup phase; interface comment updates likewise.
5. **Lockstep differential** against compiled legacy
   `ctsIOPatternMediaStream.cpp`/`ctsIOPattern.cpp`: the same scripted
   `InitiateIo`/`CompleteIo` sequence and a fake clock drive both, comparing
   tasks, errors, global counters and jitter entries. Four server/client
   lockstep cases passed in an independent Debug x64 run with all 56 existing
   UDP tests. Vault and SDL
   passed the original full review; Vault passed the targeted review of the
   subsequent fixture correction. The built-in security candidate scan was
   not run because it was unavailable as a sidebar worker. Real timer
   teardown, production hookup and live acceptance are not covered here.
6. **Hookup** (done): factory and config acceptance of
   `-PatternEngine:template` for UDP, help text, banner, Q13/Q14 decisions
   applied. The UDP executors (`ctsMediaStream*`) are shared and unchanged.
7. **Live acceptance** (done): matched loopback acceptance passed; see the current handoff for separate two-VM UDP evidence and remaining lab/benchmark work.

### Test strategy

- **Unit tests** (phase 2-3): MSTest project `ctsIOPatternUdpUnitTest`; the
  pure policies need no sockets and no legacy sources. Fail-fast paths are
  not exercised (they end the process); validation returns booleans.
- **Lockstep differential** (phase 5): as for TCP, the unchanged legacy
  sources are compiled in the test project as the oracle.
- **Framing regression** (phase 2): wire bytes are produced and parsed only
  through `ctsIoPatternUdpFraming`, which is pinned against
  `ctsMediaStreamSendRequests` and `ctsMediaStreamMessage` byte for byte in
  phase 2 tests (the legacy header is compiled in the test project).
- **Live acceptance**: Tester runs on the shipped binaries after hookup.

### Risks

- Timers racing destruction (P6): the engine owns the timer; cancel sets a
  stop flag under the pattern lock and waits; verify with a stress test.
- QPC parity (Q16): jitter and time-in-flight differ if the arithmetic
  order changes; the policy keeps legacy's multiply-then-divide order in
  double and tests pin the values.
- Loopback-dependent quirks (Q17): a zero-byte receive after finish is
  kept; real networks are not covered by unit tests.
- Rate and burst (Q13) and global TCP counters (Q14): decided; the UDP engines
  apply neither.
- Global counter parity: `UdpStatusDetails` must be updated at the same
  points as legacy (error frames, bits received, duplicate frames);
  differential tests compare them.
- Shared executors: UDP executors call pattern methods from several
  threads (IOCP, timer); the engine keeps legacy's lock discipline.
- Framing regression: retain the 26-byte header, 1400-byte default and
  last-datagram shortening as pinned behavior.
- Q22 (the legacy client reads the sender QPC/QPF at the wrong offsets): the
  new client decodes the correct offsets (an intended difference); its jitter
  log differs from legacy's, and the differential test treats those two fields
  separately.
- Destructor deadlock (Q25): the engine destructor waits for timer callbacks
  that may wait for the socket lock; production shutdown drains the engine
  outside that lock before destruction.

### Phase 2 deliverables (done)

`ctsIOPatternUdpFramingPolicy.hpp`, `ctsIOPatternUdpFrameAccountingPolicy.hpp`,
`ctsIOPatternUdpTimerPolicy.hpp`, `ctsIOPatternUdp.h` (seams only) and
`MSTest\ctsIOPatternUdpUnitTest`.

### Phase 3-4 deliverables (done)

`ctsIOPatternUdpStatusPolicy.hpp`, `ctsIOPatternUdpClientPolicy.hpp`,
`ctsIOPatternUdpServerPolicy.hpp`, `ctsIOPatternUdpBase.h`,
`ctsIOPatternUdpClient.h`, `ctsIOPatternUdpServer.h`, and the tests in
`MSTest\ctsIOPatternUdpUnitTest\ctsIOPatternUdpEngineUnitTest.cpp`. The headers
are in `ctsTraffic.vcxproj` and wired through the factory and config; the test project passes in Debug and Release, x64 and Win32.

### Zero-byte success and socket lock (design requirements)

- Q24: `ctsIoPatternUdpStatus::UpdateResult(result, anyBytesTransferred)`
  records `c_statusErrorNotAllDataTransferred` for a success with no bytes
  transferred; an earlier error wins. The template TCP engine does the same
  with `TooFewBytesNoData`. Legacy is unchanged (contract §11, Q24).
- Q25: the UDP engines override `SetParent` (weak parent) and every client
  timer callback takes the socket lock through
  `Services::AcquireSocketLock`. Legacy avoids the
  timer-versus-destructor deadlock by construction (the pattern is destroyed
  only in `~ctsSocket`, after the weak parent expired). The template resolves this with the
  `StopUnderLock()` / `DrainShutdown()` pair: `ctsSocket` calls `StopUnderLock()` under
  `m_lock` (timers `DisarmPermanently()`, non-blocking) and `DrainShutdown()` outside it
  (timers `CancelAndWait()`); the engine's destructor then runs only after the drain.

## Consolidated open-work backlog (2026-12-28)

This section is the single list of all work that remains: the outside
lifecycle/rundown review of the `user/khorton/iopattern_refactor` branch
(findings 1-23, rundown verdicts, simplification and contract proposals,
owner questions), the static-analysis follow-ups, the staged lab/performance
workstreams and the older open issues below. Status was last checked against the
source at `b8efbbb` (2026-12-29, branch `user/khorton/iopattern_refactor`). IDs (`OW-n`)
are stable references for commits and reviews; line numbers drift, so search
by symbol. Rows that say "Fixed on `confirmed_bugfixes`" are merged into
`iopattern_refactor` (merge `ec04d5a`); that temporary branch no longer exists.

Status values: **Open** (confirmed present in the source), **Unverified**
(reported by a reviewer, not re-checked since), **Decision** (needs an owner
answer before work), **Lab** (needs the two-VM lab or authorization),
**Done** (kept for traceability only).

### A. Confirmed bugs and hardening (no lab needed)

| ID | Status | Item | Where | Fix |
| --- | --- | --- | --- | --- |
| OW-1 | Fixed (merged, `ec04d5a`; test added) | `CalculateTransferSize`: `StreamLengthSeconds * FramesPerSecond` and `BufferDepthSeconds * FramesPerSecond` are `uint32 × uint32`, so the `> MAXULONG32` check can never fire; a wrap to 0 divides by zero at `totalStreamLengthBytes % totalStreamLengthFrames`. | `ctsConfig.h` (`CalculateTransferSize`) | Widen to `uint64_t` before multiplying; check the widened value; unit test with values that wrap. |
| OW-2 | Fixed on `confirmed_bugfixes` (`_WIN64`; no test) | `#if defined(__MACHINEX86)` is true on every architecture (an `intrin.h` macro), so x64 uses the 32-bit `_BitScanForward` and CPUs ≥ 32 map to index 0 for `SIO_CPU_AFFINITY`. The `#if` branch is also tab-indented. Pre-existing. | `ctsMediaStreamServer.cpp` (~405) | `#if defined(_M_IX86)`, or `_BitScanForward64` under `_WIN64`. |
| OW-3 | Fixed on `confirmed_bugfixes` (no test; only `bad_alloc` reaches it) | `ConnectByName`: `CATCH_LOG()` leaves `error == 0`, so an exception before `error` is set is reported as success (`CompleteState(0)`). | `ctsConnectByName.cpp` (~97-104) | `catch` sets `error = wil::ResultFromCaughtException()` (mapped to a status) and still logs. |
| OW-4 | Fixed on `confirmed_bugfixes` (test added; OW-30 repro verified 2026-12-28) | `ReadWriteIocp`: a synchronous `ReadFile`/`WriteFile` failure stores the raw `GetLastError()` (e.g. `ERROR_NETNAME_DELETED`, 64) as `ioError`; the overlapped path uses `WSAGetOverlappedResult`. The pattern tolerates only `WSAECONNRESET`. Confirmed root cause of the `ReadWriteFile` rude-shutdown failure (OW-30). | `ctsReadWriteIocp.cpp` (~262-300) | Normalize the synchronous failure through `WSAGetOverlappedResult` (or a Win32→WSA map) before `CompleteIo`; test with an injected sync failure. Loopback repro passed; the ReadWriteFile-specific two-VM rerun is recommended missing evidence only. |
| OW-5 | Fixed on `confirmed_bugfixes` | `ctThreadpoolQueue::cancel()` and `submit_and_wait()` do not fail fast when called from the queue's own callback (`IsRunningInQueue()` exists but only comments reference it): silent self-deadlock. | `ctl\ctThreadpoolQueue.hpp` | `FAIL_FAST_IF(IsRunningInQueue())` in both; a fail-fast cannot be unit tested; the precondition is documented on both methods. |
| OW-6 | Fixed on `confirmed_bugfixes` | Shard worker `break`s after `LOG_WIN32` on a non-timeout dequeue error, so `shutdown()` can wait forever for a worker that has exited early. | `ctl\ctThreadIocp_shard.hpp` (~435-444) | Fail fast, as the RIO worker does. |
| OW-7 | Fixed on `confirmed_bugfixes` | `ctThreadIocp_shard::post_completion` is public although the contract is internal-only (workers `delete` any non-null `OVERLAPPED*`). | `ctl\ctThreadIocp_shard.hpp` (~264) | Replaced by private no-argument `PostShutdownSentinel()` (its only caller always passed the shutdown key, 0 bytes, null `OVERLAPPED*`). |
| OW-8 | Fixed on `confirmed_bugfixes` (template policy; test added) | `GetMaxBufferSize() * PrePostSends` is a `uint32` product that can wrap to a 0 backlog. Template engine and legacy. | `ctsIOPatternPatternPolicy.hpp` (~266); legacy `ctsIOPatternState.hpp:86`, `ctsIOPattern.cpp:243` | Widen (and bound by the configured limit) in the template policy; legacy is deleted, not fixed. |
| OW-9 | Unverified | `ctsSocketState` `InitiatingIo` case: the unconditional `m_state = InitiatedIo` after `SetIoPattern()` can overwrite a racing `Closing` (needs an early or duplicate `CompleteState`). Speculative. | `ctsSocketState.cpp` | Advance only if `m_state == InitiatingIo`; add a race test. |
| OW-10 | Unverified | UDP datagram limit 0 or too small gives a non-progressing splitter. | `ctsMediaStreamProtocol.hpp` (~172-202) | Validate at config parse. |
| OW-11 | Unverified | `InitializeIoPatternSharedBuffers()` called twice frees live buffers; `ctsIoPatternSharedBuffersGuard` owns nothing. | `ctsIOPattern.h/.cpp` | Fail fast if already initialized. (Moves with the Workstream 4 `.cpp` split.) |
| OW-12 | Unverified | Forced shutdown leaks `m_activeConnectionCount` (`Closing` never runs). Cosmetic. | `ctsSocketState` | Decrement in `Shutdown()` when the state was active. |
| OW-13 | Unverified | Status-timer lambda is not `noexcept`; the `ctsConfig` `INIT_ONCE` callback allocates and is not `noexcept`; `-RudeExit` is disarmed once `Wait()` returns, so teardown hangs are not covered (documented as intended). | `ctsTraffic.cpp` (~132), `ctsConfig.cpp` (~183) | Mark `noexcept` with `FAIL_FAST_CAUGHT_EXCEPTION`; keep the `-RudeExit` documentation. |
| OW-14 | Unverified | The MediaStream connected-socket timer can send after its `ctsSocket` shut down; `-InlineCompletions:on` with a UDP listener is accepted by config but fails fast in the constructor. | `ctsMediaStream*` | Reproduce first; reject the combination at config validation. |
| OW-15 | Open | `ctsIOPatternMediaStream.cpp:200`: `TODO: verify on non-loopback`. | `ctsIOPatternMediaStream.cpp` | Verify during the two-VM UDP runs (OW-34), then remove the comment. |
| OW-16 | Accepted by design | `connect()` is deliberately inside the socket lock: another thread calling `closesocket()` before or during a pending connect would introduce undefined behavior. The owner knows no reliable alternative to letting connect complete; blocking until the OS timeout is accepted. | `ctsSimpleConnect.cpp`, `ctsConnectByName.cpp` | Keep the lock and document the accepted behavior. |
| OW-17 | Open | `ctsIOPatternTcp.h:324-329` latent Q24 zero-byte success path: `CompletedTask` has already recorded `NO_ERROR`, so `TooFewBytesNoData` only changes internal state; the Q24 tests use a scripted protocol and miss it; the comment at `:322-323` overclaims. Not reachable (`-transfer 0` is rejected). | `ctsIOPatternTcp.h`, `ctsIOPatternProtocolPolicy.hpp` | Fix the path with the real protocol policy and add a test, or correct the comment. |
| OW-18 | Open | UDP server never calls `EndStatistics()` on success (`BH-W1-02`): `m_endTime == 0` and `BitsPerSecond [0]` in the final status line (legacy and template). | UDP server engine and legacy MediaStream server | Call `EndStatistics()` on successful completion; test asserts non-zero end time. |
| OW-19 | Open | Template `ReadWriteFile` only: fragmentation support is required for the 37-byte connection GUID, 4-byte `DONE`, and 4-byte `ACK!` (normal clients select ACK). IOCP/RIO force `MSG_WAITALL` for fixed-size control receives and cannot expose these fragments. ACK-mode helper tests do not prove live ReadWriteFile behavior. The separate non-ACK/Compatibility policy scope is unchanged. | `ctsReadWriteIocp.cpp`, `ctsIOPatternProtocolPolicy.hpp` | Re-post the remainder of fragmented control receives on ReadWriteFile; retain forced wait-all on IOCP/RIO. |
| OW-20 | Open | `ctsIOTask` typed-accessor adoption and SAL cleanup (`_Field_size_full_` vs offset; `SetSendBuffer` casts away `const`). | `ctsIOTask.hpp` | See the 2026-12-13 list below. |
| OW-21 | Done | Verified closed since the review: broker last-ref self-deadlock (explicit `Shutdown()` enforced), AcceptEx permanent slot loss (pump rewrite), broker refresh failure (counts refactor), short DONE send (`TooFewBytes`), SimpleAccept FD_ACCEPT error handling, MediaStream QoS socket argument, off-pool timer drain (removed), Duplex `PrePostRecvs > 1` TODO (the constructor no longer carries it), `m_ioCount` `_Guarded_by_(m_lock)`. | — | None. Keep the regression tests. |

### B. Simplification candidates

| ID | Status | Item | Notes |
| --- | --- | --- | --- |
| OW-22 | **Done** (committed `b8efbbb`; x64 sweep + four-flavor build + acceptance passed 2026-12-29) | Functor lifecycle (`Inactive → [Initializing →] Running → ShuttingDown → Inactive`, hand-rolled in `ctsAcceptEx`, `ctsSimpleAccept`, `ctsRioIocp`, `ctsMediaStreamServer`). **Owner decision 2026-12-29: OW-45 Q7-B on all four functors, no shared helper.** Init and Shutdown are once-only and single-threaded, failing fast on concurrent use as `ctsAcceptEx` already did (product only calls them from `wmain`; ctsTraffic.exe is single-epoch). The lifecycle condition variables are gone. The data-path admission gate is kept (`ShuttingDown` completes sockets with `WSAECONNABORTED`; `ctsMediaStreamServer` also admits during `Initializing`). Unit tests that exercised concurrent or repeated Init/Shutdown were rewritten as sequential tests. A sequential re-init after a completed shutdown remains valid. | `ctsSimpleAccept.cpp`, `ctsRioIocp.cpp`, `ctsMediaStreamServer.cpp` |
| OW-23 | **Done** (committed `b8efbbb`, reshaped by the owner-requested `WorkThreadInfo` rewrite; localhost UDP shard runs passed) | Shard shutdown. **Owner decision 2026-12-29: sentinel chain.** `shutdown()` posts exactly one sentinel; every worker that dequeues a sentinel re-posts one (`PostShutdownSentinel()`, which returns `void` by design) before exiting. `m_activeWorkers`, the backoff and the retry loop are removed; the 250 ms `GetQueuedCompletionStatusEx` timeout stays as the failure backstop. The per-worker state is one `WorkThreadInfo` in a `vector<unique_ptr<...>>`; `Init()` builds all infos, then publishes and spawns under `m_lock` (rollback `shutdown()` runs after the lock is released); the single owning `shutdown()` caller joins outside the lock. Tests: sentinel chain wakes idle workers, multi-worker drain, concurrent shutdown. Not covered: `Init()` partial-spawn rollback (OW-51). | `ctThreadIocp_shard.hpp`; `documents\UDP_Receive_Sharding.md` |
| OW-24 | Fixed (partly) | `ctsSocketState`: `m_workerActive`/`m_workPending` collapsed into one `WorkState` enum (`Idle`/`Running`/`RunPending`) with a single `RequestWorkUnderLock()`; `m_shutdown` removed (shutdown is the moved-out `m_threadPoolWorker`, tested by `IsShutdownUnderLock()`). Not changed: `m_asyncClosingPending` stays a `ctPendingCounter` (a hand-written bool plus CV would add code, not remove it). | `ctsSocketState.h/.cpp` |
| OW-25 | **Done** (trim committed `b8efbbb`); the `ctCoalescingWork` helper is **dropped** (2026-12-29) | Broker refresh queue. **Owner decision 2026-12-29:** trimmed the dead API (`submit_and_wait`, waitable-result code, the `Growable` policy) from `ctThreadpoolQueue.hpp`; it is now a non-template, single-slot, latest-wins class of about 220 lines (was 463), used only by `ctsSocketBroker` (`m_tpFlatQueue`: `submit`, `cancel`, `IsRunningInQueue`). **Dropped after review (2026-12-29): replacing it with a `ctCoalescingWork` helper (CAS `Idle/Queued/Running/RunningDirty` plus `WaitForThreadpoolWorkCallbacks`).** Reasons: the single caller always submits the same `[this]{ RefreshSockets(); }`, so the payoff is only one private pool thread per broker (one broker per process) and a few dozen lines; the queue is already a lock plus a pending slot plus one `TP_WORK`, with documented, tested `cancel()` rules; the helper would trade that for a lock-free state machine that is harder to reason about and would need its own race tests; and the broker relies on the dedicated single thread (`IsRunningInQueue()`, refreshes serialized, isolated from the default pool), which a default-pool helper would have to re-create. Reopen only if the broker's refresh scheduling changes. A plain dirty flag would be wrong: it can run two refreshes concurrently. | `ctl\ctThreadpoolQueue.hpp` |
| OW-26 | Closed (documented) | `m_closeAsyncArmed` is NOT a duplicate of `ctRundownCounter::m_closeAsyncCalled`: it fails fast before `m_drainedCallback`/`m_asyncKeepAlive` are overwritten, which the rundown counter's check (inside `CloseAsync`, after the overwrite) cannot prevent; the `close_async` comment now says so. The `ctPendingCounter`/`ctRundownCounter` `ScopedRef` classes remain two near-identical copies; a shared template would need a new header plus project-file edits for about 50 lines, so it is left as a cosmetic follow-up. | `ctl\` |
| OW-27 | **Done** (committed `b8efbbb`; Debug and Release x64, and Win32 verified 2026-12-29) | `ctThreadIocp` active-callback list. **Owner decision 2026-12-29: `_DEBUG` only, but Debug-build verification tests are required.** The list (2 exclusive SRW acquisitions per IO) exists only to fail fast on a re-entrant `drain()`; in Release that mistake is a silent hang (the `drain()` contract comment says so). Debug-only test `ThreadIocp_DebugDrainFromOwnCallbackFailsFast` (child process, expects `0xC0000409`; fails when the guard is disabled). Keep the Debug x64 and Win32 sweeps in the release gate. | `ctThreadIocp.hpp` |
| OW-28 | Partly fixed | The commented-out RIO wait in `~ctsSocket` is deleted. Still open: dead state in AcceptEx/SimpleAccept/MediaStream and the unreachable MediaStream post-publish rollback need a per-file audit. `g_ctrlHandlerRundown` is mostly redundant with `g_shutdownLock` (cannot be epoch-isolated: Win32 limitation). MediaStream `m_activeCallers` could use the shared lifecycle lock instead. | |
| OW-29 | Deferred until benchmarks | Factory: 192 TCP template instantiations (2 roles × 4 patterns × 3 rates × 3 verification × 2 receive × 2 registration, minus invalid). The owner deferred the decision until benchmarks; the existing map attribution is not a benchmark. Baseline (x64 Release): `ctsIOPatternFactory.obj` 17.9 MB; `ctsTraffic.exe` 1,189 KB versus 592 KB for shipped 2.0.4.0. **Map attribution (done 2026-12-29, `/MAP` via `_LINK_`):** `.text` is about 890 KB, of which `ctsIOPatternFactory.obj` is 464 KB (52%) and `ctsConfig.obj` 122 KB; the binary has **96** distinct `ctsIoPatternTcp<...>` instantiations totalling about 376 KB (average 3.9 KB, range 2.5 to 6.7 KB) plus 42 UDP symbols (10 KB). Candidate A (24 instantiations) or B (about 48) would save at most a fraction of ~376 KB; size growth is dominated by the factory. Choose A, B or C (leave as is) after benchmarks. | `ctsIOPatternFactory.cpp` |
| OW-30a | Decided (B); dedupe not wanted | **Owner decision 2026-12-29 (OW-46): flip the default and delete legacy together**, with no fallback release (rollback is the previous shipped binary, 2.0.4.0). Do not unify the duplicate control-record reader and UDP splitter beforehand; the template copies become the only copy when legacy is deleted. Release gate before the flip: two-VM lab and chaos (2b, including a fresh Phase 2 rerun), performance benchmark with agreed tolerances (3b), `-ListenCompat` regression, Win32 and Debug sweeps. | |

### C. Contract and consistency items

| ID | Status | Item |
| --- | --- | --- |
| OW-31 | Fixed | `ctsIoPatternUdpBase` no longer supplies silent no-op `StopUnderLock`/`DrainShutdown`; each engine (`Tcp`, `UdpClient`, `UdpServer`) now defines them explicitly (the server's are documented no-ops: it owns no timers). |
| OW-32 | Fixed (partly) | `Disarm()` renamed `DisarmPermanently()` (concept, production timer, client, test fakes) and documented as permanent, non-waiting, not a "no callback running" guarantee. `ctsIoPatternProtocolPolicy::GetNextPatternType()` is now non-const (its three `mutable` members are plain members; `UpdateErrorPerProtocol`/`GetNextPatternTypePerProtocol` likewise) and documented as advancing the state machine. Not changed: the duplicate status/error enums (legacy `ctsIoPatternError` is shared by design, U1). |
| OW-33 | Open | `ClearCallback` is not a drain barrier (template UDP invokes a snapshot outside the lock; legacy under the lock). `drain()`/`ShutdownAndWait`/`WaitUntilZero` do not join the `CloseAsync` continuation. Documented; consider a single documented barrier. |
| OW-33a | Fixed | The MediaStream listening socket now owns its IOCP through `unique_ptr<ctThreadIocp_base>`; `Shutdown()` destroys it outside the lock, so the destructor drain cannot be deferred by another owner. |
| OW-33b | Fixed (partly) | Corrected in the plan and the behavior contract: UDP template selection, shared-buffer `INIT_ONCE`, and "destroy from `~ctsSocket`" (now `StopUnderLock`/`DrainShutdown`). Stale line citations remain throughout the historical decision log; they are left as dated records. |

### D. Known runtime issues needing repro

| ID | Status | Item |
| --- | --- | --- |
| OW-30 | Fixed (verified 2026-12-28) | `ReadWriteFile` server intermittently reported `ERROR_NETNAME_DELETED` (64) on client rude shutdown after the full payload; fixed by OW-4. Loopback repro, 10 batches × `N=10`: pre-fix binary 58/100 server errors (non-zero server exit in 10/10 batches); fixed x64 Release and x64 Debug 0/100 errors each, 0 client errors. The ReadWriteFile-specific two-VM rerun is recommended missing evidence only, not an open bug or rollout blocker. |
| OW-30b | Open | RIO small-buffer automatic-depth `WSAEFAULT` (`-io:rioiocp -Buffer:127 -Transfer:1026`, no `-PrePostSends`); the failing call is not yet identified. Add a small-buffer RIO case to the overnight runner. |
| OW-30c | Open | Intermittent `ctsSocketBrokerUnitTest` Release failure (pre-existing); not reproduced since the broker changes. Loop the test 100 times on x64 Release to close or capture. |

### E. Static-analysis and tooling follow-ups

| ID | Status | Item |
| --- | --- | --- |
| OW-35 | Open | The user to confirm ReSharper honors the `// NOLINT(clang-diagnostic-padded): reason` suppressions; fallback is `// ReSharper disable once CppClangTidyClangDiagnosticPadded`. |
| OW-35a | Open | x86 clang-padded findings deliberately not chased: `ctsAcceptEx.cpp:263`, `ctsIOPattern.h:222`, `ctsIOPatternTcp.h` 128/133/134, `ctsIOPatternUdpFrameAccountingPolicy.hpp:269`, `ctsIOPatternVerificationPolicy.hpp:315`, `ctsMediaStreamServer.cpp:163`, `ctsSocket.h:285`. Layout is correct on x64; decide whether x86 padding matters. |
| OW-35b | Open (partly done) | The repository instructions (`.github\copilot-instructions.md`) are current (UDP seams are concepts; shard and queue bullets updated 2026-12-29). The **user-level custom instructions** (outside the repo) still say `ctsIoPatternUdpTimer` / `ctsIoPatternInterface` methods are pure virtual for the UDP timer, still describe `ctThreadIocp_shard`'s PQCS retry and the `Flat` `ctThreadpoolQueue` policy, and the callback-tracking bullet does not say the list is `_DEBUG` only; the owner updates those. |
| OW-35c | Open | Squad C++ rules supplied separately: swap-to-destroy-outside-lock, const-correctness, designated initializers; the user to confirm they were added. |
| OW-35d | Open | Test-side config resets (OW-2 of the review, resolved as a documentation fix): optionally move the manual resets into one shared test helper. |

### F. Test and lab work

| ID | Status | Item |
| --- | --- | --- |
| OW-36 | Lab | Workstream 2b: two-VM lab, ISB verification, high-CPS AcceptEx churn and randomized shutdown chaos (see the workstream table). The VMs are in use by another agent's two-VM run; do not start until released. |
| OW-37 | Lab | Workstream 3b performance benchmarks, including legacy-vs-template UDP throughput and CPU after the template-services change (estimated saving about 5 ns per frame; the remaining `ctsIoPatternInterface` virtual call is about 1.3 ns and is kept by design). |
| OW-38 | **Done 2026-12-29** | Win32 (x86) MSTest sweep run on the merged tree (Release and Debug) before the final shard rewrite; `ctsThreadIocpBaseUnitTest` re-run on Win32 afterwards. Full re-sweep is OW-50. |
| OW-39 | Partly done | Merged result verified 2026-12-29: four-flavor build, x64 and Win32 sweeps, acceptance 60/60 per mode and the 846-case overnight matrix (0 failed), all before the final shard rewrite. The re-run after it is OW-50. |
| OW-40 | Open | Q2 test-guard placement: move the broker unit tests' `scope_exit` Shutdown guards above `Start()` so a failing `Start()` cannot trip the destructor fail-fast. |
| OW-41 | Open | Test gaps: RIO timer paths (`ctsRioIocp.cpp` scheduling failure, expired socket, shutdown drain, context delete); `TestScripts` `-CaseId` comma splitting; KeepAlive idle-timing check; `KeepAlivePeer.ps1` loopback bind; pacing timing (needs a non-CDB run; NOT VERIFIED). |
| OW-50 | Open (new 2026-12-29) | Final-tree sweep. The full x64 and Win32 MSTest sweeps and the overnight matrix ran before the final `ctThreadIocp_shard.hpp` rewrite (`WorkThreadInfo`) and the owner's two const edits. Re-run `runtests.ps1` on all four flavors (shard and queue tests in `ctsThreadIocpBaseUnitTest` already pass on all four) and `overnight.ps1`. Note `overnight.ps1` in the session files still points at the deleted `ctsTraffic_padding` worktree; re-point it at the repo root first. |
| OW-51 | Open (new 2026-12-29) | Test gap: `ctThreadIocp_shard::Init()` partial-spawn rollback (thread creation fails after some workers started; rollback `shutdown()` must join the started workers, clear `m_workerInfo` and leave the object re-initializable). Not covered by any test; needs a failure-injection hook (for example a test-only thread-spawn callback or a policy parameter), which is why it was not added with the rewrite. |

### G. Integration and branch state

| ID | Status | Item |
| --- | --- | --- |
| OW-42 | **Moot (done 2026-12-29)** | `padding_cleanup`, `udp_services_template`, `confirmed_bugfixes`, `simplify_contracts` and `udp_static_services` were merged into `iopattern_refactor` (`ec04d5a` and earlier) and deleted locally and remotely; the `ctsTraffic_padding` worktree is removed. |
| OW-43 | **Moot (done 2026-12-29)** | The `ctsSocketBroker` `const` merge conflict was resolved at merge time. |
| OW-44 | Implemented | Legacy `ctsIoPattern`/`ctsIoPatternState`/`ctsIOPatternMediaStream` and `-PatternEngine` are removed. The shared-buffer lifecycle remains in `ctsIOPattern.cpp`. Rollback/comparison is shipped `Releases\2.0.4.0`. |

### H. Owner decisions outstanding

| ID | Question | Effect |
| --- | --- | --- |
| OW-45 | Q7: Is concurrent functor `Init`/`Shutdown` required? **Answered 2026-12-29: no.** | Q7-B on `ctsSimpleAccept`, `ctsRioIocp`, `ctsMediaStreamServer` (see OW-22). |
| OW-46 | Implemented; release gates remain | **Owner decision: delete legacy now**, without a fallback release; rollback/comparison is shipped `Releases\2.0.4.0`. Do not dedupe first. The fresh Phase 2 rerun, benchmark and final suite gates remain (OW-30a). |
| OW-47 | Open pending proof | If we can prove `ShutdownRioIocp` can hang, then we need to fix it; not implemented here. `WaitUntilZero` hangs if any RIO socket is alive; the ordering is documented only. |
| OW-48 | Accepted by design | Continuing with live listeners when some AcceptEx listeners fail to start is intentional. |
| OW-49 | Resolved | OW-27 is `_DEBUG` only (done); OW-16 is accepted by design (connect remains under the lock). | |

Suggested order: A (OW-1 to OW-8 as one reviewed change with focused tests;
the OW-30 loopback rerun passed, and its separate two-VM rerun is recommended
missing evidence only), then OW-18/OW-19/OW-17, then the unverified
items (OW-9 to OW-14, each reproduced before changing), then B and C after the
Q7/Q8 answers, with D, E and F validated in the next full sweep. Lab items
(OW-36, OW-37) run when the VMs are free.

## Open issues from the 2026-12-13 review

Open issues found in the review of `4468b80..4b32f04` and left for later.
File:line citations refer to `4b32f04`. "Pre-existing" means the issue is
also in the base `4468b80`; "branch" means this branch introduced it.

Product and build:

- `.github\workflows\reusable-build.yml:82,85` used invalid GitHub expression
  syntax and an unsupported VSTest switch. Resolved: the test step reads the
  workflow environment in PowerShell and sets the VSTest session timeout
  through runsettings.
- `ctsTraffic\ctsConfig.cpp:859-909`: with `-PatternEngine:template`,
  `MsgWaitAll` defaults to off unless `-Verify:data` and `-PrePostRecvs` > 1;
  legacy always forces it on. At review, the flag applied to control receives
  (`ctsSendRecvIocp.cpp:205`, `ctsRioIocp.cpp:818`), and the protocol failed a
  short 4-byte `DONE` or 37-byte connection ID. Current scope: IOCP/RIO force
  `MSG_WAITALL` for fixed-size control receives; only ReadWriteFile needs
  fragmentation support for the GUID, `DONE` and `ACK!` (OW-19). ACK-mode
  helper tests do not prove live ReadWriteFile behavior. Medium; branch.
- `ctsTraffic\ctsRioIocp.cpp`: one-time RIO setup used overlapping rollback
  guards, so a failed setup could free the worker array before joining the
  workers and close the CQ and IOCP twice. Resolved: one rollback stops and
  joins the workers that started, releases the remaining resources once, and
  preserves the setup error. `CompleteState` now forwards that error when the
  pattern is still running, rather than replacing it with `c_statusIoRunning`.
  The executor test injects a first-notify failure and verifies that a retry
  can receive data; the socket test checks the status forwarded to the parent.
- `ctsTraffic\ctsIOPatternTcp.h:324-329`: the zero-byte success rule (Q24) does
  not take effect with the real protocol policy. `CompletedTask`
  (`ctsIOPatternProtocolPolicy.hpp:376-377`) has already recorded `NO_ERROR`
  (`:210-211`, `:149-157`), so `TooFewBytesNoData` only changes the internal
  state and the connection reports success with 0 bytes. Not reachable through
  configuration (`-transfer 0` is rejected); the Q24 unit tests use a scripted
  protocol and miss it, and the comment at `ctsIOPatternTcp.h:322-323`
  overclaims. Low (latent); branch.
- `ctsTraffic\ctsRioIocp.cpp`: `InitiateRequest` used to mix a pended-IO
  count, a no-work sentinel and `WSAECONNABORTED`; the completion callback
  sometimes passed the count as a status. Resolved: initiation returns
  nothing; the actual outstanding count controls finalization, and the pattern
  supplies the completion result.
- `ctsTraffic\ctsIOPatternProtocolPolicy.hpp:338`: the received 37-byte
  connection ID is not checked for a terminating NUL (legacy is the same).
  Low; pre-existing.
- `ctsTraffic\ctsIOTask.hpp:43`: `_Field_size_full_(m_bufferLength)` on
  `m_buffer`, but the executors use `m_buffer + m_bufferOffset` for
  `m_bufferLength` bytes (for example `ctsReadWriteIocp.cpp:229`), and the new
  `SendBuffer()`/`RecvBuffer()` (since removed) returned the base pointer without
  the offset. Annotation mismatch only. Informational; pre-existing annotation.
- `ctsTraffic\ctsIOTask.hpp:63-66`: `SetSendBuffer` casts away `const` and
  stores read-only storage (the shared read-only send buffer, UDP literals) in
  the mutable `char* m_buffer`, so the type permits a write to read-only
  memory. Low; branch.
- `ctsTraffic\ctsReadWriteIocp.cpp`: `InitiateIo` returned an error, not a
  count, but its local count sentinel could skip finalization when no IO was
  posted. An inline timer or request-setup failure could also stop the loop
  even after `CompleteIo` returned `ContinueIo`. Resolved: the caller checks
  the actual count under the socket lock, and the posting loop honors the
  pattern's result on all inline paths.
- `ctsTraffic\ctsSendRecvIocp.cpp:302-305`: the timer callback returns without
  releasing the IO count when the pattern is gone. Informational; pre-existing.

Tests:

- `ctsTraffic\ctsRioIocp.cpp:662-800`: the RIO timer paths (scheduling failure,
  socket expired before the callback, shutdown drain, and context delete) have
  no unit or runtime test. The unit-test project compiles only
  `ctsRioIocp.cpp`; `ctsTraffic_PacingRuntimeTest.ps1` covers only the normal
  RIO pacing timer. Medium test gap; branch.
- `TestScripts\ctsTraffic_RateLimitConfigTest.ps1:143-145` and
  `ctsTraffic_PacingRuntimeTest.ps1:93-95`: a comma-separated `-CaseId` (for
  example `-File ... -CaseId T7,T13b`) arrives as one string, selects no case,
  and the script can report a pass with no cases run. The KeepAlive scripts
  split on commas. Low; branch.
- `TestScripts\ctsTraffic_KeepAliveRuntimeTest.ps1:355`: the probe verdict
  silently skips the idle-timing check when the first probe delay is not
  found. Low; branch.
- At the `4b32f04` review, `ctsTraffic_AcceptanceOvernight.ps1` was uncommitted
  and was the only TestScripts runner passing `-PatternEngine:template`.
  The pinned `bef4e90` tracks `TestScripts\ctsTraffic_AcceptanceOvernight.ps1`.
- `TestScripts\KeepAlivePeer.ps1:57`: `-Listen` uses
  `TcpListener::Create`, which listens on all interfaces, though the peer needs
  only loopback. Low; branch.

Documentation:

- `documents\ctsTraffic_Architecture.md:116,118`: says the socket holds
  `shared_ptr<ctsIoPattern>` and "owns the `ctsIoPattern`"; it holds
  `shared_ptr<ctsIoPatternInterface>` (`ctsSocket.h:62`, `:208`).
- `documents\ctsTraffic_Architecture.md:21,33,148` and
  `documents\ctsTraffic_CodeFlow.md:31,33,163,179`: stale line citations
  (`ctsConfig.h:391-395` is now `400-404`; `ctsConfig.cpp:545-759` about
  `574-781`; `ctsConfig.cpp:3404-3405` now `3621-3622`;
  `ctsIOPattern.cpp:98/252/365` now `99/266/379`).
- `documents\ctsIoPattern_BehaviorContract.md:799`: the UDP section cites
  `ctsIOPattern.h:624-684`, which is past the end of the file at the pinned
  revision (`:5-8`); the citations are from an older revision.
- Resolved: This document, `:9-11`, now records that the Q11, Q12 and Q24/Q25
  work is committed in `4b32f04`.
- This document, `:110-121` ("Important starting constraints")
  still describes the pre-rename draft in the present tense.
- Resolved: `documents\ctsIoPatternT_BehaviorSpecificationPlan.md:21-23` now
  identifies the statement about no source changes, builds or tests as
  historical intake status, not current status.

Resolved on the branch: the timer-thread `Shutdown` deadlock reachable at the
base (the last socket-state reference dropping on the timer thread) cannot
occur at `4b32f04`, because `ThreadPoolTimerCallback` holds the socket lock
across the callback (`ctsSocket.cpp:402-415`); this also covers the new RIO
and ReadWrite timers.

## Known issues from TCP Duplex loopback

The observations labeled **Observed** below are from earlier diagnostic runs,
not the pinned Stage 1 rechecks. They
reproduced on the x64 Debug build with fixed-size
control receive wait-all and on the earlier acceptance binary without that change,
on both Windows builds tested (`26300.9457` and `29728.1000`).

For either repro, run two instances using the same build and a free loopback
port. Pass `-Pattern:duplex -MsgWaitAll:off -Port:<port>` (the template is the only runtime engine)
and the case-specific options to both. Start the server with `-Listen:127.0.0.1`
and `-ServerExitLimit:<N>`. Start the client with `-Target:127.0.0.1`,
`-Connections:<N>`, `-Iterations:1`, and the specified shutdown mode.

### RIO small buffers fail with automatic send backlog

- **Repro:** `-io:rioiocp -Buffer:127 -Transfer:1026`, omit `-PrePostSends`
  (RIO defaults to `0`), and use `N=3` and client `-Shutdown:graceful`.
- **Observed:** All three connections failed on both peers before payload, with
  `WSAEFAULT` (`10014`, reported as HRESULT `0x8007271E`). Both peers passed
  with RIO and `-PrePostSends:1`, and with IOCP and `-PrePostSends:0`.
  The RIO automatic-depth path sizes the send pool for 132,105 registrations
  per connection at this buffer size; the exact failing call and cause are
  not confirmed.
- **Coverage gap:** The [overnight acceptance runner](../TestScripts/ctsTraffic_AcceptanceOvernight.ps1)
  (`normal-rioiocp-duplex`, `rate-rioiocp-defaultposts`) and the
  [pacing runtime test](../TestScripts/ctsTraffic_PacingRuntimeTest.ps1)
  (`R4-rioiocp-defaultposts`) exercise automatic RIO send depth with
  4,096-byte buffers, not 127. The [Duplex stress runner](../TestScripts/ctsTraffic_DuplexStress.ps1)
  uses `-PrePostSends:8` and `-Buffer:[32768,65536]`.

### ReadWriteFile server intermittently fails rude shutdown (fixed 2026-12-28)

- **Repro:** `-io:ReadWriteFile -Buffer:65536 -Transfer:262144 -PrePostSends:1`,
  with `N=10` and client `-Shutdown:rude`. The historical repro ran five
  batches to exercise the intermittent failure on the pre-fix binary.
- **Observed:** After the full payload transferred, the server intermittently
  reported `ERROR_NETNAME_DELETED` (`64`); all clients passed. In 50 connections
  per build, the server saw 8 errors on the newer binary and 4 on the earlier
  binary on Windows build `26300.9457`, versus 9 and 18 on `29728.1000`.
  ReadWriteFile with graceful shutdown and IOCP with rude shutdown passed.
  The exact failing teardown operation was not known at that recheck.
  **Resolved 2026-12-28:** the cause was the synchronous `ReadFile`/`WriteFile`
  failure after the peer's RST being reported as the raw Win32 `64` instead of
  `WSAECONNRESET`, which the pattern does not recognize (OW-4). Re-run on loopback
  (10 batches × 10 connections): the pre-fix binary had 58/100 server errors; the fixed
  x64 Release and Debug binaries had 0/100.
- **Coverage gap:** The overnight runner exercises ReadWriteFile Duplex with
  data verification (including `normal-readwritefile-duplex`), but uses the
  default graceful shutdown.
  The active [ACK/compat acceptance batch](../TestScripts/ctsTraffic_acceptance_test.cmd)
  exercises rude shutdown with IOCP, not ReadWriteFile.

The reproductions were run with a separate diagnostic loopback script, not by
the checked-in acceptance or stress suites.

### Stage 1 rechecks and focused TCP coverage

Both rechecks ran on 2026-12-20 local time, Windows Insider x64 build
`29728.1003`, using separate x64 Debug rebuilds of `bef4e906388e3c0dc0d88380787e53661f948d6e`.

- **RIO:** Small buffers at automatic depth failed 3/3 on both peers with `WSAEFAULT` (`10014`) before payload. RIO depth 1 and SendRecv IOCP automatic depth each passed 3/3 on both peers.
  Rebuild SHA-256 `1AD929E1975FB122871F40D85C3016C5BC644C553C4FEACF04E5AC650966CEEA`; `rio-stage1-rebuild-20261221T030440746Z` (`verified-results.txt`).
- **ReadWriteFile:** Rude shutdown produced server Win32 error `64` after complete payload in 13/50 connections; clients saw 0/50. Graceful ReadWriteFile and rude SendRecv IOCP controls each saw 0/10 errors on both peers.
  Rebuild SHA-256 `921E09FF29A46C480F4F753541107A8A88CF44907987C803F630794A296CE120`; `loopback-20261221T030650585Z` (`results.json`).

At the 2026-12-20 recheck, both findings were confirmed and open. ReadWriteFile
was fixed 2026-12-28 (OW-30/OW-4); RIO remains open (OW-30b). These were not
before/after fix runs and establish neither root cause nor Windows attribution.
They do not prove cancellation or exactly-once completion, and the lack of a
bug fix alone does not block Stage 1.

- `MSTest\ctsSocketUnitTest\ctsSocketUnitTest.cpp:421-577` counts tagged real-threadpool callbacks and covers scheduling contention, drain-before-return and rejection after `Shutdown`. Contenders join before `Shutdown`; there is no forced expiry-vs-final-destruction race or executor `CompleteIo` identity check.
- Before the focused additions, `MSTest\ctsIoExecutorUnitTest\ctsIoExecutorUnitTest.cpp` covered SendRecv `SetTimer` failure and scripted ReadWriteFile close-before-fire and `SetTimer` failure, but not the corresponding SendRecv close or RIO timer paths. Socket-state fake hook counts and pacing process outcomes alone do not prove per-task identity or cancellation; the historical 3,172 aggregate does not establish any named result.

The focused SendRecv close-before-fire and RIO `SetTimer` failure and
close-before-fire cases and a fixture cleanup case were added and passed.
They use manually fired fake timers, not real pended OS IO. Real timer expiry
racing with `Shutdown` and destruction,
real pended IO, and RIO context reclamation and teardown stress remain Stage T;
the row T race test is planned, not implemented or run.