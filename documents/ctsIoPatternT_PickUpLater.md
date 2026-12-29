# ctsIoPatternT: pick-up-later notes (refreshed 2026-12-29)

Handoff for resuming the post-refactor cleanup work. Backlog detail lives in
`ctsIoPatternT_RefactorPlan.md` (section "Open work", items OW-1 to OW-51); this file
records the decisions, the remaining-work list, the verification procedure and the
branch state so a person or an LLM can continue without the original conversation.

## 1. Owner decisions made 2026-12-29

| Item | Decision | Implementation status |
| --- | --- | --- |
| OW-22 / OW-45 (Q7) | Concurrent functor `Init`/`Shutdown` is **not** required. Apply the `ctsAcceptEx` fail-fast shape (Q7-B) to `ctsSimpleAccept`, `ctsRioIocp` and `ctsMediaStreamServer`. No shared lifecycle helper. | **Done** (committed `b8efbbb`, pushed) |
| OW-23 | Shard shutdown uses a **sentinel chain**: `shutdown()` posts one sentinel; each worker that dequeues one re-posts one (`PostShutdownSentinel()`, `void`) before exiting. 250 ms `GetQueuedCompletionStatusEx` timeout stays as the failure backstop. The owner then asked for the per-worker state to be consolidated into one `WorkThreadInfo` in a `vector<unique_ptr<...>>`; that rewrite was reviewed, tested and committed. | **Done** (`b8efbbb`); localhost UDP shard runs passed |
| OW-25 | Trim dead API from `ctThreadpoolQueue.hpp` (done). The later `ctCoalescingWork` helper is **dropped**: the queue is already minimal (single slot, latest wins, 219 lines), has one caller, and the helper would swap it for a harder-to-reason-about CAS state machine for the saving of one thread. Reopen only if broker refresh scheduling changes. | **Done** (trim in `b8efbbb`); helper dropped |
| OW-27 | Active-callback list in `ctThreadIocp` is **`_DEBUG` only**, with a Debug-only fail-fast test. | **Done** (`b8efbbb`); x64 and Win32 verified |
| OW-29 | **Measure first** (see section 1 notes), then choose A (24 instantiations), B (about 48) or C (leave). | **Map attribution done** (section 8); throughput spike not done; choice open |
| OW-30a / OW-46 | **Flip the default to `template` and delete legacy together.** No fallback release. Do **not** unify the duplicate control-record reader or UDP splitter first; the template copy becomes the only copy. | Gated (see section 4) |

### Implementation notes per item (as implemented)

**OW-22 (functors).**
- Product calls `InitializeFunctors()` / `ShutdownFunctors()` only from `wmain`
  (`ctsTraffic.cpp`), on one thread, once. ctsTraffic.exe is single-epoch.
- The condition variables and the "wait while `ShuttingDown`" loops are removed from
  `ctsSimpleAccept.cpp`, `ctsRioIocp.cpp` and `ctsMediaStreamServer.cpp`; a second or concurrent call
  fails fast (as `ctsAcceptEx` does). `Shutdown` while `Inactive` returns, so sequential repeats are harmless.
- The data-path admission gate is **kept**: `ctsSimpleAccept(weakSocket)` and the RIO/MediaStream equivalents
  run on socket threads during shutdown, and must see `ShuttingDown` and complete the socket with
  `WSAECONNABORTED`. That is separate from concurrent Init/Shutdown.
- `ctsMediaStreamServer` keeps its `Initializing` state (early START packets are admitted while
  listeners are published).

**OW-23 (shard).** `ctThreadIocp_shard.hpp`: `Init()` builds all `WorkThreadInfo`s, then publishes
`m_iocp` and `m_workerInfo` and spawns the workers under `m_lock`; the rollback `scope_exit` is declared
before the lock so its `shutdown()` runs after the lock is released. `WorkerLoop(info, index)` never reads
`m_workerInfo`. `shutdown()` checks the calling thread against each immutable `thread_id`, posts one sentinel,
lets one owner join outside the lock, then clears and calls `m_iocp.reset()` under the lock. See
`UDP_Receive_Sharding.md`. The shard is used only by `ctsMediaStreamServer` with `-EnableRecvSharding:on`.

**OW-25 (queue).** `ctThreadpoolQueue.hpp` is a non-template single-slot latest-wins class; the broker
(`m_tpFlatQueue`; the name still says "Flat") uses only `submit`, `cancel` and `IsRunningInQueue`.

**OW-27 (`_DEBUG`).** In `ctThreadIocp.hpp`, `ActiveCallbackNode` / `ScopedActiveCallback` /
`PushActiveCallback` / `PopActiveCallback` / `IsCurrentThreadInCallback` and the `drain()` check are under
`#ifdef _DEBUG`; in Release a re-entrant `drain()` hangs instead of failing fast (documented on `drain()`).

**OW-29 (instantiations).** See section 8 for the measurement. Remaining: the owner picks A, B or C,
optionally after a loopback throughput spike.

## 2. Remaining work, grouped

**Owner decisions pending**
- OW-29: A, B or C for the factory instantiations.
- OW-16: connect outside the lock?
- OW-47 (Q6): should `ShutdownRioIocp` cancel its own IO instead of requiring the broker to drain first?
- OW-48 (Q9): is AcceptEx partial-listener success intentional?
- OW-44: `-PatternEngine` disposition.

**Gated legacy retirement** (release gate in section 4): OW-30a / OW-46 / Workstream 4.

**Open bugs and unverified items:** OW-17, 18, 19, 20, 30b, 30c; unverified OW-9..OW-14; OW-15; OW-28; OW-33.

**Deferred design:** OW-26 `ScopedRef` template; Q9 and Q10 (per-IO allocation, shard batching) pending benchmarks.

**Tests and lab:** OW-36 and OW-37 (two-VM lab and benchmarks; VMs `ctsRel-A` and `ctsRel-B`, do not touch while
in use by another agent), OW-39 (partly done), OW-40, OW-41 (includes pacing timing, NOT VERIFIED),
OW-35 and OW-35a..d (tooling and instruction updates; the user-level instructions still describe the old
shard retry, the `Flat` policy and a pure-virtual UDP timer).

**New 2026-12-29**
- OW-50: re-run the full four-flavor unit sweep and the overnight matrix on the final tree.
- OW-51: add a shard `Init()` partial-spawn rollback test (needs a failure-injection hook).

**Future projects:** Graceful-Exit and generic-server design on a separate branch
(`ctsTraffic_GracefulExit_And_GenericServer_Design.md`); the "Future Work" list in `UDP_Receive_Sharding.md`.

## 3. Verification state of the current tree (`iopattern_refactor`, pushed)

- Four-flavor build (`/W4 /WX`): exit 0 on the final tree.
- Before the last shard rewrite and the owner's two const edits: x64 and Win32 Release and Debug MSTest sweeps
  all passed, acceptance baseline 60/60 per mode, overnight matrix 846 cases with 0 failed (OW-38 done).
- After them: `ctsThreadIocpBaseUnitTest` on all four flavors (36 Release, 37 Debug), acceptance `-Smoke`
  (6 PASS + 1 PASS_TRANSFER_ONLY) and the localhost UDP MediaStream runs (normal threadpool versus shard, all
  exit codes 0, 19,200 frames, 0 dropped). The full sweeps were **not** repeated (OW-50).
- The two-VM lab and the confirm-ReSharper-honours-`NOLINT(clang-diagnostic-padded)` check (OW-35) are still open.

## 4. Release gate before flipping the default and deleting legacy (OW-30a)

All of: two-VM lab and chaos (workstream 2b), performance benchmark with agreed tolerances (3b),
`-ListenCompat` regression, Win32 and Debug sweeps, no open template-only bugs. Rollback after the flip is
the previously shipped binary (2.0.4.0), because there is no fallback release.
No new tests or fixes for legacy code in the meantime (`ctsIoPattern`, `ctsIoPatternState`,
`ctsIOPatternMediaStream` are slated for deletion).

## 5. How to build and test

Build and test in the repo root (the former `ctsTraffic_padding` worktree is gone); the session scripts
below still hardcode that path and must be re-pointed at `C:\Users\khorton\source\repos\ctsTraffic_refactor`
first. Another agent's session worktree may exist; leave it alone.

- Build all four flavors with `buildall.ps1`: `MSBuild ... /m:2 /p:SolutionDir=<worktree>\ /p:RunCodeAnalysis=false`
  for Release and Debug, x64 and Win32 (`/W4 /WX`). Roughly 5 to 15 minutes. Errors go to
  `%TEMP%\padrpt\build_<cfg>_<plat>.log`; status to `%TEMP%\padrpt\build_status.txt` (ends with `DONE`).
- Tests with `runtests.ps1 -Dirs x64\Release,x64\Debug -TimeoutSec 1500` (about 45 to 60 minutes);
  summary in `%TEMP%\padrpt\tests\summary.txt`. `ctsConfigPatternEngineUnitTest` needs `/InIsolation`
  (the script does this). Do not build while a sweep is running, because the build overwrites the DLLs.
- The scripts live in the Copilot session folder
  `C:\Users\khorton\.copilot\session-state\6ae63056-84f3-4f7c-84ca-e581439d3148\files\`
  (`buildall.ps1`, `runtests.ps1`, `overnight.ps1`, `consolidated-review.md`). Copy them into
  `TestScripts\` if they should outlive the session.
- **Build before committing.** Commit `b408418` renamed a method without updating callers and left the
  tree unbuildable until `4db3856`.
- Last full x64 and Win32 sweeps passed on the merged tree before the final shard rewrite (OW-50 covers the
  re-run). Counts for reference: Udp 78, Broker 30, SocketState 8, Socket 34, ProtocolPolicy 142, Tcp 120.
  `ctsThreadIocpBaseUnitTest` now has 36 tests in Release and 37 in Debug (the extra one is the Debug-only
  re-entrant `drain()` fail-fast test).
- Localhost UDP MediaStream check (normal threadpool versus shard): server `-Listen:127.0.0.1 -Port:... -ServerExitLimit:64
  -EnableRecvSharding:on -ShardWorkerCount:N [-IocpBatchSize:8]`, client 64 connections, 1 Mbps, 30 fps, 10 s;
  expect all exit codes 0, 19,200 frames, 0 dropped. Details in `UDP_Receive_Sharding.md`.

## 6. Branch state

Local branches: `master` and `user/khorton/iopattern_refactor` (pushed). The staging branches `padding_cleanup`,
`udp_services_template`, `confirmed_bugfixes`, `simplify_contracts`, `udp_static_services` and
`merge_to_refactor` were merged (`ec04d5a` and `b8efbbb`) and deleted; the `ctsTraffic_padding` worktree is
removed. The owner's `ctsTraffic.vcxproj.filters` commit `6fbcba7` follows `b8efbbb`; push it if `origin` does
not have it yet.

## 7. Merge log

- 2026-12-29: `git merge --no-ff udp_static_services` into `iopattern_refactor` auto-merged with no conflicts
  (merge commit `ec04d5a`); four flavors built (exit 0).
- 2026-12-29: lifecycle fixes and the shard rewrite committed as `b8efbbb` and pushed.

## 8. OW-29 measurement notes

Baseline, x64 Release: `ctsIOPatternFactory.obj` 17.9 MB; `ctsTraffic.exe` 1,189 KB versus 592 KB for shipped
2.0.4.0. 192 = 2 roles x 4 patterns x 3 rates x 3 verification x 2 receive x 2 registration minus the invalid
shared-receive plus verify cases.

- **Map attribution (`/MAP` via `_LINK_`):** `.text` is about 890 KB, of which
  `ctsIOPatternFactory.obj` is 464 KB (52%) and `ctsConfig.obj` 122 KB. The binary contains **96** distinct
  `ctsIoPatternTcp<...>` instantiations totalling about 376 KB (average 3.9 KB, range 2.5 to 6.7 KB), plus 42 UDP symbols
  (10 KB). So options A/B would save at most a fraction of ~376 KB of a 1.2 MB exe; the exe size growth versus
  2.0.4.0 is dominated by the factory, not by the legacy engine.
- Not done: the loopback throughput spike (a spike branch making Rate, Receive and Registration runtime
  choices). The decision stays with the owner.
