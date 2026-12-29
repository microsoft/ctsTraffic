# ctsIoPatternT: pick-up-later notes (2026-12-29)

Handoff for resuming the post-refactor cleanup work. Backlog detail lives in
`ctsIoPatternT_RefactorPlan.md` (section "Open work", items OW-1 to OW-49); this file
records the decisions, the implementation queue, the verification procedure and the
merge state so a person or an LLM can continue without the original conversation.

## 1. Owner decisions made 2026-12-29

| Item | Decision | Implementation status |
| --- | --- | --- |
| OW-22 / OW-45 (Q7) | Concurrent functor `Init`/`Shutdown` is **not** required. Apply the `ctsAcceptEx` fail-fast shape (Q7-B) to `ctsSimpleAccept`, `ctsRioIocp` and `ctsMediaStreamServer`. No shared lifecycle helper. | **Implemented, uncommitted, tested (x64)** |
| OW-23 | Shard shutdown uses a **sentinel chain**: `shutdown()` posts one sentinel; each worker that dequeues one re-posts one (`PostShutdownSentinel()`) before exiting. Remove `m_activeWorkers`, the backoff and the retry loop. Keep the 250 ms `GetQueuedCompletionStatusEx` timeout as the failure backstop. | **Implemented, uncommitted, tested (x64)** |
| OW-25 | **Now:** trim dead API (`submit_and_wait`, waitable-result code) from `ctThreadpoolQueue.hpp`, keeping `Flat`. **Later,** after the owner's broker edits land: consider a small tested `ctCoalescingWork` helper and delete the queue. | **Trim implemented, uncommitted, tested (x64).** The class is now non-template, single-slot, latest-wins (no `ctThreadpoolGrowthPolicy`, no waitable results); helper still later |
| OW-27 | Active-callback list in `ctThreadIocp` becomes **`_DEBUG` only**. **Debug-build verification tests are required.** | **Implemented, uncommitted, tested (x64 Debug and Release).** Win32 unverified |
| OW-29 | **Measure first** (see section 3), then choose A (24 instantiations), B (about 48) or C (leave). | **Map attribution done** (results below); throughput spike not done |
| OW-30a / OW-46 | **Flip the default to `template` and delete legacy together.** No fallback release. Do **not** unify the duplicate control-record reader or UDP splitter first; the template copy becomes the only copy. | Gated (see section 4) |

### Implementation notes per item

**OW-22 (functors).**
- Product calls `InitializeFunctors()` / `ShutdownFunctors()` only from `wmain`
  (`ctsTraffic.cpp`), on one thread, once. ctsTraffic.exe is single-epoch.
- Remove the condition variables and the "wait while `ShuttingDown`" loops in
  `ctsSimpleAccept.cpp`, `ctsRioIocp.cpp` and `ctsMediaStreamServer.cpp`; a second or concurrent call
  fails fast (as `ctsAcceptEx` does).
- **Keep** the data-path admission gate: `ctsSimpleAccept(weakSocket)` and the RIO/MediaStream equivalents
  run on socket threads during shutdown, and must see `ShuttingDown` and complete the socket with
  `WSAECONNABORTED`. That is separate from concurrent Init/Shutdown.
- `ctsMediaStreamServer` keeps its `Initializing` state (early START packets are admitted while
  listeners are published).
- Update unit tests that call Init/Shutdown concurrently or repeatedly; update the contract comments.

**OW-23 (shard).** `ctThreadIocp_shard.hpp` (`shutdown()` around lines 138-250,
worker loop around 365-470). Per-worker `OVERLAPPED_ENTRY` buffers and the "never close `m_iocp`
before join" rule stay. Add a stress test where one worker batch-dequeues several sentinels. The shard is
used only by `ctsMediaStreamServer` when `ShardWorkerCount > 0`.

**OW-25 (queue).** `ctThreadpoolQueue.hpp` is 463 lines; the broker uses only `submit` (Flat coalescing),
`cancel` and `IsRunningInQueue`. Verify `submit_and_wait` and the waitable-result classes have no other
users before deleting (the only other reference is `ctsThreadIocpBaseImplementationsTest.cpp`). A plain
`PTP_WORK` plus a dirty flag is **not** sufficient: it can run `RefreshSockets()` concurrently with
itself. If done later it needs a CAS state machine `Idle/Queued/Running/RunningDirty` plus
`WaitForThreadpoolWorkCallbacks(work, TRUE)`.

**OW-27 (`_DEBUG`).** In `ctThreadIocp.hpp`, wrap `ActiveCallbackNode` / `ScopedActiveCallback` /
`PushActiveCallback` / `PopActiveCallback` / `IsCurrentThreadInCallback` and the `drain()` check in
`#ifdef _DEBUG`. Update the `drain()` contract comment: in Release, a re-entrant `drain()` hangs instead
of failing fast. Add a Debug-only test for the re-entrant `drain()` fail-fast. The Debug sweeps
(x64 and Win32) are part of the gate. `ctThreadIocp` is per socket (`ctsSocket::m_tpIocp`) and per
listener (`ctsMediaStreamServer`, `ctsAcceptEx`).

**OW-29 (instantiations).** Baseline, x64 Release, 2026-12-29: `ctsIOPatternFactory.obj` 17.9 MB;
`ctsTraffic.exe` 1,189 KB versus 592 KB for shipped 2.0.4.0 (growth not attributed; legacy is still in
the binary). 192 = 2 roles x 4 patterns x 3 rates x 3 verification x 2 receive x 2 registration minus the
invalid shared-receive plus verify cases. Steps: (1) link with `/MAP` and attribute `.text` to
`ctsIoPatternTcp<...>` instantiations; (2) spike branch making Rate, Receive and Registration runtime
choices, loopback throughput comparison; (3) decide.

## 2. Suggested implementation order

1. OW-23 (shard sentinel chain), self-contained and testable.
2. OW-27 (`_DEBUG` list + Debug-only test).
3. OW-22 (three functors to Q7-B).
4. OW-25 trim (dead API in `ctThreadpoolQueue.hpp`).
5. OW-29 measurement.
6. OW-25 helper, after the broker edits land.

Each item: own commit, full four-flavor build, then the test sweep (section 5).

## 3. Still-open backlog, not decided or not started

See the plan's OW table for text. Groups: D (unverified runtime items OW-9..OW-14), OW-15..OW-20 (open),
OW-18 (UDP `EndStatistics` on successful completion), OW-19 (`-MsgWaitAll`), tooling (E), tests and
lab (F), integration (G).

Other open facts:
- Win32 test sweep (OW-38) has **never been run**.
- Overnight/full regression (`overnight.ps1`) and the two-VM lab (OW-36, OW-37, VMs `ctsRel-A` and
  `ctsRel-B`) were in use by another agent. Do not start them until released.
- Confirm that ReSharper honours the `// NOLINT(clang-diagnostic-padded): reason` suppressions (OW-35).
- The custom instructions still say `ctsIoPatternUdpTimer` is pure virtual; it is now a concept
  (`ctsIoPatternUdpTimerType`) with a static `Services` seam. Update them (OW-35b).

## 4. Release gate before flipping the default and deleting legacy (OW-30a)

All of: two-VM lab and chaos (workstream 2b), performance benchmark with agreed tolerances (3b),
`-ListenCompat` regression, Win32 and Debug sweeps, no open template-only bugs. Rollback after the flip is
the previously shipped binary (2.0.4.0), because there is no fallback release.
No new tests or fixes for legacy code in the meantime (`ctsIoPattern`, `ctsIoPatternState`,
`ctsIOPatternMediaStream` are slated for deletion).

## 5. How to build and test

Work in a separate worktree so the owner's checkout is not disturbed
(`C:\Users\khorton\source\repos\ctsTraffic_padding`).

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
- Last full x64 Release and Debug sweep (on `udp_static_services`, before the doc-only commit): every
  MSTest DLL passed (for example Udp 78, Broker 30, SocketState 8, Socket 34, ProtocolPolicy 142, Tcp 120).

## 6. Branch stack and merge state

Linear stack on top of `05e2fa6` (all unpushed at the time of writing):

| Branch | Tip | Content |
| --- | --- | --- |
| `padding_cleanup` | `d00adad` | Static-analysis cleanup (padding, destroy-outside-lock swaps, const, designated inits); `m_ioCount` guarded by `m_lock` |
| `udp_services_template` | `26959c1` | UDP services seam: virtual interface replaced by concepts plus template parameter |
| `confirmed_bugfixes` | `ee65dd4` | OW-1..OW-8 fixes (incl. OW-4 ReadWriteFile sync failure mapping), OW-30 verified |
| `simplify_contracts` | `8d2d591` | `ctsSocketState` `WorkState`, unique_ptr MediaStream IOCP, UDP contract cleanup, backlog docs |
| `udp_static_services` | tip of the stack | Static `Services::X(...)` calls, `Services&` plumbing removed, rename-caller fix (`4db3856`), decisions recorded |

`iopattern_refactor` has since gained four commits (two-VM lab scripts, `.github\copilot-instructions.md`,
plan-doc results). Overlapping files: `documents\ctsIoPatternT_RefactorPlan.md` and
`.github\copilot-instructions.md`.

Merge state is tracked in section 7 below.

## 7. Merge log

- 2026-12-29: staged on `user/khorton/merge_to_refactor` (from `iopattern_refactor` `b8087d6`), `git merge --no-ff udp_static_services`
  auto-merged with no conflicts (merge commit `ec04d5a`). All four flavors built (exit 0). The owner's checkout
  `ctsTraffic_refactor` was fast-forwarded to `ec04d5a`; its uncommitted `ctsTraffic.vcxproj.filters` edit was left alone.

## 8. Unattended fix run (uncommitted)

Fixes OW-23, OW-27, OW-22 and OW-25 (trim) are present as **uncommitted** changes in
`ctsTraffic_padding` on top of `ec04d5a`. Patch snapshots: session `files\ow23.patch`, `ow23_27.patch`,
`ow22_cumulative.patch`, `ow25_cumulative.patch` (cumulative; the last one is everything).

- **OW-23:** `ctThreadIocp_shard.hpp` sentinel chain. New test
  `CtThreadIocpShard_SentinelChainWakesIdleWorkersWithoutWaitingForTimeout` (fails without the re-post).
- **OW-27:** `ctThreadIocp.hpp` list is `_DEBUG` only. New Debug-only test
  `ThreadIocp_DebugDrainFromOwnCallbackFailsFast` (child process via `rundll32`, expects `0xC0000409`;
  fails when the guard is disabled). Win32 flavor of this test is unverified.
- **OW-22:** `g_simpleAcceptCv`, `g_lifecycleCv` (RioIocp, MediaStream) and all lifecycle waits and
  `WakeAllConditionVariable` calls removed; concurrent Init/Shutdown fails fast. The multi-thread shutdown
  loops in the SimpleAccept and Rio idempotence tests became sequential. The data-path races (entrants versus one
  shutdown) are unchanged.
- **OW-25 trim:** `ctThreadpoolQueue` is now a 219-line non-template single-slot latest-wins class
  (was 463). `ctsSocketBroker.h` uses `ctl::ctThreadpoolQueue`. Tests for waitable results and the Growable
  policy were removed; a Flat cancel-versus-submit stress test replaces them.
- **OW-29 measurement (x64 Release, `/MAP` via `_LINK_`):** `.text` is about 890 KB, of which
  `ctsIOPatternFactory.obj` is 464 KB (52%) and `ctsConfig.obj` 122 KB. The binary contains **96** distinct
  `ctsIoPatternTcp<...>` instantiations totalling about 376 KB (average 3.9 KB, range 2.5 to 6.7 KB), plus 42 UDP symbols
  (10 KB). So options A/B would save at most a fraction of ~376 KB of a 1.2 MB exe; the exe size growth versus
  2.0.4.0 is dominated by the factory, not by the legacy engine. The loopback throughput spike (step 2) was
  **not** done; the decision stays with the owner.
