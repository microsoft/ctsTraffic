# ctsTraffic — Architecture

> Scope: source under `ctsTraffic/ctsTraffic`. This document describes the major
> components, how they fit together, and the key design patterns. See
> `ctsTraffic_CodeFlow.md` for the step-by-step runtime flow of a connection.

## 1. What ctsTraffic is

ctsTraffic is a highly scalable client/server networking test tool. It measures
throughput ("good-put"), connection reliability, and (for UDP) frame
loss/jitter. It is deliberately built to demonstrate Winsock best-practice,
scalable IO models. It supports **TCP** and a custom **UDP media-stream**
protocol, and can act as either **client** (connect out) or **server** (listen).

## 2. Design philosophy: a pluggable, functor-driven engine

The core of ctsTraffic is a small, generic engine that is completely decoupled
from the concrete networking APIs it drives. Behavior is selected at startup by
populating five `ctsSocketFunction` (`using ctsSocketFunction = ctsSocketFunctor;`)
slots, each wrapping a `noexcept` `ctsSocketFunctor::InvokeFn`
(`std::move_only_function<void(std::weak_ptr<ctsSocket>) const noexcept>`)
plus optional `Initialize`/`Shutdown` lifecycle hooks on the global settings
object (`ctsConfig::ctsConfigSettings`, `ctsConfig.h`):

| Functor slot       | Stage           | Example implementations |
| ------------------ | --------------- | ----------------------- |
| `CreateFunction`   | create socket   | `ctsWSASocket` |
| `ConnectFunction`  | client connect  | `ctsConnectEx`, `ctsSimpleConnect`, `ctsConnectByName`, `ctsMediaStreamClientConnect` |
| `AcceptFunction`   | server accept   | `ctsAcceptEx`, `ctsSimpleAccept`, `ctsMediaStreamServerListener` |
| `IoFunction`       | data transfer   | `ctsSendRecvIocp`, `ctsReadWriteIocp`, `ctsRioIocp`, `ctsMediaStreamClient`, `ctsMediaStreamServerIo` |
| `ClosingFunction`  | teardown (opt.) | `ctsMediaStreamServerClose` |

These are wired up in `ctsConfig.cpp` based on parsed command-line options and
initialized/torn down transactionally via `InitializeFunctors()` /
`ShutdownFunctors()`. Stateful functors (`ctsAcceptEx`, `ctsSimpleAccept`,
`ctsRioIocp`, `ctsMediaStreamServer`) follow an explicit per-epoch state machine
(`Inactive -> [Initializing ->] Running -> ShuttingDown -> Inactive`).
`InitializeFunctors()` and `ShutdownFunctors()` are **once-only and
single-threaded**: `wmain` is the only caller (ctsTraffic.exe runs a single epoch
per process), and a caller that observes `Initializing` or `ShuttingDown` on
entry fails fast instead of waiting. The functors keep no lifecycle condition
variables. What stays is the data-path admission gate: socket threads that enter
a functor while it is not `Running` (`ctsMediaStreamServer` also admits during
`Initializing`) complete their socket with `WSAECONNABORTED`, and `Shutdown`
drains the admitted entrants off-lock before returning to `Inactive`. A
sequential re-init after a completed shutdown is valid (unit tests do this).
On the server the create stage reuses the accept functor. Because the engine
only calls through these slots, the same state machine drives every IO model.

## 3. Component layers

```
                    wmain (ctsTraffic.cpp)
                          |
                    ctsConfig  (global settings, function-pointer wiring,
                                logging, statistics, printing)
                          |
                    ctsSocketBroker      (connection pool / lifetime manager)
                          |
                    ctsSocketState[]     (per-connection state machine)
                          |
                    ctsSocket            (safe SOCKET container + locking)
                       /        \
        ctsIoPattern (what IO)    IO functors (how IO)
        - Push/Pull/PushPull/     - ctsWSASocket / ConnectEx / AcceptEx
          Duplex (TCP)            - SendRecvIocp / ReadWriteIocp / RioIocp
        - MediaStream Cli/Srv     - MediaStream client/server
```

### 3.1 Entry point — `ctsTraffic.cpp`
`wmain` performs `WSAStartup`, arms an outermost `wil::scope_exit` calling
`ctsConfig::Cleanup()`, calls `ctsConfig::Startup` (parses args, wires
functors), installs the console control handler via
`ctsConfig::RegisterConsoleCtrlHandler()`, prints and flushes settings/legend,
initializes per-epoch shared IO buffers via `ctsIoPatternSharedBuffersGuard`,
creates a single `ctsSocketBroker` (with a `scope_exit` running
`broker->Shutdown()` followed by `ShutdownFunctors()`), runs
`InitializeFunctors()`, starts the broker, optionally arms a one-shot
`RudeExit` threadpool timer (calling `TerminateProcess` with
`ERROR_PROCESS_ABORTED`), and waits on the broker (optionally bounded by
`TimeLimit`, which accepts a single duration or `[low,high]` range;
`TimeLimit` and `RudeExit` are mutually exclusive and rejected together at
argument parsing). Once `broker->Wait` returns, `RudeExit` is disarmed before
`PauseAtEnd`, so it bounds only the traffic window and never fires during
teardown; at the end
of the `try` block, `broker->Shutdown()` → `ShutdownFunctors()` →
`~ctsIoPatternSharedBuffersGuard()` unwind in reverse order, after which `wmain`
prints the final status line, calls signal-only `ctsConfig::Shutdown(Normal)`,
prints historic statistics, unwinds the outermost `ctsConfig::Cleanup()`, and
returns the aggregate error count as the process exit code.

### 3.2 Configuration & services — `ctsConfig.{h,cpp}`
The central configuration module. Owns the global `g_configSettings` pointer and:
- Parses all command-line options and validates combinations, resetting prior-epoch
  QoS handles and all three `g_*Low`/`g_*High` range pairs (`Buffer`, `Transfer`,
  `RateLimit`) across repeated `Startup()`/`Cleanup()` epochs and single-value parses.
- Selects/assigns the five `ctsSocketFunctor` slots and coordinates transactional
  `InitializeFunctors()` / `ShutdownFunctors()`.
- Separates signal-only `Shutdown()` (safe from `CtrlRoutineHandler`, never closes
  handles) from idempotent `Cleanup()` (unregisters `CtrlRoutineHandler`, drains
  `g_ctrlHandlerRundown` strictly outside `g_shutdownLock`, and releases RAII
  `g_ctrlCEvent` and `g_qosHandle`).
- Holds the non-movable threadpool environment created via
  `ctsConfig::CreateThreadpoolEnvironment()` (`pTpEnvironment`, shared across
  non-blocking IOCP completions, timers, and asynchronous `ctsSocketState`
  lifecycle transitions), serializes shared `g_randomTwister` under `g_randomLock`
  (`SampleUniformInt()`), and holds addresses, limits, buffer/protocol/pattern
  settings, and UDP receive-sharding config.
- Provides shared services: socket creation helpers (`CreateSocket`,
  `SetPreBindOptions`, `SetPostConnectOptions`), statistics aggregation
  (`ConnectionStatusDetails`, `TcpStatusDetails`, `UdpStatusDetails`), and all
  console/CSV printing (`PrintSettings`, `PrintStatusUpdate`,
  `PrintConnectionResults`, `PrintSummary`, etc.).

### 3.3 Connection pool manager — `ctsSocketBroker.{h,cpp}`
Owns the population of connections and enforces the throttling policy.
- Computes total work: for a server, `ServerExitLimit` connections with
  `AcceptLimit` pending; for a client, `Iterations * ConnectionLimit` with
  `ConnectionLimit` pending. These counts and limits are encapsulated in the
  `ctsSocketBrokerCounts` value type (`ctsSocketBroker.h`).
- Holds a `std::vector<shared_ptr<ctsSocketState>>` pool guarded by a
  `wil::critical_section` and partitioned into live sockets
  `[0, m_socketCounts.Live())` (pending + active sockets, each tracking its broker-owned pool
  index in `ctsSocketState::m_brokerPoolIndex`) and closed-pending-reap sockets
  `[m_socketCounts.Live(), size())`, paired with a pre-reserved
  `m_tempRemovedObjects` buffer owned exclusively by the single-threaded refresh
  worker once started.
- `Start()` seeds the pool up to the pending limit, respecting
  `ConnectionThrottleLimit` for outbound connections.
- Child `ctsSocketState` objects call back into the broker: `InitiatingIo()`
  (pending→active) and `Closing(wasActive, closingSocket)` (decrement counts
  and `O(1)` swap the closing socket into the closed-pending-reap tail). Both
  conditionally coalesce and schedule a `RefreshSockets()` work item onto the
  single-slot, latest-wins `ctThreadpoolQueue` (`m_tpFlatQueue`) only when refresh
  work is needed (a refresh that is already pending is replaced in place, so
  refreshes never pile up and never run concurrently with each other).
- `RefreshSockets()` reaps only the closed tail `[m_socketCounts.Live(), size())`
  in `O(closed)` time without heap allocation or nested `ctsSocketState` locks,
  creates replacements to keep the pending window full, shuts down and releases
  reaped sockets strictly outside `m_lock`, and signals the done-event once no
  work remains.
- `Wait()` blocks on the done-event OR the Ctrl-C handle; `Shutdown()` cancels
  the refresh queue and drains both live and closed-pending-reap partitions
  strictly outside `m_lock`.

### 3.4 Per-connection state machine — `ctsSocketState.{h,cpp}`
Each connection is one `ctsSocketState`. It drives an 8-value state machine
(`InternalState`): `Creating → Created → Connecting → Connected →
InitiatingIo → InitiatedIo → Closing → Closed`. Key points:
- Runs its transitions on a **threadpool work item** (`ThreadPoolWorker`), so no
  single thread owns a connection; work hops between TP threads.
- `ThreadPoolWorker` invokes the correct config function pointer for the current
  state (Create/Connect/SetIoPattern+Io) and advances state *before* invoking
  the functor (so a synchronous failure is handled correctly).
- `CompleteState(error)` is the re-entry point after each stage: on success it
  advances the state and increments the active-connection counter; on error it
  jumps straight to `Closing`.
- The `Closing` stage updates historic statistics (success / protocol-error /
  connection-error), closes the socket, prints per-connection results, invokes
  the optional `ClosingFunction`, and starts asynchronous teardown via
  `ctsSocket::ShutdownAsync` (which drains in-flight `ctThreadIocp` callbacks
  through `ctThreadIocp::close_async` / `ctRundownCounter::CloseAsync` without
  blocking a threadpool worker). When teardown drains, `FinishClosing` sets
  state `Closed` and notifies the broker.
- Careful lifetime rules: closing runs asynchronously on `pTpEnvironment` so no
  threadpool worker ever blocks waiting on another worker, and synchronous
  `ctThreadIocp::drain()` / `ctsSocket::Shutdown()` (used from non-callback
  teardown paths such as `main()`) carries a `_DEBUG`-only, header-only
  `State`-owned SRW-locked intrusive doubly-linked active-callback list
  (`ActiveCallbackNode` / `ScopedActiveCallback` /
  `IsCurrentThreadInCallback()`) fail-fast guard in `ctl\ctThreadIocp.hpp`
  (no TLS, no `.cpp`) against self-deadlock; Release builds do not check.

### 3.5 Safe socket container — `ctsSocket.{h,cpp}`
Wraps one `SOCKET` with the locking, lifetime and IO-accounting needed by the
async engine.
- `AcquireSocketLock()` returns a `SocketReference` RAII object exposing the
  `SOCKET` and a locked `shared_ptr<ctsIoPatternInterface>` — the only sanctioned
  way to touch the socket + pattern together.
- Owns the `ctsIoPatternInterface` (`SetIoPattern()` creates it), the per-socket
  IOCP threadpool binding (`ctThreadIocp`, lazily created via `GetIocpThreadpool`),
  local/remote `wil::network::socket_address`, and one pending timer task
  (`SetTimer`): run once under the socket lock when due; a second pending task
  is rejected (the IO pattern delays at most one Send at a time); `Shutdown` /
  `ShutdownAsync` drains still-pending timers.
- **Shutdown state machine (`ShutdownState`: `Open -> Draining -> Drained`) &
  `ShutdownAsync()`:** `ShutdownAsync()` is `noexcept` and allocation-free. It
  runs pattern `DrainShutdown()` and the socket timer teardown inline: those waits
  cancel pending callbacks and only wait for already-running ones, whose callbacks
  never wait on threadpool work, so they are safe on a saturated bounded
  `pTpEnvironment` worker. IOCP rundown (which needs pool threads to deliver
  completions) is chained asynchronously through `ctThreadIocp::close_async`.
  Synchronous `Shutdown()` waits on `m_shutdownCv` until `Drained`.
- `IncrementIo()/DecrementIo()` reference-count outstanding IO so the connection
  is only completed when the last IO finishes.
- `CompleteState(error)` forwards to the parent `ctsSocketState`.
- `CloseSocket()` is the only allowed way to close; direct `closesocket()` by
  callers is forbidden (would desync container state). During `Shutdown()` /
  `ShutdownAsync()`, sockets close with `NO_ERROR` by default, or with
  `WSAECONNABORTED` (`SO_LINGER {1,0}` / TCP RST) on RIO TCP sockets when the
  opt-in `-Workaround:AfdRioCloseHang` flag is enabled.

### 3.6 The IO pattern engine — `ctsIOPatternInterface.h` & `ctsIOPattern*.{h,cpp}` (+ policies)
`ctsIoPatternInterface` (`ctsIOPatternInterface.h`) is the pure-virtual (`= 0`)
runtime boundary deciding **what** IO to perform and validating results,
independent of **how** bytes move (the IO functors). All lifecycle and callback
hooks (`RegisterCallback`, `ClearCallback`, `SetParent`, `StopUnderLock`,
`DrainShutdown`) are
pure virtual (`= 0`) so every engine and test fake implements them explicitly:
- `InitiateIo()` returns the next `ctsTask` (buffer + action + offsets).
- `CompleteIo(task, bytesTransferred, statusCode)` reports a completion and
  returns `ctsIoStatus` (`ContinueIo` / `CompletedIo` / `FailedIo`).
- Callers may pipeline: call `InitiateIo()` multiple times before completions.
- Two-phase teardown: `StopUnderLock()` runs under the parent socket lock and
  never blocks; `DrainShutdown()` runs strictly outside the socket lock to wait
  for in-flight timer/pattern callbacks.
- Shared send/recv buffers use explicit per-epoch lifecycle management
  (`InitializeIoPatternSharedBuffers()` / `ShutdownIoPatternSharedBuffers()` /
  `ctsIoPatternSharedBuffersGuard`): transactional `VirtualAlloc` (RIO writable
  `PAGE_READWRITE` vs. non-RIO `PAGE_READONLY`), `VirtualFree` strictly after
  `broker->Shutdown()` and `ShutdownFunctors()`, and fail-fast if accessed
  uninitialized.

Structure:
- Legacy abstract base `ctsIoPattern` (`ctsIOPattern.{h,cpp}`) and concrete
  patterns (`ctsIoPatternPull`, `ctsIoPatternPush`, `ctsIoPatternPushPull`,
  `ctsIoPatternDuplex`, `ctsIoPatternMediaStreamServer`,
  `ctsIoPatternMediaStreamClient`).
- Template engines: `ctsIoPatternTcp` (`ctsIOPatternTcp.h`) and
  `ctsIoPatternUdpClient` / `ctsIoPatternUdpServer` (`ctsIOPatternUdp*.h`,
  `ctsIOPatternUdpServices.{h,cpp}`).
- `ctsIoPatternInterface::MakeIoPattern()` (`ctsIOPatternFactory.cpp`) selects
  the legacy or template pattern from `PatternEngine`, `IoPattern`, and role.

The **protocol state machine** lives in the policy headers, driving the framing
around raw data transfer:
- `ctsIOPatternProtocolPolicy.hpp` / `ctsIOPatternState.hpp`: sequence of
  `ctsIoPatternType` values — send/recv connection GUID, MoreIo (bulk data),
  send/recv completion message, graceful/hard shutdown, request-FIN. This is how
  both sides agree on exact byte counts and detect protocol errors.
- `ctsIOPatternRateLimitPolicy.hpp`: throttles send rate to a target bitrate.
- `ctsIOPatternBufferPolicy.hpp`: per-connection buffer leasing (shared or private
  receive storage, heap or RIO registration, control buffers).
- `ctsIOPatternVerificationPolicy.hpp`: receive-data verification (verify or
  not) against the shared send pattern.

#### Receive verification with several pended receives (template engine, `-PatternEngine:template`)
- Verification policies: `ctsIoPatternVerifyNone`; the **queued** `ctsIoPatternVerifyData`
  (`-MsgWaitAll:off`); and `ctsIoPatternVerifyDataWaitAll` (`-MsgWaitAll:on` with `-io:iocp` or
  `-io:rioiocp`). The factory (`ctsIOPatternFactory.cpp`) selects one.
- `-MsgWaitAll` default for template payload receives: off, except on when `-Verify:data`, `-PrePostRecvs` > 1 and the
  IO function is not `-io:ReadWriteFile` (`ApplyMsgWaitAllDefault`, `ctsConfig.cpp`); explicit on/off is
  always honored. With ReadWriteFile the default is off, so `-Verify:data -PrePostRecvs` > 1 uses the
  queued policy and the 2N pool (the banner says so). Legacy always forces the flag on; compare engines
  with `-MsgWaitAll` explicit. Template TCP separately requests wait-all for the fixed-size
  connection ID and completion message receives on IOCP and RIO.
- Queued policy: each posted receive is registered in posting order. A receive that completes before
  an earlier one is *held*, not copied: it keeps its receive slot leased and is verified when every
  earlier receive has completed, at the actual running stream offset (partial receives therefore verify
  correctly). The pending entries live in a ring allocated once at construction.
- Slot pool: with the queued policy receive slots = 2 x `-PrePostRecvs`, one shared pool allocated at
  construction (RIO registers all of them); otherwise `-PrePostRecvs`. Receive memory per connection is
  max buffer size x slots, e.g. `-Buffer:1048576 -PrePostRecvs:8 -Verify:data -MsgWaitAll:off` = 16 MB.
  The banner prints this number (`ctsIoPatternReceivePoolSlots`, `ctsIOPatternInterface.h`).
- Exhausted pool: no fail-fast. The engine posts fewer than `-PrePostRecvs` receives; the completion that
  resolves held receives returns `ContinueIo` and the executor's `InitiateIo` loop (IOCP, ReadWrite, RIO)
  posts receives back up to `-PrePostRecvs`. The oldest unresolved receive is always in flight, so no deadlock.
- WaitAll policy: the offset is stamped at post time and each completion is verified immediately in any
  order; no queue, no held slots, pool stays `-PrePostRecvs`. A short completion (end of stream, failure)
  verifies the bytes it has. `ReadFile` cannot pass MSG_WAITALL, so `-MsgWaitAll:on` with
  `-io:ReadWriteFile` is rejected at the command line for the template engine.
- Details and legacy comparison: `ctsIoPattern_BehaviorContract.md` section 11.
### 3.7 The IO task — `ctsIOTask.hpp`
`ctsTask` is the unit of work passed between pattern and functor: an action
(`Send`/`Recv`/`GracefulShutdown`/`HardShutdown`/`Abort`/`FatalAbort`/`None`), a
buffer + length + offset, an optional RIO buffer id, a time offset (for
scheduled/rate-limited sends), a buffer-type tag, and a `trackIo` flag
(whether it counts toward the transfer total and gets buffer-verified).

## 4. IO functors (the "how")

All functors share the same contract: they are invoked with a
`weak_ptr<ctsSocket>`, they drive the pattern via `InitiateIo`/`CompleteIo`,
they reference-count with `IncrementIo`/`DecrementIo`, and they call
`ctsSocket::CompleteState()` when their stage is done. See `ctsTCPFunctions.h`
for declarations.

- **Socket creation** — `ctsWSASocket.cpp`: creates the socket via
  `ctsConfig::CreateSocket`, applies pre-bind options, optional dual-mode IPv6,
  binds (with retry on fixed local ports), then `CompleteState`.
- **TCP connect** — `ctsConnectEx.cpp` (async `ConnectEx` + IOCP),
  `ctsSimpleConnect.cpp` (blocking `connect`), `ctsConnectByName.cpp`
  (`WSAConnectByNameW`).
- **TCP accept** — `ctsAcceptEx.cpp` (async `AcceptEx`, keeps up to 100 accepts
  outstanding per listener, decouples accepted sockets from waiting `ctsSocket`s via
  internal queues; uses target-count replenishment instead of long-lived accept
  slots: each `AcceptEx` gets a fresh per-call context, completions repost on their
  own listener, and a coalesced `pTpEnvironment` pump refills any deficit round-robin
  across listeners. Post failures (non-transient `AcceptEx` errors, socket-creation
  or allocation exceptions) never fail startup or permanently reduce capacity — the
  listener retries after an exponential backoff (100 ms to 5 s) driven by a
  threadpool timer. Skips expired waiters before queuing and stops posting while
  200 accepted sockets are queued unconsumed),
  `ctsSimpleAccept.cpp` (blocking `accept` on a TP thread).
- **TCP data** — `ctsSendRecvIocp.cpp` (`WSASend`/`WSARecv` + IOCP),
  `ctsReadWriteIocp.cpp` (`ReadFile`/`WriteFile` + IOCP), `ctsRioIocp.cpp`
  (Registered IO with a dedicated RIO completion queue bridged to IOCP).
- **Shared winsock wrappers** — `ctsWinsockLayer.{h,cpp}`: `ctsWSARecvFrom`,
  `ctsWSASendTo`, `ctsSetLingerToResetSocket`; handles inline-completion
  (`HandleInlineIocp`) vs pended-IOCP semantics and IOCP request
  allocation/cancellation.

### Inline vs pended completions
Every IOCP path supports an optimization: when a Winsock call completes inline
(`HandleInlineIocp`), the functor cancels the pended TP request and processes the
result immediately, instead of waiting for the IOCP callback. Otherwise the
`ctThreadIocp` callback runs later on a TP thread. Both funnel into the same
`CompleteIo` → maybe start more IO → `DecrementIo` → on zero, `CompleteState`.

The outstanding count decides **when** to complete, not **which status** to
report. `CompleteState` prefers a terminal pattern result but preserves a
nonzero executor error if the pattern is still running. In RIO, this matters
when the first `RIONotify` fails before any task is posted.

## 5. UDP media-stream subsystem

A custom UDP protocol for measuring frame loss/jitter (see also
`documents/UDP_Receive_Sharding.md`).

- **Wire protocol** — `ctsMediaStreamProtocol.hpp`: DATA datagrams (flag
  `0x0000`) carry a sequence number, sender QPC timestamp, sender QPF, and
  payload; ID datagrams (flag `0x1000`) carry a connection id; a plaintext
  `"START"` control message begins negotiation.
- **Client** — `ctsMediaStreamClient.{h,cpp}` + pattern
  `ctsIoPatternMediaStreamClient`: sends `START`, receives the datagram stream,
  and classifies each frame as successful / dropped / duplicate / error, with
  jitter computed from QPC/QPF deltas. Uses two TP timers: a start-retransmit
  timer and a renderer timer that processes frames after a buffering window.
- **Server** — `ctsMediaStreamServer.{h,cpp}` (`ctsMediaStreamServerImpl`),
  `ctsMediaStreamServerListeningSocket.*`, `ctsMediaStreamServerConnectedSocket.*`
  + pattern `ctsIoPatternMediaStreamServer`: per-epoch `ServerState` holds one
  or more listening UDP sockets demultiplexing clients by source endpoint. A
  `START` matches a waiting `ctsSocket` in `m_acceptingSockets` (or is parked in
  `m_awaitingEndpoints`, bounded by `c_maxAwaitingEndpoints = 4096` with
  rate-limited drop logging). Each client session is a
  `ctsMediaStreamServerConnectedSocket` that reuses the listener socket and owns
  a per-client TP timer (default process TP) which paces frame transmission at
  the configured rate.
- **Sharding** (`EnableRecvSharding`, UDP server with `-Listen` only): multiple
  listener sockets, one per shard (`-ShardCount`), optionally pinned to CPUs via
  `SIO_CPU_AFFINITY`, each owning a `ctl::ctThreadIocp_shard` with
  `-ShardWorkerCount` (at least 1) worker threads and an `-IocpBatchSize`
  dequeue batch. The shard is used only here. The IOCP is owned through
  `unique_ptr<ctThreadIocp_base>` and destroyed outside the server lock. See
  `UDP_Receive_Sharding.md` for the shard's lifecycle contract.

## 6. Statistics & logging

- `ctsStatistics.hpp`: `ctsConnectionStatistics`, `ctsTcpStatistics`,
  `ctsUdpStatistics` — lock-free-ish counters using QPC timestamps; connection
  ids generated for server-side patterns.
- `ctsLogger.hpp`, `ctsPrintStatus.hpp`: pluggable console + CSV loggers.
  `ctsConfig` prints periodic status updates (driven by a threadpool timer in
  `wmain`), per-connection results, and end-of-run summaries.

## 7. Concurrency model

- **No dedicated per-connection thread.** Everything runs on the Windows
  threadpool: `ctsSocketState` transitions on TP work items, IO completions on
  `ctThreadIocp` TP threads, scheduled/paced sends on TP timers, and the broker's
  refresh on a `ctThreadpoolQueue`.
- **Locking discipline:** `ctsSocket` holds a `critical_section`; the pattern
  holds its own lock; `SocketReference`/`AcquireIoPatternLock` provide the
  sanctioned ways to acquire them. IO accounting (`IncrementIo`/`DecrementIo`)
  plus the "close on a separate TP thread" rule prevent premature destruction
  and self-deadlock.
- **Lifetime:** `shared_ptr`/`weak_ptr` throughout —
  `enable_shared_from_this` on broker, state, socket, and pattern; timers and
  callbacks hold `weak_ptr` so scheduled work never keeps an object alive.
- **`ctl` concurrency & lifecycle primitives:**
  - `ctl\ctThreadIocp.hpp`: 100% header-only, zero TLS; in `_DEBUG` builds a
    `State`-owned SRW-locked intrusive `ActiveCallbackNode` / `ScopedActiveCallback` /
    `IsCurrentThreadInCallback()` list guards same-thread `drain()`/destructor
    deadlock (Release has no check); `IoCompletionCallback` calls
    `DisassociateCurrentThreadFromCallback` strictly before
    `m_rundown.Decrement()`.
  - `ctl\ctThreadIocp_shard.hpp`: per-worker state is one `WorkThreadInfo`
    (affinity, `OVERLAPPED_ENTRY` batch buffer, thread, thread id) held in a
    `vector<unique_ptr<WorkThreadInfo>>`; all infos are built before any worker
    starts, and each worker captures only its own info. `shutdown()` posts one
    sentinel and each worker re-posts exactly one before exiting (sentinel chain,
    bounded `GetQueuedCompletionStatusEx` timeout as backstop); the single owning
    `shutdown()` caller joins outside `m_lock`, then clears the workers and
    resets `m_iocp` strictly post-join.
  - `ctl\ctThreadpoolQueue.hpp`: non-template, single-slot, latest-wins queue
    (one dedicated single-thread pool; its only production user is the broker's
    `RefreshSockets` queue); a new `submit()` swaps in place without allocating
    under `m_lock`, and the displaced functor is destroyed strictly outside
    `m_lock`. `cancel()` fails fast when called from its own callback.
  - `ctl\ctTimer.{hpp,cpp}`: single-TU QPF `INIT_ONCE` defined in `ctTimer.cpp`.
  - `ctl\ctEtwReader.hpp` & `ctl\ctPerformanceCounter.hpp`: non-movable RAII
    (raw `this` registered with ETW/WMI callbacks; owned via `std::unique_ptr`).

## 8. Key files quick reference

| File | Responsibility |
| ---- | -------------- |
| `ctsTraffic.cpp` | Process entry point / explicit per-epoch lifecycle |
| `ctsConfig.{h,cpp}` | Settings, option parsing, functor wiring, console handler + RAII cleanup, printing, stats |
| `ctsSocketBroker.{h,cpp}` | Connection pool, throttling, completion signaling |
| `ctsSocketState.{h,cpp}` | Per-connection state machine on the threadpool |
| `ctsSocket.{h,cpp}` | Safe SOCKET container, locking, IO accounting, `ShutdownState` & `ShutdownAsync` (inline timer drain, async IOCP rundown) |
| `ctsIOPatternInterface.h`, `ctsIOPatternFactory.cpp` | Pure-virtual `= 0` pattern interface + legacy/template factory |
| `ctsIOPattern.{h,cpp}` | Legacy IO pattern engine + per-epoch shared IO buffers (`ctsIoPatternSharedBuffersGuard`) |
| `ctsIOPatternTcp.h`, `ctsIOPatternUdp*.h`, `ctsIOPatternUdpServices.{h,cpp}` | Template TCP & UDP engines and production UDP timer/services |
| `ctsIOPatternState.hpp`, `ctsIOPattern*Policy.hpp` | Protocol/rate/buffer/verification state machines |
| `ctsIOTask.hpp` | Unit of IO work |
| `ctsWSASocket / ctsConnectEx / ctsSimpleConnect / ctsConnectByName` | Create + connect functors |
| `ctsAcceptEx / ctsSimpleAccept` | Accept functors (`Inactive -> [Initializing ->] Running -> ShuttingDown -> Inactive`) |
| `ctsSendRecvIocp / ctsReadWriteIocp / ctsRioIocp` | TCP data functors |
| `ctsWinsockLayer.{h,cpp}` | Low-level winsock wrappers, inline-IOCP handling |
| `ctsMediaStream*` | UDP media-stream client/server + protocol (`c_maxAwaitingEndpoints = 4096`) |
| `ctl\ctTimer.{hpp,cpp}`, `ctl\ctThreadIocp*.hpp`, `ctl\ctThreadpoolQueue.hpp`, `ctl\ctRundownCounter.hpp` | Core `ctl` timer, IOCP, queue, and rundown primitives |
| `ctsStatistics.hpp`, `ctsLogger.hpp`, `ctsPrintStatus.hpp` | Metrics + output |
