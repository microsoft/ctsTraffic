# UDP Receive Sharding — Design & Implementation

Status: Implemented and validated on loopback (2026-12-29). Not yet measured on the two-VM lab.

Overview
--------
This document describes the design and implementation of the IOCP-backed UDP receive sharding implemented in `ctl::ctThreadIocp_shard`.

Scope: the shard is used by exactly one caller, `ctsMediaStreamServer`, when `-EnableRecvSharding:on` is given (UDP server only; `-Listen` is required; at least one network adapter must have RSS enabled; `-ShardWorkerCount` must be at least 1). ctsTraffic.exe runs a single epoch per process, so a shard is created once at `InitializeFunctors()` and destroyed once at `ShutdownFunctors()`.

Goals
-----
- Efficiently receive UDP packets using overlapped I/O and an IO Completion Port (IOCP).
- Scale receive processing across multiple worker threads.
- Affinitize worker threads to CPU groups and masks to improve cache locality and load distribution on systems with processor groups.
- Provide a safe API for request allocation/cancellation and avoid resource leaks on construction failure.

CPU Steering
------------
This sharding design intentionally steers receive traffic to specific CPUs by applying `SIO_CPU_AFFINITY` to the listening UDP sockets and by affinitizing the worker threads that service each shard's IOCP. Together these measures ensure receive processing and the kernel's packet steering target the intended CPUs for improved cache locality and predictable load distribution.

Key Components
--------------
- `ctl::ctThreadIocp_shard` (header: `ctl/ctThreadIocp_shard.hpp`)
  - Creates an IO Completion Port and associates a user-provided HANDLE or SOCKET with it.
  - Spawns a configurable number of `std::thread` workers (default `max(1, hardware_concurrency)`).
  - Exposes `new_request(std::function<void(OVERLAPPED*)>)` and `cancel_request(const OVERLAPPED*)` for callers to allocate and cancel overlapped-backed callback objects.
  - Exposes `shutdown()` (idempotent, also called by the destructor).
  - Posting of shutdown sentinels is internal (private `void PostShutdownSentinel()`); there is no public API for posting custom completion packets. It returns `void` on purpose: a failed post is logged and otherwise harmless, because the sentinel is only a wake-up optimization (see Shutdown).

- `ctThreadIocpCallbackInfo`
  - Small wrapper that contains an `OVERLAPPED` plus a `std::function<void(OVERLAPPED*)>` callback.
  - `new_request` returns the embedded `OVERLAPPED*` and caller is responsible for passing that to Winsock APIs that accept an `OVERLAPPED*`.

Design Details
--------------
1. IOCP Creation and Initialization (`Init()`)
   - An IOCP is created using `CreateIoCompletionPort(INVALID_HANDLE_VALUE, ...)` into a local `wil::unique_handle`.
   - The user-provided handle (typically a UDP `SOCKET`) is associated with the IOCP via `CreateIoCompletionPort(_handle, iocp.get(), 0, 0)`.
   - All per-worker state is built first, before any thread exists: one `WorkThreadInfo` per worker (its optional `GroupAffinity`, its `OVERLAPPED_ENTRY` batch buffer, and later its `std::thread` and thread id), each held by `std::unique_ptr` in `std::vector<std::unique_ptr<WorkThreadInfo>> m_workerInfo`. A throw at this stage just destroys locals; no thread has started and `m_iocp` is not yet published.
   - Under `m_lock`, `Init()` then publishes `m_iocp` and `m_workerInfo` and spawns the workers. A worker's first act is to take `m_lock` shared, so it cannot observe a partially published shard.
   - If spawning a worker throws, a rollback guard declared before the lock runs `shutdown()` after the lock is released. That joins the workers already started and closes `m_iocp`, so the constructor either fully succeeds or leaves nothing running. (There is no unit test for this rollback path: it needs a thread-creation failure-injection hook.)

2. Worker Threads and Affinity
   - Worker threads run `WorkerLoop(WorkThreadInfo& info, size_t index)`. The thread captures its own `info` and never reads `m_workerInfo`, so it needs no lock for its buffer or affinity.
   - If a list of `GroupAffinity` entries was provided by the caller, worker `i` uses entry `i % groupAffinities.size()` and calls `SetThreadGroupAffinity` with the chosen `GROUP_AFFINITY`.
   - This ensures threads can be pinned to processor groups and masks, which is important on systems with more than 64 logical processors.
   - Field ownership in `WorkThreadInfo`: `group_affinity` and `buffer` are written before the thread starts and read only by that worker; `thread` and `thread_id` are written only by `Init()` under `m_lock` and `thread` is joined only by the single owning `shutdown()` caller, outside the lock. `shutdown()` uses the immutable `thread_id` for its "called from a worker thread" fail-fast check, because `thread.get_id()` may race with the join.

3. Request Lifecycle
   - `new_request` allocates a `ctThreadIocpCallbackInfo` with the provided callback and zeroes its `OVERLAPPED` before returning the pointer.
   - The caller passes that `OVERLAPPED*` to Winsock (e.g., `WSARecvFrom`) as the overlapped structure.
   - When IO completes, the worker loop receives the completion via `GetQueuedCompletionStatusEx` and passes the `OVERLAPPED*` back to the stored callback. The `ctThreadIocpCallbackInfo` is deleted by the worker after callback returns, and only then is the pending-request count decremented.
   - `m_pendingRequests` counts admitted requests (`new_request` increments; completion or `cancel_request` decrements) and is what `shutdown()` waits on.

4. Cancelation
   - If the API that accepted the `OVERLAPPED*` fails immediately (i.e., not pending), the caller must call `cancel_request` to free the `ctThreadIocpCallbackInfo` and avoid memory leaks.
   - `cancel_request` safely deletes the callback info.

5. Shutdown (`shutdown()`, also run by the destructor)
   - State machine: Open -> Closing (`m_closing`) -> Closed (`m_shutdownComplete`). Idempotent and safe for concurrent callers: the first caller owns the shutdown, later callers sleep on `m_cv` (a condition variable bound to the SRW lock, which it releases while sleeping) until `m_shutdownComplete`.
   - Preconditions: must not be called from one of the shard's own worker threads (fails fast). The caller must close or cancel the underlying socket so admitted requests complete and `m_pendingRequests` reaches 0; `shutdown()` waits for that.
   - After admission is closed and `m_pendingRequests == 0`, the owner posts exactly ONE sentinel (`PostQueuedCompletionStatus`, completion key `c_shutdownCompletionKey`, null `OVERLAPPED*`). Each worker that dequeues a sentinel, and sees `m_closing && m_pendingRequests == 0`, re-posts exactly one sentinel for the next worker and exits (a sentinel chain). At most one sentinel is outstanding at a time; the last worker's re-post is left unconsumed and is discarded when the IOCP is closed.
   - A worker that batch-dequeues several sentinels still re-posts only one (covered by a test).
   - Backstop: `GetQueuedCompletionStatusEx` uses a 250 ms timeout and every worker re-checks `m_closing && m_pendingRequests == 0` after a timeout, so shutdown still converges (within about 250 ms per worker) if a sentinel post fails persistently.
   - A non-timeout `GetQueuedCompletionStatusEx` failure fails fast: a worker that silently exited would leave `shutdown()` waiting.
   - The owner joins every worker outside `m_lock`, then (under the lock) clears `m_workerInfo`, resets `m_iocp` and sets `m_shutdownComplete`. `m_iocp` is never closed while any worker is unjoined.
   - `wil::unique_handle` ensures the IOCP handle is closed automatically.

Testing
-------
Unit tests in `MSTest/ctsThreadIocpBaseUnitTest/ctsThreadIocpBaseImplementationsTest.cpp` exercise:
   - Successful overlapped receive flow via `WSARecvFrom` + sendto trigger (`UdpReceiveInvokesCallback`).
   - `cancel_request` to confirm immediate failure path frees the request and does not invoke the callback.
   - The sentinel chain waking idle workers without waiting for the 250 ms backstop (`CtThreadIocpShard_SentinelChainWakesIdleWorkersWithoutWaitingForTimeout`).
   - Multi-worker shutdown with pending IO (`CtThreadIocpShard_MultiWorkerShutdownDrainsPendingIoWithoutStarvingWorkers`).
   - Concurrent explicit `shutdown()` callers, rejection of new requests after shutdown, and an empty callback not leaking the pending count.
   - A callback that catches an internal exception still drains and shuts down.

Not covered by unit tests: the `Init()` rollback when a worker thread fails to start (needs a failure-injection hook).

Localhost validation (2026-12-29, x64 Release unless noted)
-----------------------------------------------------------
UDP MediaStream, 64 connections, 1 Mbps, 30 fps, 10 s streams, client and server on the same host, server run with `-ServerExitLimit:64`:
- Normal threadpool, and `-EnableRecvSharding:on` with ShardCount/ShardWorkerCount of 2/1, 2/2 and 4/4 (`-IocpBatchSize:8`), plus x64 Debug 4/4.
- Every run: client exit code 0 and server exit code 0, so the shutdown path completed cleanly.
- Client totals (without an exit limit): 19,200 frames, 100% successful, 0 dropped, in both modes. In the Debug 4/4 run the four listeners accepted 40/8/7/9 connections (distribution depends on the RSS/ephemeral-port hash, so it is not even).
- This is a functional check, not a throughput comparison; the two-VM lab (OW-36, OW-37) has not run sharding.

Limitations & Notes
-------------------
- The API expects callers to observe Winsock semantics: when an overlapped consumer API returns `SOCKET_ERROR` with `WSAGetLastError() == WSA_IO_PENDING`, the request is pending and will complete via IOCP; otherwise the caller must call `cancel_request`.
- Thread affinity is best-effort; `SetThreadGroupAffinity` return value is ignored.
- On systems without processor-group aware APIs (older Windows versions), behavior may differ; the project now documents a Windows 10+ requirement.

Security & Stability
--------------------
- Use of structured exception handling in the worker loop mirrors previous behavior to avoid swallowing SEH exceptions and to propagate them in a controlled way.
- RAII is used for the IOCP handle to prevent leaks in the presence of exceptions during initialization.

Files
-----
- `ctl/ctThreadIocp_shard.hpp` — main implementation header (lightweight, header-only behavior for this component).
-- `MSTest/ctsThreadIocpBaseUnitTest/ctsThreadIocpBaseImplementationsTest.cpp` — unit tests that validate receive and cancel paths.

Rationale
---------
- Using IOCP with overlapped Winsock APIs provides the most scalable receive path for high packet rates and high concurrency.
- Sharding worker threads and affinitizing by group/mask improves CPU cache locality and scaling on multi-socket/multi-group systems.

Steering traffic to CPUs via socket and thread affinity is the core benefit of sharding: applying `SIO_CPU_AFFINITY` directs kernel-level packet delivery to specific logical processors while affinitizing the IOCP worker threads keeps processing on those processors, reducing cross-core cache thrash and improving throughput.

Worker Loop and Batching
------------------------
- The worker loop uses `GetQueuedCompletionStatusEx` to retrieve multiple completions per syscall. Completions are processed in batches using a per-worker `std::vector<OVERLAPPED_ENTRY>` (inside that worker's `WorkThreadInfo`) sized by the `batchSize` constructor parameter (`-IocpBatchSize`, default 64, maximum 256) and allocated before any worker starts, so workers allocate nothing after launch.
- Each completion is dispatched via a single helper (`ProcessOverlapped`) which contains the SEH-protected invocation of the stored callback and deletion of the callback info object. This ensures handling matches the ctThreadIocp behavior.

Future Work
-----------
- Add a thread-creation failure-injection hook and a unit test for the `Init()` partial-spawn rollback.
- Add instrumentation to measure per-shard receive rates and to expose metrics.
- Allow dynamic resizing of worker threads based on runtime load.
- Add stronger validation of supplied `GroupAffinity` entries and expose an API to compute affinities from user constraints.

