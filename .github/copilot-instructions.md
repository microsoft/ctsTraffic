# ctsTraffic — Copilot & LLM Engineering Guidance

Repository-specific architectural invariants, concurrency rules, and validation
quirks for `ctsTraffic`, `ctsPerf`, `ctl`, and `MSTest`.

## 1. Build & Static Analysis Matrix

- Validate changes across all four PE flavors: `Release|x64`, `Debug|x64`,
  `Release|Win32`, and `Debug|Win32` (`/W4 /WX`, `stdcpplatest`, `/permissive-`).
- Always pass `/p:SolutionDir=<repo-root>\` (with trailing backslash) when
  invoking `msbuild` on individual `.vcxproj` files.
- Include WIL headers last (after Windows/STL/local headers).
- **Static analysis & `/bigobj` parity:** `ctsTraffic.vcxproj` and `ctsPerf.vcxproj`
  enable `<RunCodeAnalysis>true</RunCodeAnalysis>` (`AllRules.ruleset`) by default
  and keep `<EnablePREfast>false</EnablePREfast>` in `<ClCompile>` across Release
  configs so `/p:RunCodeAnalysis=false` is honored uniformly. `ctsIOPatternFactory.cpp`
  requires `<AdditionalOptions>/bigobj %(AdditionalOptions)</AdditionalOptions>` in
  every `.vcxproj` that compiles it directly (`ctsTraffic`, `ctsIOPatternFactoryUnitTest`,
  `ctsConfigPatternEngineUnitTest`) to stay below the COFF 65,535-section limit in `Debug`.

## 2. Explicit Per-Epoch Lifecycle (No Header-Only Lazy Singletons)

- Process and multi-epoch test lifecycle order:
  1. `ctsConfig::Startup()`
  2. `ctsConfig::RegisterConsoleCtrlHandler()`
  3. `ctsIoPatternSharedBuffersGuard::Initialize()`
  4. `ctsConfig::g_configSettings->InitializeFunctors()`
  5. `broker->Start()`
- Reverse teardown order:
  1. `broker->Shutdown()`
  2. `ctsConfig::g_configSettings->ShutdownFunctors()`
  3. `~ctsIoPatternSharedBuffersGuard()` (`ShutdownIoPatternSharedBuffers()` -> `VirtualFree`)
  4. `ctsConfig::Cleanup()`
- **Never** put non-`inline` mutable `static` state (including `static INIT_ONCE`)
  in headers — every translation unit gets its own copy. `ctl\ctTimer.cpp` owns
  the process-wide QPF `INIT_ONCE`; shared I/O buffers use explicit per-epoch
  `InitializeIoPatternSharedBuffers()` / `ShutdownIoPatternSharedBuffers()` so
  RIO writable (`PAGE_READWRITE`) vs. non-RIO read-only (`PAGE_READONLY`)
  buffers never lock in to the first epoch's configuration.
- **Multi-epoch config hygiene:** Single-value CLI parses in `ctsConfig.cpp`
  (`ParseForBuffer`, `ParseForTransfer`, `ParseForRateLimit`, UDP `ParseForIoPattern`)
  **must** clear their paired `g_*High` global to `0`, and `Startup()`/`Cleanup()`
  must reset all coupled globals; otherwise stale `g_*High` values cause
  `low > high` Debug STL `uniform_int_distribution` assertions in later epochs.
- **Functor state machines:** `ctsAcceptEx`, `ctsSimpleAccept`, `ctsRioIocp`,
  and `ctsMediaStreamServer` follow
  `Inactive -> [Initializing ->] Running -> ShuttingDown -> Inactive`.
  Initialize/Shutdown are once-only and single-threaded (called from `wmain`);
  observing `Initializing` or `ShuttingDown` on entry is a concurrent caller and
  fails fast (`CTS_FAIL_FAST_IF_MSG`). There are no lifecycle condition
  variables. The data-path admission gate is separate: while not `Running`
  (`ctsMediaStreamServer` also admits during `Initializing`), new sockets complete
  with `WSAECONNABORTED`. A sequential re-init after a completed shutdown is valid.

## 3. Threadpool, Concurrency & Teardown Invariants

- **Bounded `pTpEnvironment` vs. default process TP (`nullptr`):** Never block
  a `pTpEnvironment` worker waiting for timers, IOCP callbacks, or rundown that
  may dispatch onto `pTpEnvironment`. In `ctsSocket::ShutdownAsync()` (run on a
  `pTpEnvironment` worker by `ctsSocketState` Closing), timer teardown runs
  inline: the cancel-pending waits (`WaitForThreadpoolTimerCallbacks(..., TRUE)`)
  only wait for callbacks already running on other threads, and timer callbacks
  must never wait on threadpool work. IOCP rundown, which needs pool threads to
  deliver completions, must stay asynchronous via `ctThreadIocp::close_async`.
  `ShutdownAsync_FromSaturatedBoundedPoolDrainsTimersWithoutDeadlock` guards this.
- **`ctl\ctThreadIocp.hpp` (100% header-only, zero TLS):** Do not reintroduce
  `ctThreadIocp.cpp` or `thread_local` callback tracking. In `_DEBUG` builds only,
  same-thread `drain()` / destructor deadlock fail-fast uses the `State`-owned
  SRW-locked intrusive doubly-linked list (`ActiveCallbackNode` /
  `ScopedActiveCallback` / `IsCurrentThreadInCallback()`); Release builds do not
  check, so a re-entrant `drain()` there blocks forever. `IoCompletionCallback`
  must call `DisassociateCurrentThreadFromCallback` strictly before `m_rundown.Decrement()`.
- **`ctl\ctThreadIocp_shard.hpp`:** Per-worker state is a single `WorkThreadInfo`
  (affinity, `OVERLAPPED_ENTRY` buffer, thread, thread id) held in a
  `vector<unique_ptr<WorkThreadInfo>>`; build every info before spawning any worker,
  publish `m_iocp`/`m_workerInfo` and spawn workers under `m_lock`, and let each
  worker capture only its own info (never read `m_workerInfo`). Never close/reset
  `m_iocp` while workers remain unjoined. Shutdown is a sentinel chain: `shutdown()`
  posts one sentinel and each worker that dequeues one re-posts exactly one before
  exiting; the bounded `GetQueuedCompletionStatusEx` timeout is the failure backstop.
  The single owning `shutdown()` caller joins outside `m_lock`, then clears
  `m_workerInfo` and runs `m_iocp.reset()` strictly post-join. `PostShutdownSentinel()`
  returns `void` by design (a failed post is only a lost wake-up optimization).
- **`ctl\ctThreadpoolQueue.hpp` (single-slot, latest-wins):** Non-template class;
  at most one pending functor. A new `submit()` replaces the pending one in place
  without allocating under `m_lock`, and the displaced functor is destroyed
  strictly outside `m_lock`.
- **Non-movable callback-bearing RAII:** Keep move operations deleted on types
  that register raw `this` with OS/ETW/WMI/TP callbacks (`ctEtwReader`,
  `ctPerformanceCounter`, `ctsThreadpoolEnvironment`). Transfer ownership via
  `std::unique_ptr`.
- **`SetConsoleCtrlHandler` boundary:** `ctsConfig::Shutdown()` is signal-only
  (safe from `CtrlRoutineHandler`, never closes handles). `ctsConfig::Cleanup()`
  unregisters `CtrlRoutineHandler` and drains `g_ctrlHandlerRundown` strictly
  outside `g_shutdownLock` before closing RAII handles. Note that Win32
  `SetConsoleCtrlHandler(..., FALSE)` provides no context pointer or kernel
  dispatch-to-entry barrier across in-process re-registration.
- **Pure-virtual interfaces, `noexcept`, RNG & DoS bounds:**
  - Keep `ctsIoPatternInterface` methods pure virtual
    (`= 0`) — no silent empty stubs. The UDP seams (timer, sink, observer,
    services) are C++20 concepts (`ctsIoPatternUdp*Type`) satisfied by
    non-virtual classes, not virtual interfaces.
  - Keep Win32/threadpool callbacks `noexcept` (`FAIL_FAST_CAUGHT_EXCEPTION` at
    boundaries).
  - Access `g_randomTwister` only through `SampleUniformInt()` under
    `g_randomLock`.
  - Keep remote-keyed collections bounded (`c_maxAwaitingEndpoints = 4096` in
    `ctsMediaStreamServer.cpp`).

## 4. Unit-Test Hygiene (`MSTest\`)

- Declare local state referenced by `std::jthread` or callback owners *before*
  the thread/owner so reverse-order stack destruction joins before destroying
  referenced locals.
- Never use `[&]` captures in async or worker-thread test lambdas; use explicit
  captures with verified lifetimes.
- Bind a live parent `ctsSocket` via `SetParent()` in legacy UDP client
  fixtures, and pair multi-epoch `ctsConfig::Startup()` calls with
  `ctsConfig::Cleanup()` and `ctsIoPatternSharedBuffersGuard`.
- Run `ctsConfigPatternEngineUnitTest.dll` with `/InIsolation` (avoids stdout
  handle conflicts with `CaptureStdout` and isolates long WMI `CheckOffloadRss`
  queries).

## 5. Two-VM Lab, ASan & AppVerifier Deployment

- **ASan runtime DLL staging (clean Windows 11 guests):**
  `clang_rt.asan_dynamic-x86_64.dll` imports `vcruntime140.dll` and
  `vcruntime140_1.dll` (`clang_rt.asan_dynamic-i386.dll` imports `vcruntime140.dll`).
  Clean Windows 11 Pro lab guests lack the VC++ Redistributable, so any ASan
  staging layout (`C:\ctsTraffic_stage\<rev>\{x64,x86}-asan` and its
  `build-manifest*.json` `runtime_dependencies`) **must** include those
  `vcruntime140*.dll` files from `VC\Redist\MSVC\<ver>\{x64,x86}\Microsoft.VC145.CRT\`
  alongside `clang_rt.asan_dynamic-*.dll`. Scope
  `ASAN_OPTIONS=abort_on_error=1:handle_segv=1:detect_leaks=0:symbolize=1` to
  `Asan` workers only and restore prior env state in `finally`.
- **Default Application Verifier IFEO profile (`ctstraffic_verifier.exe` only):**
  `VerifierDlls=vrfcore.dll vfbasics.dll vfcuzz.dll` (`vfcuzz.dll` = Concurrency
  Fuzzing), `GlobalFlag=0x100`, `VerifierFlags=2170827239` (`0x816431E7`),
  `PageHeapFlags=0x3`, `DelayFreeSizeMB=64`. Never set IFEO on `ctsTraffic.exe`.
- **Two-VM Phases 3–5 orchestrator (`TestScripts\ctsTraffic_TwoVmPhase3to5.ps1`):**
  - Hyper-V `Get-VMNetworkAdapter` accepts `-VM (Get-VM -Id $VmId)` (no `-VMId`),
    and `Disconnect-VMNetworkAdapter -Confirm:$false` clears `$Nic.SwitchName`
    in place — always capture the target switch name and re-query the live
    adapter by `($VmId, $NicId)` before disconnecting or reconnecting.
  - CDB echoes `sxd`/`sxe` and `CommandLine:` lines; strip only exact known
    generated echoes via `Remove-KnownTwoVmCdbEchoes` while scanning raw logs
    for `VERIFIER STOP`, `AddressSanitizer`, `(second chance)`, `Assertion failed`,
    `FAIL_FAST`, `DebugBreak`, `Unhandled exception`, and `0xc0000005`.
  - Non-CSV `-ConnectionFilename:*.log` writes `SuccessfulConnections [...]` to
    both stdout and the log file; `Get-TwoVmConnectionSummaryFromText` verifies
    both streams agree.

