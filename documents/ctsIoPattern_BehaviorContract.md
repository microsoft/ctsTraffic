# ctsIoPattern behavior contract

## Current state

- **Pinned revision.** Repository `ctsTraffic_refactor`, branch
  `user/khorton/iopattern_refactor`, HEAD `c0db247`. Its source is identical to
  the plan baseline `4468b8085b6ac58c531596216f10e812287174ea`; `c0db247` only
  added the two plan documents. All line numbers below refer to this revision.
- **Source-verified.** Behavior marked as such was confirmed by reading the
  cited lines.
- **Inference.** A behavior derived from source but not directly stated there
  is marked *(inference)*.
- **Runtime-needed.** Hazards that need execution to prove are marked
  *(runtime-unproven)*. Nothing in this document was built, executed or run on
  a network.
- **Open.** Open decisions are listed in the final section. None of them is
  resolved here.
- **Separation of legacy and proposal.** Each area has a **Legacy (current)**
  subsection and, where relevant, a **Proposed contract** subsection.
  Pre-existing legacy defects are listed separately (§13) and are not folded
  into the proposed design.

Abbreviations:

- **ISB**: ideal send backlog.
- **ID**: connection identifier. It is a 36-character UUID string plus a
  terminating NUL, so `ConnectionIdLength` = 37 (`ctsStatistics.hpp:36`).
- **"DONE"**: the 4-byte ASCII completion message.
- **Pattern**: `ctsIoPattern` and its derived classes.
- **State**: `ctsIoPatternState`.
- **Engine**: either implementation behind the pattern boundary.

---

## 1. Task lifecycle

### Legacy (current)

**Public operations.** These are on `ctsIoPattern`, declared in
`ctsIOPattern.h:55-144`.

| Operation | Contract | Evidence |
| --- | --- | --- |
| `MakeIoPattern()` | Factory keyed on `IoPattern`: Pull, Push, PushPull, Duplex, and MediaStream (server if listening, else client). An unknown value is FAIL_FAST. It can throw on allocation or on a RIO registration failure. | `ctsIOPattern.cpp:97-123` |
| `AccessSharedBuffer()` | Runs the INIT_ONCE and returns the process-wide sender pattern buffer. | `ctsIOPattern.cpp:126-131` |
| `IsProtocolError(status)` | True for `MAXINT-3 <= status < MAXINT`. | `ctsIOPattern.h:55-58` |
| `BuildProtocolErrorString(status)` | Returns text for the three protocol codes. Any other value is FAIL_FAST. | `ctsIOPattern.h:60-77` |
| `PrintStatistics`, `PrintTcpInfo` | Pure virtual; implemented by `ctsIoPatternStatistics<S>`. | `ctsIOPattern.h:87-88`, `446-466` |
| `RegisterCallback(fn)` | Stores the out-of-band callback. The caller must hold the socket lock. | `ctsIOPattern.h:94-97` |
| `GetLastPatternError()` | Returns `m_lastError`: `MAXINT` while running, 0 on success, otherwise the error. | `ctsIOPattern.h:99-102`, `277` |
| `SetParent(socket)` | Stores a weak parent pointer, later used by `AcquireIoPatternLock`. | `ctsIOPattern.h:104-107` |
| `SetIdealSendBacklog(n)` | Writes the state's ISB. The caller must hold the socket lock. | `ctsIOPattern.h:109-112` |
| `GetRioBufferIdCount()` | Returns 0 without RIO. With RIO: receive IDs + send IDs currently held + 2. | `ctsIOPattern.h:114-123` |
| `InitiateIo()` | noexcept. Returns the next task. The caller must hold the socket lock. | `ctsIOPattern.cpp:251-352` |
| `CompleteIo(task, bytes, status)` | noexcept. Returns ContinueIo, CompletedIo or FailedIo. The caller must hold the socket lock. | `ctsIOPattern.cpp:364-534` |

**InitiateIo sequence** (`ctsIOPattern.cpp:251-352`):

1. `StartStatistics()` runs on every call, but only the first call sets the
   start time: `SetConditionally(now, 0)` guarded by `m_started`
   (`ctsIOPattern.h:470-478`).
2. `m_patternState.GetNextPatternType()` decides the kind of work
   (`ctsIOPatternState.hpp:170-245`):
   - **MoreIo** → the derived `GetNextTaskFromPattern()`.
   - **NoIo** → an empty task (`ctsTaskAction::None`).
   - **SendConnectionId / RecvConnectionId** → an untracked task on the
     per-pattern ID storage (`GetConnectionIdentifier()`), with
     `BufferType::TcpConnectionId` and length 37.
   - **SendCompletion / RecvCompletion** → `EndStatistics()`, then an untracked
     4-byte task on `m_completionMessageBuffer` with
     `BufferType::CompletionMessage`.
   - **GracefulShutdown / HardShutdown** → `EndStatistics()`, then an untracked
     shutdown task with no buffer.
   - **RequestFin** → `EndStatistics()`, then an untracked 4-byte Recv on
     `m_completionMessageBuffer` with `BufferType::Static`. Note the type is
     Static, not CompletionMessage; this matters in §7.
3. `NotifyNextTask(task)` adds `m_bufferLength` to the in-flight bytes only
   when `m_trackIo` is set (`ctsIOPatternState.hpp:247-253`).

**`None` semantics.** `None` means "no work now". It is not a terminal
status.

- It is returned while a control step is pending (`m_pendedState`), while
  payload bytes are fully posted, or when the traffic policy has no slot.
  The traffic-policy cases are the receive count, the ISB, a PushPull IO
  already pending, and RIO send-ID exhaustion (`ctsIOPattern.cpp:578-584`).
- All three TCP functors stop looping on `None`. They do not call
  `CompleteIo` for it:
  - `ctsSendRecvIocp.cpp:369-373`
  - `ctsReadWriteIocp.cpp:144-149`
  - `ctsRioIocp.cpp:687-691`
- Progress resumes only when a completion re-enters the functor.

**CompleteIo sequence** (`ctsIOPattern.cpp:364-533`):

1. `wasIoRequestedFromPattern = IsCurrentStateMoreIo()` is captured **before**
   any processing (`:367`).
2. **Resource return comes first and happens on every status, success or
   error** (`:369-388`). For `BufferType::Dynamic`:
   - A Recv buffer goes back to `m_recvBufferFreeList`.
   - Under RIO, the RIO ID goes back to the send or receive ID list.
3. The action is dispatched (`:390-500`):
   - **None**: ignored.
   - **FatalAbort**: `UpdateLastError(NotAllDataTransferred)`.
   - **Abort**: no state change.
   - **Graceful/HardShutdown, Recv, Send**: processed as IO.
     - **Control buffers** (ID or CompletionMessage): an error goes to
       `UpdateLastError(status)`. Otherwise `CompletedTask` runs and its result
       goes to `UpdateLastPatternError`.
     - **Other tasks with an error**: if the task is a Recv and the state
       `IsCompleted()`, the error is ignored (`:446-449`). Otherwise
       `UpdateLastError(status)`. If the result is no longer "running", the
       state update is skipped (`:451-457`).
     - **Otherwise** (`:461-495`): `CompletedTask(task, bytes)`, then
       `UpdateLastPatternError`. If TCP is in use, verification is on, the
       task is a tracked Recv, and the result is `NoError` or
       `SuccessfullyCompleted`, then:
       - FAIL_FAST if `m_expectedPatternOffset != m_recvPatternOffset`.
       - `VerifyBuffer`; a mismatch sets `DataDidNotMatch`.
       - Advance the receive offset modulo 0x10000.
4. If the action is not None **and** the status is `NO_ERROR` (`:505-521`):
   - Add Send or Recv bytes to the **global** `TcpStatusDetails`. This
     includes control bytes and UDP traffic.
   - If `wasIoRequestedFromPattern`, call the derived
     `CompleteTaskBackToPattern` and pass the result to
     `UpdateLastPatternError`.
5. If `IsCompleted()`: `UpdateLastError(NO_ERROR)` and `EndStatistics()`
   (`:527-531`).
6. Return `GetCurrentStatus()` (`ctsIOPattern.h:153-166`):
   - `MAXINT` → ContinueIo.
   - 0 → CompletedIo.
   - Anything else → FailedIo.

**Tracked versus untracked tasks.**

- **Tracked** tasks are payload. They are built only by `CreateTrackedTask`
  (`:536-541`). They count toward in-flight and confirmed bytes and are the
  only receives that get verified.
- **Untracked** tasks are:
  - the TCP control tasks;
  - MediaStream client receives;
  - the MediaStream server's ID send;
  - out-of-band UDP tasks.

**Legal pipelining.**

- Multiple tasks may be outstanding. `InitiateIo` may be called repeatedly
  before completions, and each task must reach `CompleteIo` exactly once.
  The original object or a copy is acceptable (`ctsIOPattern.h:125-141`).
  The engine depends on the IO executor for this: the SendRecv executor does
  not meet it for delayed sends (P1, P1b; §12 item 1).
- At most one control step is outstanding at a time (`m_pendedState`).
- Payload concurrency is bounded per pattern; see §3.
- Completion order of payload tasks may differ from issue order.
  - In-flight accounting uses `m_bufferLength` per task, so it is
    order-independent.
  - Verification, however, FAIL_FASTs on out-of-order receive completion
    (`:480-484`).
  - Startup rejects TCP verification combined with `PrePostRecvs > 1`
    (`ctsConfig.cpp:3440-3446`).

**Byte accounting.** All in `ctsIOPatternState.hpp`.

- `m_maxTransfer` = `GetTransferSize()`, sampled once per pattern (`:74`).
- Duplex rounds an odd total up by one (`ctsIOPattern.cpp:1004-1009`).
- On a tracked completion (`:322-343`):
  - `m_inFlightBytes -= m_bufferLength`
  - `m_confirmedBytes += bytes`
  - FAIL_FAST if `bytes > in-flight`, `length > in-flight`, or
    `bytes > length`.
- `GetRemainingTransfer()` FAIL_FASTs if confirmed + in-flight exceeds the
  maximum (`:116-138`).

**Statistics ordering.**

- Start: the first `InitiateIo`.
- End:
  - the first control step after payload (SendCompletion, RecvCompletion,
    either shutdown, or RequestFin);
  - or `IsCompleted()` inside `CompleteIo`;
  - or `PrintTcpInfo`;
  - or the destructor (`ctsIOPattern.h:434-438`, `462-466`).
- `EndStatistics` uses `SetConditionally`, so the first end wins.
- Derived patterns add payload bytes into per-connection statistics only in
  `CompleteTaskBackToPattern`. Control bytes are therefore excluded from
  per-connection statistics but included in the global `TcpStatusDetails`.

### Proposed contract

Keep `InitiateIo`/`CompleteIo` as the single engine boundary and keep the
exact ordering above. Behavior the template must reproduce:

| # | Required behavior |
| --- | --- |
| L1 | The start-statistics call happens before the first protocol decision. |
| L2 | Resources are returned before any status processing, on every outcome. |
| L3 | `wasIoRequestedFromPattern` is captured before the state machine advances. |
| L4 | The derived/traffic completion is called only when the status is `NO_ERROR`, the action is not None, and the captured state was MoreIo. |
| L5 | Global byte counters include control bytes. |
| L6 | The final `UpdateLastError(NO_ERROR)` runs after all other checks. |
| L7 | `None` is never a terminal indication. |

---

## 2. State transitions (TCP)

### Legacy (current)

Source: `ctsIOPatternState.hpp:51-67` (internal states), `170-245`
(`GetNextPatternType`), `255-293` (`UpdateError`) and `295-503`
(`CompletedTask`). Two cross-cutting rules apply:

- The role is read at runtime through `ctsConfig::IsListening()`.
- `m_pendedState` blocks new control work until the pending step completes.

#### TCP server (listening)

| # | Trigger | Preconditions | State updates | Next work | Observable result |
| --- | --- | --- | --- | --- | --- |
| S1 | `InitiateIo` | Initialized | → ServerSendConnectionId; pended | Send ID (37 bytes, untracked) | Task returned |
| S2 | ID send completes OK | bytes == 37 | pended cleared (`:305-320`) | Next `InitiateIo` → MoreIo | ContinueIo |
| S2e | ID send: bytes ≠ 37 | — | → ErrorIoFailed; TooFewBytes | none | FailedIo, `NotAllDataTransferred` |
| S2x | ID send fails | status ≠ 0 | `UpdateError` → ErrorIoFailed | none | FailedIo, Win32 error |
| S3 | `InitiateIo` after ID | ServerSendConnectionId | → MoreIo (`:196-201`) | traffic task | Task or None |
| S4 | Tracked completion, total < maximum | bytes > 0 | in-flight/confirmed updated | more traffic | ContinueIo |
| S4z | Tracked completion, total < maximum, 0 bytes | — | → ErrorIoFailed; TooFewBytes (`:357-370`) | none | FailedIo, `NotAllDataTransferred` |
| S5 | Tracked completion, total == maximum, in-flight == 0 | MoreIo | → ServerSendCompletion; pended cleared | Send "DONE" (untracked, `EndStatistics`) | ContinueIo |
| S5w | total == maximum, in-flight > 0 | — | none | wait for remaining | ContinueIo; `InitiateIo` returns None |
| S6 | "DONE" send completes | ServerSendCompletion | → RequestFin (`:391-395`). The completed byte count is **not** validated: a short or one-byte "DONE" send advances exactly like a full one, with no resend. | 4-byte Recv for FIN (Static buffer type) | ContinueIo |
| S7 | FIN Recv completes, 0 bytes | RequestFin | → CompletedTransfer; SuccessfullyCompleted | none | CompletedIo, error 0 |
| S7b | FIN Recv completes, > 0 bytes | RequestFin | → ErrorIoFailed; TooManyBytes | none | FailedIo, `TooMuchDataTransferred` |
| S7r | FIN Recv fails with TIMEDOUT/CONNRESET/CONNABORTED | RequestFin | `UpdateError` returns NoError, so the state is kept (`:276-283`); then `CompletedTask(task, bytes)` → CompletedTransfer if bytes == 0 | none | CompletedIo |
| S7f | FIN Recv fails with any other error | RequestFin | → ErrorIoFailed | none | FailedIo, Win32 error |
| SX | total > maximum | any | → ErrorIoFailed; TooManyBytes (`:492-501`) | none | FailedIo |

#### TCP client

| # | Trigger | Preconditions | State updates | Next work | Observable result |
| --- | --- | --- | --- | --- | --- |
| C1 | `InitiateIo` | Initialized | → ClientRecvConnectionId; pended | Recv ID into stats storage | Task |
| C2 | ID received | bytes == 37 | pended cleared | MoreIo | ContinueIo |
| C2e | ID received with bytes ≠ 37 (including 0) | — | → ErrorIoFailed; TooFewBytes | none | FailedIo, `NotAllDataTransferred` |
| C3–C4 | As S3–S4z | | | | |
| C5 | Last payload completes, in-flight 0 | MoreIo | → ClientRecvCompletion | Recv "DONE" (`EndStatistics`) | ContinueIo |
| C6 | "DONE" Recv completes, 4 bytes, content equals "DONE" | ClientRecvCompletion | `GetShutdownType()` **sampled now** → GracefulShutdown or HardShutdown (`:447-458`) | shutdown task | ContinueIo |
| C6e | "DONE" Recv returns ≠ 4 bytes, or content differs | — | → ErrorIoFailed; TooFewBytes (`:428-445`) | none | FailedIo, `NotAllDataTransferred` |
| C7g | GracefulShutdown task completes (functor called `shutdown(SD_SEND)`) | GracefulShutdown | → RequestFin | 4-byte Recv for FIN | ContinueIo |
| C7h | HardShutdown task completes (functor closed with RST) | HardShutdown | → CompletedTransfer | none | CompletedIo |
| C8 | FIN Recv completes | RequestFin | as S7 / S7b | | |
| C8f | FIN Recv fails | RequestFin | → ErrorIoFailed (**no** reset tolerance on the client) | | FailedIo |

There is no reassembly of a split "DONE": a short first piece fails (C6e).
This is characterized by the Duplex tests
`Duplex_Client_CompletionDoneSplitRecv_*` (`ctsIOPatternUnitTest_Duplex.cpp:1178-1213`).
The server side is the opposite: a short "DONE" send is accepted (S6), as
characterized by `Duplex_Server_CompletionDoneSplitSend_*` (`:1230`, `:1252`).

#### Failure and late completion

- **First error wins.** `UpdateLastError` changes only while
  `m_lastError == MAXINT` (`ctsIOPattern.h:344-365`).
  - A nonzero error is recorded only if `UpdateError` reports failure.
  - `NO_ERROR` is recorded only if the state has not failed.
- **After ErrorIoFailed:**
  - `GetNextPatternType` returns NoIo.
  - `CompletedTask` returns ErrorIoFailed immediately.
  - Outstanding IO keeps draining through `CompleteIo`, and each call returns
    FailedIo.
  - Resources are still returned (L2).
- **Benign late error.** A failed Recv after `IsCompleted()` is ignored
  (`ctsIOPattern.cpp:444-449`). However, `verifyIo` remains true, so
  `CompletedTask` still runs:
  - In ErrorIoFailed, it returns early (benign).
  - In **CompletedTransfer**, the server/client switch has no case, so it
    reaches the default **FAIL_FAST** (`ctsIOPatternState.hpp:411-415`,
    `484-488`).
- **The legacy invariant is therefore that no completion may arrive after
  CompletedTransfer.** TCP enforces this structurally. CompletedTransfer is
  reached only from a pended untracked step (FIN Recv or HardShutdown) with
  in-flight 0, so no other task is outstanding *(inference)*.
- **Non-Recv errors after completion** reach `UpdateLastError`, which is a
  no-op once `m_lastError` is not `MAXINT`.

### Proposed contract

The protocol policy must reproduce the S and C tables exactly. That includes:

- the runtime role selection, or an equivalent compile-time selection that
  yields identical behavior;
- the "DONE" content check;
- server-only reset tolerance in RequestFin;
- the TooFewBytes mapping for ID and "DONE" failures;
- a FAIL_FAST, or an equivalent documented decision, for completions after
  CompletedTransfer.

See §11 for where the draft differs.

---

## 3. Traffic scheduling

### Legacy (current)

All traffic is in `ctsIOPattern.cpp`.

| Pattern | Construction | Issue rule | Completion rule |
| --- | --- | --- | --- |
| Pull (`:796-846`) | Server sends; client receives `PrePostRecvs` slots | Recv when `m_recvNeeded > 0`; Send when `ISB > m_sendBytesInFlight`; in-flight += length | Send: in-flight −= **completed bytes**. Recv: ++slot. Statistics add bytes. |
| Push (`:849-903`) | Mirror of Pull (client sends, server receives) | Same | Same |
| PushPull (`:906-997`) | One IO at a time (`recvCount` 1). Client starts sending; server starts receiving. Segment size is `PushBytes`/`PullBytes`, swapped by role. | One task while `m_ioNeeded`, with maximum = segment − intra-segment transferred | `m_ioNeeded = true`; intra += bytes; when intra == segment, flip direction and reset. FAIL_FAST if intra > segment. |
| Duplex (`:1000-1107`) | `PrePostRecvs` receive slots; total forced even; halves for each direction | Recv is preferred while `remainingRecv > 0` and a slot is free; else Send while `remainingSend > 0` and `ISB > inFlight`. The remaining budget is reduced by the **requested** length. | The remaining budget is restored by `length − completed` (correct partial handling). The send in-flight counter is reduced by completed bytes. |
| MediaStream server (`:1110-1160`) | UDP; see §8 | | |

Rules that apply across patterns:

- **Buffer size.** `CreateNewTask` (`:550-742`) uses
  `min(remaining, GetBufferSize())`, which is sampled per task. A
  pattern-supplied maximum lowers it further when it is nonzero and smaller.
- **Partial completions.**
  - The state tracks partial completions correctly.
  - Push/Pull/PushPull re-request the remainder through the normal budget.
  - Duplex restores its budgets. Duplex tests cover this
    (`Duplex_Client_PartialRecv_RepostsRemainder`, `:592`).
- **Fixed preposts versus ISB.**
  - Initial ISB = `MaxBuffer × PrePostSends`, or `MaxBuffer` when
    `PrePostSends == 0` (`ctsIOPatternState.hpp:78-80`).
  - With `PrePostSends == 0`, `ctsSocket::SetIoPattern` starts
    SIO_IDEAL_SEND_BACKLOG notifications (`ctsSocket.cpp:184-201`). Each
    notification writes the ISB under the socket lock and re-arms
    (`:203-291`). **It does not initiate IO.** A larger ISB takes effect only
    at the next completion-driven `InitiateIo`.
- **Resource exhaustion.**
  - RIO send-ID exhaustion makes `CreateNewTask` return an empty task with
    action None (`:580-585`). Push/Pull/Duplex then add 0 to in-flight.
  - The send-ID pool size is `0x1000000 / minBufferSize + 1` per connection
    (`:61`, `:202`). That exceeds what any ISB-bounded pattern can have in
    flight, so exhaustion is effectively unreachable *(inference)*.
  - Receive free-list exhaustion is a FAIL_FAST (`:716-718`). Slots are
    bounded by `m_recvNeeded`, which equals the free-list size.
- **No-progress hazard.** Suppose `InitiateIo` returns None while the pattern
  is still running and **no IO is outstanding**. The functor's final decrement
  then reaches 0 and calls `CompleteState` with `GetLastPatternError() ==
  MAXINT` (`ctsSocket.cpp:139-163`). The connection ends as a non-protocol
  error with code `MAXINT`. See issue P3.
- **P4 reaches that hazard.** Because Push/Pull/Duplex reduce the send
  backlog by completed rather than issued bytes (P4), partial sends can leave
  the backlog above the ISB with nothing outstanding. Example: ISB 1024; a
  1024-byte send completes 1 byte (backlog 1023, below the ISB, so a second
  1024-byte send is issued, backlog 2047); that send also completes 1 byte
  (backlog 2046). No IO is outstanding, the backlog exceeds the ISB, and the
  next `InitiateIo` returns None while the pattern is still running
  *(inference from `ctsIOPattern.cpp:816-821`, `:831`)*. Legacy therefore does
  **not** guarantee "no None with zero outstanding IO while running".

### Proposed contract

The traffic policy owns:

- direction;
- slots and the send backlog;
- the PushPull segment cursor;
- the Duplex directional budgets.

Its request, `NextRequest()`, is **non-mutating**: it returns
`(action, maxTransfer)` or "none now" and changes no traffic state. After the
engine has successfully acquired the task's resources, it calls
`NotifyIssued(task)` with the task actually built; traffic state (slots, send
backlog, segment cursor, Duplex budgets) is updated from that task's length.
The built length is `min(protocol remaining bytes, sampled buffer size,
traffic maxTransfer when nonzero)` (`ctsIOPattern.cpp:558-567`), so it may be
shorter than requested. If acquisition fails, `NotifyIssued` is not called and
no traffic, pacing or send-offset state changes. Legacy has the same effect:
the derived patterns account using the built task's `m_bufferLength`, which is
0 for a None task (`ctsIOPattern.cpp:816-821`, `:1042-1057`). Its completion
input is `(task, completedBytes)`.

Behavior to preserve:

- Duplex receive preference.
- The Duplex odd-total round-up, applied before the budget split.
- The PushPull starting direction by role.

The legacy send-backlog decrement by completed bytes (P4) can produce a None
with zero outstanding IO while running (above). Before enabling any affected
traffic mode (Push, Pull, Duplex) in the template, the user chooses either a
separately tested correction or a documented compatibility exception (Q4c).
Legacy/template parity comparisons need not reproduce the stall; the legacy
failure is characterized separately.

---

## 4. Resource ownership

### Legacy (current)

| Resource | Owner and lifetime | Evidence |
| --- | --- | --- |
| Sender pattern buffer | Process-wide INIT_ONCE. Size = 0x10000 + `GetMaxBufferSize()`, sampled once per process. Made read-only (VirtualProtect) unless RIO. Never freed. | `ctsIOPattern.cpp:44-95` |
| Shared receive buffer | Process-wide. Used when `UseSharedBuffer`. Shared receive buffers and verification together are a FAIL_FAST in the constructor (`:226-228`). | `:133-146` |
| Private receive buffers | `m_recvBufferContainer`: `MaxBuffer × recvCount`, plus a free list of pointers. | `:147-165` |
| Connection-ID storage | Inside the derived `m_statistics` (`GetConnectionIdentifier()`). The server generates it in the constructor (`ctsIOPattern.h:423-427`). The client receives it into the same storage. | `ctsStatistics.hpp:36-66`, `259` |
| "DONE" storage | `m_completionMessageBuffer`, per pattern and writable. Used for "DONE" send and receive and for the FIN Recv. | `ctsIOPattern.h:217`, `ctsIOPattern.cpp:197` |
| RIO IDs | `RioBufferId`: move-only RAII; the destructor calls `RIODeregisterBuffer` (`ctsIOPattern.h:219-262`). Held per receive slot, plus a send pool, plus one for the ID and one for "DONE". | `ctsIOPattern.cpp:139-191`, `199-210` |
| Lease of a send RIO ID | `Release()` hands the raw ID to the task (`:691-692`). It is re-wrapped on completion (`:381`). | |
| Lease of a receive RIO ID | The ID is moved into the task and the slot is invalidated (`:724-731`). It is re-wrapped on completion (`:385`). | |
| Pattern offsets | Send offset is advanced at issue, modulo 0x10000 (`:696-697`). Receive offset is advanced only on a verified successful tracked receive (`:491-492`). | |

**Recycling on every outcome.** Dynamic buffers and RIO IDs are returned at
the top of `CompleteIo`, irrespective of status (L2). Control and Static tasks
never lease anything.

**Partial construction.** `ctsIoPatternStatistics` constructor
(`ctsIOPattern.h:420-432`) calls `CreateRecvBuffers` then
`CreateSendBuffers`. A RIO registration failure throws partway through.

- Already-registered `RioBufferId` members are deregistered by the base-member
  destructors while the base subobject unwinds. They are declared after the
  buffer containers (`ctsIOPattern.h:215-268`), so deregistration happens
  before the containers are freed.
- The exception propagates through `SetIoPattern` to the `ctsSocketState`
  worker catch, giving `CompleteState(error)` (`ctsSocketState.cpp:182-201`).

**Destruction order.**

- Members are destroyed in reverse declaration order. The RIO IDs (`ctsIOPattern.h:266-269`)
  go before `m_completionMessageBuffer` and `m_recvBufferContainer`.
- `m_rioConnectionId` registers storage that lives in the **derived**
  `m_statistics`, which is destroyed before the base members. Its
  deregistration therefore runs after the owning object's lifetime ended,
  although the storage is still allocated *(inference; issue P9)*.
- `GetRioBufferIdCount()` changes with leases, because held IDs are counted.
  The RIO functor reads it once at setup (`ctsRioIocp.cpp:513`), before any
  lease. That ordering is required.

### Proposed contract

The buffer policy owns every row above except connection-ID storage, which
has a single owner, Statistics (as in legacy). The buffer policy borrows that
storage for the ID task and, under RIO, registers it. The buffer policy must:

- carry the task role into acquisition: `Acquire(role, action, length)`,
  where role is payload, connection ID, completion message ("DONE") or FIN
  receive, so each role gets its own storage and buffer type (legacy:
  `ctsIOPattern.cpp:266-342`);
- reserve all control storage (ID registration, "DONE"/FIN storage and their
  RIO IDs) at construction, as legacy does (`ctsIOPattern.cpp:178-192`,
  `:197`), so control acquisition **cannot** return no-resource. The protocol
  sets its pended flag before the control task is built
  (`ctsIOPatternState.hpp:170-245`); a no-resource result at that point would
  leave nothing outstanding and nothing to clear the flag. Only payload
  acquisition may return no-resource;
- support "return lease" for every outcome;
- report capacity before the first acquisition;
- provide writable control storage even when the payload is shared;
- deregister before freeing, including on partial construction.

Member order: declare Statistics **before** Buffer in the template, so Buffer
(and its RIO registration of the ID storage) is destroyed first and
deregistration precedes destruction of the storage. This avoids the legacy
order, in which the derived `m_statistics` (`ctsIOPattern.h:492`) is destroyed
before the base RIO IDs (`ctsIOPattern.h:266-269`) (P9).

Process-wide INIT_ONCE buffers are shared with legacy and must not be
duplicated with different sizes.

---

## 5. Synchronization and lifetime

### Legacy (current)

**One lock domain.** The socket lock is a recursive `wil::critical_section`
(`ctsSocket::AcquireSocketLock`, `ctsSocket.cpp:65`).

| Caller | Guarantees | Evidence |
| --- | --- | --- |
| SendRecv functor and its completion and timer callbacks | Hold the socket lock around every `InitiateIo`/`CompleteIo` | `ctsSendRecvIocp.cpp:296-333`, `338-415` |
| ReadWrite functor and its completion callback | Same | `ctsReadWriteIocp.cpp:47`, `125` |
| RIO setup, completion and initiate | Socket lock → RioSocketContext lock → global `g_queueLock` | `ctsRioIocp.cpp:498`, `589`, `666` |
| ISB notification | Socket lock around `SetIdealSendBacklog` | `ctsSocket.cpp:243-249` |
| `CompleteState` | `ctsSocket::CompleteState` takes the socket lock to read the last error and clear the callback, and calls the parent `ctsSocketState::CompleteState` only after releasing **its own** acquisition. IO completion paths call it while still holding their own socket-lock acquisition, and the lock is recursive (`ctsSocket.h:189`), so on those paths the parent call runs **under the socket lock**. Some entry/setup paths (for example `ctsRioIocp.cpp:884`, `:909-911`) call it without the lock, so the parent may run either way. The parent then takes `m_stateGuard` and submits threadpool work. | `ctsSocket.cpp:139-163`; `ctsSocketState.cpp:62-130`; SendRecv `ctsSendRecvIocp.cpp:60`, `:97`, `:122-126` (and `:345`, `:411-414`); ReadWrite `ctsReadWriteIocp.cpp:47`, `:107-111`; RIO `ctsRioIocp.cpp:589`, `:600`, `:646-650` |
| `PrintPatternResults` | Socket lock around `PrintStatistics` | `ctsSocket.cpp:123-137` |
| Pattern timer and callback threads (UDP client) | `AcquireIoPatternLock()` takes the same socket lock through the weak parent. It returns an **empty** guard if the parent expired. | `ctsIOPattern.cpp:777-787` |
| UDP server timer | Socket lock → `m_objectGuard` | `ctsMediaStreamServerConnectedSocket.cpp:56-160` |

Lock order:

- socket → socket-state `m_stateGuard` (through `CompleteState`, above)
- socket → RIO context → `g_queueLock`
- socket → RIO context → socket-state `m_stateGuard` (RIO completion calls
  `CompleteState` with both held)
- socket → UDP connected-socket guard

Because the socket lock is recursive, the UDP client's out-of-band callback
re-enters it safely while the pattern timer holds it.

**IO reference count.** `IncrementIo`/`DecrementIo` are called under the lock
(`ctsSocket.cpp:294-308`). Each functor:

- holds one reference across its loop;
- calls the functor recursively on ContinueIo **before** decrementing the
  completing IO, so a nested call never reaches 0;
- calls `CompleteState` only at 0.

`CompleteState` FAIL_FASTs if the count is nonzero (`:144-146`).

**Timers.** `ctsSocket::SetTimer` (`:335-351`) holds a **single** slot,
`m_timerTask`/`m_timerCallback`, and re-arms one threadpool timer.

- The callback (`:353-367`) takes `this` as a raw pointer. It moves the slot
  out under the lock and invokes it outside the lock.
- `Shutdown` (`:316-328`) resets the IOCP and timer threadpool objects
  outside the lock. Resetting waits for callbacks.
- SendRecv exits its loop after scheduling one delayed task
  (`ctsSendRecvIocp.cpp:378-386`). A later re-entry from another completion
  can still call `SetTimer` while the slot is occupied. See P1.

**Parent references.**

- The pattern holds a weak parent (`SetParent`, `ctsSocket.cpp:192`).
- The socket owns the pattern (`m_pattern`).
- `~ctsSocket` calls `Shutdown` and then `m_pattern.reset()` (`:40-62`). The
  pattern destructor therefore runs after the weak parent has expired. Any
  pattern-owned timer callback still running then gets an empty lock (§8).

**Shutdown and close.**

- Socket-state Closing (`ctsSocketState.cpp:222-262`) runs these steps:
  1. classify the error;
  2. `CloseSocket(lastError)`; a nonzero error causes an RST close, and
     `PrintTcpInfo` runs before the close (`ctsSocket.cpp:84-108`);
  3. `PrintPatternResults`;
  4. `ClosingFunction`.
- Outstanding OS IO completes with an error after the close. The completion
  callbacks then see `INVALID_SOCKET` or a null pattern and report
  `WSAECONNABORTED`.

### Proposed contract

- The template must use only the socket lock.
- Every engine entry point is called with that lock held. Engine-owned
  asynchronous callbacks (UDP timers, later) take it through the weak parent
  and must tolerate an empty guard.
- No private engine lock may be introduced. The draft's `m_cs` must be
  removed; see §11.
- The engine never calls out to the socket, the functor or the parent while
  holding a private lock, and never calls `CompleteState`. (The functors call
  `CompleteState`, and through it the parent, under the socket lock; that is
  legacy functor behavior outside the engine and is unchanged.)
- The ISB setter must be cheap and non-reentrant.

---

## 6. Pacing and configuration

### Legacy (current)

Pacing applies only to **payload sends** in `CreateNewTask`. Control tasks
bypass `CreateNewTask`, so they are never paced. Receives are never paced.

**Rate limit** (`ctsIOPattern.cpp:589-656`):

- The per-quantum budget is `GetTcpBytesPerSecond() × period / 1000`. It is
  sampled once in the constructor (`:223`).
- The period `TcpBytesPerSecondPeriod` defaults to 100 ms (`ctsConfig.h:421`).
- **Under budget:**
  1. Add the length to this quantum's total.
  2. If now > start + period (an idle gap), advance the start by the number
     of whole quantums skipped.
  3. Subtract `perQuantum × skipped` from this quantum's total, flooring at
     0.
  4. Send with no delay. The check is made **before** the add, so a single
     send can overshoot.
- **Over budget:**
  1. `ahead = thisQuantum / perQuantum`.
  2. Carry the remainder forward and add the new length.
  3. Delay = (end of the current quantum − now, if now is inside it) +
     (ahead − 1) × period.
  4. Advance the start by `(ahead − 1) × period + period`.

**Burst** (`:657-675`), used only when the rate is 0:

- The count resets to `BurstCount` when it reaches 0, then is decremented.
- The send that brings it to 0 carries `BurstDelay`. The following send is
  undelayed.

**Which functors honor the delay.**

- Only SendRecv honors `m_timeOffsetMilliseconds`
  (`ctsSendRecvIocp.cpp:378`). The MediaStream server also uses it
  (`ctsMediaStreamServerConnectedSocket.cpp:62`).
- ReadWrite and RIO ignore it (no references), and configuration does not
  reject rate or burst with those IO models (P2).

**Validation**, at `ctsConfig.cpp` Startup:

- Rate and burst together are rejected (`:3313-3316`).
- A rate producing fewer than 1 byte per period is rejected (`:3318-3323`).
- Burst parsing requires both count and delay, and both nonzero
  (`:1090-1136`).
- Rate parsing: `:1838-1874`.
- A TCP verify with `PrePostRecvs > 1` is rejected (`:3440-3446`).
- `PrePostRecvs == 0` is rejected; the default is TCP 1, UDP 2 (`:2178`).
- `PrePostSends` defaults to 1, or 0 under RIO; 0 means ISB mode
  (`:2187-2210`).
- Shutdown defaults to Graceful; it is forced to Hard for
  `WSAConnectByName` (`:3424-3436`).
- Verify options select buffer sharing (`:2508`):
  - data/always → verify on, private buffers;
  - connection/never → verify off, shared buffers.
  - A UDP client is forced to private buffers (`:3380-3386`).
- MediaStream frame size must be at least 20 (`:3341-3349`).

**Sampling times.**

| Setting | Sampled | Evidence |
| --- | --- | --- |
| Transfer size | once per pattern (state member initializer) | `ctsIOPatternState.hpp:74` |
| Buffer size | per task | `ctsIOPattern.cpp:559` |
| Max/min buffer size | once per process (INIT_ONCE), plus per pattern for private receive buffers and the ISB | `ctsIOPattern.cpp:60-61`, `:148` |
| Rate | once per pattern | `ctsIOPattern.cpp:223` |
| Shutdown type (including Random) | at the "DONE" receive transition | `ctsIOPatternState.hpp:447` |
| Burst count/delay | per pattern copy; count reset from config | `ctsIOPattern.cpp:221-222`, `:661` |

### Proposed contract

The pacing policy is a pure function of time, length and its own state. It
returns a delay for payload sends only. Both rate and burst move into it.

The engine must still emit `m_timeOffsetMilliseconds`. Whether ReadWrite and
RIO should honor the delay or be rejected is a product decision (Q2). The
refactor must not silently change it.

---

## 7. Errors and reporting

### Legacy (current)

**Codes** (`ctsIOPattern.h:46-50`):

| Code | Value | Meaning | Text |
| --- | --- | --- | --- |
| `c_statusIoRunning` | `MAXINT` | still running | — |
| `NotAllDataTransferred` | `MAXINT-1` | too few bytes | "ErrorNotAllDataTransferred" |
| `TooMuchDataTransferred` | `MAXINT-2` | too many bytes | "ErrorTooMuchDataTransferred" |
| `DataDidNotMatchBitPattern` | `MAXINT-3` | corrupted payload | "ErrorDataDidNotMatchBitPattern" |

Mapping (`UpdateLastPatternError`, `ctsIOPattern.h:367-394`):

| Pattern result | Recorded code |
| --- | --- |
| TooFewBytes | `MAXINT-1` |
| TooManyBytes | `MAXINT-2` |
| CorruptedBytes | `MAXINT-3` |
| SuccessfullyCompleted | 0 |
| NoError, ErrorIoFailed | unchanged |

Running, completed and failed are distinguished **only** by `m_lastError`:
`MAXINT` means running and 0 means success.

**Classification** (`ctsSocketState.cpp:222-245`), applied when IO was
initiated:

- 0 → successful.
- `IsProtocolError` → protocol error.
- Anything else → connection error, including `MAXINT` from the no-progress
  hazard (P3).
- If IO was never initiated → connection error.

**Reporting.**

- `ctsSocket::CompleteState` replaces the functor's error with the pattern's
  `GetLastPatternError()` when a pattern exists (`ctsSocket.cpp:149-153`).
- `PrintStatistics` (`ctsIOPattern.h:446-460`) attempts to rewrite "success
  with 0 payload bytes" to TooFewBytes. This is **dead code**: `UpdateLastError`
  is a no-op once `m_lastError` is 0, so a zero-byte success is reported as
  success (P5).
- `PrintTcpInfo` ends statistics first, then prints TCP details. It runs from
  `CloseSocket` before the handle is closed.

**Benign errors.**

- Server RequestFin tolerates reset, abort and timeout (S7r).
- Recv errors after completion are ignored (§2).
- The ReadWrite/SendRecv inline-failure paths call `CompleteIo(task, 0,
  error)` and honor ContinueIo/CompletedIo (`ctsReadWriteIocp.cpp:232-262`).

### Proposed contract

- Internal policy errors may be richer, but the engine boundary must map them
  to the four legacy codes and texts, and `IsProtocolError` must keep its
  range.
- Running must stay distinguishable from success at the boundary.

---

## 8. UDP boundary

### Legacy (current)

- **State.** UDP starts in MoreIo (`ctsIOPatternState.hpp:108-114`).
  - `CompletedTask` returns SuccessfullyCompleted when confirmed + in-flight ==
    maximum, **without changing state** (`:346-354`).
  - `UpdateError` fails on any nonzero error.
  - CompletedTransfer is never reached, so `IsCompleted()` is true only on
    failure.
  - `wasIoRequestedFromPattern` (captured at `ctsIOPattern.cpp:367`) is true
    until the pattern has failed, so every successful non-None UDP completion
    reaches the derived pattern while it is running. Once the state is
    ErrorIoFailed it is false; for example, after the client's FatalAbort
    (`ctsIOPatternMediaStream.cpp:506`) is completed through
    `UpdateLastError(NotAllDataTransferred)` (`ctsIOPattern.cpp:397-400`).
- **Server pattern** (`ctsIOPattern.cpp:1110-1160`):
  - The first task borrows the single receive buffer. `MakeConnectionIdTask`
    (`ctsMediaStreamProtocol.hpp:389`) turns it into an untracked Send of type
    `UdpConnectionId`. That buffer is never returned (non-Dynamic type), and
    no further receives use it.
  - Frames are tracked Sends with offset = base + frame × 1000 / fps − now.
  - Completion adds bits to the "received" counters (naming oddity) and
    advances the frame.
  - Success is SuccessfullyCompleted, then `NO_ERROR`, then CompletedIo.
- **Server IO** (`ctsMediaStreamServer.cpp:61-125`, `ctsMediaStreamServerConnectedSocket.cpp:56-160`):
  - `ScheduleTask` holds `m_objectGuard`. An offset below 2 ms invokes the
    callback inline; otherwise it arms a threadpool timer.
  - The timer callback takes the socket lock, then the guard.
  - It sends synchronously, then calls `CompleteIo`.
  - Recv, shutdown and abort actions are FAIL_FAST.
  - A FailedIo with error 0 becomes `WSAECONNABORTED`.
- **Client pattern** (`ctsIOPatternMediaStream.cpp`):
  - The constructor creates the renderer and start timers. The destructor
    cancels, waits and closes both.
  - Receives are untracked, sized min(frame, max datagram), with the header
    zeroed. The first call arms the timers.
  - Completion:
    - validates the header and saves the ID datagram;
    - verifies the payload after the header, giving CorruptedBytes on a
      mismatch;
    - accounts frames, calling `EndStatistics` on the final frame;
    - accepts a zero-byte receive only after finishing.
  - The start callback re-sends START through `SendTaskToCallback` (static
    buffer) until frames arrive. It holds `AcquireIoPatternLock`.
  - The renderer timer:
    - computes jitter;
    - FatalAborts if nothing was received, giving
      `NotAllDataTransferred`/FailedIo;
    - Aborts after the final frame.
  - On Abort, `CompleteIo` calls the derived completion, which FAIL_FASTs
    unless finished and returns SuccessfullyCompleted (CompletedIo).
- **Client IO** (`ctsMediaStreamClient.cpp:50-460`):
  - The out-of-band callback is registered at `:79`. It requires
    `IncrementIo() > 1`; otherwise it drops the task.
  - Abort or FatalAbort becomes `CompleteIo(task, 0, 0)` plus `CloseSocket`.
  - The completion callback maps `INVALID_SOCKET` to `NO_ERROR` and
    `WSAEMSGSIZE` to `NO_ERROR`; a missing pattern becomes `WSAECONNABORTED`.
- **Teardown hazards** *(inference, runtime-unproven)*:
  - The pattern destructor runs after the weak parent has expired, so a timer
    callback that is still running proceeds unlocked.
  - A callback can re-arm between cancel and wait, so a timer can be closed
    while armed (P6).

### Contracts that common interfaces must accommodate now

- Out-of-band tasks (`RegisterCallback`/`SendTaskToCallback`).
- Abort and FatalAbort completions.
- Untracked payload.
- Non-Dynamic, non-control buffer types (`UdpConnectionId`).
- Engine-owned timers that lock through the weak parent.
- A success that does not pass through CompletedTransfer.

---

## 9. Policy contracts (proposed)

These are proposed. They are derived from §1–§8 and are not yet an approved
design.

| Policy | Construction inputs | Owns | Request API | Completion API | Must not |
| --- | --- | --- | --- | --- | --- |
| Statistics (existing `ctsTcpStatistics`/`ctsUdpStatistics`) | listening flag | ID storage (sole owner; Buffer borrows and, under RIO, registers it), start/end times, per-connection bytes | `Start()`; `End()` (first wins) | add payload bytes | decide traffic |
| Protocol | role, transfer size, shutdown sampler | state, pended flag, in-flight/confirmed bytes, last error | `Next() → {kind}`; `NotifyIssued(task)` | `Completed(task, bytes) → patternError`; `UpdateError(status)` | allocate, pace, verify payload |
| Traffic | pattern settings, prepost counts, ISB | direction, slots, send backlog, segment cursor, Duplex budgets | `NextRequest() → {action, max} or none` (non-mutating); `NotifyIssued(task)` after successful acquisition | `Completed(task, bytes)`, called only under L4 | handshake, verify |
| Buffer | verify/shared mode, RIO flag, receive count, borrowed ID storage | leases, free lists, RIO IDs, "DONE"/FIN storage, offsets | `Acquire(role, action, len) → lease or no-resource` (no-resource only for payload; control storage is reserved at construction); `Capacity()` | `Return(lease)` on every outcome | protocol progress |
| Verification | verify flag | expected receive offset | — | `Verify(task, bytes) → ok/corrupt`, after the protocol result is NoError/Success | allocate |
| Pacing | rate (sampled once), period, burst | quantum state | `Delay(len, now) → ms` for payload sends only | — | timers, control tasks |

Declare Statistics before Buffer (§4).

**Issue commit point.** State is committed only for a task actually built.
There is no transaction framework; the order alone guarantees it:

1. protocol decision;
2. traffic request (non-mutating);
3. buffer acquire with the task role. Payload no-resource → return None with
   no traffic, pacing or send-offset change; control acquisition cannot fail;
4. pacing (payload sends only), using the built length;
5. send offset advance;
6. Traffic `NotifyIssued(task)` for payload tasks;
7. Protocol `NotifyIssued(task)` (in-flight bytes, tracked tasks only).

The built length is `min(protocol remaining bytes, sampled buffer size,
traffic maxTransfer when nonzero)` (§3). Legacy performs the RIO exhaustion
check before pacing and takes the lease after it (`ctsIOPattern.cpp:580-693`);
the lease cannot fail once the check passes, so the order above is
equivalent.

**Completion order** (L2–L6):

1. return the lease;
2. dispatch the action;
3. protocol completion and error;
4. verification;
5. global counters;
6. traffic completion;
7. terminal success.

**Normal sequence (TCP Push client):**

1. ID receive;
2. N × send;
3. "DONE" receive;
4. Graceful shutdown;
5. FIN receive;
6. CompletedIo.

**Failure sequence:**

- A send error gives `UpdateError`, which moves to ErrorIoFailed.
- Later completions return their leases and report FailedIo.
- When the IO count reaches 0, `CompleteState` reports the Win32 error.

---

## 10. Behavioral coverage matrix

Layer key:

- **IP**: isolated policy test.
- **CE**: composed-engine test through `InitiateIo`/`CompleteIo`.
- **LI**: live integration.

| Behavior | Existing coverage | Gap (concrete missing test) | Layer |
| --- | --- | --- | --- |
| Server ID / payload / "DONE" / FIN | `ctsIOPatternUnitTest_Server.cpp` `TestBaseClass_SingleSuccessfulRecv_Server` (:280), Push/PullServer variants (:476-926); `ctsIOPatternStateUnitTest.cpp` `TestServerSingleIo_FIN` (:772) | — | CE |
| Server reset tolerance in RequestFin | State `TestServerSingleIo_RST` (:802), `_RST_with_other_error` (:832); Duplex `Duplex_Server_TolerateRst/Timeout/ConnAborted*` (:626, :1101, :1113) | Push/Pull server reset tolerance | CE |
| Client "DONE" size and content | Client `TestBaseClass_ReceivedNoBytesWithServerStatus` (:389); Duplex `Duplex_Client_CompletionTooFewBytes` / `WrongContent` (:1023, :1039) | Push/Pull client wrong content | CE |
| Server "DONE" send byte count not validated (S6) | Duplex `Duplex_Server_CompletionDoneSplitSend_ShortSendAdvancesWithoutResend` (:1230), `Duplex_Server_CompletionDoneSplitSend_OneByteAdvances` (:1252) | Push/Pull server short "DONE" send | CE |
| Graceful / hard shutdown | Client `*_Graceful` / `*_Rude` (:765-1825), `TestBaseClass_SuccessfulSend_HardShutdown` (:360) | Random shutdown sampled at the transition | CE |
| ID failures | Client `TestBaseClass_FailReceivingConnectionId` (:482); Server `TestBaseClass_FailSendingConnectionId` (:314); State :442-499 | ID received with wrong length via the engine | CE |
| Too few / too many bytes, FIN with data | Client :614-722; Server :344-414; State :547-677 | — | CE |
| Corruption | Server `TestBaseClass_InvalidBytesOnRecv` (:449) asserts `DataDidNotMatch` | Client-side corruption; corruption on a partial receive | CE |
| Partial completions | Server/Client `*_SmallRecvs`; Duplex `PartialRecv_RepostsRemainder` (:592), `RecvLast_PartialThenComplete` (:943) | Partial **send** leaves residue in the send backlog (P4) | CE |
| ISB mode | Client `PushClient_*ISB*` (:1038-1290); Duplex `IsbMode_DynamicBacklogGatesSends` (:1477) | ISB change with no completion pending (no resumption) | CE |
| Concurrency and order | Duplex `MultipleConcurrentSends_*` (:1401-1535); State `*OverlappingMultipleIo` (:1057, :1182) | — | CE |
| Late completion after failure | Client `TestBaseClass_FailMultipleSends` (:453) | Late Recv error after CompletedTransfer (expect FAIL_FAST; document only) | CE |
| PushPull segments | **none** | Segment flip by role; partial within a segment; `PushBytes ≠ PullBytes` | CE |
| Duplex odd total | **none explicit** | Odd transfer rounds up and the halves balance | CE |
| Rate limit (legacy) | **none** (all legacy fixtures set rate 0) | Quantum boundaries via `ctl::ctTimer::g_unitTestQpcTimeMs` (`ctTimer.hpp:51-58`) | CE |
| Burst | **none** | Count/delay sequence; reset after delay | CE |
| Draft rate policy | `ctsIOPatternRateLimitPolicyUnitTest.cpp` :123-727 | Equivalence with legacy | IP |
| Draft protocol policy | `ctsIOPatternProtocolPolicyUnitTest.cpp` :431-1998 | Equivalence with legacy (codes, "DONE" content) | IP |
| Buffer and RIO ownership | **none** | Lease/return per outcome; registration failure partway with a fake `rioFunctions`; capacity before lease | CE |
| Statistics boundaries | `ctsStatisticsUnitTest` `Default` (:120) only | Start at the first initiate; end at the first control step; zero-byte success reporting (P5) | CE |
| Socket IO count / `CompleteState` | `ctsSocketUnitTest` `IOCounters` (:302); `ctsSocketStateUnitTest` `IOFails` (:317) | No-progress None with 0 outstanding (P3) | CE |
| Timer slot overwrite; `SetTimer` exception | **none** | Two delayed sends concurrently (P1); `SetTimer` throws with a task initiated (P1b) | LI or bounded fixture |
| Pacing ignored by ReadWrite/RIO | **none** | Documentation and config test (P2) | LI |
| UDP server pattern | `ctsMediaStreamServerConnectedSocketUnitTest` (:316-504) covers the connected socket, not pattern accounting | Frame offsets; consumed ID buffer | CE |
| UDP client pattern | **none** | Abort/FatalAbort status; teardown with an armed timer (P6) | CE / LI |
| Lock domain | source inspection only | Bounded reentry fixture with an external timeout | CE |
| Peer interoperability | **none in repo** | legacy ↔ template matrix | LI |

---

## 11. Differences between draft policies and legacy

| Area | Draft | Legacy | Evidence |
| --- | --- | --- | --- |
| Header coexistence | `ctsIOPatternT.h` redeclares `ctsIoStatus` and `ctsIoPattern` (:28, :35). The protocol policy redefines `ctsIoPatternType`/`ctsIoPatternError` (:22, :35) and the `c_status*` constants (:45-51). | Defined in `ctsIOPattern.h:41-51` and `ctsIOPatternState.hpp:27-48` | — |
| Compilation | `ctsIOPatternT.h` is included by no translation unit and listed only as ClInclude, so it is never compiled. It references `ctsIoPatternRateLimitPolicy` (:132; the actual name is `ctsIOPatternRateLimitPolicy`, header not included), `m_stats.current_bytes()` (:96; legacy has `GetBytesTransferred`, `ctsStatistics.hpp:276`), and `update_protocol_error`/`get_last_error` (:99, :117; the policy has `UpdateProtocolError`/`GetLastError`). `InitiateIo` is non-virtual and undefined (:63). | — | — |
| Missing interface | No `PrintTcpInfo`, `SetParent`, `SetIdealSendBacklog`, `GetRioBufferIdCount`, `IsProtocolError`, factory or shared buffer | `ctsIOPattern.h:55-123` | — |
| Lock | Private `wil::critical_section m_cs` (:126) | Socket lock only | — |
| Error values | MAXUINT-based; six codes including NoConnectionGuid and NoData (:45-51) | MAXINT-based; three codes | — |
| Running versus success | `GetLastError()` returns 0 while unset (:242-250) | `MAXINT` = running | — |
| ID failure | NoConnectionGuid (:365) | TooFewBytes / `NotAllDataTransferred` | — |
| TCP zero-byte with total 0 | ZeroByteXfer (:557, :660) | TooFewBytes | — |
| Client "DONE" check | Length only; no content comparison | `memcmp` with "DONE" (`ctsIOPatternState.hpp:438`) | — |
| Server reset in RequestFin | Sets CompletedTransfer inside `UpdateErrorPerProtocol` (:422-440) | NoError, then `CompletedTask` | — |
| Pended clearing | Cleared on any completion (:346) | Cleared only on the specific transitions | — |
| UDP start state | Initialized, then connection-GUID states | MoreIo | — |
| UDP completion | Sets CompletedTransfer; adds TooManyBytes | Returns success without a state change | — |
| ISB, burst | Absent | In state/base | — |
| Rate algorithm | Resets the quantum to now; computes a new start from bytes sent (`ctsIOPatternRateLimitPolicy.hpp:70-115`) | Carry-forward with quantum skipping (`ctsIOPattern.cpp:589-656`) | — |
| Buffer policy | All four specializations are empty (`ctsIOPatternBufferPolicy.hpp:38-72`); the fourth is mislabelled "Static RIO" in a comment | Full implementation | — |

---

## 12. Required failure cases and safety properties (for the implementer and the independent test author)

1. Every issued task completes exactly once, and every lease returns, on
   success, error, abort and inline failure. The engine can meet this only if
   the IO executor returns every task through `CompleteIo`. The SendRecv
   executor does not when `SetTimer` throws (P1b), and can lose a delayed task
   when the single timer slot is overwritten (P1). Repairing the executor is
   **out of batch 1**; it is a separate prerequisite before template delayed
   sends (rate or burst on SendRecv) are enabled (Q4a, Q4b).
2. The template does not add new ways to return `None` with 0 outstanding IO
   while running (P3 must not get worse). Legacy itself reaches that state
   through P4 (§3); whether the template corrects P4 or documents a
   compatibility exception is decided before the affected traffic modes are
   enabled (Q4c). Parity comparisons need not reproduce the stall.
3. First error wins. A zero error never overwrites a failure.
4. Server tolerates reset, abort and timeout only in RequestFin.
5. The client rejects a "DONE" with the wrong length or content.
6. The RIO capacity reported before the first lease is ≥ the maximum number
   of concurrent leases, plus 2.
7. No send RIO ID is concurrently reused.
8. Registration failure partway leaves nothing registered.
9. The pattern engine takes no lock other than the socket lock.
10. Pacing never delays a receive or a control task.
11. Randomized settings follow the sampling table in §6.
12. Statistics start at the first initiate and end at the first control step.
13. Error codes and text at the boundary are identical to legacy.

---

## 13. Pre-existing legacy issues (not to be fixed in the refactor without a decision)

- **P1.** The `SetTimer` single slot can be overwritten. Scenario: rate limit
  with `PrePostSends ≥ 2`, or ISB mode, or Duplex, or variable buffer sizes.
  Two delayed sends can be scheduled while one is pending. One task is lost,
  so the IO count is never released and the connection hangs
  (`ctsSocket.cpp:335-351`, `ctsSendRecvIocp.cpp:378-386`). *Runtime-unproven.*
- **P1b.** If `SetTimer` throws, the IO reference taken for the task is
  released but the initiated task is never returned through `CompleteIo`.
  Tracked bytes and leases leak, and the loop continues
  (`ctsSendRecvIocp.cpp:378-408`). This is a separate defect from P1.
- **P2.** ReadWrite and RIO ignore pacing delays, and configuration accepts
  rate or burst with them.
- **P3.** A `None` with no outstanding IO while running ends the connection
  with error `MAXINT`, classified as a connection error.
- **P4.** Push/Pull/Duplex reduce the send backlog by completed bytes, not
  requested bytes (`ctsIOPattern.cpp:831`, `884`, `1074`). A partial send
  permanently shrinks the window and can lead to P3 (worked example in §3).
- **P5.** The zero-byte success rewrite in `PrintStatistics` is dead code.
- **P6.** UDP client teardown: timer re-arm between cancel and wait; unlocked
  callback after the parent expires. *Inference.*
- **P7.** The UDP server never returns the borrowed receive buffer. It is
  harmless because there is only one, but leases are not exactly-once.
- **P8.** The global `TcpStatusDetails` counts control bytes and UDP bytes.
- **P9.** `m_rioConnectionId` is deregistered after the derived storage's
  lifetime has ended.
- **P10.** RIO functor defects noted in the earlier read: the IO count is
  assigned into the error variable; a context leaks on −1/CONNABORTED; the
  no-pattern path is missing a decrement (`ctsRioIocp.cpp:589-660`).
  *Not fully re-verified this pass.*
- **P11.** The Duplex TODO about races with `PrePostRecvs > 1`
  (`ctsIOPattern.cpp:1011`). Duplex receives may complete out of order when
  verification is off. This is benign only because verification requires
  `PrePostRecvs == 1`.

---

## 14. Open decisions / product questions

- **Q1.** Should the template reproduce the legacy rate algorithm exactly, or
  adopt the draft's? The recommendation is exact legacy for the comparison
  milestone.
- **Q2.** Pacing with ReadWrite/RIO: reject at startup, implement, or keep
  silently ignoring it (legacy)?
- **Q3. Decided 2026-12-06:** map internal errors (NoConnectionGuid,
  ZeroByteXfer and the draft MAXUINT values) to the existing legacy codes and
  text at the engine boundary; no new external codes.
- **Q4.** Legacy defects, as separate decision items:
  - **Q4a (P1, timer-slot overwrite).** The SendRecv executor is shared by
    both engines. Repairing it is out of batch 1 and is a prerequisite before
    template delayed sends (rate or burst on SendRecv) are enabled; until
    then those template combinations are rejected. Decide when and how to
    repair it, given that the repair also changes legacy behavior.
  - **Q4b (P1b, `SetTimer` exception leak).** Same placement and
    prerequisite as Q4a, decided separately: the repair returns the task
    through `CompleteIo`.
  - **Q4c (P3/P4, backlog reduced by completed bytes).** Before enabling Push,
    Pull or Duplex in the template: a separately tested correction, or a
    documented compatibility exception? Parity comparisons need not reproduce
    the stall either way.
- **Q5.** After CompletedTransfer, should the template FAIL_FAST like legacy
  on any further completion, or ignore it?
- **Q6.** Role selection: compile-time specialization per role (draft), or
  runtime (legacy)? Both are acceptable if behavior is identical, but the
  factory must pick the role from `IsListening()` at construction.
- **Q7. Decided 2026-12-06:** UDP is excluded from the first milestone
  (legacy-only; template selection rejected). The common interface must still
  carry out-of-band callbacks, Abort and FatalAbort.
- **Q8.** Does the ISB notification need to trigger IO? Legacy does not.
  Changing it alters timing.

**Recommended decision timing** (a recommendation, not a decision):

- Before batch 1: Q3 and Q7. Q4 needs only a scope decision before batch 1
  (no unrelated fixes in batch 1).
- Before batch 3: Q1, Q5 and Q6.
- Before batch 4: Q2 and Q8.
