# ctsIoPattern behavior contract

## Current state

- **Pinned revision.** Repository `ctsTraffic_refactor`, branch
  `user/khorton/iopattern_refactor`, HEAD `c0db247`. Its source is identical to
  the plan baseline `4468b8085b6ac58c531596216f10e812287174ea`; `c0db247` only
  added the two plan documents. All line numbers below refer to this revision.
  Files cited below that have since been removed (`ctsIOPattern.*`,
  `ctsIOPatternState.hpp` and `ctsIOPatternMediaStream.*`) exist only at that
  revision.
- **Source-verified.** Behavior marked as such was confirmed by reading the
  cited lines.
- **Inference.** A behavior derived from source but not directly stated there
  is marked *(inference)*.
- **Runtime-needed.** Hazards that need execution to prove are marked
  *(runtime-unproven)*.
- **Open.** Open and decided questions are listed in the final section (§14).
  Questions marked decided there are implemented as stated; the remaining
  ones need the user's agreement before the work they gate.
- **Status.** The template TCP and UDP engines (reachable
  from the factory and config) are the only runtime engines. The legacy
  implementation and `-PatternEngine` are removed; the option is rejected as an
  unknown argument. The shipped `Releases\2.0.4.0` binary is retained for
  historical comparison and rollback. The
  [refactor plan](ctsIoPatternT_RefactorPlan.md#remaining-work-and-exit-criteria)
  owns the current sequence, acceptance evidence and remaining gates. The
  legacy subsections describe historical behavior at this contract's pinned revision;
  see the [wire protocol](ctsTraffic_WireProtocol.md) for the later template
  TCP ACK and Compatibility modes.
  The final production gate is a reliability and performance test suite; that suite has not yet been defined.
- **Separation of legacy and proposal.** Each area has a **Legacy (historical)**
  subsection and, where relevant, a **Proposed contract** subsection.
  Pre-existing legacy defects are listed separately (§13) and are not folded
  into the proposed design. Current runtime behavior is template-only.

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

### Legacy (historical)

**Public operations.** These are on `ctsIoPattern`, declared in
`ctsIOPattern.h:55-144`.

| Operation | Contract | Evidence |
| --- | --- | --- |
| `MakeIoPattern()` | Factory keyed on `IoPattern`: Pull, Push, PushPull, Duplex, and MediaStream (server if listening, else client). An unknown value is FAIL_FAST. It can throw on allocation or on a RIO registration failure. | `ctsIOPattern.cpp:97-123` |
| `AccessSharedBuffer()` | Returns the current epoch's shared sender pattern buffer; fails fast if accessed uninitialized (requires `InitializeIoPatternSharedBuffers()` / `ctsIoPatternSharedBuffersGuard`). | `ctsIOPattern.cpp:189-196` |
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
  payload bytes are fully posted, or when the Pattern policy has no slot.
  The Pattern-policy cases are the receive count, the ISB, a PushPull IO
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
  The engine depends on the IO executor for this. Stage E repaired the
  SendRecv executor's delayed-send gaps (P1, P1b; §12 item 1).
- At most one control step is outstanding at a time (`m_pendedState`).
- While a Send with `m_timeOffsetMilliseconds > 0` is outstanding (returned
  by `InitiateIo` and not yet passed to `CompleteIo`), neither engine returns
  another Send; Receives may still be returned (D1, §14). The hold ends when
  that Send reaches `CompleteIo` with any status.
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
| L4 | The derived/Pattern completion is called only when the status is `NO_ERROR`, the action is not None, and the captured state was MoreIo. |
| L5 | Global byte counters include control bytes. |
| L6 | The final `UpdateLastError(NO_ERROR)` runs after all other checks. |
| L7 | `None` is never a terminal indication. |

---

## 2. State transitions (TCP)

### Legacy (historical)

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
| S3 | `InitiateIo` after ID | ServerSendConnectionId | → MoreIo (`:196-201`) | payload task | Task or None |
| S4 | Tracked completion, total < maximum | bytes > 0 | in-flight/confirmed updated | more payload | ContinueIo |
| S4z | Tracked completion, total < maximum, 0 bytes | — | → ErrorIoFailed; TooFewBytes (`:357-370`) | none | FailedIo, `NotAllDataTransferred` |
| S5 | Tracked completion, total == maximum, in-flight == 0 | MoreIo | → ServerSendCompletion; pended cleared | Send "DONE" (untracked, `EndStatistics`) | ContinueIo |
| S5w | total == maximum, in-flight > 0 | — | none | wait for remaining | ContinueIo; `InitiateIo` returns None |
| S6 | "DONE" send completes | ServerSendCompletion | → RequestFin (`:391-395`). Legacy does **not** validate the completed byte count: a short or one-byte "DONE" send advances exactly like a full one, with no resend. The template engine fails a short "DONE" send with TooFewBytes (§11, U9). | 4-byte Recv for FIN (Static buffer type) | ContinueIo |
| S6r (template Compatibility) | Pending "DONE" send completes with `WSAECONNRESET` after all payload IO completed | ServerSendFinalStatus | → CompletedTransfer. A rude client validates "DONE" before it closes, but its RST can reach the server before a successful send completion is reported. Other errors in this state and resets during payload IO still fail. | none | CompletedIo, error 0 |
| S7 | FIN Recv completes, 0 bytes | RequestFin | → CompletedTransfer; SuccessfullyCompleted | none | CompletedIo, error 0 |
| S7b | FIN Recv completes, > 0 bytes | RequestFin | → ErrorIoFailed; TooManyBytes | none | FailedIo, `TooMuchDataTransferred` |
| S7r | FIN Recv fails with TIMEDOUT/CONNRESET/CONNABORTED | RequestFin | `UpdateError` returns NoError, so the state is kept (`:276-283`); then `CompletedTask(task, bytes)` → CompletedTransfer if bytes == 0 | none | CompletedIo |
| S7f | FIN Recv fails with any other error | RequestFin | → ErrorIoFailed | none | FailedIo, Win32 error |

Template TCP defaults to [ACK mode](ctsIoPatternT_RefactorPlan.md#template-tcp-completion-wire-modes).
Only connections accepted by a `-ListenCompat` endpoint use Compatibility.
Template clients always use ACK and must connect to a `-Listen` endpoint.
In ACK mode, after `DONE`, the server validates the client's `ACK!` before
returning its own `ACK!`. A `10054` on the pending
`DONE` send only transitions to the ACK receive, not to success. The client
validates `DONE` before sending `ACK!`. In graceful mode it sends the first
FIN after sending `ACK!`, then receives the returned `ACK!` followed by the
server FIN. In rude mode it validates the returned `ACK!`, then resets
without waiting for FIN. The server waits for the client's FIN or RST
rather than initiating shutdown.
Template control fragmentation is required only for ReadWriteFile: the
37-byte connection GUID, 4-byte `DONE` and 4-byte `ACK!` must be reassembled.
IOCP/RIO force `MSG_WAITALL` for fixed-size control receives and cannot expose
these fragments; ACK-mode helper tests do not prove live ReadWriteFile behavior.
The separate non-ACK/Compatibility policy is unchanged; normal clients select ACK.
Legacy keeps its existing framing and does not accept `-ListenCompat`.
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

Legacy has no reassembly of a split "DONE": a short first piece fails (C6e).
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

## 3. Pattern scheduling (Push, Pull, PushPull, Duplex)

### Legacy (historical)

All pattern scheduling is in `ctsIOPattern.cpp`.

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
  - Both engines reserve exactly `PrePostSends` payload send IDs per
    connection when it is positive. Leasing every ID stops new sends until
    a completion returns one, even if the byte backlog has room. Automatic
    ISB (`PrePostSends == 0`) retains `0x1000000 / minBufferSize + 1`.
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

The Pattern policy (named after `-Pattern`) owns:

- direction;
- slots and the send backlog;
- the PushPull segment cursor;
- the Duplex directional budgets.

Its request, `NextRequest()`, is **non-mutating**: it returns
`(action, maxTransfer)` or "none now" and changes no Pattern state. After the
engine has successfully acquired the task's resources, it calls
`NotifyIssued(task)` with the task actually built; Pattern state (slots, send
backlog, segment cursor, Duplex budgets) is updated from that task's length.
The built length is `min(protocol remaining bytes, sampled buffer size,
Pattern maxTransfer when nonzero)` (`ctsIOPattern.cpp:558-567`), so it may be
shorter than requested. If acquisition fails, `NotifyIssued` is not called and
no Pattern, pacing or send-offset state changes. Legacy has the same effect:
the derived patterns account using the built task's `m_bufferLength`, which is
0 for a None task (`ctsIOPattern.cpp:816-821`, `:1042-1057`). Its completion
input is `(task, completedBytes)`.

Behavior to preserve:

- Duplex receive preference.
- The Duplex odd-total round-up, applied before the budget split.
- The PushPull starting direction by role.

The legacy send-backlog decrement by completed bytes (P4) can produce a None
with zero outstanding IO while running (above). **Decided 2026-12-10 (Q4c):**
the template Pattern policy corrects it: a completed send reduces the send
backlog by the task's issued length, not by the completed bytes. This is a
separately tested, intentional difference from legacy (§11); legacy stays
unchanged. Legacy/template parity comparisons need not reproduce the stall;
the legacy failure is characterized separately.

---

## 4. Resource ownership

### Legacy (historical)

| Resource | Owner and lifetime | Evidence |
| --- | --- | --- |
| Sender pattern buffer | Explicit per-epoch lifecycle (`InitializeIoPatternSharedBuffers()` / `ShutdownIoPatternSharedBuffers()` / `ctsIoPatternSharedBuffersGuard`). Transactional `VirtualAlloc` per epoch with size = 0x10000 + `GetMaxBufferSize()` sampled per epoch; protected `PAGE_READONLY` (`VirtualProtect`) unless RIO (which requires writable pages); freed via `VirtualFree` strictly after `broker->Shutdown()` and `ShutdownFunctors()`; fails fast if accessed uninitialized. | `ctsIOPattern.h:39-83`, `ctsIOPattern.cpp:47-153`, `ctsTraffic.cpp:99-109` |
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

Per-epoch shared buffers (`InitializeIoPatternSharedBuffers()` /
`ShutdownIoPatternSharedBuffers()` / `ctsIoPatternSharedBuffersGuard`) are
shared between legacy and template engines and must not be duplicated with
different sizes; accessing them uninitialized fails fast.

---

## 5. Synchronization and lifetime

### Legacy (historical)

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

**Timers.** Since stage E, `ctsSocket::SetTimer` holds one pending task
(`ctsSocket.h` `m_timerTask`) and arms one threadpool timer for it. No queue
or ordering is needed: only Sends are delayed, and D1 returns no further Send
while a delayed Send is pending, so the depth is at most one.

- The pending task runs exactly once, never before it is due, with the
  socket lock held (`ThreadPoolTimerCallback`). It is no longer pending when
  its callback runs, so the callback can schedule the next task.
- If `SetTimer` throws (low resources, `WSAECONNABORTED` after `Shutdown`, or
  `WSAEALREADY` when a task is already pending, a D1 violation), nothing was
  scheduled, the pending task is unchanged, and the caller still owns the
  task. Before stage E a second task overwrote the first (P1).
- A callback that throws is logged (`ctsConfig::PrintThrownException`).
- `Shutdown` closes the socket, resets the IOCP threadpool, stops accepting
  tasks, resets the timer outside the lock (which waits for callbacks), and
  then runs the task if it is still pending, so its caller gets it back.
  The socket is closed by then, so those callbacks start no IO.
- SendRecv exits its loop after scheduling a delayed task; the timer
  callback resumes it. A later re-entry from another completion cannot
  schedule another delayed Send (D1), and `SetTimer` rejects a second
  pending task with `WSAEALREADY`, leaving the pending task untouched (P1,
  repaired).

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

### Legacy (historical)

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

**Burst** (`:657-675`), used only when the per-quantum rate budget is 0 or
less (a negative rate also uses burst):

- The count resets to `BurstCount` when it reaches 0, then is decremented.
- The send that brings it to 0 carries `BurstDelay`. The following send is
  undelayed.
- Legacy re-arms from the live configured count. The template policy
  snapshots count and delay at construction and delays the first send of
  each subsequent burst instead.

**Which functors honor the delay.**

- All three TCP IO models honor `m_timeOffsetMilliseconds` since stage E:
  SendRecv (`ctsSendRecvIocp.cpp`), ReadWrite (`ctsReadWriteIocp.cpp`) and
  RIO (`ctsRioIocp.cpp`) schedule a delayed task with `ctsSocket::SetTimer`,
  stop issuing, and issue it from the timer callback without delaying it
  again. The MediaStream server also uses it
  (`ctsMediaStreamServerConnectedSocket.cpp:62`).
- Before stage E, ReadWrite and RIO ignored it, and configuration did not
  reject rate or burst with those IO models (P2, repaired).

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
- TCP shutdown defaults to graceful. `ConnectByName` honors `-Shutdown` like
  the other connect methods; it updates the socket context after connecting.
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
| Max/min buffer size | once per epoch in `InitializeIoPatternSharedBuffers()`, plus per pattern for private receive buffers and the ISB | `ctsIOPattern.cpp:81-88`, `:213` |
| Rate | once per pattern | `ctsIOPattern.cpp:223` |
| Shutdown type (including Random) | at the "DONE" receive transition | `ctsIOPatternState.hpp:447` |
| Burst count/delay | per pattern copy; count reset from config | `ctsIOPattern.cpp:221-222`, `:661` |

### Proposed contract

The pacing policy is a pure function of time, length and its own state. It
returns a delay for payload sends only. Both rate and burst move into it.

The engine must still emit `m_timeOffsetMilliseconds`. **Decided 2026-12-10
(Q2):** the ReadWrite and RIO executors implement the delay, as a separately
tested executor change before batch 5 that applies to both engines (the
refactor plan's stage E). Implemented in stage E.

---

## 7. Errors and reporting

### Legacy (historical)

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

- `ctsSocket::CompleteState` prefers the pattern's terminal result. If the
  pattern is still running, a nonzero executor error is preserved (for
  example, failure of the first `RIONotify` before any task exists), and the
  connection result logs that error instead of printing unfinished pattern
  statistics. With no executor error, the running sentinel remains a
  no-progress failure, not success. If there is no pattern, the executor
  status is forwarded unchanged.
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

- One status-code set (`ctsIOPatternInterface.h`): `MAXINT` running, 0 success,
  `MAXINT-1..-5` protocol errors, otherwise the first Win32 error, with one
  `IsProtocolError` and one `BuildProtocolErrorString`. This supersedes the
  2026-12-12 split.
- Running stays distinguishable from success: `GetLastError` is `MAXINT` until
  the first `UpdateLastError`: 0 is stored immediately unless the protocol has
  failed, so the engine calls `UpdateLastError(NO_ERROR)` only at the
  completion tail (§1 step 5).

---

## 8. UDP boundary

### Legacy (historical)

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

### Detailed legacy UDP behavior (recovered for the UDP engine)

Layers. UDP has no single owner of its behavior; the UDP engine must
reproduce the sum of these layers:

- Client pattern `ctsIoPatternMediaStreamClient` (`ctsIOPattern.h:624-684`,
  `ctsIOPatternMediaStream.cpp`), derived from
  `ctsIoPatternStatistics<ctsUdpStatistics>` (`ctsIOPattern.h:383-455`).
- Server pattern `ctsIoPatternMediaStreamServer` (`ctsIOPattern.h:584-614`,
  `ctsIOPattern.cpp:1133-1205`).
- Client executor `ctsMediaStreamClient.cpp` (START send, receive loop, the
  out-of-band callback).
- Server executor `ctsMediaStreamServer.cpp`,
  `ctsMediaStreamServerConnectedSocket.cpp` (paced sends by threadpool
  timer) and `ctsMediaStreamServerListeningSocket.cpp` (receives START
  datagrams and pairs the sender with an accepting socket).
- Framing `ctsMediaStreamProtocol.hpp`; base class `ctsIoPattern`
  (`InitiateIo`/`CompleteIo`, `SendTaskToCallback`, `AcquireIoPatternLock`).

**Wire protocol** (`ctsMediaStreamProtocol.hpp`):

- The client's only message is the 5 bytes `START`
  (`c_udpFramingStartBytes`). `ctsIoPatternUdpFraming::ParseStartMessage` throws
  `HRESULT_FROM_WIN32(ERROR_INVALID_DATA)` for anything else. No DONE and no
  RESEND message exists in code (Q11).
- Datagram header: a `uint16` flag, Data = 0x0000, Id = 0x1000.
  - Connection-ID datagram: flag + 37-byte ID = 39 bytes.
  - Data datagram: flag (2) + sequence number (8) + sender QPC (8) + sender
    QPF (8) = 26 bytes (`c_udpFramingDataHeaderBytes`), then payload.
- `ctsIoPatternUdpFraming::Classify` rejects a length below 2, a Data datagram
  below 26 bytes, an Id datagram below 39 bytes and any other flag.
- `ctsMediaStreamSendRequests` splits one frame into datagrams of at most
  `DatagramMaxSize` (default 1400, `ctsConfig.cpp:118`). If the remainder
  would be 1..26 bytes, the current datagram is shortened so that the last
  one still has a header and at least 1 payload byte. It fail-fasts when a
  frame is 26 bytes or fewer. The sender QPC is refreshed each time the
  iterator is dereferenced. The datagram sizes of a frame sum to the frame
  size, header bytes included.
- Frame size is derived as `-BitsPerSecond / 8 / -FrameRate` and must be at
  least 40 bytes (decided; Q12). `ctsConfig.h:361` rejects a smaller derived
  size, and the check at `ctsConfig.cpp:~3561` also requires 40; both messages
  say "at least 40 bytes", and the help text for `-BitsPerSecond` states it.

**Handshake and session flow:**

- The client's first `GetNextTaskFromPattern` records the base time, arms the
  start timer and the renderer timer, and returns untracked Recvs of
  min(frame size, max datagram) with the first 8 bytes zeroed while
  `m_recvNeeded` is positive.
- The client executor sends START; the start timer re-sends START (a static,
  untracked Send through `SendTaskToCallback`) every `frame period + 500` ms
  until any frame data has been received (`ReceivedBufferedFrames`).
- The server listener pairs a START with an accepting `ctsSocket` (most
  recently queued first: `rbegin`/`pop_back`) or queues it. A repeated START
  from a remote address already connected or queued increments the global
  `UdpStatusDetails.m_duplicateFrames`.
- The server pattern is NotStarted, IdSent, IoStarted:
  - NotStarted returns an untracked connection-ID Send built in the borrowed
    receive buffer; IdSent records the base time and falls through to
    IoStarted.
  - IoStarted returns tracked Sends of the frame size, one per frame, with
    `m_timeOffsetMilliseconds` = base + frame × 1000 / fps − now. A frame
    completes when its completed bytes reach the frame size; then the frame
    counter advances.
- The client validates the ID datagram, copies the ID and increments
  `m_recvNeeded`.

**Client frame accounting** (`ctsIOPatternMediaStream.cpp`):

- The frame queue holds 2 × min(final frame, `BufferedFrames`) entries
  (fewer than 2 throws `ERROR_INVALID_DATA`), pre-populated with sequence
  numbers 1..N. `FindSequenceNumber` locates a datagram's slot inside the
  head/tail window of the circular vector and returns `end()` when out of
  range.
- A data completion (`:141-260`) verifies the payload after the 26-byte
  header (`CorruptedBytes` on mismatch), adds `bytes × 8` to the global
  `UdpStatusDetails.m_bitsReceived` and the instance statistics, then:
  - sequence number above the final frame: `errorFrames`++ (global and
    instance);
  - slot found: overwrite sender and receiver QPC/QPF, add the bytes to the
    slot (`:227`), and call `EndStatistics` when the sequence number is the
    final frame;
  - slot not found: `errorFrames`++;
  - always `++m_recvNeeded`.
- A zero-byte receive is NoError after the stream finished (a loopback
  quirk, marked TODO in source) and `TooFewBytes` otherwise (`:157`). A
  failed header validation is `TooFewBytes` (`:170`).
- `RenderFrame` (`:384-431`) runs on the renderer timer. Time in flight is
  the receiver's milliseconds since the first frame minus the sender's, using
  `qpc × 1000.0f / qpf` in double (the `1000.0f` literal is exact; Q16). Bytes equal to the
  frame size: `successfulFrames`++, jitter print against the previous frame,
  remember the first frame once. Fewer: `droppedFrames`++ with an empty
  jitter entry. More: `duplicateFrames`++. The head then advances, its
  sequence number grows by the queue size, and its bytes reset to 0.
- The renderer timer (`TimerCallback`) loops under the pattern lock:
  increments the wheel offset; once the offset reaches the initial buffer
  depth and the head sequence number is within the stream, renders (or, if no
  frame was ever received, prints an error, counts the whole stream as
  dropped, sets finished and sends a FatalAbort through the callback); then
  re-arms until the head passes the final frame, when it sets finished and
  sends an Abort through the callback. `SetNextTimer` schedules only when the
  next due time is more than 2 ms away (or on the first call), so a late
  timer runs several frames in a row.
- Abort completion fail-fasts unless finished and returns
  SuccessfullyCompleted. FatalAbort completion records
  `c_statusErrorNotAllDataTransferred` (`ctsIOPattern.cpp:397-400`).
- `PrintStatistics` sets `TooFewBytes` when the pattern error is 0 and
  `bitsReceived / 8` is 0 (`ctsIoPatternStatistics`), then prints UDP
  statistics only; `PrintTcpInfo` prints nothing for UDP.

**Executors:**

- Client IO (`ctsMediaStreamClient.cpp`): the callback registered with
  `RegisterCallback` locks the socket through a weak reference and requires
  `IncrementIo() > 1`. Abort and FatalAbort run `CompleteIo(task, 0, 0)`
  then `CloseSocket`; FatalAbort returns `GetLastPatternError`. In the IOCP
  completion an already closed socket ignores errors, `WSAEMSGSIZE` is
  logged and treated as success, and a missing pattern ends the connection
  with `WSAECONNABORTED`. `ctsSocket::CompleteState` clears the callback
  (`RegisterCallback(nullptr)`) before notifying the parent and fail-fasts
  if the IO count is not zero.
- Server IO: `ConnectedSocketIo` sends the ID datagram or a whole frame's
  datagrams synchronously; a send error mid-frame is recorded and the loop
  continues (Q18). The timer callback runs `CompleteIo`, then loops
  `InitiateIo` while the result is ContinueIo.
- Base class effects on UDP: `CompleteIo` adds bytes to the global
  `TcpStatusDetails` (P8); `CreateNewTask` applies the rate-limit and burst
  logic to the server's tracked Sends (Q13); `SetIdealSendBacklog` is stored
  and unobservable.
- Global counters: `UdpStatusDetails` bitsReceived, successfulFrames,
  droppedFrames, duplicateFrames, errorFrames. The server's sent bytes are
  counted as `bitsReceived` (naming oddity above).

**UDP questions** (full text in §14): Q11 and Q12 are decided (Q11 stale
comments removed; Q12 the 40-byte minimum frame size is enforced at config);
Q13 rate/burst on UDP sends; Q14 global TCP counters
counting UDP bytes; Q15 framing getter offsets; Q16 float arithmetic in time
in flight; Q17 zero-byte receive after finish; Q18 mid-frame send errors;
Q19 LIFO pairing; Q20 destructor and timer race (P6); Q21 the unreachable
default case in the listener; Q22 the client reads the sender QPC/QPF at the
wrong offsets (a legacy defect).

### Contracts that common interfaces must accommodate now

- Out-of-band tasks (`RegisterCallback`/`SendTaskToCallback`).
- Abort and FatalAbort completions.
- Untracked payload.
- Non-Dynamic, non-control buffer types (`UdpConnectionId`).
- Engine-owned timers that lock through the weak parent.
- A success that does not pass through CompletedTransfer.

---

## 9. Policy call contract (proposed)

This is the single authority for how the engine calls its policies. Implementation
plans refer to it and do not restate it. §1-§8 still govern legacy behavior.
Where this section narrows them, the narrowing applies only to the engine.

### 9.1 Policies and responsibilities

| Policy | Construction inputs (sampled once) | Owns | Request API | Completion API | Must not |
| --- | --- | --- | --- | --- | --- |
| Statistics (existing `ctsTcpStatistics`/`ctsUdpStatistics`) | listening flag; servers generate the connection ID (`ctsIOPattern.h:424-427`) | connection-ID storage (sole owner; `ctsStatistics.hpp:259`, `:323`), start/end times, per-connection bytes | `Start()`; `End()` (first wins, `ctsStatistics.hpp:69`, `:81`) | add payload bytes | decide the Pattern |
| Protocol | role, transfer size, shutdown sampler | state, pended flag, in-flight/confirmed bytes, last error | `Next() -> kind`; `NotifyIssued(task)` | `CompletedTask(task, bytes) -> ctsIoPatternError` (legacy enum; also records it); `UpdateLastError(status)`, `UpdateLastPatternError(result)`, `GetLastError()` with the legacy values (§7) | allocate, pace, verify payload |
| Pattern | pattern settings, prepost counts, initial ISB | direction, slots, send backlog, segment cursor, Duplex budgets; the payload receive-slot count it needs (§9.3) | `NextRequest() -> optional<{action, maxTransfer}>` (non-mutating); `NotifyIssued(task)` | `Completed(task, bytes)` | handshake, verify |
| Buffer: `ctsIoPatternBufferPolicy<ReceiveStorage, Registration>` | the borrowed shared-buffer descriptor; payload receive-slot count (may be 0); borrowed connection-ID storage | receive storage and receive-slot table, "DONE"/FIN storage, the send pattern offset, all RIO registrations | `AcquireDataBuffer(action, len) -> optional<lease>`; `AcquireControlBuffer(role, action) -> lease`; `Capacity()` | `ReturnBuffer(lease)` on every outcome | protocol progress; write the shared send buffer |
| Verification: `ctsIoPatternVerifyData` or `ctsIoPatternVerifyNone` | the borrowed shared-buffer descriptor | expected receive offset (VerifyData only) | `ExpectedReceiveOffset()` | `Verify(task, bytes) -> bool`, after the protocol result is NoError or Success | allocate; own storage |
| Pacing | rate (sampled once), period, burst | quantum state | `Delay(len, now) -> ms`, for payload sends only | none | timers, control tasks |

**Composition legality** (compile time):

- `ctsIoPatternIsValidBufferVerification<Buffer, Verification>` is false for a
  shared receive with VerifyData. Legacy treats that combination as FAIL_FAST
  (`ctsIOPattern.cpp:226-228`), and configuration never produces it for TCP
  (`ctsConfig.cpp:2507-2530`, `:3442-3445`).
- The engine must `static_assert` it.
- The factory must never map a shared+verify configuration onto a composition.

### 9.2 Member order (construction and destruction)

The final template is
`ctsIoPatternTcp<Stats, Protocol, Pattern, Buffer, Verification, Pacing>`.

| Member (declaration order) | Notes |
| --- | --- |
| `m_parentSocket` (`weak_ptr<ctsSocket>`) | Set later by `SetParent`. Never a `shared_ptr`, so there is no cycle with `ctsSocket::m_pattern`. |
| `m_callback` | Set later by `RegisterCallback`. `ctsSocket::CompleteState` clears it (`ctsSocket.cpp:153`). |
| Stats | **Declared before Buffer.** Buffer borrows and, under RIO, registers its ID storage. Reverse destruction order deregisters before the storage dies, which avoids legacy P9 (`ctsIOPattern.h:266-269` versus `:492`). |
| Protocol, Pattern | |
| Buffer | Reserves all control storage and every RIO registration at construction. |
| Verification, Pacing | |

Rules:

- The engine is not copyable or movable, so the borrowed addresses (ID storage,
  completion storage) stay stable.
- Construction may throw: allocation, registration, or the configuration checks
  legacy performs at `ctsIOPattern.cpp:219-246`. Every partial registration is
  undone, and deregistration completes before any registered storage is freed,
  before the exception escapes (§12 item 8). The exception reaches
  `ctsSocketState.cpp:190-206`, which calls
  `CompleteState(ResultFromCaughtException())`, as legacy does.
- No member may hold a `shared_ptr` to the socket, a functor or the parent.

### 9.3 Buffer policy

**Template axes.**

- `ReceiveStorage` ∈ {Shared, Private}:
  - Shared: every receive slot aliases the process-wide receive sink
    (`ctsIOPattern.cpp:139-153`).
  - Private: each slot is `GetMaxBufferSize()` bytes of per-connection storage
    (`:155-176`).
  - Send always reads the process-wide send buffer (`:676-681`).
- `Registration` ∈ {Heap, RIO}.

**Shared-buffer descriptor (borrowed).** It contains:

- the send buffer: pattern-filled and read-only to policies;
- the receive sink;
- the shared size, `0x10000 + GetMaxBufferSize()` (`:60`);
- the max slot size;
- the RIO send-ID pool size, from `RioSendPoolSize()` in `ctsIOPattern.cpp`:
  the configured positive send depth, or the existing 16 MiB-based
  allowance in automatic ISB mode.

The policies never allocate, free or write these buffers. Explicit per-epoch
lifecycle (`InitializeIoPatternSharedBuffers()` /
`ShutdownIoPatternSharedBuffers()` / `ctsIoPatternSharedBuffersGuard` in
`ctsIOPattern.{h,cpp}`) owns them: transactional `VirtualAlloc` per epoch (RIO
writable vs non-RIO `PAGE_READONLY`), `VirtualFree` strictly after
`broker->Shutdown()` and `ShutdownFunctors()`, and fail-fast if accessed
uninitialized. Legacy and the template engine share that epoch storage via
`ctsIoPatternAccessSharedBuffers()` (`ctsIOPattern.cpp:198-211`).
`ctsIoPatternSharedBufferSize` in `ctsIOPatternBufferPolicy.hpp` sizes the
epoch storage; `RioSendPoolSize()` sizes each connection's send-ID pool in
both engines.

**Receive-slot count.** This is the payload receive-slot count of the selected
Pattern, exactly as legacy:

| Pattern | Count | Legacy |
| --- | --- | --- |
| Pull | server 0, client `PrePostRecvs` | `ctsIOPattern.cpp:797` |
| Push | server `PrePostRecvs`, client 0 | `:850` |
| PushPull | 1 | `:907` |
| Duplex | `PrePostRecvs` | `:1001` |

A count of 0 is valid. Control storage is still reserved and registered
(`:178-192`), and a payload receive is then an invariant breach.

**Control storage.** It is reserved at construction and cannot run out.

| Role | Storage | Length | `m_bufferType` | Legacy |
| --- | --- | --- | --- | --- |
| Connection ID (send on the server, receive on the client) | Stats-owned ID bytes (borrowed) | `ctsStatistics::ConnectionIdLength` = 37 (`ctsStatistics.hpp:36`) | `TcpConnectionId` | `ctsIOPattern.cpp:266-286` |
| Completion message, "DONE" (send on the server, receive on the client) | policy-owned 4 bytes, initialized to "DONE" (`:197`), writable even when the payload is shared | `c_completionMessageSize` = 4 (`ctsIOPatternState.hpp:25`) | `CompletionMessage` | `:288-312` |
| FIN receive | the same completion storage | 4 | `Static` | `:330-342` |
| Graceful/hard shutdown | no buffer | 0 | `Null` | `:314-328` |

The completion storage serves one control task at a time; the protocol's pended
flag serializes control tasks.

**Payload leases.**

- **Send.** Buffer = the shared send buffer at the current send pattern offset.
  - `m_bufferType` is `Static` under Heap, and `Dynamic` with a pooled RIO ID
    under RIO (`ctsIOPattern.cpp:676-692`).
  - The send offset advances by the length, mod 0x10000, inside a successful
    acquisition (`:695-697`).
  - `m_buffer` is `char*` (`ctsIOTask.hpp:42`), but the bytes are read-only by
    contract: neither the policy nor any executor writes through a send lease.
    Until batch 5, the policy makes one localized `const_cast` when it fills the task. In batch 5, the cast moves inside `ctsTask` (`SetSendBuffer`). **Status:** the typed `SendBuffer()`/`RecvBuffer()` accessors added in batch 5+6 had no production caller and were removed; executors and verification read `m_buffer` directly. Also remaining: the `const_cast` in the Buffer policy's `SendBufferForApi()` (`ctsIOPatternBufferPolicy.hpp:496-498`), which hands the shared send buffer to RIO registration, and the one in `ctsTask::SetSendBuffer`. A union is not used: reading an inactive member is undefined behavior, and `WSABUF.buf` is non-const regardless. The
    compiler does not enforce this end to end. Under Heap the buffer is
    `PAGE_READONLY` in production (`ctsIOPattern.cpp:82-87`).
- **Receive.** The buffer is the next free slot, at offset 0, with
  `m_bufferType` `Dynamic` and, under RIO, that slot's own RIO ID
  (`:708-731`).
- **No-resource.** `AcquireDataBuffer` returns no-resource **only** for a RIO send
  when every pool ID is leased (`:580-587`). Control acquisition cannot fail.
- **Invariant breaches (FAIL_FAST):**
  - a receive with no free slot (`:716-718`);
  - a send whose offset plus length exceeds the shared size (`:699-706`);
  - a receive longer than its slot;
  - a control role that is already leased;
  - an invalid role/action pair.

**Lease identity and return.**

- The lease is the `ctsTask` itself: `m_buffer`, `m_bufferLength`,
  `m_bufferOffset`, `m_rioBufferid`, `m_bufferType` and `m_ioAction`. The caller
  returns that task, or a copy with those fields unchanged.
- Every lease is returned exactly once, on every outcome.
- The policy validates as follows:

  | Lease kind | Validation |
  | --- | --- |
  | Private receive | Exact: slot membership and leased state. |
  | Shared receive under RIO | Exact, by the slot's RIO ID. |
  | Send under RIO | Exact: pool membership and leased state. |
  | Control roles | Exact: leased flag. |
  | Shared receive under Heap | Slots are indistinguishable, so exactly-once is a **caller precondition**. The policy detects only a return with nothing leased. |
  | Send under Heap | Holds no resource. Return is a no-op, and exactly-once is a caller precondition. |

- A RIO ID is never in two outstanding leases (§12 item 7).

**RIO registrations** [batch 1]:

- Order: one registration per receive slot, then the ID storage, then the
  completion storage, then every send-pool ID. Each send-pool ID registers the
  whole send buffer separately (`ctsIOPattern.cpp:139-211`). The send pool is
  registered regardless of traffic direction, as legacy.
- One owner holds all registrations, at the same memory cost per send ID as
  legacy (`:203`). It deregisters every ID exactly once: in the destructor before
  any storage is freed, and on partial-construction failure.
- Under Heap, no RIO function is called.
- `Capacity()` is 0 under Heap. Under RIO it is
  `receive slots + send-pool size + 2`. It is constant for the object's life and
  equals legacy `GetRioBufferIdCount()` before the first lease
  (`ctsIOPattern.h:114-123`). `ctsRioIocp.cpp:513` reads it once to size its
  task array.

### 9.4 Verification policy

- `ExpectedReceiveOffset()` gives the offset in the send pattern that the next
  received byte must match. The engine stamps it into `m_expectedPatternOffset`
  of every payload receive it builds (`ctsIOPattern.cpp:714`).
- The engine calls `Verify(task, bytes)` only on a TCP composition, only for a
  tracked receive, and only when the protocol result for that completion is
  NoError or Success (`:475-479`).
  - **VerifyData** compares `bytes` received at `m_buffer + m_bufferOffset`
    against the send pattern at `m_expectedPatternOffset` (`:745-775`).
    - FAIL_FAST if the task's expected offset differs from the current offset
      (`:481-484`).
    - On a mismatch it prints the corruption message and returns false; the
      engine records DataDidNotMatch (`:486-489`).
    - The offset advances by `bytes`, mod 0x10000, on match **and** mismatch
      (`:491-492`).
  - **VerifyNone** always returns true and keeps no state.

### 9.5 Pattern request shape

- `Protocol::Next()` returns one kind: payload, connection-ID send/receive,
  completion-message send/receive, graceful shutdown, hard shutdown, FIN
  request, or none. Repeated calls without an intervening issue or completion
  return the same answer.
- `Pattern::NextRequest()` is non-mutating, and is called only when `Next()`
  says payload. A `maxTransfer` of 0 means no limit.
- `Pattern::NotifyIssued(task)` is called only for payload tasks, after a
  successful acquisition.
- `Protocol::NotifyIssued(task)` is called for every built task. It counts
  in-flight bytes only for tracked tasks (`ctsIOTask.hpp:60`).

### 9.6 Issue order and commit point (`InitiateIo`)

Nothing is committed until the task is built. There is no transaction framework;
the order alone guarantees it.

1. `Protocol::Next()`.
2. Payload only: `Pattern::NextRequest()`.
3. Acquire.
   - Payload: `AcquireDataBuffer(action, len)`. No-resource returns
     `ctsTask{ m_ioAction = None }` with **no** Pattern, pacing, send-offset or
     in-flight change.
   - Control: `AcquireControlBuffer(role, action)`, which cannot fail.
   - A shutdown acquires nothing.
4. Engine stamping, payload only: set `m_trackIo` as the Pattern requests
   (`ctsIOPattern.cpp:536-548`), and for a receive set
   `m_expectedPatternOffset = Verification::ExpectedReceiveOffset()`.
5. Pacing `Delay(len, now)`, for payload sends only, using the built length.
6. Payload only: `Pattern::NotifyIssued(task)`.
7. `Protocol::NotifyIssued(task)`.

Notes:

- **The send offset advances inside step 3.** Legacy decides RIO exhaustion,
  then paces, then takes the lease and advances the offset
  (`ctsIOPattern.cpp:580-697`). The lease cannot fail once the check passes, and
  pacing never reads the offset, so the order above is equivalent.
- **Payload length** is
  `min(protocol remaining, sampled buffer size, Pattern maxTransfer when nonzero)`
  (`:557-574`), and only payload tasks use it. Control lengths are fixed by role
  (§9.3).
- Statistics `Start()` happens at the first `InitiateIo` (§12 item 12).
- `End()` happens at the first control step that legacy ends at
  (`:288-342`).
- `InitiateIo` returning None does not mean completion. It must not add a new
  way to reach None with 0 outstanding IO while running (§12 item 2).

### 9.7 Completion order (`CompleteIo`)

This follows legacy branch by branch (`ctsIOPattern.cpp:364-534`).

1. **Capture MoreIo first:** `wasIoRequested = IsCurrentStateMoreIo()` (`:367`).
2. **Return the lease, on every outcome,** before anything else changes state
   (`:369-389`; legacy returns only `Dynamic` buffers).
3. **Dispatch on `m_ioAction`:**
   - None is ignored.
   - FatalAbort records NotAllDataTransferred.
   - Abort makes no change.
   - GracefulShutdown, HardShutdown, Recv and Send are processed as follows
     (`:391-421`):
     - **Control framing** (`TcpConnectionId` or `CompletionMessage`,
       `:424-438`). It is never verified. A nonzero status gives `UpdateError`
       and skips the protocol completion. A zero status gives
       `Protocol::Completed`.
     - **Other tasks with a nonzero status** (`:440-459`).
       - A receive that fails after the pattern has completed is ignored.
       - Otherwise call `UpdateError(status)`. If the connection is no longer
         running, skip the protocol completion and verification.
       - For these tasks, only the server in RequestFin tolerates WSAETIMEDOUT, WSAECONNRESET
         and WSAECONNABORTED, over TCP (`ctsIOPatternState.hpp:276-284`). That
         FIN task is `Static`, so it takes this path.
     - **Successful or tolerated other tasks** (`:461-494`).
       `Protocol::Completed`, then Verification (§9.4).
4. **Global counters and `Pattern::Completed`** (`:498-521`) run only when the
   action is not None and the status is zero. `Pattern::Completed` also requires
   step 1 to have captured MoreIo.
5. **Terminal success:** if the protocol has completed, record `NO_ERROR` and
   call `End()` (`:527-531`).
6. Return the status.

Error rules:

- The first error wins (§12 item 3; `ctsIOPattern.h:344-365`).
- The server-only RequestFin tolerance above (§12 item 4).
- The client rejects a "DONE" with the wrong length or content (§12 item 5;
  `ctsIOPatternState.hpp:430-438`).
- Abort and FatalAbort are always accepted.
- `GetLastPatternError()` returns `c_statusIoRunning` while running, 0 on
  success, and otherwise a Win32 code or one of the three legacy protocol codes
  (§14 Q3). No internal error value crosses the interface.

### 9.8 Resource return and retention

- The IO executor passes every task returned by `InitiateIo` back to
  `CompleteIo` exactly once. That includes success, error, abort and the inline
  failure paths (`CompleteIo(task, 0, error)`).
- §9.7 step 2 returns the lease even after the pattern has failed.
- The executor gaps P1 and P1b were legacy defects. Stage E repaired them
  before batch 5 (Q4a, Q4b, decided 2026-12-10; §12 item 1): every delayed
  task reaches `CompleteIo`, including when `SetTimer` throws.
- **Retention.**
  - `ctsSocket` is the only long-lived owner of the pattern
    (`ctsSocket.h:195`).
  - A pending request holds only a `weak_ptr<ctsSocket>` and a copy of the task
    (`ctsSendRecvIocp.cpp:176-178`). It does **not** hold a pattern reference.
  - Completion takes a temporary pattern reference under the socket lock
    (`ctsSendRecvIocp.cpp:51-97`).
  - The socket closes, which drains outstanding IO, before its destructor
    releases the pattern (`ctsSocket.cpp:40-62`, `:316-328`).
  - Pattern-owned buffers and RIO registrations must stay valid until every
    issued task has been returned, or cancelled and drained.
  - No change may make a pending request hold a pattern reference without a new
    decision.
- When the Buffer policy is destroyed, it deregisters every RIO ID, including
  any still leased. Legacy leaked a leased ID because the task carried it
  (`ctsIOPattern.h:256-261`, `ctsIOPattern.cpp:689-691`). That difference is not
  observable after the drain above.

### 9.9 Hot path: no heap operations

- No policy allocates or frees memory in `InitiateIo` or `CompleteIo`, which run
  under `ctsSocket::m_lock`. Every buffer, receive-slot table, RIO registration and
  bitmap is sized and allocated at construction and freed at destruction.
  Acquire and Return only move indices and flip bits in pre-reserved storage.
- Unit tests assert zero allocations and zero frees across acquire and return
  for every composition.
- One exception is a terminal failure path. When `ctsIoPatternVerifyData::Verify`
  finds a data mismatch, it calls `ctsConfig::PrintErrorInfo`
  (`ctsIOPatternVerificationPolicy.hpp:96-107`). That call formats the message
  into a `std::wstring` and can allocate (`ctsConfig.cpp:4643-4665`). Legacy
  `VerifyBuffer` does the same (`ctsIOPattern.cpp:761-772`). A mismatch ends the
  connection with DataDidNotMatch, so this is not the steady state. The
  zero-allocation tests cover a match and `ctsIoPatternVerifyNone`, not a
  mismatch.
- This covers the pattern engine only. The executors still allocate one
  `ctThreadIocpCallbackInfo` (with its `std::function`) per IO under the
  socket lock (`ctThreadIocp.hpp:147-157`) and free it on the completion
  thread after the callback returns (`:197-199`), as legacy does. Whether to remove that is §14 Q9.

### 9.10 Statistics and pacing

- Stats exclusively owns the ID storage and the start and end times.
- Payload bytes are counted; control bytes are not. Statistics never decide
  traffic.
- `Delay` applies only to payload sends, never to receives or control tasks
  (§12 item 10).
- Pacing owns no timers. The executor delays a task that has a nonzero
  `m_timeOffsetMilliseconds` (`ctsIOTask.hpp:39`) with `ctsSocket::SetTimer`,
  in all three TCP IO models since stage E.
- D1: the engine returns no Send while a delayed Send is outstanding
  (`ctsIoPatternTcp::m_delayedSendPending`, set when pacing returns a nonzero
  offset and cleared in `CompleteIo` for that Send on any status). The held
  Send is a `None` task marked tracked with no bytes, the same task legacy
  returns (`ctsIoPattern::m_delayedSendPending`, `CreateNewTask`).

### 9.11 Synchronization

- **The only lock is `ctsSocket::m_lock`**, a recursive `wil::critical_section`
  (`ctsSocket.h:189`). The engine and its policies take no lock of their own
  (§5; §12 item 9).
- Every engine entry point runs with `m_lock` held:
  - the IO functors through `SocketReference` (`ctsSocket.cpp:64-69`);
  - `CloseSocket` (`:86`, `:102`);
  - `PrintPatternResults` (`:127-130`);
  - `CompleteState` (`:143-153`);
  - the ISB lambda (`:243-249`).
- `SetParent` runs with `m_lock` held during `SetIoPattern`, after verifying
  `!m_shutdown` and before storing `m_pattern` (`ctsSocket.cpp:229-238`).
- The engine may invoke the registered out-of-band callback while holding
  `m_lock` (`ctsIOPattern.h:331-339`). It must tolerate re-entry from that
  callback, with no state half-updated across the call, and must never invoke the
  callback after `RegisterCallback(nullptr)`.
- The engine must not:
  - call `ctsSocket::CompleteState`;
  - call out to the parent other than through the callback;
  - wait on any event, timer drain or IO completion while holding `m_lock`;
  - take any other lock.
- An engine-owned asynchronous context (later, UDP timers) takes `m_lock` through
  the weak parent, as legacy `AcquireIoPatternLock` does
  (`ctsIOPattern.cpp:777-787`). It returns without touching state if the parent
  has expired.
- `SetIdealSendBacklog` stores the value and triggers no IO (§14 Q8, decided 2026-12-10: keep this).

### 9.12 Sequences

**Normal TCP Push client:**

1. ID receive;
2. N × send;
3. "DONE" receive;
4. graceful shutdown;
5. FIN receive;
6. CompletedIo.

**Failure:**

1. A send error gives `UpdateLastError(status)`, which moves to ErrorIoFailed
   and records the status as the last error (first error wins; §7).
2. Later completions return their leases and report FailedIo.
3. When the IO count reaches 0, `CompleteState` reports the Win32 error.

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
| Late completion after failure | Client `TestBaseClass_FailMultipleSends` (:453). Template (batch 2d-2e): the protocol policy test driver routes a failed late control completion or payload Send to `UpdateLastError` only, as legacy does (U3), and a late Recv to `CompletedTask` (routing only) | Late Recv after CompletedTransfer, legacy and template (both FAIL_FAST; not unit-testable without a death-test harness; document only) | CE |
| PushPull segments | **none** | Segment flip by role; partial within a segment; `PushBytes ≠ PullBytes` | CE |
| Duplex odd total | **none explicit** | Odd transfer rounds up and the halves balance | CE |
| Rate limit (legacy) | **none** in the legacy fixtures (all set rate 0). Added 2026-12-08: `ctsIOPatternRateLimitPolicyUnitTest` drives the unchanged legacy `ctsIOPattern.cpp` through `InitiateIo` under `ctl::ctTimer::g_unitTestQpcTimeMs` and compares it with the template policy on scripted cases, including quantum boundaries | Legacy: the RIO send-buffer exhaustion path (no RIO fakes). Template: pacing through the composed engine's `InitiateIo`/`CompleteIo` (batches 4-5) | CE |
| Burst | `ctsIOPatternRateLimitPolicyUnitTest` compares legacy and template offsets, including legacy's live re-arm versus the template's construction-time count, the delay snapshot in both, and burst activation when the rate budget isn't positive. It also checks non-send tasks, offset reset, and control sends. | Legacy: the RIO send-ID exhaustion skip (no RIO fakes). Template: which sends reach the policy, through the composed engine (batches 4-5) | IP, CE |
| Draft rate policy | `ctsIOPatternRateLimitPolicyUnitTest.cpp` :123-727 (at `c0db247`; rewritten 2026-12-08 with differential tests against legacy) | — (closed 2026-12-08 for the scripted cases; see the Rate limit (legacy) row) | IP |
| Draft protocol policy | `ctsIOPatternProtocolPolicyUnitTest.cpp` :431-1998 (at `c0db247`; the 22 UDP tests were removed 2026-12-09 in batch 2c, U2). Added 2026-12-09 (batch 2d): the project also compiles the unchanged legacy `ctsIOPattern.cpp`, and 19 tests (D1-D13) check the last-error contract. All but D11 and the D9 routing test compare the policy with legacy on 17 scripted differential cases: D7 against header-only `ctsIoPatternState`, the rest against the legacy engine's `CompleteIo`, with the policy driven by a temporary test driver that mirrors `CompleteIo` until batch 4. D11 checks only the driver's routing (legacy fails fast; Q5). In D6's second test the success-does-not-overwrite check is policy-only (the legacy setters are protected). D9 checks only that a corrupted 0-byte Recv ends with TooFewBytes (`MAXINT-1`): `CompletedTask` records the first error before the verification step, so whether verification is skipped (E:476-480) cannot change the last error on either side and D9 does not show it. `D9_FailedCompletedTaskSkipsBufferVerification` shows the skip through the driver's routing instead: with a recording fake whose `CompletedTask` returns TooFewBytes, the corruption code is never reported, and with NoError it is. Added 2026-12-09 (batch 2e): 33 tests for the TCP state transitions (client "DONE" length and content, server reset/abort/timeout in RequestFin, non-tolerated statuses, completion-message sends of any length, cancellation, failing `CompletedTask` after success was latched, bytes on the FIN after a recorded success, and four policy-only U8 tests that CorruptedBytes always fails the connection); the policy matches legacy on 27 scripted differential cases (all but the two compile-time role tests and the four U8 tests, which check the policy only); 101/101 tests pass in Debug and Release x64 | Fail-fast paths (no death-test harness; see the Late completion row and §12); engine-level ordering until the batch 4 engine differential | IP |
| Buffer and RIO ownership | `ctsIOPatternBufferPolicyUnitTest.cpp` (29 tests, :1368-1668): lease and return for every role in all four compositions; exact, lowest-index-first recycling; RIO pool exhaustion and recovery; the RIO send-ID search wrapping from the last bitmap word to word 0; constant capacity; registration order; registration failure partway with fake `rioFunctions`, unwound in reverse order; every ID deregistered before its storage is freed; zero receive slots; zero allocations in acquire and return | Lease/return per outcome through `InitiateIo`/`CompleteIo`; FAIL_FAST checks (double return, unknown buffer, invalid shared buffers) are not unit-tested by design; Win32 size wrap (P12) | IP / CE |
| Draft verification policy | `ctsIOPatternVerificationPolicyUnitTest.cpp` (12 tests, :257-426): match, corruption reported once, short receive, offset wrap at 0x10000, offset advance on corruption, zero bytes, send and untracked receive ignored, `ctsIoPatternVerifyNone`, buffer/verification legality, zero allocations on a match | Verification through `CompleteIo`; FAIL_FAST checks (offset mismatch, overflow) are not unit-tested by design | IP / CE |
| Statistics boundaries | `ctsStatisticsUnitTest` `Default` (:120) only | Start at the first initiate; end at the first control step; zero-byte success reporting (P5) | CE |
| Socket IO count / `CompleteState` | `ctsSocketUnitTest` `IOCounters` (:302); `ctsSocketStateUnitTest` `IOFails` (:317) | No-progress None with 0 outstanding (P3) | CE |
| Timer slot; `SetTimer` exception | Stage E: `ctsSocketUnitTest` `SetTimer_*` (F1-F5: sequential tasks each run once, a second `SetTimer` while one is pending throws and the first still runs once, a re-entrant schedule runs once, concurrent schedulers (one wins each round), `SetTimer` after `Shutdown` throws and never runs, a pending task runs once before `Shutdown` returns); `ctsIoExecutorUnitTest` X2a-c (SendRecv returns the task through `CompleteIo` when `SetTimer` throws); `TestScripts\ctsTraffic_PacingRuntimeTest.ps1` R3/R4 (rate limit with `-PrePostSends:2` and Duplex complete; Duplex with `-Verify:data`) | A real threadpool timer creation failure (no fault-injection seam; the fake covers the executor side) | IP / LI |
| Send held behind a delayed Send (D1) | Stage E: `P1_*` tests in `ctsIOPatternTcpUnitTest` (both engines in lockstep: Push client with `PrePostSends` 2 and ISB, Pull server, Duplex client keeps receiving; throttle and burst), `ctsIOPatternUnitTest_Client` and `ctsIOPatternUnitTest_Duplex` (legacy, rate limit and burst); runtime script R4 with `-Verify:data` | Existing legacy-script tests in `ctsIOPatternRateLimitPolicyUnitTest` and `Rio_SendIdExhaustionReturnsNoneWithoutPatternOrPacingChange` issue several Sends without completing a delayed one; under D1 they see `None` and must complete the delayed Send first | CE |
| Pacing in ReadWrite/RIO | Stage E: `ctsIoExecutorUnitTest` X4 (a ReadWrite delayed Send waits for its timer and completes aborted after close), X5 (ReadWrite returns the task when `SetTimer` throws); `TestScripts\ctsTraffic_PacingRuntimeTest.ps1` R1/R2/R4 for `readwritefile` and `rioiocp` (rate and burst take at least the paced time; Duplex with `-Verify:data` completes) | RIO executor paths without a real RIO socket (pending-timer release on `SetTimer` failure and on an expired socket): source inspection and the runtime script only | IP / LI |
| UDP server pattern | `ctsMediaStreamServerConnectedSocketUnitTest` (:316-504) covers the connected socket, not pattern accounting | Frame offsets; consumed ID buffer | CE |
| UDP client pattern | **none** | Abort/FatalAbort status; teardown with an armed timer (P6) | CE / LI |
| Lock domain | source inspection only | Bounded reentry fixture with an external timeout | CE |
| Same-engine live traffic | Phase G TCP acceptance | Complete the live comparison on matched legacy/legacy and template/template workloads; no mixed-engine tests | LI |

---

## 11. Differences between draft policies and legacy

> **Historical record.** The legacy engine has been removed, so "legacy is
> unchanged" notes below are not requirements. There is one status-code set
> (`ctsIOPatternInterface.h`); it supersedes the 2026-12-12 split described in
> the error-code rows and in decision U1. `-PatternEngine` no longer exists.

| Area | Draft | Legacy | Evidence |
| --- | --- | --- | --- |
| Header coexistence | Resolved (batch 3+4): `ctsIOPatternTcp.h` was rewritten; it defines no `ctsIoStatus` or `ctsIoPattern`, uses the legacy `ctsIoStatus` and `c_status*` from `ctsIOPattern.h`, and the Pattern tags are named `ctsIoPatternPattern{Push,Pull,PushPull,Duplex}` because legacy owns `ctsIoPatternPush` and the others. | Defined in `ctsIOPattern.h:41-51` and `ctsIOPatternState.hpp:27-48` | Compiled together with the legacy headers in the batch 3+4 test projects |
| Compilation | Resolved (batch 3+4): the engine `ctsIoPatternTcp<Stats, ProtocolTag, PatternTag, BufferPolicy, Verification, RateLimitTag, ProtocolPolicy>` composes the real policies; the last parameter defaults to `ctsIoPatternProtocolPolicy<ProtocolTag>` and exists so tests can inject a protocol double. Only the engine test project compiles it; no product translation unit includes it until batch 5. | — | — |
| Missing interface | Batch 3+4 adds `PrintTcpInfo`, `SetParent`, `SetIdealSendBacklog`, `GetRioBufferIdCount` and the shared-buffer accessor `ctsIoPatternAccessSharedBuffers()` (row S, backed by the legacy `INIT_ONCE`); `IsProtocolError`, the common interface and the factory are batch 5 | `ctsIOPattern.h:55-123` | — |
| Lock | Resolved (batch 3+4): the private critical section was removed; every engine method requires the caller to hold the socket lock (§9.11) | Socket lock only | — |
| Short "DONE" send (U9) | Template only (2026-12-26): a server final-status ("DONE") send that completes with fewer than 4 bytes fails the connection with TooFewBytes (`NotAllDataTransferred`) in both Compatibility and ACK modes, consistent with the template's ACK confirmation send and the client's ACK send. Overlapped Winsock and RIO TCP sends complete in full or fail, so this only removes a theoretical stall where the client never receives a complete "DONE" | Advances to RequestFin with any byte count (S6) | Intentional difference; legacy is unchanged. Tests: `U9_ServerShortCompletionMessageSendFailsOnlyOnTemplate`, `ServerShortDoneAndSendErrorsFailInBothModes` |
| Error values | MAXUINT-based; six codes including NoConnectionGuid and NoData (:45-51) | MAXINT-based; three codes | Superseded 2026-12-12 (ERR): the template reports its own codes again, see the "Template error codes (ERR)" row below. Legacy codes and text are unchanged |
| Template error codes (ERR) | Template only (2026-12-12): `ctsTraffic::details::pattern::ctsIoPatternError` has `NotProtocolError`, `NoConnectionGuid`, `ZeroByteXfer`, `TooManyBytes`, `TooFewBytes`, `CorruptedXfer`. The last-error values are new and distinct: `c_statusErrorNoConnectionGuid` MAXUINT-1, `c_statusErrorNoDataTransferred` MAXUINT-2, `c_statusErrorNotAllDataTransferred` MAXUINT-3, `c_statusErrorTooMuchDataTransferred` MAXUINT-4, `c_statusErrorDataDidNotMatchBitPattern` MAXUINT-5, in `ctsIOPatternInterface.h`. A connection ID of fewer than `ConnectionIdLength` bytes (including 0 bytes) reports NoConnectionGuid; a 0-byte payload completion with no bytes yet transferred reports NoDataTransferred; any other short transfer reports NotAllDataTransferred. The status texts are "Protocol Error: ..." (the draft strings). The running value stays `MAXINT` and success stays 0. The shared `ctsIoPatternInterface::IsProtocolError` accepts both the legacy MAXINT-3..MAXINT-1 range and the new range, and `BuildProtocolErrorString` renders both, so `ctsSocketState` and `ctsConfig` handle either engine. `ctsIOPatternProtocolPolicy.hpp` no longer includes `ctsIOPattern.h` | Legacy `ctsIoPatternError`, MAXINT-1..MAXINT-3 and text ("ErrorNotAllDataTransferred"...). A short connection ID and a 0-byte transfer both become TooFew. Unchanged | Intentional difference (user-approved 2026-12-12; plan row "Restore the template's own protocol error codes"). Still shared: the CompletedTask result enum (`ctsTraffic::ctsIoPatternError`: NoError, TooManyBytes, TooFewBytes, CorruptedBytes...) from `ctsIOPatternState.hpp`, so the template is not yet independent of that header. The enum now also carries `TooFewBytesNoData` and `NoConnectionGuid` (appended, legacy never produces them; legacy values and outcomes unchanged), so `UpdateLastPatternError` maps each value directly to its status code with no out-parameter; the public `CompletedTask` still reports both new values to its callers as `TooFewBytes`. Tests: the lockstep differentials compare legacy codes to the mapped template codes |
| Pacing overflow (LEG) | Template only (2026-12-12, revised 2026-12-13): the template Throttle policy uses plain `int64_t` arithmetic with no run-time checks. Instead of saturating at run time, `ctsConfig.cpp` rejects, with `-PatternEngine:template`, any `-RateLimit` (or either end of a range) above `c_templateMaxBytesPerSecond` = 2^40 = 1,099,511,627,776 bytes/second, with an `invalid_argument` naming `-RateLimit` and the cap. Together with the 1-hour send delay ceiling (period at most 3,600,000 ms) this makes every product in `ctsIOPatternRateLimitPolicy.hpp` overflow free (the invariants are in the policy's comment block; `rate * elapsed / 1000` stays below 2^63 for about 266 years of elapsed time at the cap). The saturating helpers are removed. Normal rates and delays, the unpaced zero budget and legacy are unchanged | Legacy accepts any rate; its `int64_t` arithmetic has signed overflow (undefined behavior, colloquially "wraps") for extreme rates after an idle gap | Intentional difference; legacy is unchanged. Burst and DontThrottle are unchanged |
| Send delay ceiling (LEG) | Template only (2026-12-12, config time, `ctsConfig.cpp`, constant `c_templateMaxSendDelayMs` = 3,600,000 ms): with `-PatternEngine:template`, `-BurstDelay` greater than 1 hour is rejected, and `-RateLimit` (TCP) is rejected when the worst-case delay of one send exceeds 1 hour: `ceil(max -buffer / budgetPerQuantum) * -RateLimitPeriod`, with `budgetPerQuantum = lowest -RateLimit * period / 1000` (the low end of a range); a budget of 0 stays unpaced and is not rejected. Nothing is clamped at run time; the 2^40 rate cap (row above) and this ceiling are what keep the Throttle arithmetic overflow free | Legacy accepts any `-BurstDelay` and `-RateLimit` | Intentional difference; legacy is unchanged (`invalid_argument` only for the template engine) |
| Multiple pended receives with `-Verify:data` (PP11) | Template only (2026-12-12): `-PrePostRecvs` greater than 1 is allowed with `-Verify:data` when `-PatternEngine:template` is selected (`ctsConfig.cpp`). The verification policy registers each posted receive (`RegisterReceive`, called from `NextPayloadTask`) and resolves completions in posting order against the actual running stream offset, so partial receives and out-of-order IOCP completion verify correctly. A receive that completes before an earlier one is held and verified when the earlier receives complete; its bytes are not copied: it keeps its receive slot leased until it is resolved (verified, `SkipReceive`d or abandoned), and the pending entry holds only key/length/bytes/completed (a fixed-capacity ring allocated at construction; overflow is a `CTS_FAIL_FAST_IF_MSG`). A failed or canceled receive resolves as 0 bytes (`SkipReceive`). With `-Verify:data` and `-MsgWaitAll` off the template engine allocates (and under RIO registers) 2 x `-PrePostRecvs` receive slots in one shared pool at construction; without verify it keeps `-PrePostRecvs`. When no slot is free the engine posts fewer than `-PrePostRecvs` receives (`AcquireDataBuffer` returns nullopt; no fail-fast), and the `CompleteIo` that resolves held receives returns `ContinueIo`, so every executor's `InitiateIo` loop (IOCP, ReadWrite, RIO) catches back up to `-PrePostRecvs`. The oldest unresolved receive is always in flight (a held one has an earlier unfinished one), so its completion always arrives: no deadlock. `task.m_expectedPatternOffset` is the prediction assuming all earlier receives complete in full; it is informational. Corruption found when held completions drain fails the connection (U8), unless the connection has already failed: then the first recorded error is kept. When the engine records a failure (any `CompleteIo`), the verification policy abandons (`Abandon`) every pending and held receive without verifying it (held slots are returned at once; receives still in flight return theirs when they complete), so a receive that never completes cannot leave later ones pending, and later completions of those receives are accepted unverified. Memory: receive buffers = max buffer size x `-PrePostRecvs` x 2 only with `-Verify:data` and `-MsgWaitAll` off (the queued policy; with `-MsgWaitAll` the WaitAll policy keeps `-PrePostRecvs`; e.g. `-Buffer:1048576 -PrePostRecvs:8 -Verify:data -MsgWaitAll:off` = 16 MB); no allocation after construction | One running offset; `-PrePostRecvs` greater than 1 requires `-Verify:connection` (error otherwise), and legacy keeps that restriction | Intentional (design revised 2026-12-13: slot lease instead of copy-on-reorder, 2N pool). Depth 1 behaves as before apart from the doubled pool with `-Verify:data` |
| `-MsgWaitAll` verification policy (template only, 2026-12-13) | Template engine with `-Verify:data`: when `-MsgWaitAll` is on (explicitly, or by the template default: on only with `-Verify:data`, `-PrePostRecvs` greater than 1 and an io function other than `-io:ReadWriteFile`; otherwise off, and an explicit value is always honored; see the next row) the factory selects `ctsIoPatternVerifyDataWaitAll`: the offset is stamped at post time (running posted total mod 0x10000), each completion is verified at once against its stamped offset in any completion order; no pending queue, no held state, the slot is released at completion, the pool stays `-PrePostRecvs` (no doubling). A completion shorter than its posted length (end of stream, failure) is verified for the bytes it has (nothing arrives after it); a zero-byte completion verifies trivially; after the engine fails, `Abandon` makes later completions accepted unverified. With `-MsgWaitAll:off` the queued policy (PP11 row) applies. Receive buffers = max buffer size x `-PrePostRecvs` (x 2 only for the queued policy) | Legacy verifies one receive at a time | Intentional |
| `-MsgWaitAll:on` with `-io:ReadWriteFile` (template only, 2026-12-13) | `-PatternEngine:template` rejects the combination at the command line (`ctsConfig.cpp`, checked after all arguments are parsed, so argument order does not matter) with `std::invalid_argument` naming `-MsgWaitAll` and `ReadWriteFile`: `ReadFile` cannot pass MSG_WAITALL (honored only by `ctsSendRecvIocp.cpp` and `ctsRioIocp.cpp`). Template always honors an explicit `-MsgWaitAll:on` or `:off` for payload receives. When `-MsgWaitAll` is not specified, the template payload default (`ApplyMsgWaitAllDefault` in `ctsConfig.cpp`, run after `-Verify`, `-io` and `-PrePostRecvs` are parsed, so argument order does not matter) is off, except on when ALL of: `-Verify:data`, `-PrePostRecvs` greater than 1, and an IO function that can pass the flag (not `-io:ReadWriteFile`); the on default avoids the 2 x `-PrePostRecvs` pool of the queued policy. With `-io:ReadWriteFile`, `-Verify:data` and `-PrePostRecvs` greater than 1 the default is off (queued policy, 2N pool) and the banner says `(MsgWaitAll defaulted off: ReadFile cannot pass MSG_WAITALL)`. Fixed-size TCP control receives request wait-all independently of this option on IOCP and RIO; see the [wire protocol](ctsTraffic_WireProtocol.md). | Legacy accepts `-MsgWaitAll:on` with `-io:ReadWriteFile` silently, and always forces the flag on (even after `-MsgWaitAll:off`, a pre-existing quirk of `ParseForMsgWaitAll`, and with no verify or receive-depth condition); `ReadFile` ignores it. Legacy unchanged, so its default differs from the template's; cross-engine comparisons must give `-MsgWaitAll` explicitly | Intentional; the user may decide to extend the rejection to legacy |
| Start-of-test banner and help for receive memory (template, 2026-12-13) | With TCP and `-PrePostRecvs` greater than 1 the settings banner prints `receive buffers per connection: <bytes> (= max buffer size x PrePostRecvs [x 2: -Verify:data with MsgWaitAll off])` and the verification policy in effect (legacy, none, MsgWaitAll, or queued). The bytes use `ctsIoPatternReceivePoolSlots` (`ctsIOPatternInterface.h`), the function the engine allocates with, applied to the Pattern policy's slot count (Push client and Pull server 0, PushPull 1, otherwise `-PrePostRecvs`) so the figure matches the allocation. Help text for `-PrePostRecvs`, `-Verify` and `-MsgWaitAll` states the memory impact and the ReadWriteFile rule | Banner did not report it | Visibility only; no behavior change |
| Statistics end/start bookkeeping (PP10, template, 2026-12-13) | The template engine no longer calls `EndStatistics` from its destructor (the statistics are a member destroyed with it, so the call was unobservable) and no longer keeps an `m_started` flag (`SetConditionally` keeps the first start). Unchanged: the stage ends in `InitiateIo` (SendCompletion, RecvCompletion, GracefulShutdown, HardShutdown, RequestFin), the end in `CompleteIo` on completion or failure, and the end in `PrintTcpInfo`; first end wins | Legacy keeps the destructor call and `m_started` | No observable behavior change |
| Post-parity decisions PP1-PP9, PP12-PP14 (template, 2026-12-13) | PP1/PP2: `ctsIoPatternInterface::SetParent` and `RegisterCallback` were initially non-pure no-ops (subsequently made pure virtual `= 0` along with `ClearCallback`, `StopUnderLock`, and `DrainShutdown` so new engines and test fakes implement them explicitly; template TCP provides explicit empty overrides and still stores no parent or callback, legacy overrides unchanged). PP3: `GetRioBufferIdCount` stays `size_t`. PP4-PP6: the sampling and connection-ID order stay, as invariants. PP7: `wasMoreIo` stays the protocol state at completion. PP8: a failed Recv after completion still runs `CompletedTask`, which releases its in-flight bytes. PP9: the process-wide `TcpStatusDetails` counters keep counting control bytes (status output unchanged). PP12: the Duplex `MAXLONG` per-IO cap stays. PP13: the shared-buffer and RIO send-ID formulas stay (shared by both engines). PP14: the exact legacy rate algorithm stays | Legacy unchanged | PP1/PP2 are no observable change (the template's methods were stores that nothing read); every other item is a kept decision with no behavior change |
| Zero-byte success (Q24) | Template TCP and UDP only (2026-12-13): a connection that completes successfully with zero bytes transferred is reported as a failure, and an earlier error always wins. TCP: the success recording in `ctsIOPatternTcp.h` calls `UpdateLastPatternError(TooFewBytesNoData)` (reported as `c_statusErrorNoDataTransferred`, callers see TooFewBytes) when the statistics hold no bytes. UDP: `ctsIoPatternUdpStatus::UpdateResult` records `c_statusErrorNotAllDataTransferred` for a success with no bytes (bytes are the server's confirmed totals or the recorded statistics). No configuration has a legitimate zero-byte transfer (Q24), so nothing valid is affected | Legacy's `PrintStatistics` check never takes effect, and zero-byte success is unreachable through config | Intentional difference (user-decided 2026-12-13); legacy unchanged. Tests: `Q24_*` in `ctsIOPatternTcpUnitTest`, `ZeroByteSuccessIsReportedAsNotAllDataTransferred` in `ctsIOPatternUdpEngineUnitTest` |
| Running versus success | `GetLastError()` returns 0 while unset (:242-250) | `MAXINT` = running | Resolved 2026-12-09 (batch 2d, U1): `MAXINT` while running, 0 on success (see §7, §10) |
| ID failure | NoConnectionGuid (:365) | TooFewBytes / `NotAllDataTransferred` | Resolved 2026-12-09 (batch 2d, U1) with legacy's TooFewBytes; superseded 2026-12-12 by the ERR row (NoConnectionGuid) |
| TCP zero-byte with total 0 | ZeroByteXfer (:557, :660) | TooFewBytes | Resolved 2026-12-09 (batch 2d, U1) with TooFewBytes; superseded 2026-12-12 by the ERR row (NoDataTransferred) |
| Client "DONE" check | Length only; no content comparison | `memcmp` with "DONE" (`ctsIOPatternState.hpp:440` at `89603a9`) | Resolved 2026-12-09 (batch 2e): the policy checks the length, then the content, with legacy `c_completionMessage`; both failures report TooFewBytes (see §10) |
| Server reset in RequestFin | Sets CompletedTransfer inside `UpdateErrorPerProtocol` (:422-440 at `c0db247`) | NoError, then `CompletedTask` | Resolved 2026-12-09 (batch 2e, U7): the draft's transition is kept and the policy also records success (last error 0) at the reset, so the engine does not call `CompletedTask` for the FIN request (`ctsIOPattern.cpp:453-458` at `89603a9`). The observed outcome matches legacy: completed, last error 0, no further IO, no fail-fast. A failed FIN request cannot report bytes (T5b, decided 2026-12-09; §14): a FIN is by definition a successful zero-byte recv, and a reset, abort or timeout is a failed recv that reports 0 bytes, so legacy's nonzero-bytes TooManyBytes branch is unreachable on this path |
| Pended clearing | Cleared on any completion (:346 at `c0db247`) | Cleared only on the specific transitions | Not a behavior difference (2026-12-09, U7): legacy sets the flag only in states whose completion either transitions or ends the transfer, and a completed or failed state returns NoIo whichever way the flag is set, so the issued IO is the same. The draft's placement is kept |
| Role selection | `GetNextPatternType` read `ctsConfig::IsListening()` at runtime | Reads `ctsConfig::IsListening()` at runtime (`ctsIOPatternState.hpp:184`, `:279`, `:382` at `89603a9`) | Decided Q6, implemented 2026-12-09 (batch 2e): the TCP tag fixes the role at compile time, including the first task; a `static_assert` rejects other tags. Same IO as legacy once the batch 5 factory picks the tag from `IsListening()` at construction |
| Failing `CompletedTask` result | The state became failed only through `UpdateLastError`, which does nothing once the last error is no longer `MAXINT` | Every failing return sets ErrorIoFailed directly (`ctsIOPatternState.hpp:317`, `:369`, `:404`, `:437`, `:445`, `:473`, `:501` at `89603a9`) | Resolved 2026-12-09 (batch 2e, U7): a failing `CompletedTask` result always ends the transfer: `UpdateLastPatternError`, which `CompletedTask` calls with every result, sets the failed state for TooFewBytes, TooManyBytes or CorruptedBytes (including a failed connection ID) before recording the error. For TooFewBytes and TooManyBytes, after a caller has already recorded success (`UpdateLastError(0)` while running, which legacy allows) the policy reports completed and issues no more IO, as legacy does (see §10). CorruptedBytes is a deliberate difference (next row) |
| CorruptedBytes | Recorded through `UpdateLastError`, so ignored once success or an error is recorded | `UpdateLastPatternError(CorruptedBytes)` calls `UpdateLastError(c_statusErrorDataDidNotMatchBitPattern)` (`ctsIOPattern.h:371-372` at `89603a9`), which changes nothing unless the last error is still running (`:344-347`) | Accepted difference, decided 2026-12-09 (U8): CorruptedBytes always fails the connection immediately and takes precedence over every other result: in any state the policy moves to ErrorIoFailed, clears the pended flag, and records `c_statusErrorDataDidNotMatchBitPattern`, replacing a recorded success or any earlier error. As a consequence, after CorruptedBytes in CompletedTransfer a later completion returns ErrorIoFailed, where legacy fails fast on the invalid state (`ctsIOPatternState.hpp:414`, `:487` at `89603a9`); no milestone 1 code produces this. The engine's TCP buffer-verification path is batch 4 (refactor plan, Deferred from batch 2) |
| UDP start state | Initialized, then connection-GUID states | MoreIo | Removed from the template in batch 2c; not in milestone 1 (Q7, U2). |
| UDP completion | Sets CompletedTransfer; adds TooManyBytes | Returns success without a state change | Removed from the template in batch 2c; not in milestone 1 (Q7, U2). |
| ISB, burst | Absent | In state/base | Burst resolved 2026-12-09 (U5): `ctsIOPatternRateLimitPolicy<ctsIOPatternRateLimitBurst>` (batch 2b, commit `c91e526`) matched legacy on the scripted differential cases (see §10); the offset is now an intentional difference (next row). ISB is implemented in the Pattern policy (batch 3+4) with the legacy initial value and the strict `ISB > backlog` test; an update triggers no IO (Q8, decided 2026-12-10). |
| Burst offset (U5-fix) | Template snapshots BurstCount N and BurstDelay at construction. Each payload send decrements the counter; a send that finds it at 0 carries BurstDelay and re-arms it to N−1. Delayed sends are N+1, 2N+1, 3N+1… The first burst has N sends, and with N = 1 the first send is not delayed. | Re-arms from the live count and delays the send that brings the counter to 0 (`ctsIOPattern.cpp:657-674`), so the delayed sends are N, 2N, 3N… for a fixed N. The first burst has N−1 sends and with N = 1 every send, including the first, is delayed. | Intentional (U5). The delay starts when the delayed send is requested in both engines. Differential tests change the configured count after construction and assert each engine's offset sequence. |
| Send backlog on partial send (P4) | Implemented (batch 3+4) | Push/Pull/Duplex reduce the backlog by completed bytes (`ctsIOPattern.cpp:831`, `:884`, `:1074`), which can stall with no IO outstanding (P3, §3) | Intentional difference, decided 2026-12-10 (Q4c): the template reduces the backlog by the task's issued length; batch 3+4 tests show the template keeps issuing where legacy stalls. Parity comparisons exclude partial-send scenarios |
| Rate algorithm | Resets the quantum to now; computes a new start from bytes sent (`ctsIOPatternRateLimitPolicy.hpp:70-115`) | Carry-forward with quantum skipping (`ctsIOPattern.cpp:589-656`) | Resolved 2026-12-08 (Q1): the draft was rewritten to the legacy algorithm; it matches legacy on the scripted differential cases (see §10) |
| Zero-byte success in `PrintStatistics` (V2E-6) | Batch 3+4: no rewrite; the engine only prints | Calls `UpdateLastPatternError(TooFewBytes)` when the last error is 0 and no bytes moved (`ctsIOPattern.h`, `ctsIoPatternStatistics::PrintStatistics`), which never changes the reported result because `UpdateLastError` ignores calls once the last error is no longer running (P5) | Decided in batch 3+4 (U7): omitted. Mirroring it would move the template's protocol to ErrorIoFailed (its last error stays 0), a state change legacy never makes, and would alter routing of later completions. Tests show printing leaves the protocol state and later completion results unchanged |
| RIO send-ID exhaustion | Batch 3+4: returns an empty task (`m_trackIo` false) and changes nothing else; PushPull keeps its pending IO | `CreateTrackedTask` returns a `None` task with `m_trackIo` true (`ctsIOPattern.cpp` `CreateNewTask`); PushPull has already cleared `m_ioNeeded` | Intentional (batch 3+4). Both engines issue no IO. Unreachable for PushPull, which has one IO in flight and at least one send ID. Confirmed 2026-12-12 (batch 5+6): the tracked flag has no observable effect, because the executors stop at a `None` task without completing it, and `m_bufferLength` is 0, so the protocol's in-flight byte count (`NotifyNextTask`) is unchanged either way; no behavior change made |
| Buffer policy | Batch 1 replaced the four empty specializations with `ctsIoPatternBufferPolicy<ReceiveStorage, Registration>` and added `ctsIOPatternVerificationPolicy.hpp` (§9.3-§9.4) | Full implementation | — |

---

## 12. Required failure cases and safety properties (for the implementer and the independent test author)

1. Every issued task completes exactly once, and every lease returns, on
   success, error, abort and inline failure. The engine can meet this only if
   the IO executor returns every task through `CompleteIo`. Before stage E
   the SendRecv executor did not when `SetTimer` threw (P1b), and could lose
   a delayed task when the single timer slot was overwritten (P1). Stage E
   repaired both, **outside the policy batches**, in a separate tested commit
   before batch 5 (Q4a, Q4b, decided 2026-12-10).
2. The template does not add new ways to return `None` with 0 outstanding IO
   while running (P3 must not get worse). Legacy itself reaches that state
   through P4 (§3); the template corrects P4 (Q4c, decided 2026-12-10).
   Parity comparisons need not reproduce the stall.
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

Coverage limits (recorded 2026-12-09 at the close of batch 2): the fail-fast
checks in legacy `ctsIoPatternState` (invalid state in `GetNextPatternType`
and in the server and client `CompletedTask` switches, `ctsIOPatternState.hpp:242`,
`:414`, `:487` at `89603a9`) and their template equivalents, including a late
Recv completion after CompletedTransfer (Q5, U3), are not unit-tested: the
test projects have no isolated-subprocess or death-test harness. Only the
routing that reaches them is tested.

---

## 13. Pre-existing legacy issues (not to be fixed in the refactor without a decision)

Batch 2 (2026-12-09) left P1 and P1b unchanged. Decided 2026-12-10: stage E
repairs P1 and P1b in the shared SendRecv executor and implements pacing in
the ReadWrite and RIO executors (P2), before batch 5, so these fixes also
change legacy behavior (Q2, Q4a, Q4b). The template corrects P4 (Q4c).
Stage E status: P1, P1b and P2 repaired. Decided 2026-12-10 by the user (D1,
§14): both engines hold further Sends while a delayed Send is outstanding;
this also changes legacy.

- **P1. Repaired in stage E (Q4a):** `ctsSocket::SetTimer` never overwrites
  a pending task: a second one throws, and D1 keeps the depth at one
  (§5 Timers). Before the repair, the `SetTimer` single slot
  could be overwritten. Scenario: rate limit
  with `PrePostSends ≥ 2`, or ISB mode, or Duplex, or variable buffer sizes.
  Two delayed sends could be scheduled while one was pending. One task was
  lost, so the IO count was never released and the connection hung
  (`ctsSocket.cpp:335-351`, `ctsSendRecvIocp.cpp:378-386` at `1def821`).
  Stage E's runtime script case R4 (iocp, Duplex, rate limit on both sides,
  `-PrePostSends:2`) hung at `1def821` in Debug and passes after stage E.
- **P1b. Repaired in stage E (Q4b):** the SendRecv executor now returns the
  task through `CompleteIo` when `SetTimer` throws. Before the repair, the IO
  reference taken for the task was released but the initiated task was never
  returned through `CompleteIo`. Tracked bytes and leases leaked, and the
  loop continued (`ctsSendRecvIocp.cpp:378-408` at `1def821`). This is a
  separate defect from P1.
- **P2. Repaired in stage E (Q2):** ReadWrite and RIO now honor pacing
  delays (§6). Before, they ignored them, and configuration accepted rate or
  burst with them.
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
- **P12.** On Win32 builds `size_t` is 32 bits. Private receive storage is sized
  as max buffer size × receive count, which can wrap (legacy
  `ctsIOPattern.cpp:158`; the buffer policy `ctsIOPatternBufferPolicy.hpp:103`, with slot addresses at `:359`).
  `-buffer` has no upper bound (`ctsConfig.cpp:1702`, `:4690`). For UDP the max
  buffer size is the frame size (`ctsConfig.cpp:3341-3345`), which is bounded
  only by 32 bits (`ctsConfig.h:343-350`). It is reachable only with private
  storage and many receive slots. TCP legacy cannot get there: verification forces
  private storage and limits `PrePostRecvs` to 1, and turning verification
  off selects shared storage (`ctsConfig.cpp:148-150`, `:2517-2526`, `:3376-3385`,
  `:3440-3445`). The template engine can: `-Verify:data` with `-PrePostRecvs` allows private
  storage and a 2 x `PrePostRecvs` pool. The template buffer policy therefore computes
  max buffer size x slot count in 64 bits (`PrivateReceiveBytes`) and throws `std::bad_alloc`
  when it exceeds `SIZE_MAX` (a Win32 concern only; `ReceivePoolSize` in `ctsIOPatternTcp.h`
  likewise rejects a slot count above 32 bits). Legacy UDP client path can reach it. It always uses
  private storage with `PrePostRecvs` receive slots
  (`ctsIOPatternMediaStream.cpp:53-54`, `ctsConfig.cpp:3379-3385`). If UDP moves
  to the template engine, add a 64-bit size check in the buffer policy's
  `ValidateSharedBuffers` before allocating. *Inference; runtime-unproven.*

---

## 14. Open decisions / product questions

- **Q1. Decided 2026-12-08:** the template reproduces the legacy rate
  algorithm exactly, including its quirks (signed rates, a budget of 0 or
  less means unpaced). Legacy code is not modified; the rewritten
  `ctsIOPatternRateLimitPolicy.hpp` is checked against it by differential
  unit tests that compile the unchanged legacy `ctsIOPattern.cpp` as the
  oracle (17 scripted cases; 64/64 tests pass in Debug and Release x64; see
  §10).
- **Q2. Decided 2026-12-10:** implement pacing in the ReadWrite and RIO
  executors (P2). The executors are shared, so legacy gains the pacing too.
  This is stage E in the refactor plan, a separately tested change before
  batch 5; rate/burst parity then covers all three TCP IO models.
  Implemented in stage E.
- **Q3. Decided 2026-12-06:** map internal errors (NoConnectionGuid,
  ZeroByteXfer and the draft MAXUINT values) to the existing legacy codes and
  text at the engine boundary; no new external codes. Refined 2026-12-09 by
  U1: there is no boundary mapping; the policy uses the legacy codes directly.
- **Q4.** Legacy defects, as separate decision items:
  - **Q4a (P1, timer-slot overwrite). Decided 2026-12-10:** repair it in the
    shared SendRecv executor in stage E, a separately tested commit before
    batch 5. The repair also changes legacy behavior (a lost delayed task
    no longer hangs the connection). Implemented in stage E: `ctsSocket`
    never overwrites a pending task; a second `SetTimer` throws, and D1
    bounds the depth at one (§5 Timers).
  - **Q4b (P1b, `SetTimer` exception leak). Decided 2026-12-10:** repaired
    with Q4a in stage E; the repair returns the task through `CompleteIo`.
    Implemented in stage E.
  - **D1 (send order behind a delayed send). Decided 2026-12-10 by the
    user:** once `InitiateIo` has returned a Send with
    `m_timeOffsetMilliseconds > 0`, the pattern returns no further Send until
    that Send completes through `CompleteIo` (any status); Receives may still
    be returned. Reason: a Send issued while an earlier one waits on its
    timer would reach the peer first and break byte-stream order, so data
    verification would fail (stage E's runtime script case R4 reported a
    data mismatch in Release at `1def821`). Implemented identically in legacy `ctsIoPattern` and the
    template `ctsIoPatternTcp` (stage E), so the lockstep differential still
    matches. Changes legacy: tests that issue several Sends behind an
    uncompleted delayed Send now see `None`.
  - **Q4c (P3/P4, backlog reduced by completed bytes). Decided 2026-12-10:**
    the template Pattern policy corrects it: a completed send reduces the
    send backlog by the task's issued length. Separately tested, and recorded
    as an intentional difference in §11; legacy is unchanged. Parity
    comparisons need not reproduce the stall.
- **Q5. Decided 2026-12-08:** after CompletedTransfer, the template fails
  fast like legacy on any further completion.
- **Q6. Decided 2026-12-08:** role selection is compile-time specialization
  per role (as the draft does). Behavior must match legacy, and the factory
  picks the role from `IsListening()` at construction.
- **Q7.** The first milestone was TCP-first; UDP was historically selectable via `-PatternEngine:template`. The template is now the only runtime engine and the selection option is removed. The common interface carries out-of-band callbacks, Abort and FatalAbort.
- **U1. Decided 2026-12-09:** the template Protocol policy uses the legacy
  error codes directly (legacy `ctsIoPatternError`, values and text, from
  `ctsIOPattern.h`); this replaces Q3's "map at the engine boundary", and the
  policy keeps no richer internal error enum. NoConnectionGuid and
  ZeroByteXfer report TooFewBytes, as legacy does. Implemented in batch 2d.
  Restoring the template's own codes later is tracked in the refactor plan's
  "Subsequent product work and decisions" table.
- **U2. Decided 2026-12-09:** batch 2 removes the draft's UDP specialization
  of the Protocol policy and its unit tests for the TCP-first milestone (Q7).
  The proposed legacy-aligned specialization is superseded by separate template
  UDP client and server engines in the [UDP engine plan](ctsIoPatternT_RefactorPlan.md#udp-engine-plan).
- **U3. Decided 2026-12-09:** completions that arrive after CompletedTransfer
  are handled exactly as legacy handles them. Refines Q5: legacy fails fast
  only where such a completion reaches `CompletedTask`; a failed control
  completion or a failed payload Send after the transfer completes only
  reaches `UpdateLastError`, which keeps the recorded result, and does not
  fail fast.
- **U4. Decided 2026-12-09:** the template draws the rate sample
  (`GetTcpBytesPerSecond`) once per pattern even when it does not throttle,
  as legacy does, so a rate range consumes the same random values. The burst
  policy draws it (batch 2b); the no-pacing policy does not yet, and the
  factory that chooses between them is batch 5.
- **U5. Decided 2026-12-09:** burst pacing matches legacy now: the send that
  brings the counter to 0 is itself delayed, so with BurstCount N the delayed
  sends are N, 2N, 3N… A later template-only fix is tracked in the refactor
  plan's "Subsequent product work and decisions" table.
- **U6. Decided 2026-12-09:** burst stays under the
  `ctsIOPatternRateLimitPolicy` template, as the
  `ctsIOPatternRateLimitBurst` specialization.
- **U7. Decided 2026-12-09:** the template policies must match legacy's
  observed behavior, not its implementation. Observed behavior is which IO
  tasks are issued and when, the bytes, the last error and status values,
  completion (`IsCompleted`), and fail-fast. Internal state names and where
  flags are set are not observed. The draft's design is the baseline: a
  change is made only where a test scenario shows an observable difference
  from legacy, and is expressed in terms of the policy's own contract
  (tracking when more IO is needed, tracking failures, handling the end of
  the connection), not by copying legacy's code.
- **T5b. Decided 2026-12-09:** a failed FIN request cannot report bytes. A
  FIN is by definition a successful zero-byte recv, and a reset, abort or
  timeout is a failed recv that reports 0 bytes, so no test or API change
  covers a failed FIN completion with bytes (see §11, Server reset in
  RequestFin).
- **U8. Decided 2026-12-09:** corrupted data always ends the connection with
  an immediate failure. The template Protocol policy's
  `UpdateLastPatternError(CorruptedBytes)` moves to ErrorIoFailed in any
  state, clears the pended flag, and records
  `c_statusErrorDataDidNotMatchBitPattern`. It takes precedence over every
  other result: it replaces a recorded success or any earlier error. This
  deliberately differs from legacy, which ignores the corruption once any
  result is recorded (§11, CorruptedBytes). Batch 4 routes the engine's
  buffer-verification failure so that it always surfaces this code,
  whatever was recorded before.
- **Q8. Decided 2026-12-10:** no. As in legacy, an ISB notification only
  updates the stored value and does not trigger IO.
- **Q9.** Should the IOCP executors stop allocating and freeing a
  `ctThreadIocpCallbackInfo` (OVERLAPPED plus `std::function`) for every IO
  (§9.9)? Options include reusing the OVERLAPPED of an IO that just completed
  for the next request on the same socket, or a fixed per-socket pool. This is
  an executor change affecting both engines; measure before deciding.
- **Q10.** Should the RIO send pool find a returned buffer ID without a
  binary search? `ReturnSendId` in `ctsIOPatternBufferPolicy.hpp` runs a
  `lower_bound` over the sorted pool on every RIO send return (`:602` calls
  `Find`, `:415-424`; `lower_bound` at `:418`; the pool is sorted at `:121`
  and `:400-407`). In automatic ISB mode the pool holds
  16 MB / minimum buffer size + 1 IDs, so a search takes up to 9 comparisons
  for 257 IDs at the 64 KB default and 15 for 16,385 IDs at 1 KB, with
  data-dependent branches. A positive `-PrePostSends` bounds the pool directly. Reading
  the Release x64 disassembly suggests this costs more than all of a RIO
  send's checks combined (an estimate, not a measurement). Options include
  carrying the pool index in the task, or a pre-sized hash map. Measure
  before deciding.

UDP questions (legacy evidence in §8 "Detailed legacy UDP behavior"; none is
decided; the UDP engine reproduces legacy until each is decided):

- **Q11.** *(Decided 2026-12-13: stale.)* No UDP code sends or parses DONE or
  RESEND (the DONE message is TCP's, `ctsIOPatternState.hpp:26`). The stale
  UDP comments in `ctsIOPattern.h` were deleted; the engine implements only
  START.
- **Q12.** *(Decided 2026-12-13: intended config behavior change.)* The
  minimum UDP frame size is 40 bytes: it holds the 39-byte connection-ID
  datagram and the 26-byte data header plus payload. Legacy's second check
  required only 20; it is now 40, so 20..39 are rejected at config for the
  legacy engine (the only engine that can run UDP) and any later UDP engine.
  The frame size is only ever derived from `-BitsPerSecond`, `-FrameRate` and
  `-StreamLength`. Tests:
  `MediaStream_FrameSizeMinimumIs40BytesForBothRoles` (39 rejected, 40 accepted,
  client and server).
- **Q13.** *(Decided 2026-12-13: no rate or burst in the UDP engine.)* Legacy
  applies `-RateLimit`/`-BurstCount` in `CreateNewTask` (`ctsIOPattern.cpp:571`),
  but the config rejects both for UDP (`ctsConfig.cpp:1219`, `:1958`), so they
  are unreachable, and the server unconditionally overwrites the base's
  `m_timeOffsetMilliseconds` (`ctsIOPattern.cpp:~1174`). Latent legacy hazard,
  unreachable for UDP: `m_delayedSendPending` set by the base would never clear
  if the overwritten offset were not positive. The UDP server engine sets the
  frame offset only.
- **Q14.** *(Decided 2026-12-13.)* The global `TcpStatusDetails` counts UDP
  bytes (P8). The UDP engines do not touch it. User-visible in status output.
- **Q15.** `GetQueryPerfCounterFromTask` and `GetQueryPerfFrequencyFromTask`
  read at the sequence-number offset, and `GetProtocolHeaderFromTask` ignores
  `m_bufferOffset`. Nothing calls the first two. Default: the UDP framing
  policy uses the correct offsets and a unit test pins the layout.
- **Q16.** Time in flight multiplies a double by the literal `1000.0f`. The
  literal is exactly representable, so the result equals double arithmetic;
  the order (multiply, then divide, per frame) is what matters. Default:
  reproduce the order in the frame accounting policy for jitter-log parity.
  Also: the first frame is captured only after a complete frame renders, and
  time in flight is computed only when the head and the first frame both have
  a nonzero receiver QPF (`ctsIOPatternMediaStream.cpp:~360`).
- **Q17.** A zero-byte receive after finish is NoError "TODO verify
  non-loopback". Default: reproduce.
- **Q18.** A send error mid-frame is recorded and the loop continues.
  Default: reproduce.
- **Q19.** START pairing is last-in first-out. Default: reproduce (executor
  detail, outside the pattern engine).
- **Q20.** The client destructor can race a re-arming timer (P6). The UDP
  engine closes this by design: timer cancellation sets a stop flag under the
  pattern lock before waiting, and callbacks check it. Default: yes.
- **Q21.** The listener's non-START `FAIL_FAST` branch is unreachable because
  `Extract` throws first. Default: out of scope.
- **Q22.** *(Decided 2026-12-13: intended difference from legacy.)* Legacy
  defect, source-verified: the sender writes the 5-buffer layout (flag at 0,
  sequence number at 2, QPC at 10, QPF at 18:
  `ctsMediaStreamProtocol.hpp:228-241`), but the legacy client reads QPC and
  QPF at offsets 8 and 16 (`ctsIOPatternMediaStream.cpp:~222-223`). The values
  it stores are shifted by two bytes, so legacy's sender-side time in flight
  and jitter log are wrong. The UDP framing policy decodes 10 and 18, so
  the template jitter log differs from legacy's. Tests:
  `LegacySenderHeaderDecodesWithTheNewFraming` (layout) and
  `JitterUsesTheSenderTimestampsTheLegacySenderWrites` (a known 20 ms jitter).
  The lockstep differential compares those two fields separately.
- **Q23.** *(Decided 2026-12-13: reproduce.)* The server numbers frames from 1 (`m_currentFrame{1}`,
  `ctsIOPattern.h:605`), so the first frame's offset is one frame period
  (`ctsIOPattern.cpp:1174-1177`) and the stream is one period late.
  `ctsIoPatternUdpServerSchedule::FrameOffsetMs` takes the legacy frame number.
- **Q24.** *(Decided 2026-12-13: intended difference in the template engines; legacy unchanged.)*
  Legacy `PrintStatistics` (`ctsIOPattern.h:412-418`, in the statistics base
  shared by TCP and UDP) rewrites a zero-byte success to `TooFewBytes` through
  `UpdateLastPatternError`, but `UpdateLastError` ignores updates once the
  status is no longer running (`:310`), and a success has already stored 0. The
  rewrite never takes effect, so a zero-byte success would print as success. In
  practice it is unreachable in legacy: the TCP state machine fails a premature
  zero-byte completion with TooFewBytes (`ctsIOPatternState.hpp:369-374`),
  config rejects `-transfer:0` and ranges whose low end is 0
  (`ctsConfig.cpp:1869`), and a UDP frame is at least 40 bytes (Q12). No
  configuration has a legitimate zero-byte transfer. The template engines add
  a net: a connection that completes successfully with zero bytes transferred
  is a failure (see the §11 row "Zero-byte success (Q24)").
- **Q25.** *(Design requirement.)* The UDP engines rely on the socket lock the
  way the TCP engine does. Every call from the executors and from
  `ctsSocket` arrives with the lock held (`ctsSocket::AcquireSocketLock`, the
  `m_lock` guard). The UDP client's two timer callbacks run on timer threads,
  take the lock through `Services::AcquireSocketLock` with the
  weak parent stored by `SetParent`, and proceed with an empty guard when the
  parent has expired (as legacy, `ctsIOPattern.cpp:808-818`). The server has no
  timers. Legacy avoids the timer-versus-destructor deadlock by construction:
  the pattern is destroyed only in `~ctsSocket` (`ctsSocket.cpp:65`), after the
  weak parent has expired, so timers never wait on a live lock. The new engine's
  destructor cancels its timers and waits for running callbacks (Q20), so a
  callback waiting for the socket lock while the destructor runs under that
  lock would deadlock. Hookup must guarantee that the engine is destroyed
  outside the socket lock (preferably from `~ctsSocket`, as legacy), or use a
  timer cancel that does not block the calling thread. **Superseded (OW-33b):** resolved by the
  `StopUnderLock()` (under `m_lock`, timers `DisarmPermanently()`) / `DrainShutdown()` (outside it, timers
  `CancelAndWait()`) pair that `ctsSocket` drives; the engine is destroyed only after the drain.
- **Q26.** Legacy verified payloads with `ComparePatternBytes`
  (`ctsConfig`-dependent). The UDP client engine compares `bytes - 26`
  payload bytes with the send pattern at offset 0 itself and reports through
  the `Services` observer's `PrintError`, so it needs no configuration
  access.

**Recommended decision timing** (a recommendation, not a decision):

Batch numbers follow the refactor plan's order (policies first, interface and
factory last; reordered 2026-12-06).

- Before batch 1: Q3 and Q7 (both decided). Q4 needs only a scope decision
  before batch 1 (no unrelated legacy fixes in any policy batch).
- Before batch 2 (Protocol and pacing): Q1, Q5 and Q6 (all decided
  2026-12-08); U1-U8 and T5b (decided 2026-12-09).
- Before batch 3 (Pattern policies): Q8 and Q4c (decided 2026-12-10).
- Before batch 5 (interface, factory and option): Q2, Q4a and Q4b (all
  decided 2026-12-10; implemented in stage E, with D1).
- After batch 6 (with measurements): Q9 and Q10.
