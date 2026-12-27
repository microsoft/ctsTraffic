# ctsTraffic Graceful Early Exit & Generic Server Design and Implementation Plan

> **Tracking Status (2026-12-26):** Design approved with all §9 policy defaults locked in. Implementation (Phases 1–5) is intentionally deferred to a **separate follow-up topic branch** after `user/khorton/iopattern_refactor` completes template parity, performance benchmarking, and legacy `ctsIOPattern.*` removal.

## 1. Problem Statement & Goals

Longhaul and automated test-harness runs of `ctsTraffic` currently face two closely related limitations:

1. **Abrupt `-TimeLimit` teardown causes cascading peer errors.** When `-TimeLimit:<ms>` expires, `ctsSocketBroker::Wait()` returns and `Shutdown()` closes active sockets mid-transfer and tears down listeners. Connected peers observe `WSAECONNRESET`, `WSAECONNREFUSED`, `NotAllDataTransferred`, `NoConnectionGuid`, or UDP `Dropped`/`FatalAbort` — making it difficult to distinguish real platform/network regressions from intentional test-run cutoff.
2. **Servers must hard-code every workload parameter ahead of time.** Today (`ctsTraffic_WireProtocol.md`), both peers must be statically pre-configured with identical `-Pattern`, `-Transfer`, `-PushBytes`/`-PullBytes`, and UDP MediaStream parameters. A single server process cannot act as a generic target serving heterogeneous client workloads (different patterns, transfer sizes, or UDP stream profiles) per connection.

### Goals

- **Graceful early exit for both churn and multi-hour single connections:** Stop admitting new connections and cleanly finish active transfers — including single long-running connections with huge transfer sizes or low `-RateLimit` — with **zero spurious errors** on either peer.
- **Generic server mode (TCP & UDP):** Allow an explicitly configured server to wait for each client connection/session to declare its requested workload (pattern, transfer size, directional segments, epoch size, or UDP stream parameters) within server-enforced resource caps.
- **Zero infrastructure fragility:** Keep **all** traffic on the single tested data-plane 5-tuple (no second port, no out-of-band control channel, no cross-connection state) so the design works transparently across NAT, CGNAT, L4 Load Balancer VIPs, proxies, and strict single-port firewalls.
- **Zero hot-path payload scanning:** Preserve pure bit-pattern payload buffers with full compatibility for `-SharedBuffer`, `-Verify:data`, `-MsgWaitAll`, `RIO` (`-Io:rioiocp`), `IOCP` (`-Io:iocp`), and `ReadWrite` (`-Io:readwriteiocp`).
- **100% error integrity:** Never mask real network/transport defects (premature FIN, RST, byte truncation, bit corruption, dropped UDP frames, or hung/blackholed sockets) as graceful completion.
- **Backwards compatibility & clean baseline:** Keep legacy `-PatternEngine:legacy` (`ctsIOPattern.*`) completely untouched and preserve existing v1 wire protocols on `-Listen` and `-ListenCompat`.

### Non-Goals

- **No out-of-band (OOB) control channel:** Ruled out by NAT/L4 LB/single-port firewall constraints (5-tuple hashing routes a second control connection to a different backend behind a VIP).
- **No in-band `"STOPPING"` delimiter scan in TCP payload:** Ruled out by TCP byte-stream segmentation/coalescing (RFC 9293 §3.1), `-SharedBuffer` sink overwrites, `-Verify:data` pattern checks, `-MsgWaitAll`, and unidirectional `Push`/`Pull` deadlock.
- **No TCP `MSG_OOB` / Urgent Pointer:** Deprecated by RFC 6093 §4, unsupported by RIO and `ReadFile`/`WriteFile`, and frequently stripped by middleboxes.
- **No bare TCP `FIN` early-stop:** Indistinguishable on the wire from premature peer crash or middlebox truncation; would silently mask `NotAllDataTransferred`.
- **No server-initiated multi-client broadcast drain:** Test harnesses stop clients before servers; servers drain cleanly once clients finish (and reject new v2 work requests politely with `STATUS_DRAINING`).

---

## 2. Alignment with Recorded Decisions & Compatibility Matrix

This design follows the existing contracts in:
- [`ctsTraffic_WireProtocol.md`](ctsTraffic_WireProtocol.md) — preserves v1 ACK mode (`-Listen`) and Compatibility mode (`-ListenCompat`) byte-for-byte, and follows the established per-listener protocol selection model rather than ambiguous auto-detection on v1 ports.
- [`ctsTraffic_Architecture.md`](ctsTraffic_Architecture.md) & [`ctsIoPattern_BehaviorContract.md`](ctsIoPattern_BehaviorContract.md) — preserves template engine zero-allocation steady-state I/O, deterministic bit-pattern verification, and `noexcept` `ctsIoPatternInterface`.
- Frozen legacy policy — `-PatternEngine:legacy` (`ctsIOPattern.*`) is not modified; v2 and Generic Server options require `-PatternEngine:template` and are rejected during `ctsConfig::Startup()` if combined with `-PatternEngine:legacy`.

### Compatibility Matrix

| Listener / Client Mode | Wire Protocol | Generic Per-Connection Work | Mid-Connection Early Exit | Notes |
| --- | --- | --- | --- | --- |
| `-Listen` + `-Pattern:push\|pull\|pushpull\|duplex` (default on template engine) | **TCP v2 Fixed Fast-Path** (`56B CTV2 Greeting` → `MoreIo` → `DONE`/`ACK!`/`ACK!`) | No (server-fixed pattern) | **Yes** when `-EpochTransfer`, `-GracefulTimeLimit`, or `-GracefulStopEvent` is set; otherwise Layer 1 admission drain (**0 extra RTT**, **0 epoch tags**) | Default on template engine; zero extra RTT over v1 |
| `-Listen` + `-Pattern:generic` | **TCP v2 Generic** (`56B CTV2 Greeting` + `48B WorkRequest` + `24B WorkResponse` → `MoreIo` → `DONE`/`ACK!`/`ACK!`) | **Yes** (client declares per-connection work) | **Yes** (Layer 1 + Layer 2 pipelined epochs when client activates epochs) | +1.0 RTT negotiation; coexists with `-ListenCompat` on distinct ports |
| `-ListenCompat` (v1) | v1 Compat (`37B UUID` + payload + `DONE`) | No | Layer 1 admission drain only | Byte-for-byte unchanged; supports legacy 2.0.4.0 clients |
| Client default (no version flag required) | **TCP v2** (auto-follows server `ServerGeneric` flag in `56B Greeting`) | Sends `WorkRequest` only when server sets `ServerGeneric=1`; enters `MoreIo` immediately on Fixed servers | **Yes** (client initiates stop) | Same CLI works against both Fixed and Generic servers; fails fast with `ProtocolVersionMismatch` on first 4 bytes if pointed at a v1 listener |
| Client `-ProtocolVersion:1` (escape hatch) | v1 ACK / Compat (`37B UUID`) | No | Layer 1 admission drain only | Explicit interop escape hatch for legacy v1 servers (`-ListenCompat` or older binaries) |
| UDP existing `START` (5 bytes) | v1 MediaStream (`START`, `0x1000` ID, `0x0000` Data) | No | Layer 1 admission drain only | Byte-for-byte unchanged |
| UDP `-Listen` + `-Protocol:udp` (`-Pattern:generic` or v2 client) | **UDP v2 MediaStream** (`STR2` + always-on `0x2004 CHALLENGE` + `0x2000 STOP` / `0x2001 STOP_REQ`) | **Yes** when `-Pattern:generic` (`FPS`, `FrameSize`, `StreamLength`, `DatagramMaxSize`) | **Yes** (Layer 3 framed `STOP`) | Single UDP listener accepts both v1 5-byte `START` and disjoint v2 `STR2` requests |

---

## 3. Consumer & Threat Model (Server Resource Caps)

### Consumers & Callers
- **Automated test harnesses and lab runners** invoking `ctsTraffic.exe` across loopback, LAN, WAN, Azure/cloud VNets, NATs, and L4 Load Balancers.
- **Interactive engineers** running standalone server/client pairs with `-GracefulTimeLimit` and `-Pattern:generic`.

### Threat Model & Untrusted Input Surface
Although `ctsTraffic` is a test tool rather than an internet-facing daemon, a Generic Server parses **peer-supplied network bytes** before creating a connection pattern and allocating per-connection resources (receive buffers, RIO buffer registrations, UDP frame schedules). A misconfigured, corrupted, or hostile peer on the test network could send malformed headers, extreme transfer/buffer/frame sizes, slow-loris stalled handshakes, or flood connection/UDP requests.

### Mandatory Server-Side Defenses
1. **Strict ownership boundary:** Clients **never** select the server's I/O engine (`-Io`), RIO mode, `-SharedBuffer`, `-Verify`, `-PrePostRecvs`/`-PrePostSends`, or server buffer sizes. Those remain strictly **server-owned local policy**.
2. **Bounded handshake:** Fixed-size wire structs only (no variable-length parsing). Both server and client enforce a bounded handshake timeout (default **5,000 ms**, configurable via `-HandshakeTimeout:<ms>`) that aborts silent/slow-loris peers before pattern allocation.
3. **Explicit resource caps — Generous Lab Defaults with Optional Overrides (validated before any allocation or arithmetic):**
   - **Allowed patterns mask** (default: all 4 TCP patterns on TCP `-Pattern:generic`; MediaStream on UDP `-Pattern:generic`).
   - **Max transfer size** (`-ServerMaxTransfer:<bytes>`, default unlimited up to `UINT64_MAX - 1`, avoiding odd-Duplex wrap).
   - **Max `PushBytes` / `PullBytes`** (`<= ServerMaxTransfer`, `> 0` for `PushPull`).
   - **Epoch bounds** (`c_minEpochBytes = 64 KiB`, `c_maxEpochBytes = 4 GiB`, or `0` = no epochs / full transfer in one epoch).
   - **UDP session & anti-amplification caps:**
     - **Source-reachability cookie (anti-reflection — always on for UDP v2 Generic):** A `STR2` request with `cookie == 0` receives only a smaller 18-byte `0x2004 CHALLENGE(sessionId, cookie)` reply (zero amplification, zero server state allocated); bulk streaming starts only after the client echoes `STR2` with the valid stateless keyed cookie.
     - **Per-session mandatory bounds (always enforced):** `framesPerSecond >= 1` (rejects `0` before `ctsIOPatternUdpTimerPolicy.hpp:162` fail-fast) and `<= ServerMaxFps`; `streamLengthFrames >= 1` and `<= ServerMaxStreamLengthFrames`; `frameSizeBytes >= c_udpDatagramDataHeaderLength + 1` (27 B) and `<= min(ServerMaxFrameSizeBytes, shared.m_sharedBufferSize)` (default `ServerMaxFrameSizeBytes = 1 MiB`, prevents `AcquireDataBuffer` fail-fast); `datagramMaxSize >= 64` (strictly `>= 2 * c_udpDatagramDataHeaderLength + 1`, guaranteeing the splitter adjustment at `ctsMediaStreamProtocol.hpp:177` can never underflow) and `<= min(ServerMaxDatagramSize, 64000)`; overflow-checked `frameSizeBytes * streamLengthFrames`.
     - **Aggregate server caps (generous lab defaults + optional CLI overrides):** `ServerMaxActiveUdpStreams` (default `1024`, overridable via `-MaxGenericConnections`), optional `-MaxUdpBitrate` / server `-RateLimit` ceiling (uncapped by default), optional `ServerMaxStreamDurationSec`, plus the existing 4,096 awaiting-endpoint cap (`ctsMediaStreamServer.cpp:140-143,793-802`).
4. **Strict wire validation:** Reject unknown magic, unsupported version, unknown flags, non-zero reserved bytes, or truncated messages immediately. Rate-limit malformed-handshake error logs so a flood cannot stall server I/O threads on stderr.
5. **Zero pre-validation pattern allocation:** Rejected requests (`STATUS_DRAINING`, `STATUS_UNSUPPORTED`, `STATUS_LIMIT_EXCEEDED`) send the tiny fixed-size response and close without constructing `ctsIoPatternTcp`/`ctsIoPatternUdpServer`, allocating receive pools, or registering RIO buffers.

---

## 4. Layer 1 — Process & Broker Graceful Drain (Zero Wire Change)

Layer 1 works for **both v1 and v2** connections and requires no protocol changes.

### 4.1 CLI & Configuration Additions (`ctsConfig.h`, `ctsConfig.cpp`)

| Flag | Default | Scope | Behavior |
| --- | --- | --- | --- |
| `-GracefulTimeLimit:<ms>` | `0` (disabled) | Client & Server | Soft deadline after which `ctsSocketBroker::BeginDrain()` stops admitting new connections/sessions and lets active transfers finish cleanly. Must be `< -TimeLimit` if both are set (validated in `ctsConfig::Startup()`). |
| `-GracefulStopEvent:<name>` | unset | Client & Server | Opens or creates a Win32 manual-reset named event (`OpenEventW` / `CreateEventW`). When signaled by an external test harness, triggers `BeginDrain()` immediately — enabling deterministic client-first, then server-second shutdown. |
| `-IdleTimeout:<ms>` | `0` (disabled) | Server | After at least one connection has been accepted (or optionally from startup when combined with `-GracefulTimeLimit`), if `m_activeSockets == 0` continuously for `<ms>`, initiates clean server drain and exits `0`. |
| `-TimeLimit:<ms>` (existing) | `MAXDWORD` | Client & Server | Remains the **hard watchdog cap**. Composable with `-GracefulTimeLimit:<ms>` (e.g., `-GracefulTimeLimit:3600000 -TimeLimit:3660000` gives a 60s drain window before forced abort). |

### 4.2 Hard-Cap vs. Graceful Exit Status Semantics
- **Clean graceful drain:** All active connections complete with `0` errors → `ctsTraffic.exe` exits **`0`**.
- **Clean drain with real transfer/protocol errors:** Exit code equals `static_cast<int>(errorCount)` (existing behavior — drain **never** suppresses error logging or error counts, unlike rude Ctrl-C `ExitProcessType::Rude`).
- **Hard `-TimeLimit` fires while graceful drain is still incomplete:** Force-aborts remaining sockets, logs an explicit `GracefulDrainTimedOut` summary with the count of stuck connections, and returns `static_cast<int>(errorCount)` if `errorCount > 0`, otherwise **`ERROR_TIMEOUT` (`1460`)** — guaranteeing a wedged/aborted drain can never silently exit `0` while preserving standard `errorCount` reporting whenever errors were already recorded.

### 4.3 Broker & Socket State Mechanics

1. **`ctsSocketBroker::BeginDrain()` (`ctsSocketBroker.h/.cpp`):**
   - Acquires `m_lock`, sets `m_draining = true`, sets `m_totalConnectionsRemaining = 0` (stops all client connection replenishment and server accept replenishment).
   - **Client side:** Leaves all `m_pendingSockets` (in-flight `ConnectEx`) and `m_activeSockets` running to completion and notifies every currently active v2 pattern via `RequestGracefulStop()`. **Pending-connect persistence:** Because `m_draining` stays `true`, any pending connection that completes `ConnectEx` *after* `BeginDrain()` checks `IsDraining()` before starting `NegotiatingWork` (closing cleanly without starting a new multi-hour transfer) or immediately calls `RequestGracefulStop()` upon entering `InitiatingIo` if v2 negotiation already finished — preventing any late-arriving connection from missing the drain signal.
   - **Server side (TCP) — `ctsAcceptEx::BeginDrain()` (`ctsAcceptEx.cpp:896`):** `ctsSocketBroker`'s pending server sockets are *waiters* queued on `ctsAcceptEx`, not the `AcceptEx` handles themselves. Therefore, `ctsAcceptEx::BeginDrain()` atomically (under `impl->m_lock`): (a) stops reposting new `AcceptEx` calls and stops accepting new inbound connections, (b) drains any already-accepted queued connections in `m_acceptedConnections` (delivering to waiting sockets or closing cleanly), and (c) completes all remaining unserved `m_pendedAcceptRequests` waiters with an explicit benign-drain status. Because delivery and cancellation are serialized under `impl->m_lock`, a concurrent accept delivery can never race benign cancellation.
   - If `m_pendingSockets == 0 && m_activeSockets == 0`, immediately signals `m_doneEvent`.
2. **Wait loop (`ctsSocketBroker::Wait()`):**
   - Transitions from 2-handle wait (`m_doneEvent`, `g_breakEvent`) to a 3-handle wait adding `m_gracefulStopEvent` (when configured) and computing the next timeout from `min(gracefulDeadlineRemaining, hardDeadlineRemaining, idleDeadlineRemaining)`.
   - Once `BeginDrain()` runs (from either the soft deadline or `m_gracefulStopEvent`), the wait loop **removes `m_gracefulStopEvent` from the wait array and clears the expired soft deadline** so a signaled manual-reset event or elapsed soft deadline can never cause a busy-spin while waiting up to the hard `-TimeLimit` deadline for `m_doneEvent`.
3. **Fixing the Server Accept-Cancel Error Trap (`ctsSocketState.cpp:344-350`):**
   - Today, any socket that closes before `InitiatingIo` (`initiatedIo == false`) unconditionally executes `ConnectionStatusDetails.m_connectionErrorCount.Increment()`.
   - Add an explicit `bool m_benignDrainCancel = false` flag on `ctsSocketState`, set **only** when `ctsAcceptEx::BeginDrain()` or `ctsMediaStreamServerIo::BeginDrain()` completes an unserved accept waiter during intentional drain (never set on connect errors, accepted connections, or hard timeouts). When `m_benignDrainCancel && !initiatedIo`, skip incrementing `m_connectionErrorCount`.
4. **Fixing the UDP Server Listener-Open Drain & Waiter Trap (`ctsMediaStreamServer.cpp:253-267,695`):**
   - Connected UDP sockets send datagrams through the listener socket handles (`m_listeningSockets`), while idle server sockets wait in `m_acceptingSockets`.
   - Add `ctsMediaStreamServerIo::BeginDrain()`: atomically (under `m_socketVectorGuard`) sets `m_draining = true` to reject/ignore new `START`/`STR2` admissions, explicitly completes all idle `m_acceptingSockets` waiters with benign-drain status (preventing indefinite hang on pending waiters), and keeps `m_listeningSockets` open until both `m_connectedSockets` AND any active v2 `STOP` linger entries drain completely (preserving existing teardown order: destroy connected sockets + drain callbacks first, then close `m_listeningSockets`).

---

## 5. Layer 2 — Opt-In TCP v2 Single-5-Tuple Protocol (Generic Server + Mid-Connection Graceful Stop)

### 5.1 Source-Verified Configuration Ownership Split

An audit of all 24 `ctsConfig::` / `g_configSettings` reads across the 5 template TCP pattern headers (`ctsIOPatternProtocolPolicy.hpp`, `ctsIOPatternPatternPolicy.hpp`, `ctsIOPatternBufferPolicy.hpp`, `ctsIOPatternRateLimitPolicy.hpp`, `ctsIOPatternTcp.h`) confirms a remarkably clean separation:

| Category | Exact Current Source Reads | Design Ownership |
| --- | --- | --- |
| **Per-Connection Work (`ctsConnectionWork`)** | `IoPattern` (`ctsIOPatternFactory.cpp:197`), `GetTransferSize()` (`ctsIOPatternProtocolPolicy.hpp:119`), `PushBytes` & `PullBytes` (`ctsIOPatternPatternPolicy.hpp:80-81`), plus new `EpochBytes` & `ProtocolVersion` | Supplied by Client in v2 Work Request (or copied from `ctsConfig` in v1); validated & clamped by Server into an immutable `ctsConnectionWork` passed to `MakeIoPattern()` |
| **Server-Owned Local Policy** | `SocketFlags` / RIO (`ctsIOPatternFactory.cpp:191`), `UseSharedBuffer` (`:192`), `ShouldVerifyBuffers` (`:193`), `MsgWaitAll` (`:196`), `PrePostSends` / `PrePostRecvs` / `GetMaxBufferSize()` (`ctsIOPatternPatternPolicy.hpp:264-282`), `GetBufferSize()` (`ctsIOPatternTcp.h:392`), `GetShutdownType()` (`ctsIOPatternProtocolPolicy.hpp`), RIO register/deregister (`ctsIOPatternBufferPolicy.hpp`), `TcpBytesPerSecond` / `Period` / `BurstCount` / `BurstDelay` (`ctsIOPatternRateLimitPolicy.hpp:48-174`) | Controlled solely by each peer's own CLI. *(Optional future extension: client rate/burst hints strictly clamped `<=` server cap.)* |
| **Process-Wide Reporting** | `TcpStatusDetails.m_bytesSent` & `m_bytesRecv` (`ctsIOPatternTcp.h:322-326`), `ctsTcpStatusInformation` (`ctsPrintStatus.hpp:466-519`) | Already tracks and prints **both** `SendBps` and `RecvBps` concurrently regardless of `IoPattern` — zero column changes required for mixed Generic Server traffic! Per-connection results (`PrintConnectionResults`) can record the negotiated pattern. |

### 5.2 Frozen TCP v2 Wire Format (Little-Endian, Fixed-Size, Single 5-Tuple)

All integers are little-endian (`uint16_t`/`uint32_t`/`uint64_t`), explicitly packed with zero implicit padding, and all reserved bytes MUST be `0`.

**Magic `CTV2` (`0x43, 0x54, 0x56, 0x32`):** Because `'T'` (`0x54`) and `'V'` (`0x56`) are outside ASCII hex (`[0-9a-fA-F]`), `CTV2` is **provably disjoint** from every possible v1 37-byte ASCII UUID greeting. A v2 client pointed at a v1 server fails fast with `ProtocolVersionMismatch` on the first 4 bytes instead of hanging.

#### Handshake Sequence (Same TCP Socket — 0 Extra RTT on Fixed Servers, +1.0 RTT on Generic Servers)

| Order | Direction | Message | Size | Contents |
| --- | --- | --- | --- | --- |
| 1 | Server → Client | `ctsV2ServerGreeting` | **56 bytes** | `char magic[4]` (`"CTV2"`), `uint16_t version` (`2`), `uint16_t flags` (`bit0 = ServerGeneric`, `bit1 = ServerDraining`), `uint64_t serverEpochBytes` (effective Fixed-server epoch size; `0` when epochs are off or `ServerGeneric=1`), `char connectionId[37]` (36-char ASCII UUID + NUL), `uint8_t reserved[3]` (`0`) |
| 2 *(Generic only)* | Client → Server | `ctsV2WorkRequest` | **48 bytes** | Sent **only** when `ServerGeneric == 1`. `char magic[4]` (`"CTV2"`), `uint16_t version` (`2`), `uint16_t flags` (`bit0 = EpochFramingEnabled`), `uint8_t ioPattern` (`1=Push, 2=Pull, 3=PushPull, 4=Duplex`), `uint8_t reserved[7]` (`0`), `uint64_t transferSize`, `uint32_t pushBytes`, `uint32_t pullBytes`, `uint64_t epochBytes`, `uint64_t reserved2` (`0`) |
| 3 *(Generic only)* | Server → Client | `ctsV2WorkResponse` | **24 bytes** | Sent **only** when `ServerGeneric == 1`. `char magic[4]` (`"CTV2"`), `uint16_t version` (`2`), `uint16_t status`, `uint32_t flags`, `uint32_t reserved` (`0`), `uint64_t negotiatedEpochBytes` |
| 4 | Per pattern | `MoreIo` (+ pipelined epochs if effective `epochBytes > 0`) | — | Deterministic bit-pattern payload + 4-byte epoch tags |
| 5 | Existing ACK teardown | `DONE` → `ACK!` → `ACK!` → `FIN`/`RST` | 12 bytes | Exact existing template TCP ACK-mode completion (`ctsTraffic_WireProtocol.md`) |

- **Fixed Server fast-path (`ServerGeneric == 0`, 0.5 RTT total — 0 extra RTT vs. v1):** Server sends the single 56-byte `ctsV2ServerGreeting` (fitting in one TCP segment) and enters `MoreIo` immediately without waiting for any client request. Client validates `"CTV2"` on the first 4 bytes, adopts `connectionId` and `serverEpochBytes`, and enters `MoreIo` immediately. If a client with `-GracefulTimeLimit` or `-GracefulStopEvent` connects to a Fixed server advertising `serverEpochBytes == 0`, the client logs a one-time informational notice and performs clean Layer 1 admission-drain.
- **Generic Server path (`ServerGeneric == 1`, 1.5 RTT total — +1.0 RTT):** Client sends `ctsV2WorkRequest` with its configured pattern, transfer, segment sizes, and requested `epochBytes`; Server validates caps and replies with `ctsV2WorkResponse(status, negotiatedEpochBytes)` before either side enters `MoreIo`.

#### `ctsV2Status` Values (Frozen)
- `0` (`Ok`): Work accepted; proceed immediately to `MoreIo` using `negotiatedEpochBytes`.
- `1` (`Draining`): Server is draining and not accepting new work. Client closes cleanly without counting a connection error if client is also draining (or records explicit `ServerDraining` status if not).
- `2` (`UnsupportedPattern`): Requested `ioPattern` is disallowed by server policy.
- `3` (`LimitExceeded`): Requested `transferSize`, `pushBytes`/`pullBytes`, or `epochBytes` exceeds server caps or fails arithmetic bounds.
- `4` (`ConfigMismatch`): Reserved for optional strict fixed-work validation.
- `5` (`InvalidRequest`): Bad magic, version, unknown flags, or non-zero reserved bytes.

### 5.3 Pre-Pattern Lifecycle Integration (`ctsSocketState` → `ctsConnectionWork`)

Today (`ctsSocketState.cpp:277-313`, `ctsSocket.cpp:218-240`), `ctsSocketState::InitiatingIo` calls `socket->SetIoPattern()` *before* any wire bytes are exchanged, instantiating a concrete `ctsIoPatternTcp<Role, PatternTag, ...>` from global `ctsConfig`.

To avoid ever hot-swapping a constructed pattern and to keep broker accounting exact:
1. Introduce `ctsSocketState::InternalState::NegotiatingWork` between `Connecting` (`AcceptEx`/`ConnectEx` completion) and `InitiatingIo` **only for v2 connections** (v1 connections bypass it completely, zero overhead).
   - **Single atomic pending→active accounting rule (`ctsSocketState.cpp:149,282`, `ctsSocketBroker.cpp:158`):** During `NegotiatingWork`, the socket remains in `m_pendingSockets` with `m_initiatedIo == false`. `ctsSocketState::CompleteState()` and `Closing` key solely on `m_initiatedIo` (not raw enum ordering `> Connected`): `m_initiatedIo` becomes `true` *only* upon entering `InitiatingIo` alongside `broker->InitiatingIo()`. Thus any failure or `STATUS_DRAINING` exit during `NegotiatingWork` cleanly notifies `broker->Closing(wasActive = false)` (decrementing `m_pendingSockets`, never double-decrementing `m_activeSockets` or failing fast).
2. `ctsV2Handshake` exchanges the fixed-size `56B` (Fixed fast-path) or `56B / 48B / 24B` (Generic) structs on the accepted/connected socket using bounded overlapped I/O on **both server and client**, with a threadpool timer enforcing `-HandshakeTimeout:<ms>`.
   - **First-4-byte mismatch fast-fail:** The client reads the first 4 bytes of `ctsV2ServerGreeting` and immediately fails with `ProtocolVersionMismatch` if they do not equal `"CTV2"` (never waiting for 56 bytes from a 37-byte v1 server!).
   - **Async teardown fence:** Because `CancelIoEx` is asynchronous (not completion), `ctsV2Handshake` is reference-counted across its active overlapped I/O callback and threadpool timer callback; neither buffer nor state is freed until both the cancelled I/O completion returns and the timer is disarmed/drained (`SetThreadpoolTimer(nullptr)` + `WaitForThreadpoolTimerCallbacks` outside lock, or refcount drop on last callback).
   - **RIO Verification Gate (see §8 Live-Validation Debt):** Sockets created with `WSA_FLAG_REGISTERED_IO` already run non-RIO `AcceptEx`/`ConnectEx` before `ctsRioIocp` calls `RIOCreateRequestQueue`. Phase 3 must explicitly test and verify whether pre-RQ `WSASend`/`WSARecv` succeeds cleanly on `WSA_FLAG_REGISTERED_IO` sockets across Windows builds; if AFD/RIO imposes any restriction, the fallback is a dedicated 120-byte RIO-registered handshake buffer inside `ctsRioIocp` before switching to the constructed pattern (same wire format, zero contract change).
3. **Connection-ID propagation (no duplicate v1 UUID exchange!):** On the Server, `ctsV2Handshake` generates the 37-byte UUID sent in `ctsV2ServerGreeting`; on the Client, `ctsV2Handshake` copies the received 37-byte UUID. On `ctsV2Status::Ok`, `NegotiatingWork` populates an immutable `ctsConnectionWork` struct — including `m_connectionId[37]` and `m_skipGuidExchange = true` — on `ctsSocket` and transitions to `InitiatingIo` → `socket->SetIoPattern(work)` → `ctsIoPatternInterface::MakeIoPattern(work)`. `ctsIoPatternTcp` initializes `m_stats.m_connectionIdentifier` from `work.m_connectionId` (instead of generating a second UUID at `ctsIOPatternTcp.h:180`), and `ctsIoPatternProtocolPolicy` starts directly in `InternalPatternState::MoreIo` (skipping `ServerSendConnectionGuid` / `ClientRecvConnectionGuid` at `ctsIOPatternProtocolPolicy.hpp:312`) before dispatching `g_configSettings->IoFunction(socket)`.
4. On non-`Ok` status or malformed/timed-out handshake, `NegotiatingWork` closes the socket without calling `SetIoPattern()` — zero pattern buffers or RIO registrations are allocated.

### 5.4 Mid-Connection Graceful Early Exit via Pipelined Epoch Boundaries

When `negotiatedEpochBytes > 0`, `MoreIo` tracks **per-direction** epoch byte budgets (`m_sendEpochRemaining`, `m_recvEpochRemaining`) independently of bidirectional `m_confirmedBytes` (so send-pattern offsets, verification offsets, and Duplex/PushPull directional transfers remain exact). For `Duplex`, each direction gets `E_dir = min(negotiatedEpochBytes / 2, dirRemaining)` (even `negotiatedEpochBytes`, and the pre-existing `Duplex` odd-transfer `UINT64_MAX` wrap-to-zero in `ctsIOPatternPatternPolicy.hpp:71-94` is fixed by rejecting `UINT64_MAX` before rounding). For `PushPull`, when `PushBytes + PullBytes <= negotiatedEpochBytes`, epochs align cleanly to whole turn boundaries (client writes `"STOP"` at turn boundary instead of starting the next request); when a single `PushBytes` or `PullBytes` segment exceeds `negotiatedEpochBytes`, directional sub-epochs apply within that segment.

#### Wire Mechanics (Zero Payload Scan, Zero Network RTT Stall, Safe Tag Ordering)
- **Within an epoch:** All `E_dir` payload bytes are sent and received directly with normal payload buffers (`-SharedBuffer`, `-Verify:data`, `-Verify:data` + `-MsgWaitAll`, `-RecvBufs > 1`, IOCP/RIO/ReadWrite) — **zero byte inspection**. Deterministic send and verification offsets advance strictly by per-direction confirmed bytes (`m_dirSendOffset`, `m_dirRecvOffset`), staying continuous across epochs.
- **At each epoch boundary:**
  - **Sender (serialized 4-byte tag write — zero partial-write stream corruption, zero RTT pause):** Once all `E_dir` payload sends of epoch `K` have been issued, the sender posts **one** 4-byte control tag from its dedicated per-connection `m_sendControlTag[4]` buffer (`"CONT"` `43 4F 4E 54` or `"STOP"` `53 54 4F 50`) and **waits for that 4-byte tag send to complete in full** (retrying any partial send on `m_sendControlTag`) **before** issuing epoch `K+1` payload sends. Because a 4-byte send copies directly into AFD's send buffer without waiting for peer ACK, completion is local (~µs, **0 network RTT stall**) while guaranteeing epoch `K+1` payload can never interleave with a partial tag retry.
  - **Receiver (ordered verification drain before boundary):** The receiver caps the final payload `Recv` of epoch `K` at exact `E_dir` bytes (even with `-RecvBufs > 1` or `-MsgWaitAll`). Once all in-flight receives of epoch `K` complete **and** `ctsIoPatternVerifyData`'s ordered deferred-verification queue (`ctsIOPatternVerificationPolicy.hpp:128`) has verified every byte of epoch `K`, the receiver posts `Recv(4)` into its dedicated per-connection `m_recvControlTag[4]` buffer (with `MSG_WAITALL`/`RIO_MSG_WAITALL` and partial-read offset retry, matching `ReceiveCompletion` in `ctsIOPatternProtocolPolicy.hpp:100-114`):
    - Because the sender wrote `"CONT"` + epoch `K+1` without waiting for a reply, `"CONT"` is already in AFD's receive buffer (~µs local completion, **0 network RTT stall**) and never touches `-SharedBuffer` or `-Verify:data` buffers.
    - If `"CONT"` → opens epoch `K+1` immediately.
    - If `"STOP"` → clamps remaining transfer on that direction to `0` (all epoch `K` bytes already verified!) and transitions to the existing `DONE` → `ACK!` → `ACK!` → `FIN`/`RST` handshake!
    - If any other 4 bytes, premature `FIN` (0 bytes), or `RST` → **fails immediately** with `CorruptedBytes` / `NotAllDataTransferred` / `WSAECONNRESET`!

#### Client-Initiated Stop Across All 4 TCP Patterns

| Pattern | Client Stop Trigger | Server Reaction | Reverse Channel Needed? |
| --- | --- | --- | --- |
| **`Push`** (C → S) | Client finishes current epoch and writes `"STOP"` instead of `"CONT"`. | Server reads `"STOP"` into `m_recvControlTag`, verifies epoch bytes, enters `DONE` → `ACK!` → `ACK!`. | None |
| **`Duplex`** (C ↔ S) | Client writes `"STOP"` on its next outgoing epoch boundary (`E_dir`). | Server reads `"STOP"` on incoming direction, finishes its current outgoing epoch (`E_dir`) with `"STOP"`, then both enter `DONE` → `ACK!` → `ACK!`. | Already bidirectional (uses separate `m_sendControlTag` & `m_recvControlTag`) |
| **`PushPull`** (Req/Resp) | Turn-aligned (when `PushBytes + PullBytes <= epochBytes`) or directional sub-epoch boundary. Client writes `"STOP"` instead of next request/sub-epoch. | Server reads `"STOP"`, enters `DONE` → `ACK!` → `ACK!`. | Already alternating |
| **`Pull`** (S → C) | Client sends 4-byte `"STOP"` on the otherwise-idle Client→Server TCP direction. | Server maintains **one** pre-posted 4-byte reverse `Recv` into `m_recvControlTag`. When `"STOP"` arrives during `MoreIo`, Server marks `m_stopRequested = true`, finishes its current outgoing epoch with `"STOP"`, and enters `DONE` → `ACK!` → `ACK!`. | Yes — **1 pre-posted `Recv(4)`** on existing socket |

#### Critical `Pull` Reverse-Channel Invariants (Crossing-Message Race, Zero `CancelIoEx`, RIO-Safe)
1. **Handling both completion orders (`DONE` vs `STOP` wire crossing):**
   - **Normal completion without early stop:** Server reaches `m_maxTransfer`, sends `"DONE"` (`ServerSendFinalStatus`), and awaits Client's `"ACK!"`. Client's `"ACK!"` **completes the exact same already-pended 4-byte reverse `Recv`**, advancing straight through `ServerRecvCompletionAck`!
   - **Crossing race (Client sends `"STOP"` just as Server finishes `m_maxTransfer` and sends `"DONE"`):**
     - On **Server:** If the pre-posted reverse `Recv(4)` completes with `"STOP"` while Server is already in `ServerSendFinalStatus` or `ServerRecvCompletionAck`, Server **consumes and ignores that late `"STOP"`** (emitting **no** extra terminal marker) and immediately re-posts `Recv(4)` on `m_recvControlTag` to receive the Client's subsequent `"ACK!"`.
     - On **Client:** If Client has already sent `"STOP"` and receives `"DONE"` (after finishing the full final epoch without seeing a server `"STOP"` tag), Client accepts `"DONE"` normally and sends `"ACK!"`.
   - Any other 4 bytes or premature `FIN` in either state is a hard protocol failure. **Result:** Zero `CancelIoEx` calls, zero leaked IOCP/RIO receives, and deterministic convergence under all message orderings!
2. **RIO Registered-Buffer & Task-Slot Sizing (`ctsIOPatternBufferPolicy.hpp:130-149`, `ctsRioIocp.cpp:343,470-514`):**
   - `ctsIoPatternBufferPolicy` currently registers `receiveCount + 2 + m_rioSendIdCount` RIO buffers (`receiveSlots`, `m_connectionId`, `m_completionMessage[4]`, `sendPool`), and `ctsRioIocp` sizes its per-socket task list from `GetRioBufferIdCount()` while dynamically growing `RIO_RQ` and global `RIO_CQ` as needed.
   - Replacing single `m_completionMessage[4]` with **two dedicated RIO-registered 4-byte directional buffers** (`m_sendControlTag[4]` and `m_recvControlTag[4]`, total `receiveCount + 3 + m_rioSendIdCount`) guarantees zero mutable-buffer aliasing across concurrent `Duplex`/`Pull` control sends and receives, automatically sizes `ctsRioIocp`'s task list via `GetRioBufferIdCount()`, and keeps dynamic RQ/CQ growth intact (with unit/integration tests covering growth-failure paths).
3. **Opt-In Activation & Smart `epochBytes` Sizing (`-EpochTransfer:<bytes>`):**
   - **Off by default (`0`):** Epochs are disabled (`epochBytes = 0`, zero 4-byte boundary tags) unless `-EpochTransfer`, `-GracefulTimeLimit`, or `-GracefulStopEvent` is passed. Raw throughput benchmarks incur zero epoch boundaries automatically.
   - **Explicit override:** `-EpochTransfer:<bytes>` sets the exact target epoch size; `-EpochTransfer:0` explicitly disables epochs even when `-GracefulTimeLimit` or `-GracefulStopEvent` is set (Layer 1 admission-only drain).
   - **Activated default (when `-GracefulTimeLimit` or `-GracefulStopEvent` is set without an explicit `-EpochTransfer`):**
     - If `-RateLimit` is set: `clamp(5 * bytesPerSecond, 64 KiB, 256 MiB)` rounded up to an exact multiple of `-Buffer` (so even a 10 KB/s rate-limited connection drains within ~5–7 seconds!).
     - If unthrottled: **256 MiB** (`268,435,456` bytes, floored at `max(256 MiB, 10 * -Buffer)` for very large `-Buffer` settings and rounded up to an exact multiple of `-Buffer`; ~5 boundaries/s at 10 Gbps, ~49/s at 100 Gbps, ≤2s drain at 1 Gbps), clamped `<= transferSize` and rounded to even bytes for `Duplex`.
   - Server validates and may clamp `negotiatedEpochBytes` downward within `[c_minEpochBytes, ServerMaxEpochBytes]` on Generic servers.

---

## 6. Layer 3 — UDP MediaStream Generic Server + Framed Early Stop (Single UDP 5-Tuple)

UDP MediaStream already parses a 2-byte little-endian header flag (`0x0000` Data, `0x1000` ConnectionId) and `"START"` on the listener (`ctsMediaStreamProtocol.hpp:42-60`), and **`ctsIoPatternUdpServer` already accepts `framesPerSecond`, `frameSizeBytes`, and `totalTransferBytes` as per-connection constructor parameters** (`ctsIOPatternUdpServer.h:29-39`).

### 6.1 Disjoint UDP v2 Generic `START2` Request & Anti-Reflection Challenge (Client → Server)
- Legacy v1 `"START"` (5 bytes) remains 100% unchanged.
- v2 `ctsUdpV2StartRequest` (**48 bytes**, fixed little-endian):
  - `char magic[4]` (`"STR2"` — disjoint from 5-byte `"START"` by both prefix and length)
  - `uint16_t version` (`2`), `uint16_t flags` (`0`, reserved)
  - `uint64_t sessionId` (client-generated random non-zero 64-bit session ID binding all v2 controls to this session across NAT/endpoint reuse)
  - `uint64_t challengeCookie` (`0` on initial probe; echoed server cookie on admission)
  - `uint32_t framesPerSecond` (`>= 1`)
  - `uint32_t frameSizeBytes` (`>= 27` and `<= serverSharedSendBufferSize`)
  - `uint32_t streamLengthFrames` (`>= 1`)
  - `uint32_t datagramMaxSize` (`>= 64` and `<= 64000`, preventing splitter underflow in `ctsMediaStreamProtocol.hpp:177` alongside checked arithmetic)
  - `uint32_t reserved[2]` (`0`)
- **Anti-reflection challenge (always on for UDP v2 Generic):** A `STR2` with `challengeCookie == 0` receives only a smaller 18-byte `0x2004 CHALLENGE(sessionId, cookie)` datagram (zero amplification, zero server state allocated). Once the client echoes `STR2` with the valid cookie, the server validates all per-session and aggregate caps (`ServerMaxFps`, `ServerMaxFrameSizeBytes`, `ServerMaxStreamLengthFrames`, `ServerMaxDatagramSize`, `ServerMaxActiveUdpStreams`, `ServerMaxAggregateUdpBitsPerSec`, `ServerMaxStreamDurationSec`, overflow checks) before admitting into the 4,096-capped awaiting-endpoints table or constructing `ctsIoPatternUdpServer`.
- Per-connection `datagramMaxSize` is passed into `ctsMediaStreamSendRequests` on `ctsMediaStreamServerConnectedSocket` (decoupling it from process-global `GetMediaStream().DatagramMaxSize`).
- Rejected requests reply with a small 12-byte `0x2002 REJECT(sessionId, status)` datagram (rate-limited) without allocating a session.

### 6.2 UDP Framed Early Stop (Session-Bound, Drop-Accurate, Bounded Linger)
- New 2-byte little-endian header flags (extending `ctsMediaStreamProtocol.hpp`):
  - `0x2000` — **`STOP` (Server → Client, 18 bytes):** `uint16_t flag (0x2000)` + `uint64_t sessionId` + `int64_t finalFrame`.
  - `0x2001` — **`STOP_REQ` (Client → Server, 10 bytes):** `uint16_t flag (0x2001)` + `uint64_t sessionId`.
  - `0x2002` — **`REJECT` (Server → Client, 12 bytes):** `uint16_t flag (0x2002)` + `uint64_t sessionId` + `uint16_t status`.
  - `0x2003` — **`STOP_DONE` (Client → Server, 10 bytes):** `uint16_t flag (0x2003)` + `uint64_t sessionId` (optional early release of server linger entry).
  - `0x2004` — **`CHALLENGE` (Server → Client, 18 bytes):** `uint16_t flag (0x2004)` + `uint64_t sessionId` + `uint64_t challengeCookie` (strictly smaller than the 48-byte `STR2` request → zero amplification).
- **Flow & Race-Free Accounting:**
  1. When the client enters drain, `ctsIoPatternUdpClient::RequestGracefulStop()` enters **provisional-stop accounting** in `ctsIoPatternUdpClientMedia` (continuing to receive, verify, and render arriving frames, while deferring drop-counting for frame indices `> highestReceivedSeq` until `finalFrame` is learned so delayed/lost `STOP` retries never manufacture fake drops!). It arms a bounded `STOP_REQ` retransmit timer (every 200 ms, up to 10 retries / 2s, bounded by hard `-TimeLimit`) sending `0x2001 STOP_REQ(sessionId)` on the same UDP 5-tuple while keeping receives posted so the server does not receive ICMP Port Unreachable (`WSAECONNRESET`).
  2. Server's listening socket routes `0x2001 STOP_REQ(sessionId)` by `(remoteEndpoint, sessionId)` to either the matching active `ctsMediaStreamServerConnectedSocket` **or** the bounded terminal-linger table (prevents stale controls from affecting a reused endpoint/new session).
  3. Under the server socket/pattern lock, `ctsIoPatternUdpServer::RequestGracefulStop()` atomically snapshots `finalFrame = lastIssuedFrameSeq` and stops scheduling any frame `> finalFrame` (preventing scheduled-frame vs. snapshot races). Server transmits `0x2000 STOP(sessionId, finalFrame)` and records `(remoteEndpoint, sessionId, finalFrame, expiry = now + 2s)` in a bounded terminal-linger table (capped at 4,096 entries) so lost `STOP` datagrams are reliably answered on client `STOP_REQ` retry even after the stream's send loop finishes. `m_listeningSockets` and timer rundown wait until both `m_connectedSockets` and active linger entries finish (or hard `-TimeLimit` fires).
  4. Client receives `0x2000 STOP(sessionId, finalFrame)` matching its `sessionId`, reconciles exact frames `1..finalFrame` (counting every missing frame `<= finalFrame` as dropped and discarding provisional gaps `> finalFrame`), sends `0x2003 STOP_DONE(sessionId)` to release the server linger entry early, drains its timers, and exits cleanly with `0` errors.
  5. **Packet-loss & reorder safety:** `STOP_REQ` is idempotent and retried until `0x2000 STOP` arrives; duplicate/reordered `STOP` datagrams matching `sessionId` are ignored; `STOP` datagrams with mismatched `sessionId` are discarded.

---

## 7. Phased Implementation Plan, Frozen Interfaces & Size Estimates

Each phase is self-contained, builds cleanly across all 4 PE flavors + MSTests, and can be reviewed and merged independently.

### Frozen Interfaces Before Phase Tests Begin
- `ctsSocketBroker::BeginDrain() noexcept`, `ctsAcceptEx::BeginDrain() noexcept`, `ctsMediaStreamServerIo::BeginDrain() noexcept`
- `ctsIoPatternInterface::RequestGracefulStop() noexcept` (default no-op on v1 patterns; overridden by v2 TCP & UDP patterns)
- `struct ctsConnectionWork` (immutable POD: `m_protocolVersion`, `m_requireAck`, `m_skipGuidExchange`, `m_connectionId[37]`, `m_ioPattern`, `m_transferSize`, `m_pushBytes`, `m_pullBytes`, `m_epochBytes`, `m_udpSessionId`, `m_udpFramesPerSecond`, `m_udpFrameSizeBytes`, `m_udpStreamLengthFrames`, `m_udpDatagramMaxSize`)
- `ctsIoPatternInterface::MakeIoPattern(const ctsConnectionWork& work)` (with existing `MakeIoPattern(bool requireAck)` preserved as a thin wrapper populating `ctsConnectionWork` from `ctsConfig` for v1 callers/tests)
- Wire structs `ctsV2ServerGreeting` (56B), `ctsV2WorkRequest` (48B), `ctsV2WorkResponse` (24B), `ctsV2Status`, `ctsUdpV2StartRequest` (48B), and UDP flags `0x2000` (18B `STOP`) / `0x2001` (10B `STOP_REQ`) / `0x2002` (12B `REJECT`) / `0x2003` (10B `STOP_DONE`) / `0x2004` (18B `CHALLENGE`) in new header `ctsTraffic\ctsProtocolV2.hpp` (with `static_assert(sizeof(...))` and endianness/serialization unit tests).

### Phase Breakdown & Expected Size

| Phase | Scope | Primary Files | Est. Production Lines | Est. New MSTest Cases |
| --- | --- | --- | --- | --- |
| **Phase 1: Broker Graceful Drain** | `-GracefulTimeLimit`, `-GracefulStopEvent`, `-IdleTimeout`, composable hard `-TimeLimit` exit-code rule (`errorCount > 0 ? errorCount : ERROR_TIMEOUT`), `ctsSocketBroker::BeginDrain()` (including wait-set cleanup + pending-connect drain persistence), `ctsAcceptEx::BeginDrain()`, benign accept-cancel accounting (`ctsSocketState.cpp`), UDP listener-open drain + waiter completion (`ctsMediaStreamServer.cpp`) | `ctsConfig.{h,cpp}`, `ctsSocketBroker.{h,cpp}`, `ctsSocketState.{h,cpp}`, `ctsAcceptEx.cpp`, `ctsTraffic.cpp`, `ctsMediaStreamServer.cpp` (9 files) | ~360–480 | 15–20 |
| **Phase 2: `ctsConnectionWork` Injection & Safety Fixes** | Introduce `ctsConnectionWork` (including pre-negotiated `m_connectionId` + `m_skipGuidExchange`), thread `Transfer`/`PushBytes`/`PullBytes` into template TCP policies, fix `Duplex` odd `UINT64_MAX` wrap-to-zero (`ctsIOPatternPatternPolicy.hpp:71-94`), thread per-session `DatagramMaxSize` + checked splitter arithmetic (`ctsMediaStreamProtocol.hpp:177`) | `ctsIOPatternInterface.h`, `ctsIOPatternFactory.cpp`, `ctsIOPatternTcp.h`, `ctsIOPatternProtocolPolicy.hpp`, `ctsIOPatternPatternPolicy.hpp`, `ctsMediaStreamProtocol.hpp`, `ctsMediaStreamServer.cpp` (7 files) | ~220–300 | 12–16 |
| **Phase 3: TCP v2 Handshake (Fixed Fast-Path & Generic Server Mode)** | `ctsProtocolV2.hpp`, v2 default on template `-Listen` + `-Pattern:generic` + `-ProtocolVersion:1` client escape hatch, 0-extra-RTT Fixed fast-path (`56B Greeting`) vs Generic negotiation (`56B/48B/24B`), server resource caps & symmetric `-HandshakeTimeout` (with async I/O + timer teardown fence and 4-byte `CTV2` fast-fail), `ctsSocketState::NegotiatingWork` (exact `m_initiatedIo` broker accounting), `ctsV2Status` handling, update `ctsTraffic_WireProtocol.md` | `ctsProtocolV2.hpp` (new), `ctsV2Handshake.{h,cpp}` (new), `ctsConfig.{h,cpp}`, `ctsAcceptEx.cpp`, `ctsSocket.{h,cpp}`, `ctsSocketState.{h,cpp}`, `ctsTraffic_WireProtocol.md` (11 files) | ~600–800 | 22–28 |
| **Phase 4: TCP v2 Pipelined Epochs (Mid-Stream Stop)** | Opt-in `-EpochTransfer` (default off; **256 MiB** when activated by `-GracefulTimeLimit`/`-GracefulStopEvent`, rate-clamped when `-RateLimit` is set), per-direction epoch budgets + serialized 4-byte `"CONT"`/`"STOP"` tag writes + deferred-verification drain in `ctsIOPatternProtocolPolicy.hpp` & `ctsIOPatternTcp.h`, `Pull` pre-posted reverse `Recv(4)` with `DONE`/`STOP` crossing-message handling + separate RIO `m_sendControlTag[4]`/`m_recvControlTag[4]` slots in `ctsIOPatternBufferPolicy.hpp`, `RequestGracefulStop()` wiring | `ctsIOPatternProtocolPolicy.hpp`, `ctsIOPatternTcp.h`, `ctsIOPatternBufferPolicy.hpp`, `ctsIOPatternPatternPolicy.hpp`, `ctsConfig.{h,cpp}`, `ctsSocketBroker.cpp` (7 files) | ~460–620 | 28–36 (Push/Pull/PushPull/Duplex × Verify/SharedBuffer/MsgWaitAll/RecvBufs/RIO + `DONE`/`STOP` crossing + asymmetric PushPull turns + RIO growth failure) |
| **Phase 5: UDP v2 Generic `START2` & Framed `STOP`** | `ctsUdpV2StartRequest` parsing + always-on `0x2004 CHALLENGE` anti-reflection cookie + per-session/aggregate caps (Option 3A lab defaults), session-bound `0x2000 STOP`/`0x2001 STOP_REQ`/`0x2003 STOP_DONE`, server terminal-linger table, client provisional drop-accounting reconciliation | `ctsMediaStreamProtocol.hpp`, `ctsMediaStreamServer.cpp`, `ctsIOPatternUdpServer.h`, `ctsIOPatternUdpClient.h`, `ctsIOPatternUdpClientPolicy.hpp`, `ctsMediaStreamClient.cpp`, `ctsConfig.{h,cpp}` (8 files) | ~450–600 | 18–24 (compat, challenge/caps/zero-FPS/splitter bounds, loss/linger/session-ID reuse, provisional drop reconciliation, ICMP reset avoidance) |

---

## 8. Testing Strategy & Live-Validation Debt

### Deterministic Unit & Component Tests (MSTest — authored independently per phase)
- **Wire serialization & fuzz/boundary tests:** Exact byte offsets, sizes, little-endian round-trips, `CTV2` vs hex UUID disjointness, non-zero reserved rejection, unknown flags/version rejection, integer overflow rejection before allocation.
- **Broker & state-machine tests:** Soft deadline vs hard watchdog timeout (`errorCount > 0 ? errorCount : ERROR_TIMEOUT` on hung connection), named `-GracefulStopEvent` trigger, server `-IdleTimeout`, benign pending-accept cancel leaving `m_connectionErrorCount == 0`, UDP listener-open drain.
- **TCP v2 epoch engine tests:** All 4 patterns (`Push`, `Pull`, `PushPull`, `Duplex`) × (`-Verify:none`, `-Verify:data`, `-Verify:data -MsgWaitAll`, `-SharedBuffer`, `-RecvBufs:1` & `-RecvBufs:4`) × normal completion + mid-epoch stop + partial 1/2/3-byte tag reads + corrupted tag failure + unexpected premature FIN failure + `Duplex` `UINT64_MAX` boundary.
- **UDP v2 tests:** Legacy `START` coexistence, always-on `0x2004 CHALLENGE`, `START2` cap clamp/rejection, `STOP_REQ` loss/retransmission, duplicate/reordered `0x2000 STOP(finalFrame)`, accurate drop/corruption accounting through `finalFrame`.

### Live-Validation Debt (Cannot Be Proven by Mocks/Unit Tests Alone)
The following behaviors depend on Windows AFD/Winsock/RIO/TCPIP and real network middleboxes and **must be verified with live runs** before declaring end-to-end production readiness:
1. **RIO pre-`RIOCreateRequestQueue` handshake I/O (Phase 3 gate):** Verify on real Windows Winsock/AFD whether `WSASend`/`WSARecv` during `NegotiatingWork` works cleanly on `WSA_FLAG_REGISTERED_IO` sockets before `ctsRioIocp` creates the `RIO_RQ` (or trigger the documented RIO-buffer handshake fallback).
2. **RIO CQ/RQ pressure & concurrent `Pull` reverse `Recv(4)` (Phase 4):** Live loopback & multi-host runs under `-Io:rioiocp`, `-Io:iocp`, and `-Io:readwriteiocp` with `-InlineCompletions:on/off`, `-Verify:data`, `-SharedBuffer`, and `-RecvBufs:4`.
3. **Throughput overhead check (Phase 4):** Live 10+ Gbps / loopback A/B comparison confirming opt-in `epochBytes=0` matches v1 throughput and pipelined 256 MiB epochs introduce negligible throughput regression.
4. **Multi-hour / slow-`-RateLimit` / churn longhaul + NAT / L4 LB validation (Phases 1–5):** Real client-first harness runs across NAT and L4 Load Balancer VIPs verifying 0 peer errors on graceful stop and non-zero failure on simulated network blackhole (`-TimeLimit` watchdog).
5. **UDP live `STOP` teardown (Phase 5):** Confirm real Windows UDP stack produces zero server `WSAECONNRESET` (ICMP Port Unreachable) during graceful UDP client stop.

---

## 9. Locked-In Policy Decisions (Confirmed 2026-12-26)

1. **CLI & Wire Fast-Path (Option C):** TCP v2 is the default on template `-Listen:*` (as legacy `-PatternEngine` is scheduled for removal). `-Pattern:generic` enables Generic Server mode (`+1.0 RTT` `WorkRequest`/`WorkResponse`); fixed `-Pattern:push|pull|pushpull|duplex` uses the **0-extra-RTT Fixed fast-path** (`56B ctsV2ServerGreeting` with `ServerGeneric=0` and `serverEpochBytes` → immediate `MoreIo`). Clients need no version flag and work transparently against both Fixed and Generic servers. `-ListenCompat` remains untouched for legacy 2.0.4.0 clients, and `-ProtocolVersion:1` provides an explicit client escape hatch.
2. **Epoch Activation & Default Sizing (Option 2B + 256 MiB):** Epochs are **off by default (`0`)** unless `-EpochTransfer`, `-GracefulTimeLimit`, or `-GracefulStopEvent` is passed. When activated without an explicit `-EpochTransfer`, unthrottled default is **256 MiB** (floored at `10 × -Buffer` and rounded up to a `-Buffer` multiple), auto-clamped to `clamp(5 × bytesPerSec, 64 KiB, 256 MiB)` when `-RateLimit` is set. `-EpochTransfer:0` explicitly disables epochs.
3. **Generic Server Caps & UDP Anti-Reflection (Always-On Challenge + Option 3A):** `0x2004 CHALLENGE` stateless return-routability cookie is **always on** for UDP v2 Generic mode. Generic Server uses generous lab defaults (`ServerMaxTransfer` unlimited `< UINT64_MAX`, `ServerMaxActiveUdpStreams = 1024`, `ServerMaxFrameSizeBytes = 1 MiB` capped by shared buffer, UDP bitrate uncapped unless `-MaxUdpBitrate`/`-RateLimit` set) with optional `-ServerMax*` overrides, while TCP buffers/concurrency/rate remain strictly server-owned and mandatory UDP structural/arithmetic bounds are always enforced.
4. **Hard-Cap `-TimeLimit` Exit Code on Incomplete Graceful Drain (Option 4A):** If hard `-TimeLimit` fires while graceful drain is still incomplete, log `GracefulDrainTimedOut` and return `static_cast<int>(errorCount)` if `errorCount > 0`, otherwise **`ERROR_TIMEOUT` (`1460`)** — ensuring a wedged drain never silently exits `0`.
