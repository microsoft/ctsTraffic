# ctsTraffic reliability workload definitions (draft)

> Draft for review. All numbers are provisional until run on real hardware.

## 1. Goal

Give every network deployment the same baseline workloads, so results can be compared. A scenario JSON can still specify exactly how to run the tools.

**Reliability** means failure-free operation over a stated exposure. **Resiliency** means recovery from a declared disturbance, and is measured separately.

## 2. Profiles

Within each profile there will be 2 roles: server roles which accept connections, and client roles which establish outbound connections. A single device (physical machine, VM) can be scheduled to run a single role, or a single device can be scheduled to run multiple roles.

We have 3 different **Reliability Profiles** - each deliberately focused on measuring specific scenario-scoped behaviors of the networking stack.

| Profile | Traffic description | What it looks to measure |
| --- | --- | --- |
| **Connection Scale** | Large numbers of short-lived connections, alongside long-lived connections with deliberately different gaps between sends | Servers should reliably accept large numbers of connections, maintaining data transfers across every connection without failures, and teardown all connections cleanly. Different send-gaps in client workloads will more deeply exercise the networking stack by affecting timers that trigger off of data being sent and received (e.g., TCP algorithms). |
| **Input / Output Endurance** | Maximizing IO throughput across fewer stable connections | Heavy I/O surviving a long period of time and maintaining consistent throughput. |
| **UDP Streaming** | UDP media streams, run alone | Streams starting, continuing and delivering uncorrupted data, with loss compared against the baseline. |

UDP runs alone because TCP load on the same path would cause drops that make UDP results noise. Mixing TCP and UDP belongs in the resiliency tests, which aren't planned yet.

Connection targets are set **per server role as defined by the Profile.** Multiple client roles (and/or multiple client machines) connecting to that server share the connection target.

Clients will have different roles for the `Connection Scale` Profile. Client roles can differ in `-Pattern`, `-Transfer`, and send timing (`-Buffer`,  `-RateLimit`,`-BurstCount` and `-BurstDelay`). Every role uses `-MsgWaitAll:random`.

## 3. Tiers

| Tier | Per profile | Baseline | Verdict |
|---|---|---|---|
| **Spot** | 1h | On demand | Smoke test |
| **Daily** | 8h | Paired against the previous build from the same or related branch | Compared with that build |
| **Overnight** | 24h | Paired against the latest released Windows version of the same SKU | Compared with that release |

A paired baseline uses the same hardware, topology, `ctsTraffic` binary, profile and duration. Only the OS build differs.

## 4. Failures

| ID | Failure | Detected by |
|---|---|---|
| F1 | Connection never starts I/O | NetworkErrors |
| F2 | Connection dropped | NetworkErrors |
| F3 | Data integrity (requires `-Verify:data`) | ProtocolErrors |
| F4 | Stalled or overdue | Automation checks connection time against the deadline |
| F5 | System: bugcheck, reboot, `ctsTraffic` crash, verifier stop | Host evidence |

- **Success:** all planned connections complete with no F1–F5 on either side, and the run holds its connection target.
- **Connection target:** sample the server's open (in-flight) connections through the run, summed across its instances. After ramp-up, they should stay at 95% of the planned count or more (provisional).
- **Bytes:** record bytes sent and received, per connection and per run, to look for scaling problems. There is no target yet.
- Failures always count, even in a run that misses its connection target. Such a run can't pass.
- A failure seen by both ends counts once.
- Every failure counts toward MTBF and failures per million connections.
- Corruption and bugchecks fail the run regardless of baseline.
- A run that lacks evidence or had a lab fault is **invalid**: no verdict. Failures caused by the lab fault don't count.
- Report drops caused by declared network limits separately.

## 5. Parameters

**Connection counts are per server role.** Each count is the total connections that all of its clients keep open to that server.

- **Splitting across client machines:** if several machines run the same client role, each takes an equal share of `-Connections`. For example, with `-Connections:3000` and three machines, each uses `-Connections:1000`.
- **`-Iterations`:** every machine running a client role uses the same `-Iterations` value; don't divide it between the clients. It sets how many rounds of connections run, so each machine makes `-Connections` × `-Iterations` connections in total and then stops.
- **`-TimeLimit`:** only a backstop for a run that doesn't end on its own.

Both TCP profiles use `-MsgWaitAll:random`. This option still needs to be added to `ctsTraffic`:

- Each side chooses independently for each connection.
- Split connections about evenly, so baseline and new builds get the same mix.
- Record each connection's choice, so failures can be traced to it.

### I/O APIs

These apply to TCP. For now, both TCP profiles split connections:

| API | `ctsTraffic` option today | Share of connections |
|---|---|---|
| Overlapped I/O | `-io:iocp` (default) | 90% |
| Registered I/O (RIO) | `-io:rioiocp` | 10% |

How a run selects the split is TBD. `-io` currently applies to a whole `ctsTraffic` process.

**To add later**, each with non-blocking `send()` and `recv()`:

- `select`
- `WSAEventSelect`
- `ProcessSocketNotifications`

Their options and shares are also TBD. Expect limitations:

- `-PrePostRecvs` and `-MsgWaitAll` may not apply. For example, `MSG_WAITALL` isn't supported on non-blocking sockets.
- Some APIs need a minimum OS version. `ProcessSocketNotifications` needs build 20348 or later.

Record the API each connection used, so failures can be traced to it.

### Connection Scale

There are two levels, chosen by the hardware. Compare runs only at the same level.

Each group is split evenly between `duplex` and `pushpull`. Most connections are long-lived, with different send gaps. No connection is planned to last more than 15 minutes.

The shares and counts below are connections open at the same time, per server role. Each count is per pattern, so double it for both.

| Group | Share | Client send gap | Lifetime | Standard, per pattern | High-end, per pattern |
|---|---|---|---|---|---|
| Short | 2% | none | about 30s | 250 | 1,250 |
| Gap A | 40% | 50ms | 15 min | 5,000 | 25,000 |
| Gap B | 38% | 1s | 15 min | 4,750 | 23,750 |
| Gap C | 10% | 60s | 15 min | 1,250 | 6,250 |
| Gap D | 10% | 5min | 15 min | 1,250 | 6,250 |
| **Total open** | **100%** | | | **12,500** (25,000 both) | **62,500** (125,000 both) |

Short connections are replaced 30 times as often as the others, so they are about **38% of all connections served**, though only 2% of those open.

- Each group and pattern is one client role, run as its own instance, so report failures per role.
- **Assumption:** the server runs generically, and each client specifies `-Pattern`, `-Transfer`, and for `pushpull`, `-PushBytes` and `-PullBytes` when it connects. This is being added to `ctsTraffic`.
- For `pushpull`, set `-PushBytes` and `-PullBytes` to the group's `-Buffer`, so each turn is one send.
- Each side paces only what it sends. See [Server pacing](#server-pacing).
- All roles use `-Shutdown:random` (proposed). See [Shutdown](#shutdown).

#### Server pacing

The two directions of a connection are paced independently. Both sides use `-BurstCount:1`, so `-BurstDelay` is the wait before each send. Clients pass no timing to the server.

The server needs `[low,high]` support in `-BurstDelay`. It picks a value once per connection and logs it. Clients use a fixed value.

Each server role runs one instance per send gap, each on its own port:

| Instance | Server settings | Groups | High-end connections |
|---|---|---|---|
| 50ms | `-Buffer:512 -BurstCount:1 -BurstDelay:[40,50]` | Gap A | 50,000 |
| 1s | `-Buffer:8192 -BurstCount:1 -BurstDelay:[900,1000]` | Short, Gap B | 50,000 |
| 60s | `-Buffer:6000 -BurstCount:1 -BurstDelay:[54000,60000]` | Gap C | 12,500 |
| 5min | `-Buffer:3000 -BurstCount:1 -BurstDelay:[270000,300000]` | Gap D | 12,500 |

- With `duplex`, both sides send on their own schedule. The client is the slower side, so it sets the lifetime.
- With `pushpull`, the sides take turns, so the two delays add up. That is why `pushpull` long-lived roles use half the `-Transfer`.
- Short clients add no delay, so the server sets their lifetime.
- Both sides use the same `-Buffer` within a group.

#### Short-lived roles

Clients use `-Buffer:8192` with no `-BurstCount` or `-BurstDelay`. Both patterns use `-Transfer:524288`, the total of both directions.

| | Standard | High-end |
|---|---|---|
| New connections/s, both patterns | about 17 | about 83 |
| Data rate, both patterns | about 0.07 Gbps | about 0.35 Gbps |
| Overdue | more than 90s | more than 90s |

| Tier | `-Iterations` | Standard total connections | High-end total connections |
|---|---|---|---|
| Spot | 120 | 60,000 | 300,000 |
| Daily | 960 | 480,000 | 2.4 million |
| Overnight | 2,880 | 1.44 million | 7.2 million |

#### Long-lived roles

Connections live about 15 minutes, so `-Iterations` is four per tier hour: Spot 4, Daily 32, Overnight 96. Overdue after 20 minutes.

| Group | `-Buffer` | `-BurstDelay` (client, ms) | `-Transfer`, `duplex` | `-Transfer`, `pushpull` | Extra | High-end data rate, both patterns |
|---|---|---|---|---|---|---|
| Gap A | 512 | 50 | 18,432,000 | 9,216,000 | | about 6.3 Gbps |
| Gap B | 8192 | 1000 | 14,745,600 | 7,372,800 | | about 4.7 Gbps |
| Gap C | 6000 | 60000 | 180,000 | 90,000 | `-KeepAliveValue:30000` | about 15 Mbps |
| Gap D | 3000 | 300000 | 18,000 | 9,000 | No keepalive within the gap | about 1.5 Mbps |

- Gap A is the heaviest load: about 1.5 million sends per second across both ends at High-end. Test it early.

- Gap C and Gap D test sending after a long quiet period.
- Gap D exceeds some middlebox idle timeouts (Azure Load Balancer defaults to 4 minutes). Declare these limits for the deployment.

**Needed before High-end can run:**

- **Ports.** See [Ports and `TIME_WAIT`](#ports-and-time_wait).
- **`ctsTraffic` scaling.** Each process scans every connection it tracks, taking a lock on each, when one starts I/O or closes. This may limit the rate at 25,000 per client process, and more so on the 50ms and 1s server instances holding 50,000 each. Not measured.

Example, High-end Spot, Short `duplex`:

```
ctsTraffic.exe -Listen:* -Port:4445 -Buffer:8192 -BurstCount:1 -BurstDelay:[900,1000] -MsgWaitAll:random
ctsTraffic.exe -Target:<server> -Port:4445 -Pattern:duplex -Transfer:524288 -Buffer:8192 -MsgWaitAll:random -Shutdown:random -Connections:1250 -Iterations:120
```

### Input / Output Endurance

Unthrottled. Connection counts are totals per server role.

| Setting | Default variant | Multi-receive variant |
|---|---|---|
| `-Connections` | 32 | 16 |
| `-PrePostRecvs` | 1 | 2 or 3 |
| `-Buffer` | 1048576 (1 MB) | 1048576 (1 MB) |
| `-Iterations` | 1 | 1 |
| `-Transfer` | calibrated (below) | calibrated (below) |
| `-Verify` | `data` | `data` |
| `-Pattern` | `duplex` | `duplex` |
| `-Shutdown` | `graceful` | `graceful` |
| `-MsgWaitAll` | `random` | `random` |

| Tier | Duration | `-TimeLimit` (ms, safety cap) | `-Transfer` at 1 Gbps | `-Transfer` at 10 Gbps | `-Transfer` at 40 Gbps | `-Transfer` at 100 Gbps |
|---|---|---|---|---|---|---|
| Spot | 1h | 4,320,000 | 14,062,500,000 | 140,625,000,000 | 562,500,000,000 | 1,406,250,000,000 |
| Daily | 8h | 34,560,000 | 112,500,000,000 | 1,125,000,000,000 | 4,500,000,000,000 | 11,250,000,000,000 |
| Overnight | 24h | 103,680,000 | 337,500,000,000 | 3,375,000,000,000 | 13,500,000,000,000 | 33,750,000,000,000 |

`-Transfer` is the total bytes per connection, split between send and receive. Values are for the default variant with two server roles on the link (for example, two devices each running both roles), so 64 connections, and full line rate both ways. With only one server role, or for the multi-receive variant with its 16 connections, double `-Transfer` (both together: four times). Replace with measured values: 2 × baseline bytes/s one way on the wire × seconds ÷ total connections on the link.

Example, Spot at 40 Gbps:

```
ctsTraffic.exe -Listen:* -Pattern:duplex -Buffer:1048576 -Transfer:562500000000 -Verify:data -MsgWaitAll:random
ctsTraffic.exe -Target:<server> -Pattern:duplex -Buffer:1048576 -Transfer:562500000000 -Verify:data -MsgWaitAll:random -Connections:32 -Iterations:1 -TimeLimit:4320000
```

- Calibrate on the baseline build. On faster links, double the connections until the throughput gain is under 5%.
- Reuse the baseline's `-Transfer` on the new build.
- Failed connections aren't replaced. Report the lost exposure.
- Overdue: more than 10% over the expected time.
- `push` and `pull` aren't baseline runs. Use them to narrow down a `duplex` failure.

### UDP Streaming

Run this profile alone, with no TCP traffic. Set the total stream rate well below what the link and hosts can carry, so baseline loss is near zero.

The first version uses only the `ctsTraffic` media stream (`-Protocol:udp`). The client sends `START`, and the server streams frames to it at a fixed rate. Use `-Verify:data`. Nothing is retransmitted. The `-io` option doesn't apply.

| Event | Treatment |
|---|---|
| Stream never starts | Failure |
| Stream stops partway | Failure |
| Corrupted data | Failure |
| Lost or duplicate frames | Record the rate and compare with the baseline; not a failure by itself |

Stream counts, rates and durations are TBD.

**Not exercised by the media stream (later work):**

- Request and response traffic; traffic that is streaming client to server (today it's just server to client)
- Long quiet gaps, such as those that hit NAT timeouts.
- UDP send and receive offloads.
- Multicast. `ctsTraffic` needs to add multicast support.

### Shutdown

| `-Shutdown` | What the client does | `TIME_WAIT` |
|---|---|---|
| `graceful` | Sends FIN and waits for the server's FIN | Yes, on the client |
| `rude` | Closes with a reset (RST) after the server confirms the transfer | No |
| `random` | Picks one of the two for each connection, about evenly | About half |

**Proposal:** `random` for Connection Scale. One run covers both teardown paths and needs fewer ports. Input / Output Endurance stays `graceful`; it has too few connections for this to matter.

- Each path gets about half the connections, so a clean run shows only half as much for each path.
- `ctsTraffic` doesn't log the choice per connection. It should, so failures can be traced to a path.
- To narrow down a failure, rerun with `graceful` or `rude` only.
- `-Shutdown` is a client-only option.

### Ports and `TIME_WAIT`

Devices running a client role need this setup; server-only devices don't. The client closes first in a graceful shutdown, so `TIME_WAIT` builds up on the connecting side.

**Ports needed** = open outbound connections + connections still in `TIME_WAIT`

Totals for Connection Scale, per server role. They allow for all the long-lived connections ending at about the same time. Divide by the number of client devices; add them up if one device connects to several servers.

| Level | Graceful, 120s wait | Random, 120s wait | Random, 30s wait | Rude |
|---|---|---|---|---|
| Standard | 52,000 | 39,000 | 38,000 | 25,000 |
| High-end | 260,000 | 192,000 | 190,000 | 125,000 |

Both levels exceed the default dynamic port range of 16,384, so apply at least option 2 below.

**Options:**

1. **Add client IP addresses (preferred).** Each address can reuse the same port numbers. Pass one `-Bind` per address; `ctsTraffic` rotates through them and sets `SO_PORT_SCALABILITY`.
2. **Widen the dynamic port range** from the default 16,384 to 64,511:
   ```
   netsh int ipv4 set dynamicport tcp start=1025 num=64511
   netsh int ipv6 set dynamicport tcp start=1025 num=64511
   ```
3. **Shorten `TIME_WAIT`.** Set `TcpTimedWaitDelay` (seconds) under `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, then reboot. Microsoft pages give different defaults (120 and 240), so measure it on the build under test.
4. **Use rude or random shutdown.** See [Shutdown](#shutdown).
5. **Use port auto-reuse.** Set `Set-NetTCPSetting -AutoReusePortRangeStartPort` and `-AutoReusePortRangeNumberOfPorts`, then spread connections over several server addresses or ports. `ctsTraffic` detects this and uses `SO_REUSE_UNICASTPORT` instead of `SO_PORT_SCALABILITY`.

**Socket options and IOCTLs reviewed** (from documentation and code; not tested):

| Option | What it does | Use for us |
|---|---|---|
| `SO_PORT_SCALABILITY` | Allows the same port on each local address | Yes; already set with `-Bind` |
| `SO_REUSE_UNICASTPORT` | Picks the port at `ConnectEx`, so one port can serve different destinations | Yes; needs option 5 |
| `SO_LINGER` with zero timeout | Closes with a reset | Yes; this is `rude` |
| `SO_REUSEADDR` | Binds to a port already in use | No; unpredictable, and doesn't end `TIME_WAIT` |
| `DisconnectEx` with `TF_REUSE_SOCKET` | Reuses the socket handle | No; `TIME_WAIT` still applies |
| `SIO_ACQUIRE_PORT_RESERVATION`, `SIO_ASSOCIATE_PORT_RESERVATION` | Reserves a block of ports | No; adds no ports |
| `SO_RANDOMIZE_PORT` | Picks a random port | No; adds no ports |

None of these lets a new connection reuse the same address and port pair while it is in `TIME_WAIT`.

**Recommended for High-end:** 8 addresses per client device with the widened range, about 516,000 ports. This covers even a single client device with graceful-only reruns; more client devices need fewer each.

```
ctsTraffic.exe -Target:<server> -Bind:10.0.0.11 -Bind:10.0.0.12 ... -Bind:10.0.0.18
```

- Don't use `-LocalPort`; it restricts connections to the ports you name.
- Cloud VMs also need the extra addresses added to the NIC in the platform.
- Use the same settings for baseline and new builds, and record them.
- Check the port budget before a run. A run without enough ports is invalid. With enough ports, running out is a failure, since it could be a port leak.

## 6. Run modes

- **Diagnostic:** Driver Verifier and kernel debugger attached.
- **Clean:** used for leak trends.

Connection failures are tracked in both modes. No failures are expected in either, including under Driver Verifier. Record the mode with each result.

Driver Verifier slows IO, so Diagnostic mode differs:

- The connection target still applies. Server memory could limit it.
- There is no IO target.
- The overdue limits in section 5 don't apply, or healthy connections would be flagged. It needs a longer limit or stall detection (not yet in `ctsTraffic`).
- Input / Output Endurance needs a smaller `-Transfer`, so connections finish before `-TimeLimit`.
- Keep Driver Verifier's low resources simulation off. It deliberately fails memory allocations.

## 7. What zero failures shows

A run with no failures doesn't prove the failure rate is zero. It shows failures are rarer than 1 in some number of connections, at a stated confidence. With no failures in *n* connections, that number is about *n*/3 at 95% confidence and *n*/6.9 at 99.9% confidence.

A clean run shows failures are rarer than **1 in this many** connections, over all Connection Scale connections. Bigger is better.

| Tier | Standard, 95% | Standard, 99.9% | High-end, 95% | High-end, 99.9% |
|---|---|---|---|---|
| Spot | 53,000 | 23,000 | 263,000 | 114,000 |
| Daily | 420,000 | 183,000 | 2.1 million | 920,000 |
| Overnight | 1.3 million | 550,000 | 6.3 million | 2.7 million |

Each pattern or group has only part of the connections, so its own number is smaller.

## 8. Open items

- Decide whether to run both modes at every tier.
- Add `-MsgWaitAll:random` to `ctsTraffic`.
- Confirm `-Shutdown:random` for Connection Scale, and log the choice per connection.
- Add the generic server to `ctsTraffic`, including `-PushBytes` and `-PullBytes` from the client.
- Add `[low,high]` support to `-BurstDelay` in `ctsTraffic`, and log the values per connection.
- Test that pacing gives the planned lifetimes and send rate, especially at 50ms, where timer resolution matters.
- Add stall detection in `ctsTraffic`; no per-connection I/O timeout was found.
- Decide how a run selects the overlapped and RIO split, and log the API per connection.
- Add `select`, `WSAEventSelect` and `ProcessSocketNotifications` I/O to `ctsTraffic`, and set their shares.
- Define UDP stream counts, rates and durations.
- Add multicast support to `ctsTraffic`.
- Validate all parameters on real hardware.
