# Leak Detection Workflow

Status: **Draft; approved collection approach. No thresholds and no leak
verdict by design.** This document is the authoritative definition of how a
scenario that requests leak checking collects user-mode memory and kernel pool
data. Scenarios reference it rather than restating it.

The lab is not final hardware, so the tooling **collects and returns the
numbers** (slopes, deltas, normalized growth) as informational output and
issues no leak / not-leak verdict. Later, with real data on final hardware,
suspicious scenarios are rerun for a very long time for stronger evidence.
Thresholds, floors and noise-floor multiples are optional scenario-supplied
inputs for that later use; nothing is calibrated or approved now.

## Why a single before/after snapshot is not enough

Windows networking components grow caches, lookaside lists, and per-connection
structures on first use and retain them afterwards. A single before/after
comparison cannot distinguish that one-time warm-up growth from a leak. A leak
is growth that **keeps happening in proportion to work** across repeated,
identical workloads on the same boot.

## Scope and preconditions

- Applies to verifier-disabled runs (Goal 1B) whose scenario requests leak data. Verifiers change allocation
  behavior and are not used for leak or work-rate measurements.
- All iterations run on the same boot of every VM. A reboot, crash, or
  verifier change invalidates the series; start over.
- The approved pool-tag snapshot tool must work on the target build and
  architecture before the first iteration. The approved tool is a PowerShell
  script in this repository that calls `NtQuerySystemInformation` with
  `SystemPoolTagInformation` and writes one CSV row per tag (tag, paged and
  nonpaged allocs, frees, and bytes). It has no external dependency and runs
  on x64 and ARM64.
- Use the same workload configuration, `-TimeLimit`, topology, and address
  family for every iteration.

## Workflow

1. **Start persistent servers.** Start the ctsTraffic server (listener) on each
   server VM once and keep it running across the warm-up and all measured
   iterations. Its process memory, handle count, and thread count across
   iterations are the primary user-mode leak signal.
2. **Measure the noise floor.** With servers listening and no client traffic,
   capture `K` snapshots (default 3) at a fixed interval. The per-metric spread
   is the noise floor used by the analysis.
3. **Warm-up iteration.** Run one full client iteration. Retain its artifacts
   but exclude it from the trend; it absorbs first-use cache growth. Data
   collected after the warm-up is critical for data quality.
4. **Quiesce, then snapshot `S0`.** Apply the quiescence gate below and take
   the baseline snapshot.
5. **Measured iterations.** Run `N` identical client iterations (approved
   default `N = 5`). After each, apply the quiescence gate and take snapshot
   `S1` … `SN`. During each iteration, sample the client process time series
   (private bytes, handles, threads) and the system pool counters every
   5 seconds.
6. **Cool down and take the final snapshot.** The cool-down/quiescence before
   the final snapshot is equally critical for data quality; a non-quiescent
   snapshot makes the series inconclusive for data quality.
7. **Analyze** each metric as described below and return the numbers.
8. **Optional follow-up (later).** With real data from final hardware, a
   suspicious scenario is rerun for a very long time, optionally with targeted
   pool-allocation tracing for the tag of interest. Do not run tracing during
   the measured series, because tracing changes allocation behavior.

### Quiescence gate

Take a snapshot only after all of these hold, and record the elapsed wait:

- Every client ctsTraffic process has exited and its exit code is recorded.
- No test-port TCP connections remain on the test interfaces other than the
  server listeners, including `TIME_WAIT` (Windows default is 120 seconds; use a
  bounded wait and record the residual count if it expires).
- CPU use is below 5% for a 60-second settle interval.

The quiescence wait is bounded at 5 minutes, which covers the default
120-second `TIME_WAIT`.

If the gate times out, take the snapshot anyway, mark it `not quiescent`, and
treat the iteration as inconclusive for leak analysis.

## What each snapshot captures (per VM)

| Category | Metrics |
| --- | --- |
| Kernel pool by tag | Paged and nonpaged allocation count and bytes per tag (approved tool) |
| Kernel pool totals | `Memory\Pool Paged Bytes`, `Memory\Pool Nonpaged Bytes` |
| System memory | `Memory\Committed Bytes`, `Memory\Available Bytes` |
| System objects | Total handle count, process count, thread count |
| Persistent server process | Private bytes, working set, handle count, thread count |
| Network state | TCP connection counts by state on the test interfaces |
| Work completed | Cumulative completed connections and bytes from ctsTraffic output |

The client process exits each iteration, so its leak signal is the
per-iteration time series: its steady-state and peak private bytes and
handle counts should be flat across iterations, not rising.

## Analysis

For each metric, using `S0` … `SN`:

1. Compute interval deltas `d1` … `dN` and the least-squares slope.
2. Normalize growth by work done: bytes (or count) per 1,000 completed
   connections and per GiB transferred. Fixed-time iterations complete slightly
   different amounts of work, so normalization is required for comparison.
   Report both; workloads with few large connections depend mostly on the
   per-GiB value.
3. Record, per metric, how many of the `N` intervals grew and the total growth
   `SN - S0` next to the measured noise floor. These are informational.
4. Report every metric with its deltas, slope, normalized growth, intervals
   grown and noise floor, sorted by normalized growth. No leak / not-leak
   verdict is issued. If a scenario optionally supplies thresholds, the
   report may additionally state the comparison against them, labelled as
   scenario-supplied.

Thresholds (noise-floor multiple, absolute and relative floors per metric
class) are **optional scenario-supplied inputs for later use on final
hardware**. They are not calibrated, proposed or approved now, and no threshold
is wired into code. Without them the analysis output is informational only.

## Outcomes

| Result | Meaning |
| --- | --- |
| Collected | All snapshots present and quiescent, warm-up excluded, numbers returned; no verdict. |
| Complete | Collected, plus every sample and artifact the scenario specified, with provenance. This is the infrastructure success condition. |
| Inconclusive (data quality) | Missing snapshots, a non-quiescent snapshot, a reboot during the series, or incomplete samples. |

Later, on final hardware, an owner may choose to rerun a scenario with
suspicious numbers for a very long time and may supply thresholds; a
suspected-leak or confirmed-leak judgement is made by people from that data,
not by this tooling.