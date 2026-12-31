# G1B-CLEAN-BASELINE — Archived Shakedown Record and Threshold Proposal

Status: **Archived. Not needed, never approved, not a gate; nothing here is
wired into code.** Owner decision 2026-12-27: the lab is not final hardware,
so no baselines, thresholds, floors or ceilings are calibrated or approved now.
Thresholds and verdicts are optional scenario-supplied inputs for later use on
final hardware; without them a run reports `collected, complete, no verdict`.

This document is kept as (1) the record of the AMD64 3-series **infrastructure
shakedown evidence** (see [observed data](#observed-pre-hardening-amd64-data-2026-12-26-shakedown-evidence))
and (2) a worked example of how a scenario author *could* derive optional
thresholds from real data on final hardware. It sets no threshold, authorizes
no workload, and no lab-owner approval is pending. The text below is the
original proposal, preserved as an example method; where it says "blocker",
"approve", "must" or "fail-closed" for thresholds, read it as describing that
optional later use only.

**Historical sections.** Everything from "Scope" through "Decisions the lab
owner must make" is the original proposal and is stale: it refers to a
"3-series rule", a "confirmation run", blockers and approvals that
[leak detection](../leak-detection.md#analysis) no longer defines (that
document now collects numbers with no verdict and has no such rule or step),
and to the "Proposed" execution design, which has since been implemented (see
[STATUS](../STATUS.md)). Read it only as an example method; the shakedown
evidence section is the one part kept as a record.

## Scope

The code still has a `Characterization` / `Acceptance` mode; it stays unused or
optional and is to be revisited with the generic translator.

*(Archived description of the original proposal.)* `Get-CtsG1bBaselinePlan` (`TestScripts/Reliability/src/ScenarioPlan.ps1`)
always reports `ExecutionUnsupported`, and on `v1` also reports
`ServerWatchdogUnresolved` and `ServerStopProcedureUnresolved`. In `Acceptance`
mode it adds five calibration blockers, which block acceptance but not
characterization:

| Blocker ID | Criterion | Item |
| --- | --- | --- |
| `G1B-03.WorkTarget` | G1B-03 | Completed work required per measured iteration |
| `G1B-03.WorkRateTolerance` | G1B-03 | Allowed iteration-to-iteration variance |
| `G1B-04.LeakThresholds` | G1B-04 | User-mode process memory leak thresholds |
| `G1B-05.LeakThresholds` | G1B-05 | System memory and pool-total leak thresholds |
| `G1B-06.LeakThresholds` | G1B-06 | Per-tag pool leak thresholds |

The blockers would clear only when the resolved scenario carries a value
for each item (draft JSON fields `workTarget`, `workRateTolerance`,
`leakThresholds`, currently `null`). Under the 2026-12-27 decision these
fields stay `null` and optional, and the `Acceptance` mode blockers are not a
completion gate; no wiring is planned.

## Data that exist today

- Two finite pilots (2026-11-30, see the
  [readiness log](../history/readiness-log-2026-11.md)): pilot 1 completed 451
  connections before its 300 s client cap with 8 in flight at the cutoff;
  pilot 2 completed 1,024 of 1,024 in 588 s. Neither used the G1B
  configuration (persistent server, `-Connections:8 -TimeLimit:300000`,
  `-Bind`, 5 s status), neither is a leak series, and the two differ in cap
  and stop mode. They show the order of magnitude only (about 1.5 to 1.7
  completed connections per second, derived from reported counts); they
  **cannot** justify a target or tolerance.
- Pool-tag snapshots exist only as capability checks and pilot before/after
  pairs. No `S0`-`S5` series, no idle noise-floor capture (3 x 60,000 ms) and
  no measured-iteration data exist.

Everything below therefore needs **characterization run 1 (below)** first.
The proposed path to running one series (watchdog, stop procedure, runner
slice, clock gate, approvals) is in the
[execution design](goal1b-execution.md).

## Characterization run set

Every item derives from the same data, so collect it once. This set is a
prerequisite and is itself blocked by the server watchdog and stop procedure
and by pool-tag, approval and preflight gates.

- **Run 1 / 2 / 3:** three independent G1B series, each on its own clean boot
  (restored checkpoint) with the full G1B workload: persistent server, idle
  noise floor (3 snapshots, 60,000 ms apart, servers listening, no client
  traffic), one discarded warm-up, five measured 300,000 ms iterations,
  `S0` through `S5` after each quiescence gate, on both VMs. (The original
  proposal called this the "3-series rule"; the current leak document has no
  such rule.)
- Yield: 15 measured iterations, 3 noise floors (9 idle snapshots) and 18
  `S` snapshots per VM.
- **Validity of a series:** same boot throughout, no reboot or crash, both
  verifiers disabled, all `S0`-`S5` and noise snapshots present and
  quiescent, all five measured iterations have final summaries, and no
  unexplained failure. An invalid series is retained but excluded from
  derivation; derivation needs **at least 3 valid series**, so a fourth or
  later run is added rather than relaxing the rule.
- **Missing data:** a missing summary, snapshot, counter sample or tag row is
  *missing*, never zero. It makes that series invalid for the affected
  metric; it is never imputed or interpolated.
- **Outliers:** no automatic removal. An iteration may be excluded only with
  a recorded, evidence-based reason (non-quiescent, observed failure, other
  invalidity). Large but valid noise values are kept and raise the noise
  floor rather than being trimmed. Do not remove a growth trend by raising a threshold: a metric that
  grows in at least `N - 1` of `N` intervals in every valid series is a
  suspected leak and goes to a confirmation run, not into the floor.
- **Raw evidence:** every derivation records inputs (run IDs, artifact paths,
  SHA-256), the statistic, and the resulting value, so an approver can
  reproduce it.

## Item 1: `G1B-03.WorkTarget`

- **Quantity:** completed (successful, verified) connections and transferred
  bytes per measured iteration. Connections in flight at the cutoff are not
  completed work.
- **Evidence:** the per-iteration client final summary, connection CSV and
  status CSV for iterations 1-5 (warm-up excluded), cross-checked against the
  server summary. If the pilot-confirmed cutoff accounting differs from the
  summary, derive from the CSV and record the difference.
- **Derivation (Proposed):** per run set, take the minimum completed
  connection count `Cmin` and bytes `Bmin` over the 15 valid iterations. The
  target is a lower bound `floor(Cmin x (1 - m))`, same for bytes, where the
  margin `m` is chosen by the lab owner (see decision 2). Report median and
  observed range beside it. A target set from fewer than 15 valid iterations
  is not eligible.
- **Decidable now:** the quantity, unit, source, exclusion of in-flight
  connections, and that the target is a lower bound on both count and bytes.
- **Needs data first:** the value.
- **Fail-closed:** no approved target keeps the blocker (characterization only).
  In an acceptance run, a missing summary for an iteration is inconclusive
  (unless an observed failure already fails the run); a completed count below
  the target fails G1B-03.
- **Starting value:** none. To be derived from characterization runs 1-3.

## Item 2: `G1B-03.WorkRateTolerance`

- **Quantity:** spread of completed work across the five measured iterations
  of one run: `(max - min) / median`, for connections and for bytes.
- **Evidence:** the same 15 iterations (3 runs x 5), computed per run.
- **Derivation (Proposed):** tolerance `T = k x` (largest per-run relative
  spread among the valid runs), rounded up, with `T` never below the
  quantization floor below. Between-run differences (separate boots) are
  recorded but are not the acceptance statistic, because an acceptance run is
  one series on one boot. `k` is a lab-owner decision (decision 2).
- **Quantization floor (decidable now):** with 8 concurrent connections and
  up to 8 in flight at the cutoff, a single iteration's count is uncertain by
  about one concurrency window. `T` must not be set below
  `8 / median completed connections`; a tolerance tighter than that is
  indistinguishable from the cutoff granularity.
- **Fail-closed:** unapproved `T` keeps the blocker; fewer than 5 valid
  iterations in an acceptance run, or any iteration lacking a summary, is
  inconclusive; spread above `T` fails G1B-03.
- **Starting value:** none beyond the floor. To be derived from runs 1-3.

## Items 3-5: leak thresholds (`G1B-04`, `G1B-05`, `G1B-06`)

These share the method of the original proposal (the flag rule below is not
in the current [leak detection](../leak-detection.md#analysis), which returns
numbers with no verdict).
A suspected leak would require growth in at least `N - 1` of `N` = 5 intervals
**and** `SN - S0` above the largest of: the noise-floor multiple, the absolute
floor and the relative floor of the metric's class. Each class therefore needs
three numbers.

Shared derivation (Proposed):

1. **Noise floor** per metric and VM: for each run, `max - min` of the three
   idle snapshots; use the largest across the 3 valid runs. Three snapshots is
   a small sample, so the noise multiple `M` is not applied to a single
   run's spread.
2. **Absolute floor (not derived from observed growth):** a class-level
   minimum meaningful growth in the metric's own unit (for example a
   whole number of handles or threads, or a page-multiple of bytes), proposed
   by the lab owner with a stated reason. It must **not** be the maximum
   `|SN - S0|` seen in the calibration runs: the rule flags growth strictly
   above the floor, so a floor equal to the observed maximum can never flag
   any calibration observation and would make the search below pick `M = 2`
   whatever the noise. Observed growth is reported beside the floor as
   context only.
3. **Relative floor:** `rf` times `S0`, with `rf` a lab-owner fraction set the
   same way (never the maximum observed `|SN - S0| / S0`). It applies only to
   a metric with `S0 > 0`. For a metric whose `S0` is zero, or a tag absent
   at `S0` and first seen later, there is no relative term and no division:
   the flag uses the absolute growth `SN - 0` against the larger of the
   noise-floor multiple and the absolute floor. If such a series is also
   missing a valid noise floor the metric is inconclusive.
4. **Multiple `M` (independent rule, leave-one-out):** for each fold, take
   the per-metric noise floor from two runs and test the held-out third run:
   the held-out run must not be flagged at `M x` (largest noise of the two
   training runs) combined with the floors above. `M` is the smallest integer
   of at least 2 (a multiple of 1 is no margin over noise) for which no
   metric is flagged in any of the three folds. Also record, per metric, the
   ratio `|SN - S0| / noise` for every run so the owner can see how close
   observed growth is to the noise-based limit. Honest limit: three series
   give three folds drawn from the same boots and image, no known leak is
   present to show detection, and noise is estimated from 3 snapshots per
   run. The result is therefore only a **provisional** threshold, to be
   revalidated by a known-growth injection (separate approval) and on the
   first acceptance runs before it is treated as final. If a fold flags at a
   multiple the owner finds implausibly large, the metric stays unthresholded
   (inconclusive) rather than being widened to fit. If a fold's training
   noise floor is zero (for example, two flat idle captures), the
   growth-to-noise ratio is unavailable for that fold. If that fold still
   flags the held-out run, no finite `M` can clear it, so the metric is
   inconclusive; do not search for a larger `M`.
5. **Normalization:** growth per GiB and per 1,000 completed connections
   (from Item 1) is reported with every flag; the flag itself uses the raw
   growth, as defined in the leak document.
6. Thresholds are set **per VM role** (server, client) and per metric class;
   server and client behavior differ.

Per-class specifics:

| Item | Metrics and class | Evidence | Extra rules |
| --- | --- | --- | --- |
| `G1B-04` | Server process private bytes, handle count, thread count at `S0`-`S5`; client process private bytes and handles as a per-iteration steady-state and peak series | Process counters at `S0`-`S5`; 5 s time series | Counts (handles, threads) and bytes are separate classes. Client series is compared by per-iteration steady-state and peak, not by `S`-snapshot. A server restart during the series invalidates it. Missing 5 s samples are counted and reported; steady-state needs at least the sample count the sampler contract fixes, else the run is missing evidence. |
| `G1B-05` | Pool paged and nonpaged bytes, committed bytes, available bytes, system handle count at noise floor and `S0`-`S5` | Per-VM counters; time series for transient peaks | Available bytes falls when memory is consumed: use the decrease. Peaks are recorded and not flagged. Per-class floors (pool, commit, handles). |
| `G1B-06` | Per-tag paged/nonpaged allocation count, bytes (allocs minus frees) at noise floor and `S0`-`S5` | Approved pool-tag tool CSV | Hundreds of tags cannot each carry a hand-set threshold: use a per-tag noise floor, with class floors in bytes and in net allocation count shared by all tags, plus an explicit, reviewed override list. A tag absent from a valid snapshot is treated as zero **only** once the tool is confirmed to list every tag; otherwise it is missing. A tag first appearing during the series is reported with its first-seen snapshot, not ignored. |

- **Decidable now:** the flag rule, `K = 3` / 60,000 ms noise sampling,
  `N = 5`, per-VM-role and per-class structure, missing-is-missing,
  quiescence and validity rules (already in the leak document).
- **Needs data first:** `M` (by the leave-one-out rule), and the lab-owner
  absolute and relative floors, per class and role; the pool-tag absent-tag
  semantics (needs the tool contract checked on the lab image, a
  documentation check, not a lab run). Any suspected leak seen in a
  calibration run is resolved by a confirmation run before it informs `M`.
- **Fail-closed:** unapproved thresholds keep the blockers and a leak result
  is *inconclusive* at best (never "no leak detected"); a missing or
  non-quiescent snapshot, reboot or missing noise floor is inconclusive; a
  flagged metric is a suspected leak and requires the confirmation run before
  it is filed or called a pass. A confirmed leak, or any other observed
  failure, still fails regardless of missing evidence.
- **Starting values:** none. To be derived from characterization runs 1-3.

## Order of work (original proposal; superseded)

1. Resolve the server watchdog and stop procedure and the other execution
   gates (outside this document).
2. Run characterization runs 1-3 (add runs until 3 are valid).
3. Compute Items 1-5 with recorded derivations; resolve any suspected leak by
   a confirmation run first.
4. Lab-owner review and approval; only then record values in the scenario and
   clear the blockers in the planner (separate change).
5. Acceptance runs thereafter compare against the approved values; reapproval
   is needed if the workload, image, build, binary or topology changes.

## Observed pre-hardening AMD64 data (2026-12-26; shakedown evidence)

Three valid clean-boot AMD64 shakedown series (`2.0.4.0\x64\ctsTraffic.exe`,
`9AC0F6A1...`, `4–8 GiB` Dynamic Memory, PowerShell Direct) were collected
(`afc4ceb3-4d0d-46e5-8034-346a1f0c888c`, `09b83ae0-eb43-4bcc-8f5e-136ad031bdea`,
`4bbc652d-4ab7-4f1c-95c5-d1aaa826545d`; `S0..S5` all quiescent, `0` missing
samples). These show the infrastructure collected complete data. Per lab-owner
direction on **2026-12-27**, no threshold is derived from them: the proposal is
archived, never approved. The figures below are recorded as shakedown evidence
only, not as a baseline or calibration:

- **`G1B-03` (15 measured iterations):** `Cmin = 532`, `Cmed = 1,070`,
  `Cmax = 1,409`, quantization floor `8 / Cmed = 0.75%`; `Bmin = 575,648,847,452`
  bytes, `Bmed = 1,154,691,607,686` bytes; per-run spreads `29.40%`, `90.73%`,
  `77.58%` (host CPU contention during `S2`/`S3`).
- **`G1B-04..06` (3-fold leave-one-out):** `M = 2` with independent class
  floors (`4 MiB` / `32` process, `16 MiB` pool totals, `64 MiB` / `5,000`
  system memory/handles, `2 MiB` / `2,048` pool tags) produced `0` server flags
  across all folds and `0` client flags in `S1`/`S2`; `S3` flagged client
  `poolTag.AfdB.nonPagedUsed` (`+16.39 MB`, `4/5` intervals) and
  `poolTotals.nonPagedBytes` (`+19.73 MB`, `4/5`, `83%` driven by `AfdB`
  oscillating `4.8–30.2 MB` across `S0..S5`).

## Decisions the lab owner must make (archived; not pending)

All **Proposed** and **no longer needed** (owner decision 2026-12-27). Retained
as the original proposal only:

1. **Series count.** Approve 3 valid series (15 measured iterations) as the
   minimum derivation sample, as the leak document already states.
   Recommendation: approve; add a fourth run only if a series is invalid.
2. **Work margin `m` and tolerance factor `k`.** No data supports a number
   yet. Recommendation: decide after runs 1-3 from the observed spread, with
   the 8-connection quantization floor as the lower bound; do not pick them
   in advance.
3. **Noise multiple `M` and floors.** Recommendation: `M` by the
   leave-one-out rule (never below 2); the owner sets absolute and relative
   floors independently of observed growth; treat the result as provisional
   and revalidate with a known-growth injection and early acceptance runs.
4. **Per-tag handling.** Recommendation: class-level floors with a reviewed
   per-tag override list instead of per-tag thresholds.
5. **Valid-series rule.** Recommendation: approve the exclusion rules above
   (invalid series excluded, no trimming of valid outliers, no threshold used
   to absorb a trend), since they decide what the thresholds mean.
