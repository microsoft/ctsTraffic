# ctsTraffic Reliability Automation: Remaining Work

Assessment: 2026-12-18, revision `ae07fa7f86a2566f6f875376d93a1c4a5e3d8fc0`.
This is a documentation review and proposed delivery order, not a code review,
live validation, or run authorization. The review covered all 32 project
Markdown files and two local historical test summaries. The
[readiness plan](end-to-end-readiness-plan.md) remains the authority for gates
and measurement IDs; [STATUS](STATUS.md) is the current handoff.

## What completion means

An operator can capture and review a versioned host/guest snapshot, then
select a compatible workload preset or optionally characterize the system.
From that snapshot and an approved, immutable run definition, the tooling
performs setup, revalidates the lab, runs and monitors the workload unattended,
stops safely, collects evidence, and reports what happened. It retains the lab
for reuse and never treats an uncertain start or stop as permission to retry.
Unattended execution does not remove pre-run approval or approve any later
recovery action.

The first slice is two dedicated AMD64 Hyper-V guests, TCP/IOCP duplex,
IPv4 first, with both verifiers off, no injected faults, and `-Verify:data`.
There are three different milestones: a **finite pilot** qualifies the
runner and binary; **G1B characterization** collects the evidence to set
work and leak thresholds; **G1B acceptance** applies approved thresholds to
new runs. None is a substitute for the next. The
[scenario catalog](goals-and-scenarios.md) defines the wider project.

**Next checkpoint (confirmed 2026-12-18):** one unattended finite IPv4 pilot
on the two-VM AMD64 lab, with safe stop, verified evidence, and retained-lab
cleanup. The first G1B characterization series is a later milestone.
Selecting this checkpoint does not authorize VM contact or workload execution.

**First release (lab-owner requirement, 2026-12-18):** qualify both AMD64 and
ARM64, with two- and three-VM topologies on each architecture. The initial
two-VM AMD64 pilot is an internal checkpoint, not the release scope. Drive
provisioning, participant roles, link selection, monitoring, stop and evidence
collection from the declared topology, not a fixed A/B pair. Keep the
qualified VM limit separate from what the design can represent. Larger
topologies need their own capacity and qualification evidence, not a runner
rewrite or a claim that they already work.

## Where the project stands

| Area | Documented evidence | Still open |
| --- | --- | --- |
| Lab and snapshot | December 14 AMD64 provisioning, configuration checks, complete snapshot, and plan-only reuse are recorded. Post-restart checks found both address families isolated and reachable within the documented network-layer boundary. The standalone 1000 ms clock baseline returned `Ready`. | Fresh run-bound checks, clock evidence at actual release, live ctsTraffic traffic and cleanup for each family; verify pool-tag, crash/evidence and capacity prerequisites on the selected build. The prior checks do not prove absence of host relays. |
| Unattended finite runner | The December 16 local IPC and journal-custody slices advanced beyond the old status. December 18 documents a composed **offline** actor fixture: pinned actors, authenticated IPC, mock admission and start fencing, and deadline/stop/evidence paths using inert actors. The production paths still refuse. | Pin and independently qualify the December 18 batch; the earlier slice results do not cover it. Build the production authority, custody, and guardian integration, then qualify on the connected lab. |
| Executable and finite workload | Earlier reference-lab pilots exercised ctsTraffic: the first capped at 451 successes with cutoff attribution not proven; the second completed 1,024 with zero reported errors. A traceable AMD64 replacement is reported built. | No current-lab workload or approval. Tie the replacement to source/build/architecture and exact bytes; prove command/default semantics, natural completion, active cutoff and evidence on that same image. Never reuse old run approvals. |
| G1B runner and analysis | The offline v2 IPv4 planner and 100-minute watchdog/stop reducer were validated for their pinned offline scope. The measurement and calibration contracts are drafted. | Full scenario validation, live series controller and stop adapter, sampler, quiescence, evidence writer, and analysis. No valid `S0`-`S5` series or approved work/leak thresholds. |
| Broader coverage | ARM64 reference records, partial Direct/WinRM comparison, separate crash-capture evidence, and design for later workloads exist. | No current Phase 3B exit or proof of the expanded matrix. Do not infer this from reference-lab results or from successful fixture tests. |

Primary evidence: [current lab and tooling history](history/tooling-results.md),
[previous finite pilots](history/readiness-log-2026-11.md#approved-finite-pilot-result--2026-11-30),
[latest fixture](../../TestScripts/Reliability/INTERNALS.md#integrated-offline-actor-fixture),
and [G1B execution](scenarios/goal1b-execution.md). Outside-repo artifacts
cited by those documents were not independently verified in this assessment.

## Delivery order and exit gates

| Step | Remaining work | Evidence required to exit |
| --- | --- | --- |
| **1. Qualify the latest offline batch** | Freeze the exact revision and collect any existing December 18 author and independent evidence, or run the missing scoped checks in both PowerShell editions. Cover the integrated actor and termination cases, the finite-runner refusal, and relevant adjacent tests. Reproduce or disposition the historical atomic clock-evidence failures and D:-scratch/C:-guest fixture mismatch; a focused pass is not proof of a green full suite. | Pinned independent review and reproducible results, with blocked or unrun checks called out. Confirm loss, stale readiness, uncertain writes, wrong identity, restart, stalled actors and evidence cutoff fail closed. Keep `-Apply` disabled. |
| **2. Finish the production launch and stop boundary** | Build on the fixture, not around the refusals: protected host-wide enrollment and durable admission across restarts/run IDs; independent monotonic supervisor; authenticated guest guardian with durable one-use reservations; protected executable path and image custody through native launch; exact fresh listener/lease checks at both client fences; identity-bound stop and retained original-handle exit proof. Keep a bounded evidence path independent of blocked remoting and define separately authorized reconciliation. | Meet [the production requirements](../../TestScripts/Reliability/INTERNALS.md#finite-pilot-requirements-before-activation). No new launch after unresolved loss, no fallback on missing state, and no fabricated exit from a stop receipt, disconnect or reboot. Positive matching exit evidence plus separate authorization is required to release a block. Independent review precedes connected qualification. |
| **3. Qualify on the lab and run one finite IPv4 pilot** | In parallel with steps 1-2, prepare the replacement binary provenance and separate exact approval packets. After the offline gates, qualify the connected supervisor/guardian with benign workers, including bounded stop, partition, restart denial and retained evidence. Separately qualify the pinned ctsTraffic image for natural completion and an active `-TimeLimit` cutoff. Then do setup-only rehearsal and one approved finite IPv4 pilot on the retained lab. | Fresh owned VM/boot IDs, complete snapshot and drift check, staged tool hashes, verified link/isolation, effective firewall and verifier state, pool-tag availability, dump space and resources, and a fresh integrated clock result. Bind every live packet to exact targets, actions, hashes, argv and new paths. Prove process exit, listener drain, correct CSV/stdout/error accounting, verified closeout and reusable lab state. No acceptance or leak verdict from this pilot. |
| **4. Deliver one full G1B characterization series** | In parallel with pilot safety work, build offline-testable pieces: versioned scenario, resolved input and result validation; series state machine; five-second sampling; idle snapshots and `S0`-`S5`; quiescence and budget checks; report and manifest. Integrate the qualified guardian and clock gate, prove graceful-stop behavior and fallback, and rehearse failure cleanup before separately approving one series. | One persistent server, three idle snapshots 60 seconds apart, one discarded warm-up and five 300-second measured iterations on one boot, bounded quiescence and post-cooldown capture. No missing evidence silently becomes zero. Confirm the watchdog and reserve from observed capture/stop times; an exhausted budget, unproven exit or required monitoring loss cannot yield a valid series. |
| **5. Calibrate, accept and qualify the first release** | Review series 1 before authorizing further series; collect at least three valid independent clean-boot series under the [calibration proposal](scenarios/goal1b-calibration.md), with any checkpoint use separately authorized. Approve the work target, repeatability tolerance and three leak threshold groups, then apply them to new series. Qualify end-to-end operation on AMD64 and ARM64, with two and three VMs on each; verify per-link results and fail closed if a participant or link is missing. Do not reuse thresholds across materially different configurations without evidence and approval. | G1B-00 through G1B-08 link to SET/EXE/CLN evidence. Preserve per-device/link/iteration attribution, verified bundles and a readable verdict with work, errors and memory/pool growth. Confirm suspected leaks separately. Validate both families as required by Phase 6 and close Phase 3B before full acceptance unless the lab owner revises those gates. A second operator must reproduce both workflows using the runbook, including retained-lab reuse and a rehearsed workflow failure. |
| **6. Expand the workload matrix deliberately** | Extend IPv6 short-run evidence to a separate calibrated G1B acceptance baseline. Qualify larger meshes without changing the runner's topology model. Then add verified no-fault correctness (1A), bounded stress and recovery (2), and address/route/neighbor churn (3) with their own run definitions. Add high-connection/short-transfer and low-connection/long-transfer presets and representative RIO/ReadWriteFile runs after IOCP. | Per-family, per-topology and per-build evidence; distinct correctness and performance verdicts. Stress requires approved verifier/fault profiles, control-channel fault evaluation (RC-07 to RC-09), and a clean post-stress workload. Churn requires management-path isolation, per-operation traffic correlation, stall/recovery limits and verified final state. UDP, dual stack, new IO models, bare metal and custom drivers stay out of the initial TCP release. |

### Decisions and work that cut across steps

- **Control channel:** use PowerShell Direct as the proposed first-pilot
  channel on the local Hyper-V lab. Complete the documented Phase 3B
  comparison (both channels; RC-01 to RC-06, RC-10 and RC-11) before closing
  the full G1B gate, or explicitly revise the gate. The earlier helper and
  transfer samples do not settle real-workload polling impact, dump-size
  transfer, repeat reconnects or hang-probe reliability.
- **Lab paths and policy:** keep the explicit D: host definition and C:
  guest roots. Decide whether consistent `-LabRoot` selection and explicit
  DISM scratch/log routing are release requirements; do not claim all
  host writes are redirected today. Close disk/dump/backing-store,
  host sleep/load/build expiry and resource-envelope policy for each approved
  run. Keep the read-only 1000 ms clock baseline; do not reopen legacy apply
  or add an external-NTP prerequisite. Reconcile the older ARM64/C: and
  `Ready`-only examples in the operator docs before handoff.
- **Evidence and reports:** finish the snapshot/run schema and retention and
  redaction rules. Every bundle needs exact inputs and hashes, raw logs and
  samples, a manifest, per-criterion evidence and separate workload,
  evidence-completeness and cleanup results. Add a reproducible offline
  analysis and cross-run comparison for equivalent configurations; keep
  partial data, classify harness/lab failures separately from product
  failures, and distinguish failed, inconclusive, aborted and passed runs.
- **Later scenario policy:** after the first full end-to-end run, express
  fixed topology/isolation restrictions as baseline defaults plus explicit,
  separately reviewed scenario declarations. Do not relax the current
  isolation check or activate verifier, fault or KDNET paths by default.

### Questions for the lab owner

1. Keep the documented Direct/WinRM comparison as a first full G1B gate, or
   explicitly scope the first release to local Hyper-V with PowerShell Direct
   and make WinRM qualification a later deliverable?
2. Before characterization: approve the proposal's minimum of three valid
   series and its exclusion rules, and decide the permitted clean-boot
   baseline procedure. Choose numeric work/leak limits only after reviewing
   the measurements. Is a hashed bundle plus readable report the release
   deliverable, or is a separate visualization required?
