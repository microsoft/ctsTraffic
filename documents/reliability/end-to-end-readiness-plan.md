# End-to-End Reliability Run Readiness Plan

Status: **Implementation plan; execution remains gated**. Complete the
deliverables and validation below before attempting the first full end-to-end
example scenario. This document does not authorize or perform a test run.

## Framing (lab-owner decisions, 2026-12-27)

- **Goal:** reliable **infrastructure** that can set up, run and verify any
  user-defined scenario that follows the scenario schema. We do not author or
  hard-code scenarios; scenario design happens only after the infrastructure
  is reliable.
- **Example scenarios:** 1-2 (G1B clean baseline plus one different traffic
  shape, for example multi-address connectivity) prove the infrastructure end
  to end. They are fixtures, not requirements or deliverables. Wherever this
  plan says "the first scenario" or lists G1B criteria (`G1B-00`..`G1B-08`,
  `SET-`/`EXE-`/`CLN-`), read them as **checks the infrastructure must be able
  to perform and report for the example scenario**; the IDs are kept because
  other documents reference them.
- **No calibration now:** the lab is not final hardware. No baselines,
  thresholds, floors or ceilings are calibrated or approved, and an
  acceptance verdict is not a completion gate. Thresholds and pass/fail rules
  are optional scenario-supplied inputs for later use on final hardware;
  without them a run reports `collected, complete, no verdict`.
- **Infrastructure completion gates:** it sets up reliably; runs reliably
  (including cleanup and stop paths); collects all data the scenario specifies
  with complete samples, valid snapshots and provenance; over IPv4 first, then
  IPv4 + IPv6 (routable IPv4 x N, routable IPv6 x N, link-local); on AMD64 and
  ARM64 with provable parity (same schema, plan and approval logic; AMD64
  behavior pinned by tests; ARM64 is tooling qualification only, no baselines).
- **Early stages (implemented offline; live wiring pending)**, ahead of any scenario-matrix work:
  versioned machine-readable scenario schema and generic scenario-to-plan
  translator (implemented offline in S3/S4/S5/S6/S7/S9a/S9b: `Test-CtsScenario` and
  `Resolve-CtsScenarioPlan` are exported; the G1B adapter is wired (S10) and the
  legacy `Get-CtsG1bBaselinePlan` retired (S11); see
  [roadmap Step 7](completion-roadmap.md#delivery-order-and-exit-gates));
  translation test suite with two example scenarios (S9a/S9b);
  multi-address tooling; IPv6 setup then IPv4 + IPv6 validation; a generic live
  runner/driver (minimal S16 done; rest pending) and one-time host enrollment on ARM64
  (deferred until end-to-end runs are reproducible; the exact command, store
  path and key name are shown and explicit approval is obtained first);
  3-VM topologies; Phase 3B and second-operator runbook reproduction. The
  order and status are in the [completion roadmap](completion-roadmap.md).

## Objective and user workflow

Provide two reusable user workflows:

1. **Capture a system snapshot.** Inventory the Hyper-V host and every
   participating test device, record the test topology and relevant current
   configuration, and produce a versioned snapshot that can be referenced by
   any scenario.
2. **Run a scenario.** Select a reviewed scenario definition, a system snapshot,
   and either an existing workload configuration or a system-specific
   configuration. Validate that the environment still matches, then setup,
   execute, monitor, cooldown, collect evidence, and report the outcome.

The scenario workflow must also offer an optional characterization mode that
helps users determine longhaul parameters for their system. Characterization
is not mandatory when an existing configuration is suitable, and does not
replace preflight or safety checks.

The system snapshot describes relatively stable device and network
configuration. Each scenario run separately records its volatile pre-run
baseline, execution measurements, and post-run measurements. Do not treat
machine class (`desktop` or `server`) as a load profile or infer connection
counts, duration, or safety limits from it.

The first end-to-end example fixture is
[G1B-CLEAN-BASELINE](scenarios/goal1b-clean-baseline.md): a clean,
uninstrumented TCP/IOCP duplex workload with `-Verify:data`, no injected
faults, connection CSVs, and memory/pool observations. A second example with a
different traffic shape (for example multi-address connectivity) follows.
Stress, verifier-enabled, control-path mutation, additional IO models, and
five-VM scale are later extensions, and scenario design is the owner's, after
the infrastructure is reliable.

## Approved first-run policies

- **Provisioning:** create two dedicated VMs and their Private test switch
  from a user-supplied VHDX for the first vertical slice, then extend the same
  workflow to three VMs and their pairwise Private test switches. Validate
  image compatibility and record
  the actual guest OS/build/architecture before running.
- **Reuse:** retain the VMs and switches after cleanup for later runs. Stop
  run-owned tools, drain activity, collect evidence, and verify configuration
  and health. Do not automatically delete, revert, or reimage these resources.
  Recovery-point restoration after a failure requires separate approval and
  must not precede evidence capture.
- **Unattended operation:** no attending operator or backup is required
  during a run. Before releasing any workload, meet the
  [automated stop, launch-block, and evidence-retention gate](remote-control-and-firewall.md#loss-of-monitoring-or-control).
  Authorization before launch and before later recovery remains separate.
- **Management:** implement both PowerShell Direct and WinRM behind one
  transport layer and select between them using the Phase 3B evaluation; see
  [remote control and firewall](remote-control-and-firewall.md). Credentials,
  WinRM authentication, guest bootstrap, and management switch/addressing
  must be reviewed as one deliverable before any system changes; an
  unspecified management design blocks provisioning.
- **Guest firewall:** keep Windows Firewall enabled and add the
  `ctsTraffic Reliability` rule group scoped only by protocol/ports and
  local/remote IP addresses (plus a port/IP-scoped WinRM rule when used).
  Do not scope by application, service, or interface. The rules are retained
  with the lab and verified at setup and cleanup.
- **Workload selection:** support an existing versioned configuration or an
  optional system-specific characterization workflow. Both routes produce a
  resolved workload configuration and validate resource limits before use.
- **Pool evidence:** select and approve a pool-tag snapshot tool, validate its
  availability and output on the target architecture/build (including ARM64),
  and require it before any characterization pilot or scenario workload.
  Counters alone are not sufficient for this first scenario.
- **Fixed duration:** Goal 1B iterations use ctsTraffic `-TimeLimit`; the
  time-limit notice is the expected end. Classifying an error as a cutoff
  effect requires supporting evidence (see [goals](goals-and-scenarios.md)).
- **Leak detection:** when a scenario requests leak data, use the
  [leak detection workflow](leak-detection.md) with persistent servers, a noise
  floor, a discarded warm-up, and five measured iterations, plus a
  cool-down/quiescence; return the numbers with no leak verdict.
- **Crash capture:** every test VM always writes a complete memory dump;
  KDNET debugger attachment is an optional per-campaign opt-in (see
  [crash capture and triage](crash-capture-and-triage.md)).
- **Verification mode:** as defined per goal in
  [goals and scenarios](goals-and-scenarios.md); G1B uses `-Verify:data`.

### IPv4 and IPv6 scripting and execution

The scenario setup and runner must support both address families. Every VM is
always deployed with IPv4, IPv6 and link-local addresses together (dual-stack
deployment is required, never one family only). A dual-mode socket (one IPv6
socket serving IPv4 and IPv6) is not required. Each scenario declares the number
of routable IPv4 and IPv6 addresses (and optionally the explicit addresses) and
how ctsTraffic runs on each role ([scenario template](scenario-template.md)).
Order of work: verify the infrastructure and workload runner over IPv4 first, then
validate IPv4 + IPv6 together. Until the dual-family scenarios are implemented,
a run may exercise one family as its traffic while both families stay
configured; link-local addresses may carry traffic (on-link between peers).
The routable-address setup tools plan and apply one family per invocation (see
[test network](deliverables/test-network.md)). The initial address plan in
[topologies](topologies.md) uses private
IPv4 and IPv6 unique-local addresses routable between the intended peers on
each isolated link. Test VMs must have no external network connectivity,
including through the host or management network. A different topology or
public-address plan requires separate review and approval; it must not
silently relax this isolation requirement.

Item 1 and the isolation check are implemented by
[test network](deliverables/test-network.md). That tool never changes the
host. Host forwarding, bridging and NAT are verified and recorded: a host
bridge on the management vNIC blocks, and the rest is recorded as accepted
host-trust risk.

1. Implement plan-by-default setup for the selected family that resolves
   each declared test VM and NIC, applies the planned static address and
   prefix only after approval, and verifies the effective addresses, on-link
   routes and peer reachability in both directions. IPv6 must use the planned
   non-link-local addresses, not link-local addresses. Do not alter management
   interfaces, default routes, or unrelated devices; record before/after state
   and block on duplicate addresses, wrong NICs, unexpected routes, or failed
   reachability. Verify all guest adapters and the relevant host forwarding,
   bridging and NAT configuration against the
   [external connectivity boundary](topologies.md#external-connectivity-boundary);
   an external path or insufficient isolation evidence blocks the workload.
2. Make preflight, firewall configuration, command construction, monitoring,
   artifact collection and cleanup family-aware. Verify the selected client
   source and server destination belong to the intended test link, and build
   and validate ctsTraffic arguments for each family without assuming that
   IPv4 and IPv6 address syntax are interchangeable. Keep firewall scope
   limited to the approved ports and addresses.
3. Test IPv4 and IPv6 scripting in both PowerShell editions, including
   plan-only and mocked apply, invalid or duplicate addresses, incorrect
   NICs/routes, external connectivity paths, insufficient isolation evidence,
   unreachable peers, and partial or uncertain changes. After
   approval, validate the selected-family setup and short ctsTraffic
   client/server exchange on the dedicated VMs in each family, recording
   commands, selected paths, results and cleanup evidence. Do not treat
   mocked tests or ICMP reachability as proof of ctsTraffic operation.
4. Run the initial G1B workflow over IPv4 first, then separately over IPv6
   after that family's setup and workload gates pass. Each run needs fresh
   preflight and approval of its exact commands, binary hash and new run
   directory. Keep family-specific results separate; neither family passing
   establishes the other passed.

These are implementation and validation requirements, not a claim that the
IPv6 runner has been implemented or exercised.

## Current status and history

Current state, approvals and next steps are in [STATUS](STATUS.md).
Dated implementation and pilot records from 2026-11 are in the
[readiness log](history/readiness-log-2026-11.md); read it only for
provenance of a specific result or run.

## Work plan

### Pilot crash capture and recovery

Complete these steps together before authorizing the pilot:

1. Configure each guest for complete memory dumps at
   `C:\Windows\MEMORY.DMP` and automatic reboot. Before traffic, verify the
   effective dump settings and path, a sufficiently sized active pagefile or
   dedicated dump file, and free space for the dump and its preserved copies.
   Record the live observations and baseline the dump path.
2. Detect a confirmed unexpected reboot, request a stop of the still-running
   peer, and reconnect to the recovered guest without resuming or retrying the
   workload. Collect the new or changed `C:\Windows\MEMORY.DMP` and available
   bugcheck event evidence into the run bundle; verify dump size and hash,
   preserve the original, and record missing or uncertain evidence. A lost
   session alone is not confirmation of a reboot or bugcheck.
3. Test the recovery and verified dump-transfer workflow, including unknown
   outcomes and missing evidence. A test that deliberately induces a real
   bugcheck requires separate explicit operator approval; synthetic tests do
   not prove that Windows can create a complete dump.

### Phase 1 — Close the first scenario contract

Turn the first scenario draft into a reviewed, runnable definition. Resolve and
record:

- Run owner, run ID, selected system class, guest roles, and the participating
  host and VM identities.
- User-supplied Windows 11 RTM VHDX path, guest edition/version/build/architecture,
  VM generation, vCPU/RAM allocation, and recovery-point policy. Create the
  dedicated lab initially; validate and reuse it on subsequent runs.
- The initial two-VM topology (then three), private-switch and NIC mapping, management
  path isolation, static addresses, selected address family, and address
  restoration procedure. Both families are always deployed; per-run workload
  family selection is a stepping stone (IPv4 first, then IPv4 + IPv6).
- ctsTraffic build/hash, server/client role, exact supported command/config,
  IOCP duplex workload, transfer settings, connection/iteration target,
  duration, and repetitions. Confirm the semantics of CSV outcomes, retries,
  and successful completion before fixing any optional acceptance calculations.
- Workload-configuration selection and an optional characterization procedure
  that sets target work, monitors, stop conditions, and duration within the
  approved resource policy (numeric bounds or an explicit owner-approved
  waiver). Do not require fresh characterization for every preset-based run.
- Exact sources, units, sampling interval, and capture times for process
  memory, system memory, paged/nonpaged pool, pool-tag snapshots, connection
  outcomes, process status, and crash/reboot evidence.
- The work-rate comparison method and, optionally, a tolerance and leak-analysis
  thresholds for the [leak detection workflow](leak-detection.md), supplied by
  the scenario for later use on final hardware. They are not calibrated or
  approved now; without them a workload reports `collected, complete, no
  verdict`.
- The full no-verifier state to check, failure handling, clean stop procedure,
  quiescence condition, artifacts, and outcome rules.

**Exit gate:** there are no unresolved `TBD` values that affect safe execution,
measurement interpretation, or any pass/fail the scenario chooses to supply.
Any intentionally exploratory parameter is explicitly marked as pilot-only.

### Phase 1A — Select parameters or characterize the system

Implement both routes without requiring users to perform characterization
when selecting a suitable existing configuration:

1. **Existing configuration:** inventory candidate configurations, assign each
   an ID/version, and document its scenario, topology, IO model, address family,
   resource assumptions, workload, measurement policy, and any optional acceptance limits.
   Existing test scripts are candidates to review, not automatically approved
   clean-run presets. In particular, the randomized-failure reliability script
   must not be used unchanged for the no-fault G1B scenario.
2. **System characterization:** after the lab is provisioned and all setup
   gates pass, use bounded short workloads to measure capacity and derive
   candidate connection counts, transfer settings, longhaul duration,
   repetitions, warm-up/cooldown policy, and resource limits. Define initial safety bounds and stop conditions before the
   first workload, not from its results.
3. **Common output:** resolve either route into a versioned parameter record
   linked to the snapshot and scenario. Record whether values came from a
   preset, operator input, or characterization evidence. Review proposed
   system-specific values before saving them for later scenario runs.
4. **Common validation:** check compatibility, capacity, and configuration
   drift for every run. A preset is not permission to exceed device limits;
   reject incompatible presets rather than silently changing their load.
   Require both verifiers disabled and the approved pool-tag tool for G1B
   characterization as well as any other run.

Characterization outputs describe observed workload and memory behavior;
they are informational and carry no verdict. No tolerance or threshold is
derived or approved now; if a scenario later supplies one on final hardware,
retain its derivation and reference runs.

**Exit gate:** users can choose either route, inspect every resolved value,
and reuse the resulting configuration. Missing thresholds are normal: the run
reports `collected, complete, no verdict`.

### Phase 2 — Define the system snapshot contract

Define a versioned, machine-readable snapshot schema and a readable report.
Every value must carry its source and capture time; unavailable values must be
marked unavailable with a reason rather than silently omitted or defaulted.

The first schema should cover:

- **Identity:** snapshot ID/schema version, UTC capture interval, device ID,
  role (host, DUT, peer, controller), system class, and OS identity.
- **Compute and storage:** OS/build/architecture, processor model/architecture,
  physical/logical counts and reported cache, total/available RAM, fixed
  storage size/free space, and device model where reported.
- **Device networking:** adapter identity/index, link state/speed, MAC address,
  addresses/prefixes, gateways, DNS configuration, routes, and neighbor state.
- **Hyper-V:** host identity/version, VM IDs/names/state, guest-to-vNIC and
  vNIC-to-switch mappings, switch type and configuration, virtual hardware
  allocation, VHDX location and attachment details, checkpoint/recovery-point
  identity, and test-versus-management links. Record VM generation/config
  version, processor count, static/dynamic memory settings, firmware and
  Secure Boot settings, integration services, vNIC MAC/VLAN/QoS settings,
  switch extensions, host-vNIC settings, and physical-adapter bindings where
  applicable. For Private switches, record that no physical adapter is bound.
- **Test prerequisites:** ctsTraffic and support-tool versions/hashes, relevant
  driver versions, verifier state, reboot/health indicators, time
  synchronization, and remote-management reachability.

Never capture credentials, access tokens, or other secrets. Document treatment
of identifying values such as hostnames and MAC addresses before sharing
snapshots outside the test team.

The capture workflow must produce a machine-readable authoritative record, a
human-readable report, and a manifest identifying files and hashes. Support
per-device capture locally and a coordinated host-plus-guest capture through
the approved remote-management mechanism. Record partial failures explicitly;
a partial snapshot must not be accepted as complete. Provide a comparison
report so users can see configuration drift since capture.

**Exit gate:** schema validation rejects missing required fields, malformed
values, duplicate device IDs, and inconsistent topology references; a sample
multi-device snapshot round-trips through machine and human-readable formats.

### Phase 3 — Implement and validate the snapshot workflow

1. Finalize snapshot command inputs, output directory/layout, device role
   identifiers, and privilege requirements.
2. Implement local device collection using the existing capture script as a
   starting point; add missing configuration such as routes, neighbors,
   verifier state, and tool/driver versions.
3. Implement host inventory of Hyper-V VMs and their effective configuration,
   virtual switches and their effective configuration, switch ports, VM
   vNIC-to-switch attachment, host vNICs, VHDX/recovery-point references, and
   physical-adapter bindings. Capture both the intended configuration and the
   actual configuration; do not infer a VM's network path from its name alone.
4. Add coordinated remote collection for every declared guest through the
   transport layer, supporting both PowerShell Direct and WinRM. Use the
   approved credential source and least-privilege policy; do not put
   credentials in command lines or artifacts. Record the channel used.
5. Normalize and validate results against the snapshot schema. Preserve
   collection errors, source commands, timestamps, and per-device success
   status.
6. Generate the immutable snapshot package and drift comparison. Keep
   generated machine-specific artifacts outside the source tree by default.
7. Test complete, partial, unavailable, malformed, and changed-device cases.
   Verify the workflow is read-only and does not change host or guest state.

**Exit gate:** a user can capture a complete host-and-guest snapshot, identify
missing/inaccessible devices, review the report, and reproduce the same
machine-readable schema without editing generated files manually.

### Phase 3A — Provision the lab without assuming guests already exist

Resolve the initial provisioning/snapshot dependency explicitly:

1. Capture the host-only snapshot and desired lab definition. Mark guest
   inventory as not yet provisioned, not as a complete campaign snapshot.
2. Validate the user-supplied VHDX, image compatibility, storage space, resource
   allocations, management/bootstrap design, and the proposed change list
   without modifying the host or image.
3. After approval, create separate writable guest disks from the supplied image,
   the dedicated VMs (two for the first slice, then three), and their pairwise
   Private switches. Preserve the
   source image. Journal stable IDs and ownership of every created resource;
   name collisions or unowned existing objects must stop provisioning.
4. Bootstrap guest management using the approved design (PowerShell Direct
   first, then the management vNIC and WinRM listener), configure test vNICs
   and static addresses, apply the guest firewall rules, stage tools, install
   the [debugging tools](debugging-tools.md) package from the host cache, and
   establish recoverability. Verify each
   operation and record before/after state and partial failures.
5. Capture a complete host-plus-guest snapshot after provisioning. The workload
   must reference this complete snapshot and pass live setup checks.
6. On reuse, match the lab ownership record and IDs, report drift, and repair
   only approved differences. Do not duplicate VMs/switches or adopt unrelated
   resources automatically.

For a failed partial setup, stop only run-owned helpers, preserve logs, and
record retained incomplete resources and safe retry steps. Cleanup must not
silently delete those resources. VM deletion, reimage, checkpoint restoration,
or replacement is a separately approved operation.

**Exit gate:** initial provisioning and reuse are both tested; the source image
and unrelated host resources remain unchanged, and partial setup is recoverable
without losing evidence or duplicating resources.

### Phase 3B — Compare PowerShell Direct and WinRM

On the provisioned lab (two or three VMs), run the evaluation use cases from
[remote control and firewall](remote-control-and-firewall.md) with each
channel. Use short ctsTraffic workloads; this phase measures the control
channel, not the product. RC-07 through RC-09 need network faults and the
low-resource verifier profile, so they are deferred until Goal 2 tooling
exists and must complete before the first Goal 2 run. They are not part of
this phase, which keeps the no-verifier, no-fault rule for the first runner.

1. Run RC-01 through RC-06, RC-10, and RC-11 with each channel, repeated
   enough to observe failures and timing variation. Record the listed
   measurements per channel.
2. Include guest reboots, so each channel's reconnect behavior is measured.
3. Measure the management traffic WinRM adds to each guest during monitoring
   and decide whether it is acceptable during G1B measured intervals.
4. Apply the selection criteria and record the result, per operation, in the
   remote-control document.

**Exit gate:** each G1B runbook operation has a selected channel supported by
recorded evaluation data. Until RC-07 through RC-09 are complete, fault-time
operations and hang probes use PowerShell Direct.

### Phase 4 — Define the scenario input and result contracts

Create a versioned scenario definition consumed by the run workflow. Retain
Markdown for human review; use a structured format for execution inputs.
Choose and document the format before implementing the runner.

The definition must include:

- Scenario ID/version, goal, system class, required snapshot fields, topology,
  supported OS/architecture, and expected device roles.
- Exact workload settings and command construction, expected connection and
  work counts, duration, repetitions, verifier state, and fault model.
- Every measurement's source, unit, interval, capture points, optional
  acceptance threshold, missing-data behavior, and artifact path.
- Resource bounds, monitor-loss behavior, stop conditions, cleanup/recovery
  operations, and allowed operator actions.
- Required and optional artifacts, summary calculations, outcome rules, and
  explicit handling for pilot/inconclusive results.

For G1B, require verifier-disabled configuration, no fault injection,
`-Verify:data`, and ctsTraffic connection CSVs. Define the
[leak detection](leak-detection.md) snapshot series (noise floor, warm-up,
`S0` … `S5`) and the execution-time samples for connection results,
user-mode memory, kernel pool, process health, and system health.

**Exit gate:** a scenario file cannot be accepted if a required command,
measurement source, unit, or safety bound is missing. Pass/fail thresholds are
optional: a scenario that supplies them may have them applied, and one that
does not reports `collected, complete, no verdict`. Neither is a completion
gate for the infrastructure.

### Phase 5 — Implement preflight and safe scenario execution

Build the scenario workflow in gated stages; preflight must finish successfully
before any state-changing action:

1. **Load and validate inputs:** scenario definition, snapshot ID, current
   system class, target allowlist, and output directory.
2. **Revalidate the environment:** confirm device identities, VM states,
   topology, addresses, management isolation, verifier state, image/tool
   versions, recovery point, free disk/resources, and
   remoting health. Compare with the referenced snapshot and block on
   unexplained drift. Configure Hyper-V-only guest time once during
   provisioning; the runner does not set clocks.
3. **Show a no-mutation plan:** list target devices, planned configuration
   changes, exact ctsTraffic commands, the approved resource policy, stop
   conditions, artifact paths, and recovery actions. Require explicit operator
   approval before setup.
4. **Run the lifecycle:** implement setup, execution, and cooldown as
   defined in [run lifecycle](run-lifecycle.md) Phases 1–3. Provision through
   Phase 3A or verify the retained lab. Record every Phase 5A measurement at
   its capture point. Do not proceed partially if any participant fails its
   setup gate, and do not revert a checkpoint before post-run measurements and
   evidence collection. After preparation and approvals, use the read-only
   clock check at the lifecycle's coordinated start barrier, including for
   characterization and warm-up. Only a current `Ready` permits workload
   release; if launch is delayed, rerun the check with a new evidence path.
5. **Closeout:** collect and verify artifacts, write a manifest and summary,
   report any mandatory incident (see [run outcomes](goals-and-scenarios.md#run-outcomes-mandatory-incidents-versus-optional-verdicts)),
   evaluate any scenario-supplied criteria, and retain deviations and incidents.

The first runner must not enable verifiers or inject faults. Those paths need
separate reviewed scenario definitions and safety gates.

**Clock readiness deliverable:** the standalone [guest clock validation command](deliverables/clock-alignment.md#validation-only-workflow)
does not require a clock apply or resolution of its historical claim. Live
validation is pending. This command does not add runner integration.

**Exit gate:** preflight performs no mutation; invalid inputs, wrong targets,
drift, missing tools, insufficient resources, inaccessible monitoring, or
failed recovery checks block setup with a clear reason. Once approved, every
phase records its result and cleanup is safe after both success and failure.

### Phase 5A — Test setup, execution, and cleanup with traceable measurements

Treat workflow-phase gates and scenario success criteria as separate but
linked results. A failed setup gate prevents workload execution; it is not a
scenario pass or a measured workload failure. Give every measurement a stable
ID and record its scenario/run ID, device ID, source, UTC timestamp, unit,
observed value, expected value or limit, result, and artifact reference. Map
each scenario criterion to all required phase measurements. Missing or
unreadable required evidence must prevent a pass or a `complete` report. Report an observed scenario
failure as failed even if other evidence is missing; otherwise use inconclusive
or aborted as appropriate. Record workload outcome, evidence completeness,
and cleanup status separately so one cannot hide another.

#### Setup phase

Capture measurements before any setup mutation, after setup, and immediately
before execution. Compare the observed state with both the approved snapshot
and the scenario's desired state.

| Measurement ID | What to verify and record | Source / unit / timing | Setup gate |
| --- | --- | --- | --- |
| SET-01 Device identity and OS | Host and guest IDs, VM IDs, OS edition/version/build/architecture, boot/reboot state, and guest-to-host clock offset | Snapshot and live host/guest inventory; read-only time-source and offset sample with diagnostic uncertainty immediately before execution | Every expected participant is present, uniquely identified and healthy; every guest uses Hyper-V time only. The [2026-12-14 baseline](deliverables/clock-alignment.md#validation-only-workflow) accepts reported absolute offset <=1000 ms without uncertainty; unavailable timing is an explicit warning, not successful alignment. Confirmed >1000 ms blocks; external NTP health is not required. |
| SET-02 VM configuration | VM state, generation/config version, vCPU count, static/dynamic memory settings, firmware/Secure Boot, integration services, attached disks and recovery point | Hyper-V host configuration query/export compared with approved desired VM configuration | Every owned lab VM matches the approved scenario; missing or unexplained lab resources block execution. Inventory unrelated VMs for capacity but do not modify them. |
| SET-03 vSwitch and port configuration | Switch ID/name/type, isolation mode, physical-adapter binding, management-OS sharing, extensions, switch ports, VLAN/QoS settings, and attached vNICs | Hyper-V switch/port configuration query/export; record each switch and attachment | Each test link maps to the planned isolated switch and expected endpoints. No test mutation can reach the management path. No unexpected attachment or setting is allowed on owned test switches; unrelated switches are not modified. |
| SET-04 Guest vNIC, IP, and firewall configuration | vNIC ID/name/MAC, connected switch, link state, VLAN/QoS, guest interface index, address/prefix, routes, neighbors, DNS, gateways, network profile per adapter, firewall profile settings, and the effective `ctsTraffic Reliability` rules | Hyper-V vNIC inventory plus guest network and firewall configuration; values/counts and before/after comparison; ICMP and short ctsTraffic reachability check per test link | Every endpoint has the exact planned test configuration, no duplicate address or unintended route exists, firewall rules match the scenario's ports and local/remote IP addresses without application, service, or interface filters, every test link is reachable, and the separate management connection is reachable. |
| SET-05 Capacity and recovery readiness | Assigned and available CPU/RAM/storage, recovery-point identity, free artifact space, and declared resource envelope | Host/guest inventory and live capacity counters; counts, bytes, percentages | Available capacity meets the declared minimum and remains within the approved envelope; recovery path and artifact space are available. |
| SET-06 Tools, remote operations, verifier state | Declared control channel and session result, ctsTraffic/support-tool versions and hashes, debugger package cache check and installed version with `cdb.exe`/`ntsd.exe`/`appverif.exe` file versions, driver versions, verifier configuration, monitor/counter availability | Remote command result, version/hash records, cache metadata and MSI install log, verifier-state capture; status and exact identifiers | Every device is controllable and has the approved tool/configuration, including the same debugger package version on all guests of an architecture; both verifiers are disabled for G1B; all required monitors can collect data. |
| SET-07 Baseline evidence readiness | Noise-floor snapshots, event-log position, network state, counter sample timestamps, and process-sampler readiness | Counter/snapshot outputs; bytes/counts and capture timestamps | The persistent servers are running, the noise-floor snapshots defined in [leak detection](leak-detection.md) exist for every applicable device with valid timestamps/units, and sampling begins before the warm-up iteration. |
| SET-08 Setup mutation audit | Actual changes made by setup versus the approved plan, including VM, vSwitch, vNIC, IP, route, firewall rule, WinRM/host trust, debugger package install/upgrade, host package cache refresh, and verifier changes | Before/after configuration diff and setup operation log | Every change is declared and applied successfully; no unapproved change or unexplained drift remains. |
| SET-09 Crash and hang capture readiness | Complete-dump configuration, dump path and free space, injected-NMI dump setting, WER local-dump settings, heartbeat/probe availability, and KDNET connection if the campaign opted in | Guest configuration query, free-space check, host heartbeat and PowerShell Direct probe | Every guest can write a complete dump and be probed for hangs; an opted-in debugger is connected. Otherwise setup fails. |

#### Execution phase

Capture a timestamped event and measurement stream from coordinated launch
through workload completion or abort. Record actual sample interval and any
missed samples; counters without timestamps or device attribution are not
acceptable evidence.

| Measurement ID | What to verify and record | Source / unit / timing | Scenario criterion |
| --- | --- | --- | --- |
| EXE-01 Invocation and process state | Exact command/config hash, target, process ID, launch/readiness/exit times, exit code, per-process standard output/error files, and listener/client roles | Runner event log and per-device process status; UTC timestamps/status | Required processes start on all assigned devices, execute the approved command, and exit as expected. A nonzero exit code not fully explained by classified `-TimeLimit` cutoff errors is recorded and reported; it is a failure only if the scenario supplies that criterion (G1B-07). |
| EXE-02 Connection outcomes | Attempted, established, completed, failed, retried/replaced connections and success rate | ctsTraffic aggregate output and per-connection CSV; counts and percent, from first attempt through final completion | Every failure is counted and retries do not erase earlier failures; "zero unexpected failures" for this no-fault run is an optional scenario criterion (G1B-01), and without it the counts are returned with no verdict. |
| EXE-03 Payload correctness | Data-verification successes/errors and completed transfers | ctsTraffic `-Verify:data` output; counts and bytes, over the complete run | Verification successes and errors are counted; "all transfers verify, zero data-integrity errors" is an optional scenario criterion (G1B-02). |
| EXE-04 Work and elapsed time | Completed connections, transferred bytes, actual duration, and work rate per `-TimeLimit` iteration | ctsTraffic output, status file, and CSV plus coordinated timestamps; counts, bytes, seconds, rate | Complete per-iteration work data is collected and returned; a work target and variance tolerance are optional scenario-supplied inputs, with no verdict without them (G1B-03). |
| EXE-05 User-mode memory | Persistent server process private bytes, handles, and threads at each snapshot; client process time series per iteration, with peaks and missing samples | Process counters at snapshots `S0` … `S5` plus per-iteration time series; bytes/counts and UTC timestamps | Complete series with the defined sampling interval; numbers returned per [leak detection](leak-detection.md) with no leak verdict (G1B-04). |
| EXE-06 System memory and kernel pool | Available/committed memory, paged/nonpaged pool, and system handle count: time series plus values at each snapshot | Per-device Windows performance-counter capture; bytes/counts, timestamps, sample interval | No missing required windows; transient peaks recorded; snapshot values returned by leak detection with no verdict (G1B-05). |
| EXE-07 Pool allocations | Pool-tag snapshots at the noise floor and `S0` … `S5` | Approved pool-tag tool output; per-tag counts/bytes and UTC time | Snapshot capability is mandatory before any workload. Every snapshot in the series is present and attributable; numbers returned by leak detection with no verdict (G1B-06). |
| EXE-08 Device and verifier health | Process liveness, system uptime/reboot/bugcheck, relevant event-log additions, and verifier state | Per-device health monitor and event/crash logs; status/counts/timestamps | No bugcheck, unexpected reboot, unexplained process failure, monitor loss, or verifier activation (G1B-07, G1B-08). |
| EXE-09 Monitor completeness and stop decisions | Expected/actual sample counts, gaps, monitor process status, threshold crossings, and stop trigger | Monitor-controller log; counts, timestamps, threshold values | Missing critical monitoring or a stop-condition breach triggers safe abort and cannot produce a pass. |

#### Cleanup and cooldown phase

Cleanup is itself a tested phase, not an unmeasured epilogue. Capture state
after workload completion, after tool shutdown, after quiescence, and after
any declared restore action. For G1B, where no fault or configuration churn is
allowed, the expected final network/VM configuration is the approved baseline.

| Measurement ID | What to verify and record | Source / unit / timing | Cleanup gate / scenario criterion |
| --- | --- | --- | --- |
| CLN-01 Process and connection shutdown | Graceful stop request, process exit, forced terminations, residual listeners/connections, and drain duration | Runner/process/network status; statuses, counts, seconds | All helpers stop as declared; no unexplained residual process/connection remains. Forced termination is recorded and prevents a clean pass unless explicitly allowed. |
| CLN-02 VM/vSwitch/network state | VM state/configuration, vSwitch/switch-port/vNIC mappings, VLAN and adapter binding, guest addresses/routes/neighbors, firewall rule group and adapter network profiles, management reachability | Re-query Hyper-V host and guests; diff against approved post-setup state after cleanup | Retain owned VMs/switches and firewall rules and verify they remain reusable. No unapproved configuration drift; management remains reachable. Treat dynamic neighbor/cache changes under an explicit comparison policy, not exact equality. Any unexplained mismatch is a cleanup failure. |
| CLN-03 Quiescence and leak series | Quiescence-gate result and wait before each snapshot, residual connections, and the final post-cooldown snapshot after servers stop | Per-device counters/snapshots; bytes/counts/elapsed time | Every snapshot in the series met the quiescence gate or is marked `not quiescent`; the leak data outcome (`collected`, `complete` or `inconclusive` for data quality) is recorded (G1B-04 through G1B-06). |
| CLN-04 User-mode memory closeout | Last live sample and exit time of each client and of the persistent servers; post-exit process memory explicitly marked not applicable | Execution time-series and process monitor; bytes/timestamps/status | Required live samples exist before exit and are linked to G1B-04; do not treat a vanished process as a zero-byte sample. |
| CLN-05 Health and verifier closeout | Final VM/host health, uptime/boot changes, event/crash review, verifier state | Health and verifier queries after cooldown; status/counts | A new bugcheck or unexpected reboot is a mandatory incident (always reported, stops the run); verifier activation and system usability are recorded and judged only against supplied criteria (G1B-07, G1B-08). |
| CLN-06 Artifact completeness | Expected logs, CSVs, counter files, pool snapshots, configuration diffs, and manifests | Artifact inventory with file size/hash and source device | Every required artifact exists, is readable, time-correlated, and maps to a measurement ID. Missing critical evidence prevents pass and does not erase an already observed failure. |
| CLN-07 Outcome traceability | Each G1B criterion, its measured value, optional scenario-supplied threshold, evidence reference, and final disposition | Generated run summary; criterion IDs and collected/complete/no-verdict (or pass/fail/inconclusive when criteria are supplied) result | The summary derives from recorded measurements; every criterion has evidence and an explicit disposition before the overall outcome is assigned. |

Link SET-01 through SET-08 and CLN-02 to configuration criterion G1B-00.
Link baseline SET-07 to G1B-04 through G1B-06 where applicable, and verifier
SET-06 to G1B-08. Require SET-09, CLN-01, and CLN-05 for health criterion
G1B-07. Leak criteria G1B-04 through G1B-06 use the snapshot series defined in
[leak detection](leak-detection.md); EXE-05 through EXE-07 and CLN-03 collect
that series.
CLN-06 and CLN-07 apply to every criterion and the overall run disposition.
Preserve separate per-device and per-link results; aggregates must not conceal
a failing endpoint or double-count both ends of a connection.

Before a full workload, exercise each phase's failure path on disposable or
mocked test targets: setup must refuse a bad VM/switch mapping, inaccessible
guest, unexpected verifier state, or insufficient space; execution must
preserve evidence and stop safely on a synthetic process/monitor failure; and
cleanup must report a deliberately non-stopping helper or failed restore.
These workflow-failure tests must not inject faults into the actual
G1B-CLEAN-BASELINE scenario.

### Phase 6 — Validate without a full workload

Run the following checks before the first full scenario:

1. Unit-test schema parsing, validation, calculations, output naming, and
   manifest generation with representative valid and invalid inputs.
2. Test snapshot capture against the local host and each guest individually;
   verify source values against Windows/Hyper-V inspection tools.
3. Test remote collection and artifact transfer with unavailable-device,
   access-denied, timeout, and partial-result cases.
4. Run scenario preflight in no-mutation mode; verify all intended targets and
   commands are displayed and no VM/network/OS state changes.
5. Exercise cleanup and recovery using a harmless synthetic failure before
   testing real ctsTraffic failure handling.
6. Complete a setup-only rehearsal with dedicated VMs, then a short
   operator-approved validation run using a selected configuration or optional
   characterization mode. Require the approved pool-tag tool before either.
   Confirm counters, CSVs, stop behavior, cooldown, and artifact collection work
   end to end. This validates the runner, not longhaul acceptance.
7. Test a second run against the retained lab. Verify stable VM/switch IDs,
   no duplicate provisioning, fresh baseline collection, and separate result
   directories. Test safe retry after each phase's partial failure.
8. Complete the selected-family scripting and dedicated-lab validation for
   both IPv4 and IPv6 as specified in
   [IPv4 and IPv6 scripting and execution](#ipv4-and-ipv6-scripting-and-execution).

**Exit gate:** all expected negative cases fail safely; no test mutates an
unapproved device or management path; evidence is complete and traceable.

### Phase 7 — Conduct the first full end-to-end scenario

After every earlier gate passes:

1. Provision the lab if necessary using the approved host-only preflight and
   Phase 3A; otherwise verify the retained lab. Capture and review a fresh
   complete system snapshot.
2. Select a compatible existing configuration or approved characterization
   output, validate its safety envelope, and finalize the immutable G1B scenario
   instance; ensure no execution-critical `TBD` remains.
3. Verify the declared recovery point and dedicated two-VM (then three-VM) topology.
4. Run preflight, review the no-mutation plan, and obtain operator approval.
5. Execute setup, capture baselines, run the fixed-duration clean workload,
   monitor all participants, and perform cooldown.
6. Verify all expected artifacts and report connection outcomes, payload
   verification, work rate, user-mode memory, pool deltas, process/system
   health, and verifier state, against any criteria the scenario declares.
7. Evaluate only the thresholds the scenario supplies; with none, report
   `collected, complete, no verdict`. Missing evidence never counts as success.
8. Retain the lab and repeat the full scenario (each run on a fresh boot with
   its own leak series) as needed to show the infrastructure runs reliably
   and repeatably. Preserve each run independently and summarize comparisons
   without overwriting raw data.

### Later work item — Declared lab constraints become scenario parameters

Requested by Keith Horton, 2026-12-06. Not started; do after Phase 7.

The current isolation and configuration rules are first-run baseline
choices, not permanent limits. Any of them may become a future test scenario.
Examples:

- guest RRAS running (today it must be Stopped and Disabled);
- a test VPN interface in a guest;
- routes through next-hops and real routers instead of on-link-only routes;
- guest forwarding, multiple test links per guest, or learned configuration
  (DHCP, router advertisements).

Update the documents so that:

1. Each rule that is enforced today (in
   [topologies](topologies.md#external-connectivity-boundary),
   [test network](deliverables/test-network.md),
   [lab configuration](lab-configuration.md) and the scenario template) is
   recorded as the **baseline default**. Each rule also says which scenario
   declaration could relax it.
2. A scenario declares the network and service configuration it needs, such
   as RRAS state, extra interfaces, permitted routes and next-hops, and any
   off-lab reachability. Preflight then checks the lab against that
   declaration instead of a single fixed rule set.
3. Each relaxation states what isolation claim still holds, what evidence is
   recorded, and what operator approval it needs. Host-configuration limits
   (only VMs and Hyper-V) stay unless an operator decision changes them.

Tooling changes (for example scenario-specific isolation rule sets) follow
from this document update and need their own plan and review.

## Real-user acceptance

Have a second operator, who did not implement the workflow, complete the
snapshot and scenario workflows using only the published instructions. Record
whether they can:

- Select `desktop` or `server`, identify participating devices, and understand
  which values are measured versus manually supplied.
- Produce and review a complete snapshot, recognize drift, and resolve
  missing-device or permission errors.
- Understand the scenario plan and safety boundaries before approving it.
- Run the pilot, find each required artifact, interpret the summary, and
  distinguish pass, fail, inconclusive, and aborted outcomes.
- Recover from at least one injected workflow-level failure without losing
  first-failure evidence or leaving the lab in an unknown state.

Do not begin scenario-matrix design until this first user can complete the
workflow repeatably and all feedback affecting safety, correctness, or
interpretability is resolved.

## Go/no-go checklist for a full run

A full run is **NO-GO** if any item is false:

- [ ] Scenario contract, parameters, measurements, optional thresholds, and stop
  conditions are approved and have no execution-critical TBDs; any resource
  limits or explicit waiver are recorded with owner approval.
- [ ] Dedicated, recoverable host and guests match a complete reviewed system
  snapshot; snapshot and scenario schemas are versioned.
- [ ] Hyper-V topology, test addresses, management isolation, remote access,
  time synchronization, and recovery procedures have been validated.
- [ ] All guest adapters and relevant host forwarding, bridging and NAT have
  been checked; no test VM has an external network path.
- [ ] Tools, scripts, guest OS/build, drivers, hashes, verifier state, and
  permissions match the run definition.
- [ ] Preflight and no-mutation plan pass; resources are within the approved
  preset or characterized envelope; required pool-tag capture, monitoring,
  and artifact storage are ready.
- [ ] Setup-only, short validation run, failure cleanup, retained-lab reuse,
  and a second-operator walkthrough using the rehearsal
  have passed.
- [ ] An independent supervisor has been rehearsed against loss of monitoring
  or control, including a blocked coordinator and a runner restart with an
  unresolved attempt. Unknown outcomes inhibit new launches and preserve
  reachable evidence without requiring human intervention.
- [ ] Operator explicitly approves the exact run plan and target devices.
- [ ] If the run needs host enrollment (`Register-CtsPilotConnectedHost`) that
  has not yet been done, enrollment was deferred until end-to-end runs were
  reproducible and the owner explicitly approved after seeing the exact
  command, store path and key name.

## Implementation deliverables and run-time inputs still to resolve

The policies above are decided. The following are explicit work items, not
permission to invent settings during a run. Resolve and review them in the
relevant design stage; missing deliverables block provisioning or workload
execution at the specified gate, not documentation of this implementation plan.

Resolve the relevant decisions in the [plan index](README.md) and
[run lifecycle](run-lifecycle.md), especially:

- Snapshot serialization format, retention, redaction, and snapshot-vs-run
  versioning.
- Exact Hyper-V fields and supported configuration sources to use for VM,
  vSwitch, switch-port, vNIC, and host-adapter capture and comparison.
- Remote-control channel selection from Phase 3B and guest account
  permissions. WinRM authentication, credential source, and the management
  path are set in [lab configuration](lab-configuration.md).
- Static address allocation is set in
  [topologies](topologies.md#address-and-adapter-inventory); the guest image,
  per-VM allocations, recovery-point policy, and debugger cache location are
  set in [lab configuration](lab-configuration.md). Automated provisioning and
  retained-lab reuse are required; reimage and destructive recovery are not
  normal cleanup.
- Exact two-VM and three-VM provisioning steps (one `lab.v1.json`; see the [roadmap](completion-roadmap.md#docs-to-update-when-labv1json-goes-to-3)).
- Approved performance counters, proof that the pool-tag script works on ARM64
  and x64, an optional characterization procedure, and a reviewed preset
  inventory. Work-rate tolerance and leak-analysis thresholds are optional
  scenario inputs for later use on final hardware; none is proposed or approved
  now.
- Exact settings for each [verifier profile](verifier-profiles.md) and the
  crash-dump space policy.
- How ctsTraffic counts connections in flight at the `-TimeLimit` cutoff
  (confirm in the pilot), CSV interpretation, and supported stop behavior.
