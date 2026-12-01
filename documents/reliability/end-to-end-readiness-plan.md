# End-to-End Reliability Run Readiness Plan

Status: **Implementation plan; execution remains gated**. Complete the
deliverables and validation below before attempting the first full end-to-end
scenario. This document does not authorize or perform a test run.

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

The first end-to-end implementation is limited to
[G1B-CLEAN-BASELINE](scenarios/goal1b-clean-baseline.md): a clean,
uninstrumented TCP/IOCP duplex workload with `-Verify:data`, no injected
faults, connection CSVs, and memory/pool observations. Stress, verifier-enabled,
control-path mutation, additional IO models, and five-VM scale are later
extensions.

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
- **Leak detection:** use the [leak detection workflow](leak-detection.md)
  with persistent servers, a noise floor, a discarded warm-up, and five
  measured iterations.
- **Crash capture:** every test VM always writes a complete memory dump;
  KDNET debugger attachment is an optional per-campaign opt-in (see
  [crash capture and triage](crash-capture-and-triage.md)).
- **Verification mode:** as defined per goal in
  [goals and scenarios](goals-and-scenarios.md); G1B uses `-Verify:data`.

## Current starting point

The repository already has a lifecycle plan, topology plan, scenario template,
device-profile template, and first Goal 1B scenario draft. Two local PowerShell
scripts can capture host or device data into Markdown templates. These are
prototypes, not yet the two complete workflows described here: in particular,
the device script does not orchestrate a consistent multi-device snapshot,
capture the complete Hyper-V topology, or provide schema validation and drift
checks.

The `CtsReliability` module in `TestScripts/Reliability` now implements the
Phase 2–3A tooling: snapshot, pool tag, debugger cache, golden image,
provisioning and guest configuration. It is tested without elevation; see
[reliability tooling tests](tooling-tests.md) for results and the elevated
checks still outstanding.

### Pilot handoff — 2026-11-28

The immediate goal is a **finite real-traffic pilot**, not the full G1B
profiling series. No ctsTraffic workload has been run yet. The pilot and its
commands are documented in [G1B-CLEAN-BASELINE](scenarios/goal1b-clean-baseline.md#1024-connection-duplex-pilot).
The preliminary scenario validator still blocks execution.

- Branch `docs/windows-networking-reliability-plan` was pushed through
  `a6a86db` before this handoff. Its latest work adds isolated endpoint workers,
  worker-event observation, matching host/guest run-directory reservation,
  and an endpoint WER cleanup helper.
- The lab is a Windows ARM64 Hyper-V host with `ctsRel-A` as server
  (`192.168.1.1`) and `ctsRel-B` as client (`192.168.1.2`), each with 4 vCPUs
  and 8 GiB RAM. PowerShell Direct uses the locally stored credential target
  `ctsReliability/guest`; credentials must not be written to artifacts.
  The operator reported no VM or network usage restrictions.
- Retain each run's logs and dumps under
  `C:\ctsReliability\runs\pilot-<run-id>` on the host and guests. WER writes
  to the shared guest dump folder; cleanup must preserve originals, identify
  pre-existing or ambiguous candidates, collect verified copies, and report
  missing or incomplete evidence. Configured system-dump candidate collection
  is now implemented as an isolated helper but is not integrated into run
  closeout or verified against a real dump.
- Guardians may terminate a running ctsTraffic process **only for loss of
  required monitoring**. Connection failures, a nonzero peer exit, and
  resource-threshold breaches are evidence, not reasons to terminate it.
  The 100 MiB free-memory and 10 GiB free-disk thresholds are warnings. The
  approved `RemoteSigned` policy applies only to dedicated guardian processes.
- Benign trials verified isolated workers, listener observation, continued
  peer execution after a nonzero exit and after the other worker lost
  monitoring, and matching run-directory reservation. A synthetic WER trial
  verified new and changed candidate copies and host hashes while preserving
  originals at
  `C:\ctsReliability\runs\pilot-7a2ed1a47b34479a93c77fd0fadd4fc6`.
  The latest targeted WER suite passed 19 tests in each PowerShell edition.
- The last complete point-in-time snapshot was
  `C:\ctsReliability\snapshots\snap-20261128T062813Z-DESKTOP-BCUQIHL`.
  Both guest binary hashes matched in that snapshot, but reboot or other
  changes can invalidate it. Refresh observations and complete preflight
  rather than treating it as authorization.

Resume with read-only checks of the repository, host, VMs, and sessions after
the reboot. Then implement and validate coordinated server/client startup,
including fresh listener evidence and sufficient server lifetime for the
client. Remote submission and cleanup can block despite wait timeouts; do not
assume those timeouts are hard bounds, retry an unknown start, or interrupt a
peer because the other endpoint failed. Integrate WER and system-dump
collection into final run cleanup, persist worker events and other required
artifacts, complete preflight, and exercise the full lifecycle with benign
processes before considering real traffic. The current workers and helpers
are building blocks, not a complete or authorized pilot runner.

### Follow-up check — 2026-11-28

The post-reboot read-only check found the dedicated `ctsRel-A` and `ctsRel-B`
VMs and their management/test switches present, with both guests powered off
and no active PowerShell sessions. The retained snapshot predates the reboot,
so it is not current run authorization. The G1B scenario validator still
reports unresolved measurement artifact paths/completeness rules, required
snapshot fields, noise-floor interval, resource bounds, stop conditions,
monitor-loss behavior, cleanup/recovery, and allowed operator actions.

An internal coordinator now sequences the server before the client, requires
recent listener evidence, enforces a server lifetime margin, and persists
worker events. Unit tests cover readiness ordering, stale evidence, and
insufficient server lifetime. This does not close preflight: WER cleanup is
still not integrated into a full run, system-dump collection and run-artifact
closeout remain outstanding, and no successful full benign end-to-end
lifecycle rehearsal or ctsTraffic workload has been run.

### Benign rehearsal attempt — 2026-11-29

A bounded PowerShell ping/pong rehearsal exercised the coordinator on the
dedicated guests without launching ctsTraffic. The server listener was observed
on the test address and the client was started only afterward, but both child
processes exited with code 1 and no ping/pong completed. The guest stdout and
stderr files were empty. Inspection showed the existing TCP/4444 firewall rule
is scoped to the ctsTraffic executable, not PowerShell; no firewall settings
were changed.

The attempt is recorded as **incomplete**, not a pass. Worker events, child
receipts, hashes, guest output metadata, and before/after WER inventories were
preserved in the host run evidence. Both WER inventories remained empty and
unchanged; no system dumps, ctsTraffic processes, test listeners, or child
processes remained afterward. The system-dump collector and complete
host-side artifact transfer are still outstanding. Do not retry against these
reserved directories. The firewall migration and follow-up verification are
recorded below.

The scenario validator still blocks ctsTraffic execution on unresolved
scenario and safety requirements. This unsuccessful rehearsal does not satisfy
the lifecycle-validation gate and does not authorize a traffic workload.

### Port/IP firewall migration and benign verification — 2026-11-29

Updated the firewall policy, guest desired configuration, and tests: rules are
created using protocol/ports and local/remote IP addresses only. The guest
configurator also detects and replaces legacy application-, service-, or
interface-scoped rules. Both guests' four retained rules were updated and
verified; the TCP/4444 rule now has exact local test IPs and the test subnets
as remote addresses, with application, package, service, and interface
filters unrestricted.

A fresh bounded coordinator rehearsal then completed a cross-VM TCP ping/pong:
the server received `ping`, replied `pong`, and both tracked child processes
exited with code 0. The independent detail logs and hashes are preserved with
the run evidence. The worker's stdout files were empty and the short client
produced a `GuardianExited` startup observation before final exit evidence
arrived, so this is a successful connectivity check, not a fully validated
pilot runner. WER cleanup completed with no dumps or reboot; no test listener,
child process, or ctsTraffic process remained. No ctsTraffic workload was run.

The G1B validator and preflight gates remain open. System-dump candidate
collection is implemented below but has not been integrated into run closeout
or exercised against a real guest dump. Complete artifact transfer and full
lifecycle validation are still required. This benign result does not authorize
ctsTraffic execution.

### System-dump collection helper — 2026-11-29

Added internal helpers to inventory caller-supplied configured dump paths,
compare pre/post metadata, and collect new or changed candidates through
exclusive guest copies and hash/size-verified host transfers. Missing paths,
removed files, and guest reboots remain explicit evidence; originals are
preserved and unknown copies are not retried. Ten focused tests pass under
PowerShell 7 and Windows PowerShell 5.1.

This is not a full closeout path: validated crash-dump configuration is still
caller-supplied, candidate attribution and dump-write completion are not
proven, no actual dump was collected, worker and ctsTraffic artifacts are not
all transferred, and no manifest or final result bundle is produced. Do not
run ctsTraffic; complete artifact closeout and preflight remain gated.

### Artifact closeout integration — 2026-11-29

Added `Invoke-CtsPilotRunCloseout` to transfer the worker event log, expected
traffic outputs, guardian logs/results and staged inputs, and to invoke the
per-endpoint WER and system-dump cleanup helpers. It verifies transferred file
hashes and sizes, records missing or uncertain evidence, withholds guest
collection unless launched workers are finished, and creates a one-shot
`closeout.json` manifest with a readable summary. Nine focused tests pass under
PowerShell 7 and Windows PowerShell 5.1.

This is still a helper, not a complete runner or validated full lifecycle:
preflight must supply trustworthy guest sessions and before-inventories, the
system-dump paths remain caller-supplied, and no real guest artifacts or dumps
were collected through this closeout. The G1B scenario and preflight blockers
remain; do not run ctsTraffic until those gates and a benign full-lifecycle
rehearsal pass.

### Scenario contract metadata — 2026-11-29

The G1B draft now records the snapshot fields, measurement artifact-path
templates and missing-evidence behavior, monitor-loss response, cleanup and
recovery policy, operator actions, and artifact paths/completeness rules.
The lab owner selected a 60-second noise-floor interval, explicitly waived
threshold-based resource aborts, and defined stop conditions for normal tool
completion, either endpoint crashing, or a participating system crashing or
rebooting. Focused `Scenario.Tests.ps1` passed 13 tests in both PowerShell
editions. The preliminary validator reports 10 blockers: execution is
unsupported, the work target/tolerance and three leak thresholds are missing,
and four declared requirements remain unresolved. These metadata checks and
the resource-bound waiver do not authorize ctsTraffic.

### Preflight input and snapshot gate — 2026-11-29

Added `Test-CtsPilotPreflight`, a read-only input-stage gate. It validates the
scenario, snapshot manifests and schemas, reference ID, system-class selection,
target allowlist, current VM running states, snapshot chronology and drift, and
an existing output directory. It does not create run directories or authorize
a workload. Seven focused preflight tests, plus scenario and entry-script
coverage, passed in both PowerShell editions (50 tests per edition).

This is not full preflight: it consumes caller-supplied snapshots and does not
capture fresh inventory or verify clock synchronization, resource observations,
tool hashes, remoting health, or the exact no-mutation command plan. The
scenario still blocks the gate, and no ctsTraffic process was started.

### Executable inventory and snapshot integrity — 2026-11-29

The input gate now requires an approved executable path and SHA-256 and checks
the recorded executable for each target guest. Snapshot manifest validation
requires a unique `snapshot.json` entry, valid file names, sizes and hashes,
and matching file size and hash. Focused snapshot, preflight, binary and
entry-script tests passed 79 tests in each PowerShell edition.

These are checks of supplied snapshot evidence, not live executable checks:
the files could change after capture. Fresh inventory, live revalidation and
all other preflight and lifecycle gates remain required.

### Live guest binary probe — 2026-11-29

Added `Get-CtsPilotLiveBinary`, which reads and hashes an executable through
an existing PowerShell Direct session and checks the guest computer name,
path, size, and approved hash. The read holds the file open without write or
delete sharing while hashing; the file can change after the probe. It does
not start the executable or authorize a workload. The snapshot preflight's
binary checks were also moved out of the VM-state loop to avoid repeated
checks and lost VM-state findings.

The probe is not yet integrated into full preflight and has not been exercised
against live guests. Remote submission and cleanup are not guaranteed to
finish within its wait timeout. Fresh inventory, other environment checks,
operator approval and a benign full-lifecycle rehearsal remain required.

### Live binary preflight integration — 2026-11-29

The input gate now requires distinct PowerShell Direct sessions for the exact
target allowlist and records a live binary observation for each target.
Invalid snapshot, target or session inputs prevent any probe; a failed probe
blocks the gate while retaining other successful observations. It still cannot
authorize a workload.

The live probe was run separately on both running guests, using the retained
snapshot's recorded executable hashes for comparison. Both matched (642048
bytes each) and both sessions were closed. That snapshot is not a fresh
environment validation or an approval of the binary. The integrated gate was
tested with mocked sessions: 54 tests passed in each PowerShell edition. Full
preflight and a benign lifecycle rehearsal are still required.

### Live guest continuity — 2026-11-29

The preflight gate now samples each guest through the supplied Direct session,
checks its computer name and boot time against the current snapshot, and
records free memory and disk without imposing numeric resource thresholds.
Missing or invalid observations, probe failures, and a changed boot time block
the gate. The probes do not write transport logs or authorize traffic.

A fresh host-plus-two-guest snapshot was captured at
`C:\ctsReliability\snapshots\snap-20261129T204327Z-DESKTOP-BCUQIHL`;
it is complete and schema/manifest validation passed. Independent live
samples from both guests matched that snapshot's guest identity and boot
time. The integrated preflight remained blocked: comparing the retained
reference with this fresh snapshot reported 338 drift entries, including
firewall and IP-address inventory changes. Those entries have not been
reviewed or approved; live preflight probes were therefore not attempted.
No ctsTraffic workload was run.

### Snapshot drift comparison — 2026-11-29

The comparison now matches lab firewall rules by display name rather than by
their mutable interface filter. It also ignores only the top-level remoting
`RunspaceId` metadata under the default policy; an explicit ignore policy
replaces the defaults. Filter changes remain visible.

Recomparing the same retained and fresh snapshots reports 166 value-level
drift entries: 126 IP address, 14 IP interface, 10 firewall, 6 adapter, 5 DNS,
2 route, 2 Windows Update and 1 Hyper-V. The 10 firewall entries are changed
interface or program filters on the existing guest rules, consistent with the
port/IP-only migration. The 126 IP address entries are host-side added or
removed values; they are not 126 distinct addresses. Overall, 154 entries
are host-side and 6 are on each guest. The remaining drift has not been
reviewed or approved, and no new ignore policy or baseline was adopted.
Preflight remains blocked pending drift review; it was not rerun after this
comparison change. No ctsTraffic workload was run.

### Drift investigation — 2026-11-29

A second read-only host-plus-two-guest snapshot was captured at
`C:\ctsReliability\snapshots\snap-20261129T205337Z-DESKTOP-BCUQIHL`.
It is complete and passed schema and manifest validation. The retained
reference and both fresh snapshots were revalidated. The two fresh snapshots
have no drift under the default comparison policy; the retained reference
versus the second fresh snapshot still reports 166 entries. This is a
point-in-time comparison, not proof that uncollected settings are unchanged.

The host IP entries include IPv6 zone-index changes, but also address
additions and removals that cannot be explained solely by a zone index. Other
host changes include interface indices, a removed disconnected interface,
and Default Switch MAC and metric changes. Their causes and acceptability
remain unreviewed. The guest firewall changes are consistent with the
requested migration; the snapshot does not capture every possible firewall
filter and is not a complete compliance check.

Both guests' Windows Update service changed from Disabled to Manual, despite
the desired Disabled setting; `NoAutoUpdate` remains 1 and both services were
stopped when queried. System event 7040 recorded Disabled to demand start on
CTSREL-A at `2026-11-29T06:16:34Z` and CTSREL-B at
`2026-11-29T06:16:03Z`, under LocalSystem. The initiating cause is unknown;
the events do not establish it. This recurs on guest B after an earlier
remediation. A five-minute query around the changes found no Task Scheduler
or Windows Update Client operational events on either guest; absence of
events does not establish a cause. No setting was changed, no drift was
approved or ignored, and no new baseline was adopted. Resolve and review this
drift before preflight; full preflight, scenario approval and the benign
lifecycle rehearsal remain outstanding. No ctsTraffic workload was run.

### Update-service remediation and preflight guard — 2026-11-29

On the two identity-verified lab VMs, the stopped Windows Update service was
restored from Manual to the documented Disabled startup type, without changing
the update policy. Preconditions and per-guest results are recorded under
`C:\ctsReliability\runs\update-drift-remediation-20261129T205857Z`. A later
live query confirmed Disabled, Stopped and `NoAutoUpdate=1` on both guests.
The cause of the earlier changes is still unknown; this short observation does
not prove the setting will persist.

The complete, schema- and manifest-validated post-remediation snapshot is
`C:\ctsReliability\snapshots\snap-20261129T210018Z-DESKTOP-BCUQIHL`.
It differs from the preceding snapshot only in the two restored service
startup modes. Comparison against the retained reference now reports 164
value-level entries: 154 host entries and 10 guest firewall-filter entries.
They remain unapproved; no ignore policy or baseline was changed.

The input gate now independently requires the current guest snapshots to
show Disabled startup and `NoAutoUpdate=1`, even when the reference matches
a noncompliant snapshot. Missing evidence also blocks the gate. This is a
snapshot check, not a live service or persistence check. With the earlier
snapshot the gate reports two update-setting blockers; with the post-remediation
snapshot it reports none, but still blocks on 164 drift entries and other
requirements. Live probes were not attempted in these gate runs. No workload
was run.

### Live update-service preflight — 2026-11-29

The input gate now also samples each validated guest's Windows Update
service and policy through its supplied Direct session. A wrong guest,
service not Disabled and Stopped, missing or invalid policy, probe failure,
or timeout blocks the gate; observations are retained independently of the
other live checks. Invalid snapshot or target inputs prevent these probes.

The probe was run separately on both lab guests: both reported Disabled,
Stopped and `NoAutoUpdate=1`. Evidence from the separate observation is under
`C:\ctsReliability\runs\live-update-probe-20261129T210613Z`. This is a
point-in-time check, not continuous monitoring; the setting can change after
the probe. Its wait timeout does not bound remote submission or cleanup.
The integrated gate was exercised with mocked sessions; it was not run live
past the input gate because the retained-reference drift is still unreviewed.
Full preflight, scenario approval and the benign lifecycle rehearsal remain
outstanding. No workload was run.

### Host drift review — 2026-11-29

The user accepted the six presented host-change groups for baseline review:
the lab management adapter index and IPv6 zone, Default Switch addresses/MAC/
index/metrics, VPN address, Wi-Fi addresses and indices, disappearance of
the disconnected `Local Area Connection* 2` from IP/DNS/route inventory, and
other link-local IPv6 zone changes. This review compared the retained
`snap-20261128T062813Z-DESKTOP-BCUQIHL` with
`snap-20261129T210018Z-DESKTOP-BCUQIHL`. The firewall migration was
previously requested by the user. This acceptance does not authorize traffic,
approve future changes, or establish that uncollected settings are compliant.

A subsequent complete, schema- and manifest-validated snapshot,
`C:\ctsReliability\snapshots\snap-20261129T212627Z-DESKTOP-BCUQIHL`,
differs from the reviewed snapshot in three additional Wi-Fi values: link
speed `1.2 Gbps` to `144.4 Mbps`, and IPv4 and IPv6 interface metrics both
`30` to `50`. These additional changes were not part of the accepted list.
Three read-only samples over approximately 21 seconds showed the new values
and AutomaticMetric enabled on both families. No ignore policy or baseline
was changed. The user subsequently accepted these three additional Wi-Fi
changes for baseline review; the acceptance does not cover later changes.

### Reviewed-state input gate — 2026-11-29

The subsequently captured
`C:\ctsReliability\snapshots\snap-20261129T213034Z-DESKTOP-BCUQIHL`
is complete and passed schema and manifest validation. It has no drift under
the default comparison policy against the reviewed
`snap-20261129T212627Z-DESKTOP-BCUQIHL` snapshot.

For a read-only input-gate exercise, the reviewed snapshot was supplied as the
comparison reference and the newer snapshot as current. Both live binary
probes, guest-continuity checks, and update-service checks returned valid
observations; there were no non-scenario blockers. The executable hash used
for this check came from the reviewed snapshot, not an independent approval.
The gate still returned Blocked with 10 scenario findings, including the
unsupported execution validator and unresolved calibration and run-specific
requirements. Evidence is in
`C:\ctsReliability\runs\preflight-input-review-20261129T213202Z`.

This exercise does not authorize traffic or establish a complete approved
campaign baseline. No ignore policy was changed. Full preflight, scenario
approval and a benign full-lifecycle rehearsal remain outstanding; no
ctsTraffic workload was run.

### Characterization pilot preparation — 2026-11-29

Added a preliminary command-plan check for the separate finite pilot. It
compares both endpoint specifications, argument vectors, and artifact paths
with the selected pilot templates without requiring acceptance thresholds.
It checks executable path and hash syntax only, and always reports execution
unsupported: it does not validate the environment or approve the binary.
The existing G1B validator and preflight gate remain unchanged.

The coordinator now accepts the same guest-local run path on different VMs,
matching the run-layout reservation scheme, while requiring distinct VM names
and process tokens. This compatibility was tested with mocked workers; it
does not constitute a full lifecycle rehearsal.

The repository pool-tag reader was exercised separately on the host and both
guests, producing validated CSV row counts of 3,713, 2,140, and 2,137
respectively. The files, sizes, and hashes are retained under
`C:\ctsReliability\runs\pool-capability-20261129T214030Z`. These captures
demonstrate point-in-time capability, not independent proof of measurement
accuracy or future availability.

A complete pilot-specific validation and runner, integrated preflight, and
benign full-lifecycle rehearsal remain outstanding. In particular, the
runner must implement the selected endpoint-crash stop condition rather than
assuming every nonzero exit is a crash or silently relying on the existing
peer-continues behavior. The final commands and executable hash still require
operator approval. No ctsTraffic workload was run.

### Closeout and layout compatibility — 2026-11-29

Closeout now accepts matching guest-local run paths on distinct VMs, as
reserved by the layout helper. Before reserving closeout, it requires named
PowerShell Direct session wrappers whose VM names match their targets, valid
local run paths, distinct targets and distinct sessions. Host artifacts are
still separated into unique transfer directories. These checks validate the
provided wrappers; they do not independently establish VM identity.

A focused test composes layout, command construction, coordinator and
closeout using mocked guest reservations, worker execution, guest transfers
and dump cleanup. It verifies the real host event-log copy and manifest, but
does not exercise the guests or prove a benign full-lifecycle rehearsal.
The 25 focused tests passed in both PowerShell editions.

The pilot runner and integrated preflight are still incomplete. Before real
traffic, implement and validate the approved peer-stop behavior for a confirmed
endpoint crash without using a historical PID or conflating ordinary nonzero
exits and monitoring loss with crashes; then complete a live benign lifecycle
rehearsal and obtain approval of the exact commands and independently verified
executable hash. The existing execution blockers remain in place.

### Endpoint evidence binding — 2026-11-29

The coordinator receipt now records each selected VM and guest run directory,
including the client when it was not started. Before reserving closeout, the
closeout helper requires each role's session target and directory to match
that receipt. This prevents swapped guest wrappers or a different run path
from silently attributing evidence to the wrong role. Layout reservation also
rejects mismatched VM-name/target wrappers and duplicate session instance
IDs before creating any directories. These are consistency checks, not
independent verification of guest identity.

The 26 focused coordinator, layout and closeout tests pass in both PowerShell
editions with mocked guest operations. Crash detection and a session-owned
peer-stop mechanism are not implemented: worker sessions own guardian handles,
and stopping a process using a historical PID from the coordinator would be
unsafe. A live benign lifecycle rehearsal, integrated pilot preflight, and
operator approval of exact commands and independently verified executable hash
remain required. No ctsTraffic workload was run.

### Guardian stop-signal primitive — 2026-11-29

The guardian now supports an explicitly opt-in stop token. When enabled, it
observes only the corresponding `stop-<token>.request` in its run directory
and stops its own pinned child; a signal already present prevents child
launch. It records `StopRequested`, not a confirmed crash or proof that the
signal caused termination. Without an opt-in token, existing behavior is
unchanged. This primitive is not enabled by the worker or coordinator.

The token and request file are not authentication or crash evidence. Before
using this mechanism for a pilot, implement and validate reliable crash
classification, one-shot request creation and delivery, persistence and
collection of the request and its causal evidence, race handling, and
unknown-outcome handling. Ordinary nonzero exits and monitoring loss must not
be treated as confirmed peer crashes. The pilot execution gates remain
blocked; no ctsTraffic workload was run.

### One-shot guardian stop request — 2026-11-29

An internal helper can now create the opt-in stop marker from the same
guest session that tracks the guardian. It checks the pinned guardian handle,
process identity and launch arguments, the staged role and stop token, and
creates the request file exclusively. A receipt proves only that creation was
reported, not that the guardian observed the request or stopped its child. A
guardian can exit between the liveness check and marker creation; timeouts,
submission and logging failures remain unknown outcomes and must not be
retried. The marker and token are not authentication or crash evidence.

Local benign-process tests and mocked transport tests passed in both
PowerShell editions; this has not been tested through PowerShell Direct.
The worker and coordinator do not call the helper. Reliable confirmed-crash
classification, causal-evidence and marker collection, coordinated delivery,
race handling and a live lifecycle rehearsal are still required before use.
The pilot gate remains blocked; no ctsTraffic workload was run.

### Child process identity evidence — 2026-11-29

The guardian now records the pinned child's process-creation time as a
16-digit hexadecimal Windows FILETIME in its start event and completion
result. Startup and completion readers validate and retain it. If the time
cannot be read, they retain an explicit error instead; legacy evidence with
no identity remains readable but cannot establish it. The additional
observation does not stop the child when the time is unavailable.

Local benign-child tests matched the recorded FILETIME to the actual tracked
process, and startup, completion, listener and worker tests passed in both
PowerShell editions. This identity alone neither proves a crash nor verifies
Windows crash-event semantics. No ctsTraffic workload was run.

### Application crash observation — 2026-11-29

An opt-in worker observation now checks Application Error event 1000 after an
abnormal child exit, correlating the event with the child's PID, creation
FILETIME and executable, the expected guest and boot, and the event time.
Matched XML is retained in the worker result. A missing match is
`NotObserved`, not proof that no crash occurred; malformed records, truncated
queries, changed boots and query failures are `Unknown`. A confirmed match or
unknown observation makes the worker result incomplete. The coordinator also
requires both worker results to be complete before reporting completion;
completion is not an acceptance verdict.

The collector was exercised read-only over PowerShell Direct on both running
guests: each returned a stable boot and no Application Error events from the
preceding day. Local existing events were parsed separately. No controlled
guest crash was induced, so guest event identity, latency and crash correlation
remain unvalidated. Guest hostname matching uses the first DNS label and is
not independent guest attestation. The worker does not signal the peer, and
system crash/reboot detection is not integrated. Automatic peer stopping,
causal evidence and marker collection, pilot-specific preflight and a full
benign two-VM lifecycle rehearsal remain necessary. The existing execution
gates remain blocked; the exact commands and independently verified binary
hash still need explicit approval. No ctsTraffic workload was run.

### Combined capture baselines — 2026-11-29

The read-only capture-baseline step now gathers WER and system-dump inventories
for both endpoints and checks each against the expected guest and boot used by
crash observation. It preserves partial evidence when a query fails and does
not authorize a workload. A mocked lifecycle test passes those baselines into
worker coordination and closeout; this is not yet a production runner.

On both guests, a read-only configuration query reported complete system dumps
to `C:\Windows\MEMORY.DMP` and full WER dumps to
`C:\ctsReliability\dumps`. The combined inventory step returned ready for
both guests, with no WER dumps and no system dump at that path. These
point-in-time observations do not verify dump creation, storage sufficiency,
or configuration at a future run. The current helper accepts dump paths and
expected guest/boot identities from the caller; a runner must bind them to
fresh validated configuration and preflight evidence. Peer stopping, online
system crash/reboot detection, and the full benign lifecycle rehearsal remain
outstanding; the existing execution gates remain blocked.

### Crash-to-peer run control — 2026-11-29

The coordinator has an opt-in crash-to-peer path. It rechecks the matched
application event against the source worker's exit identity, persists the
crash and signal intent, and signals the other worker once. The peer worker
uses its own guest session and pinned guardian handle to create the guardian's
one-shot stop request; closeout includes a reported request marker. Unknown
delivery is retained without retry. A plain nonzero exit, missing match,
malformed event, or persistence failure does not trigger a request. A signal
or request receipt does not prove that the child stopped; the guardian's
completion result is separate evidence.

The local signal uses a named event with a protected ACL for the current
Windows user. This does not authenticate other processes running as that same
user. A disappearing signal is recorded as unknown; the worker continues
its normal heartbeat until it finishes. Signal creation and remote waits are
not hard end-to-end time bounds. The feature remains disabled by default and
does not authorize traffic.

A live single-guest rehearsal manually signaled a worker on `ctsRel-B` with a
run-owned sleeping child, not a crash or ctsTraffic. The guest guardian
reported `StopRequested`; the marker and guardian result were copied and
hash-verified, and no process referencing the rehearsal directory remained.
Evidence is under
`C:\ctsReliability\runs\pilot-0c529df515734322921f5c097cec8ab1`. Unit tests
exercise both crash directions and cross-process signaling, but no real crash
has validated the full causal chain. Online system crash/reboot detection,
pilot-specific execution preflight, and a full two-VM lifecycle rehearsal
remain outstanding. Execution remains blocked pending those checks and
explicit approval of the exact commands and independently verified hash.

### Two-VM synthetic crash and closeout — 2026-11-29

A separate bounded rehearsal used a synthetic PowerShell server on `ctsRel-A`
and client on `ctsRel-B`, not ctsTraffic. After listener readiness and a TCP
connection, the server deliberately crashed its own run-scoped child. The
worker correlated Application Error record 266 with the child's PID, creation
FILETIME and executable; the coordinator persisted the crash before signaling
the client. The client's own guardian reported `StopRequested`. The host
verified hashes for 22 collected closeout artifacts and both synthetic scripts.
Both WER and system-dump comparisons completed without a boot change or new
candidate; no run-related process or test listener remained on either VM.

Evidence, including the controller and exact synthetic commands, is in
`C:\ctsReliability\runs\pilot-50f41d59e91c4623ac1af91653ff0b3c`.
The synthetic crash-control check passed, but the coordinator and closeout
correctly report **Incomplete**: this was a crash, and six ctsTraffic
connection, error and status files were intentionally absent. This is not a
normal-completion rehearsal, a real traffic run, or validation of a system
crash/reboot. Online system crash/reboot detection, pilot-specific execution
preflight, normal full-lifecycle validation, and explicit exact-command and
independently verified hash approval remain required. Do not retry into the
same reserved directories.

After the rehearsal, independent read-only guest file hashes agreed at
`326FAB9679C5AA9C909CD5D0CD343A92B35AC6ECA0E157B8CCD2264AB68C4D0A`
(642,048 bytes each) for `C:\ctsReliability\tools\ctsTraffic.exe`. No
checked-in ARM64 release executable matched that hash. The current binary's
build provenance and operator approval remain to be established; these
point-in-time observations do not authorize execution and must be refreshed
before a pilot.

### Normal two-VM lifecycle and binary provenance — 2026-11-29

The normal-completion rehearsal at
`C:\ctsReliability\runs\pilot-52159702b4e449b2b20ad48c297bfb73`
used a synthetic TCP exchange, not ctsTraffic. Server listener readiness
preceded client launch; both children exited with code zero, with no peer-stop
signal, and the coordinator and closeout reported `Completed`. The six files
occupying the connection, error and status artifact slots contain explicit
synthetic labels, not ctsTraffic output. All 27 closeout artifacts and both
synthetic scripts passed independent host-side size and hash verification.
WER and system-dump comparisons on both guests completed with unchanged boots
and no new candidates. Post-checks found no processes referencing the run
directory and no TCP/4444 listeners on either guest. The controller and run
summary are retained in the evidence directory. This exercises the normal
collection lifecycle, not real traffic, real CSV parsing, or online
system-crash/reboot detection.

The earlier binary-provenance question is partially resolved by retained
evidence in `C:\ctsReliability\lab\build-20261127T000147Z`. Its `build.json`
records a local Release ARM64 build at commit
`f3d734e3971e0d7232aa92ce7300a2a685afb050`, and `staging.json` records that
binary copied and checked on both guests. A fresh host hash of the retained
build and fresh independent guest hashes all matched
`326FAB9679C5AA9C909CD5D0CD343A92B35AC6ECA0E157B8CCD2264AB68C4D0A`;
the guest files are unsigned. The retained metadata does not independently
prove that the build source tree was clean. Operator approval of the exact
commands and hash remains required, and binary and environment observations
must be refreshed before a pilot. Online system crash/reboot handling and a
pilot-specific execution preflight also remain outstanding; existing
execution gates remain blocked.

### Combined run-input review — 2026-11-29

`Test-CtsPilotRunReview` combines the existing scenario/snapshot/live-input
checks and command-template validation with per-guest network observations and
WER/system-dump baselines. It derives the capture contexts from validated
guest/boot observations, records partial evidence and blockers, does not reserve
the proposed run directories, and always reports `Blocked` with no workload
authorization. It is not a completed execution preflight or online monitor.

The retained current snapshot no longer matches either guest's boot time.
A fresh complete snapshot at
`C:\ctsReliability\snapshots\snap-20261130T035605Z-DESKTOP-BCUQIHL`
also differs from the previously reviewed reference in host Wi-Fi link speed
and interface metrics and a host VPN address. The operator reviewed and
accepted these changes and the changed guest boot times, and approved
`snap-20261130T035605Z-DESKTOP-BCUQIHL` as the reference for subsequent
preflight comparisons. This approval does not cover later drift or authorize
traffic. The diagnostic review at
`C:\ctsReliability\runs\diagnostic-review-6071f8fc38d144578f3e7473cb867ce2\review.json`
used two fresh snapshots solely to exercise the combined checks before this
approval. Both guest binary hashes, network observations and capture baselines
matched their supplied expectations in that diagnostic. The existing scenario
and command validators still blocked execution. Online system crash/reboot
handling, execution preflight, and explicit approval of exact commands and hash
remain necessary. All observations must be refreshed for the actual run.
The operator selected a peer-stop request after a confirmed guest reboot;
session loss alone is not confirmation.

### Crash-capture readiness — 2026-11-30

Guest setup now specifies `C:\Windows\MEMORY.DMP`. The read-only input gate
checks the effective dump and reboot settings, NMI setting, guest identity and
boot continuity, configured and active fixed `C:\pagefile.sys`, and guest
and host free space. It requires the pagefile to cover physical memory plus
1 GiB, guest free space for two memory-sized files plus 1 GiB, and free space
on the supplied host evidence drive for one memory-sized copy per guest plus
1 GiB. The host check rejects network drives and paths traversing reparse
points. These are pre-run crash-capture checks, not resource-threshold aborts;
they do not check host VHDX backing capacity or a different result drive.
The run review also blocks a dump baseline that omits the required path.

A read-only check on both guests passed these checks, with evidence in
`C:\ctsReliability\runs\capture-review-9805266a4c614835b5a035ca0ce3b5e9\readiness.json`.
No configuration was applied and no bugcheck was induced. Both guests' reported
boot times have changed since the approved reference; current Hyper-V uptimes
and recent System startup events do not show a corresponding recent restart.
Treat this discrepancy as unknown, not as a confirmed reboot, and resolve it
before using boot observations to trigger peer stopping. A subsequent read-only
sample at 2026-11-30 21:14 UTC recorded guest boot times around 13:10 UTC and
guest-reported uptimes around 8 hours, while Hyper-V uptime and the latest
Kernel-General startup events point to 2026-11-29 around 06:06 UTC. The
cause is unknown. The event metadata and uptime sample are retained as
`C:\ctsReliability\runs\capture-review-9805266a4c614835b5a035ca0ce3b5e9\boot-evidence.json`.
The host recorded Modern Standby from 09:02 to 21:10 UTC on November 30.
This is a plausible contributor to the discrepancy, not proof of its cause.
Actual dump creation remains unvalidated; execution remains blocked.

The experimental coordinator can now compare a retained System startup-event
anchor with newer events from the same guest and VM ID. While the peer is
monitored, a confirmed newer startup event is persisted before requesting peer
stop; unavailable or inconsistent evidence is unknown. The closeout option
can reconnect by VM ID and collect System events and a verified copy of
`C:\Windows\MEMORY.DMP` even with an unknown worker. An unchanged dump is
preserved but is not attributed to the run; originals and failed copies are
retained. Recovery and peer-stop requests are one-shot where outcomes may be
uncertain. Once started, watchers can report a reboot after the peer finishes;
the coordinator persists that evidence but does not signal a finished peer.
Reports that arrive after the coordinator exits can still be missed. With
reboot recovery enabled, closeout checks finished endpoints against their
anchors and attempts recovery if a reboot is confirmed; an unavailable check
is incomplete. This
point-in-time check cannot identify a later reboot or prove that one occurred
during the workload, and cannot retroactively request peer stop. Reconnection
and transfers are not hard-bounded by their wait timeouts, and host standby
during a run is not automatically classified. These gaps must be addressed
before treating automatic recovery as complete.

The fresh VM-bound capture baselines are recorded at
`C:\ctsReliability\runs\pilot-69f10bf8d0264689934f606640029145\capture-baselines.json`.
Live reboot watchers produced `NotObserved` samples on both guests. A synthetic
file-copy rehearsal verified guest and host hashes on both endpoints at
`C:\ctsReliability\runs\pilot-05511d0e12a64d4587221ba8f3d026da\synthetic-recovery.json`.
This did not exercise a real reboot or bugcheck, nor the full automatic
recovery path against a real dump.

Two later complete snapshots and a diagnostic review verified both binaries,
network samples, dump baselines, and crash-capture readiness without authorizing
traffic. The diagnostic review is retained at
`C:\ctsReliability\runs\pilot-f8d90556ea5b4ec9b4b12a06df5511aa\diagnostic-review.json`.
The approved reference comparison instead blocked on a changed host VPN
address. The operator accepted that observed change and approved
`snap-20261130T212824Z-DESKTOP-BCUQIHL` as the new reference for future
preflight comparisons, not as traffic approval. A follow-up review using that
reference and `snap-20261130T213011Z-DESKTOP-BCUQIHL` confirmed both guest
binaries, network observations, crash-capture settings and VM-bound capture
baselines; its evidence is
`C:\ctsReliability\runs\pilot-c3a7327fe66943e1b96fa7e318fc1358\run-review.json`.
Execution validation, the caller integration, fresh run-specific inputs,
and explicit command and binary approval remain outstanding.

### Reboot-monitor lifecycle rehearsal — 2026-11-30

A two-VM benign TCP rehearsal enabled both crash and reboot peer control and
the reboot-aware closeout. Both workers completed normally, both live reboot
watchers and both closeout anchor checks reported `NotObserved`, and no peer
stop was requested. Closeout completed; all 27 artifacts and both synthetic
scripts passed independent host-side size and hash checks. Post-checks found
no process referencing the rehearsal directory and no TCP/4444 listener on
either guest. The controller and summary are retained under
`C:\ctsReliability\runs\pilot-b45622ee04584a5bb5aca9531b5bcc89`.
After the watcher-report change, the same checks passed again at
`C:\ctsReliability\runs\pilot-e15aeb07003642c788b727bb5f2490e4`.
The traffic and artifact contents were synthetic, not ctsTraffic. This did not
reboot a guest or exercise the confirmed-reboot or real-dump recovery path.
The pilot-specific execution validation and runner, remaining reboot-control
limitations, fresh observations, and explicit command and binary approval
still block the pilot.

### Finite-pilot input review — 2026-11-30

The run review now has an explicit finite characterization-pilot route. It
shares the snapshot, live binary and guest health, update, crash-capture,
network and capture-baseline checks without requiring the acceptance
scenario's unfinished work-rate and leak thresholds. The original scenario
route is unchanged. Both routes remain non-authorizing; a successful finite
review now returns `ReviewInputsValid`, which clears only the review inputs.
This is not the execution validator or runner.

The finite-pilot route was exercised against the approved reference and fresh
snapshot `snap-20261130T223640Z-DESKTOP-BCUQIHL`. Both live binary checks and
network samples succeeded and both capture baselines were ready. The only
reported blockers were the incomplete pilot command/execution validation and
runner. The read-only review is retained at
`C:\ctsReliability\runs\pilot-cefc29d1c003449aa21fad9fabd87aed\finite-pilot-review.json`.
No workload was authorized or started, and the proposed run directory was not
reserved. These observations must be refreshed before a real run.

### Conditional pilot approval — 2026-11-30

The operator approved one characterization pilot with the exact commands
below and SHA-256
`326FAB9679C5AA9C909CD5D0CD343A92B35AC6ECA0E157B8CCD2264AB68C4D0A`,
accepting that the executable is unsigned and retained build evidence does not
independently prove a clean source tree. Approval is conditional on completing
the runner and safety checks, freshly rechecking these same commands and hash,
and newly reserving the specified currently unreserved directory. A changed
command, hash or directory requires renewed approval. This approval does not
cover a deliberate reboot or bugcheck and does not make the pilot an
acceptance pass.

```text
C:\ctsReliability\tools\ctsTraffic.exe -Listen:192.168.1.1 -Pattern:duplex -ServerExitLimit:1024 -TimeLimit:420000 -ConsoleVerbosity:0 -ConnectionFilename:C:\ctsReliability\runs\pilot-0cc68b3a228b4acb81161f250c7fafd9\g1b-pilot-server-connection.csv -ErrorFilename:C:\ctsReliability\runs\pilot-0cc68b3a228b4acb81161f250c7fafd9\g1b-pilot-server-error.log -StatusFilename:C:\ctsReliability\runs\pilot-0cc68b3a228b4acb81161f250c7fafd9\g1b-pilot-server-status.csv
C:\ctsReliability\tools\ctsTraffic.exe -Target:192.168.1.1 -Pattern:duplex -Iterations:128 -TimeLimit:300000 -ConsoleVerbosity:0 -ConnectionFilename:C:\ctsReliability\runs\pilot-0cc68b3a228b4acb81161f250c7fafd9\g1b-pilot-client-connection.csv -ErrorFilename:C:\ctsReliability\runs\pilot-0cc68b3a228b4acb81161f250c7fafd9\g1b-pilot-client-error.log -StatusFilename:C:\ctsReliability\runs\pilot-0cc68b3a228b4acb81161f250c7fafd9\g1b-pilot-client-status.csv
```

At approval time, the runner and execution validation still blocked traffic;
the later pilot result is recorded below.

The worker can now connect using the VM-bound reboot baseline, recheck the
event anchor before launch, and hold a SHA-256-verified executable read handle
through its guest session. A benign two-VM rehearsal using pinned PowerShell
executables completed at
`C:\ctsReliability\runs\pilot-1c7d6cb0213f424d8df4f704c3d730de`;
it did not run ctsTraffic or induce a reboot. The pin is lost with its
session and does not validate real bugcheck recovery.

Closeout now distinguishes a client worker that was never invoked from an
uncertain start. It withholds normal guest collection for uncertain starts or
older receipts that cannot establish this distinction. These changes do not
complete the runner or remove the execution gate. A failed client-worker
invocation is recorded as an unknown start rather than a non-launch; it must
not be retried on that assumption.

### Integrated finite-pilot runner — 2026-11-30

The internal finite-pilot runner now joins the approval comparison, fresh
snapshot and live review, VM-bound sessions, listener-port checks, exclusive
run reservations, before/after pool-tag captures, pinned workers, peer controls,
and reboot-aware closeout. It plans by default. Approval is supplied by the
caller, not authenticated by the runner. After an unexpected coordinator
exception, shutdown of run-owned worker jobs is requested and the runner
attempts conservative closeout with unknown worker outcomes; this is not proof
that a guest process stopped. Partial or unknown operations are not retried.

A benign integrated rehearsal used a synthetic one-byte TCP exchange and
placeholder output files, not ctsTraffic, at
`C:\ctsReliability\runs\pilot-700588a698d5495bbbef96b5782a76b6`;
snapshot and controller evidence is under
`C:\ctsReliability\runs\pilot-2493235ebce141438a8061bc9863e2f5`.
Both pinned workers exited zero, live and final reboot checks were clear, all
27 collected artifacts passed independent size/hash verification, and six
pool snapshots were retained. No synthetic process, executable, or TCP/4444
listener remained. This does not exercise a real reboot or bugcheck, prove
dump creation, or eliminate the documented watcher and remoting limitations.

### Approved finite-pilot result — 2026-11-30

The approved commands ran once with a fresh snapshot and review, the exact
approved SHA-256 pinned on both guests, and the specified newly reserved run
directory:
`C:\ctsReliability\runs\pilot-0cc68b3a228b4acb81161f250c7fafd9`.
The snapshot and controller are retained under
`C:\ctsReliability\runs\pilot-e5c9221e2dec4af0beb88291c5e8d103`.
This was characterization, not an acceptance pass.

The client reached its 300-second limit with 451 successful connections,
zero summary network or protocol errors, and eight connections in flight.
The server reached its 420-second limit with 451 successes, eight network
errors, zero protocol errors, and exit code 8. Client error-log 10053 aborts
occurred at its time limit; server 10054 resets occurred at the corresponding
time. This timing supports a cutoff explanation but does not prove causation.
The 1,024-connection target was not reached.

Both reboot watchers and final checks reported `NotObserved`; no new or
ambiguous WER/system dumps, resource warnings, or host sleep/wake events in
the inspected run interval were found. Both VMs remained running; no run-owned
processes or TCP/4444 listeners remained. Closeout completed, all 27
transferred artifacts independently matched size and SHA-256, and six pool
snapshots were retained. Detailed summaries and hashes are in
`independent-verification.json` in the run directory. The run did not test a
real reboot, bugcheck, or memory-dump recovery.

For the next finite pilot, the operator selected a 600,000 ms client cap and
a 720,000 ms server cap. These replace the previous five- and seven-minute
templates, not the separate G1B measured-iteration duration. The previous
one-run approval and directory remain historical and must not be reused.

### Second finite-pilot approval — 2026-11-30

The operator approved one characterization run with the following exact
commands, guest roles and addresses, and binary SHA-256
`326FAB9679C5AA9C909CD5D0CD343A92B35AC6ECA0E157B8CCD2264AB68C4D0A`.
Approval requires fresh safety checks and exclusive reservation of the new
directory. It does not include a deliberate reboot or bugcheck.

```text
C:\ctsReliability\tools\ctsTraffic.exe -Listen:192.168.1.1 -Pattern:duplex -ServerExitLimit:1024 -TimeLimit:720000 -ConsoleVerbosity:0 -ConnectionFilename:C:\ctsReliability\runs\pilot-c4fb0ba9188e4e6989879636f3c34523\g1b-pilot-server-connection.csv -ErrorFilename:C:\ctsReliability\runs\pilot-c4fb0ba9188e4e6989879636f3c34523\g1b-pilot-server-error.log -StatusFilename:C:\ctsReliability\runs\pilot-c4fb0ba9188e4e6989879636f3c34523\g1b-pilot-server-status.csv
C:\ctsReliability\tools\ctsTraffic.exe -Target:192.168.1.1 -Pattern:duplex -Iterations:128 -TimeLimit:600000 -ConsoleVerbosity:0 -ConnectionFilename:C:\ctsReliability\runs\pilot-c4fb0ba9188e4e6989879636f3c34523\g1b-pilot-client-connection.csv -ErrorFilename:C:\ctsReliability\runs\pilot-c4fb0ba9188e4e6989879636f3c34523\g1b-pilot-client-error.log -StatusFilename:C:\ctsReliability\runs\pilot-c4fb0ba9188e4e6989879636f3c34523\g1b-pilot-client-status.csv
```

The first attempt stopped during preflight before directory reservation or
traffic. Evidence is retained in
`C:\ctsReliability\runs\pilot-14c47ee5df6c45e4879536818b0a31b4`.
The operator clarified that host VPN addressing does not configure the VMs.
Preflight now records address-entry changes on the host's
`MSFT-AzVPN-Auto` interface as nonblocking drift; guest addresses, the lab
management interface, other host interfaces, and other configuration drift
remain subject to the existing checks. This exception does not authorize
traffic or replace fresh live checks.

The subsequent approved run completed 1,024 successful connections on each
endpoint with zero reported network or data errors and exit code 0 on both
processes. The client status recorded completion at 588.046 seconds, leaving
approximately 12 seconds under its 600-second cap; this single characterization
run does not establish a safe duration for other conditions. No reboot was
observed. Closeout transferred 27 artifacts, all independently verified by size
and SHA-256; both VMs remained running with no ctsTraffic process or TCP/4444
listener observed afterward. Evidence is under
`C:\ctsReliability\runs\pilot-c4fb0ba9188e4e6989879636f3c34523`.
Guest clocks were not corrected for this run, so cross-machine absolute
timestamps may be inaccurate.

For future finite pilots, the operator selected a 720,000 ms client cap and
a 780,000 ms server cap. These changed commands require approval for a new
run; the preceding approval and results remain historical.

### Continuation handoff — 2026-11-30

The second pilot's fresh snapshot, controller copy, and result are retained at
`C:\ctsReliability\runs\pilot-6975e031527e42dfb52c50901e2c4c92`.
Its reference snapshot was
`C:\ctsReliability\snapshots\snap-20261130T212824Z-DESKTOP-BCUQIHL`.
The locally collected CSVs for the completed run are:

| Endpoint | Connection CSV | Status CSV |
| --- | --- | --- |
| Client | `pilot-71e7023d0a454803a9146f81e5835607\g1b-pilot-client-connection.csv` | `pilot-9f53090d55584fad8a55b2acf23385fe\g1b-pilot-client-status.csv` |
| Server | `pilot-3e88d00d51ec47e4afe66ae17d7266a2\g1b-pilot-server-connection.csv` | `pilot-b5e6a29b5abb4de18d18fde682e1ea36\g1b-pilot-server-status.csv` |

Paths in the table are relative to the completed run directory above. These
CSV files, snapshots, controller copy, and other run artifacts are local lab
evidence, not files checked into this repository; retain them separately.
The controller copy and approvals are historical, not reusable authorization.

The next implementation work is the planned clock setup script, followed by
the general G1B scenario runner and its setup, measurement, cleanup, and
validation gates. Guest clock correction has not been implemented or applied;
the operator must choose a clock tolerance before its execution gate can pass.
Acceptance thresholds and the complete scenario contract remain unresolved.
Before any future workload, refresh the environment and obtain approval for
its exact commands, binary hash, and new run directory. Do not retry an
uncertain start or reservation. A deliberate reboot or bugcheck requires
separate approval.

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
  restoration procedure. IPv4-only and IPv6-only remain separate runs.
- ctsTraffic build/hash, server/client role, exact supported command/config,
  IOCP duplex workload, transfer settings, connection/iteration target,
  duration, and repetitions. Confirm the semantics of CSV outcomes, retries,
  and successful completion before fixing acceptance calculations.
- Workload-configuration selection and an optional characterization procedure
  that sets target work, monitors, stop conditions, and duration within the
  approved resource policy (numeric bounds or an explicit owner-approved
  waiver). Do not require fresh characterization for every preset-based run.
- Exact sources, units, sampling interval, and capture times for process
  memory, system memory, paged/nonpaged pool, pool-tag snapshots, connection
  outcomes, process status, and crash/reboot evidence.
- The work-rate comparison method and tolerance, and the leak-analysis
  thresholds for the [leak detection workflow](leak-detection.md), supplied
  by a reviewed configuration or established through optional
  characterization. Without approved thresholds, a workload
  can only be characterization, not a repeatability or leak pass.
- The full no-verifier state to check, failure handling, clean stop procedure,
  quiescence condition, artifacts, and outcome rules.

**Exit gate:** there are no unresolved `TBD` values that affect safe execution,
measurement interpretation, or pass/fail. Any intentionally exploratory
parameter is explicitly marked as pilot-only and cannot produce a pass.

### Phase 1A — Select parameters or characterize the system

Implement both routes without requiring users to perform characterization
when selecting a suitable existing configuration:

1. **Existing configuration:** inventory candidate configurations, assign each
   an ID/version, and document its scenario, topology, IO model, address family,
   resource assumptions, workload, measurement policy, and acceptance limits.
   Existing test scripts are candidates to review, not automatically approved
   clean-run presets. In particular, the randomized-failure reliability script
   must not be used unchanged for the no-fault G1B scenario.
2. **System characterization:** after the lab is provisioned and all setup
   gates pass, use bounded short workloads to measure capacity and derive
   candidate connection counts, transfer settings, longhaul duration,
   repetitions, warm-up/cooldown policy, resource limits, and comparison
   thresholds. Define initial safety bounds and stop conditions before the
   first workload, not from its results.
3. **Common output:** resolve either route into a versioned parameter record
   linked to the snapshot and scenario. Record whether values came from a
   preset, operator input, or characterization evidence. Review proposed
   system-specific values before saving them for later scenario runs.
4. **Common validation:** check compatibility, capacity, and configuration
   drift for every run. A preset is not permission to exceed device limits;
   reject incompatible presets rather than silently changing their load.
   Require both verifiers disabled and the approved pool-tag tool for G1B
   characterization as well as acceptance runs.

Characterization outputs describe observed workload and memory behavior;
they are not themselves a longhaul acceptance pass. Do not derive tolerances
solely to make an observed regression pass. Retain the derivation, reference
runs, and approval for each proposed threshold.

**Exit gate:** users can choose either route, inspect every resolved value,
and reuse the resulting configuration. Missing acceptance thresholds permit
only explicitly labeled characterization, never an acceptance pass.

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

On the provisioned two-VM lab, run the evaluation use cases from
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
- Every measurement's source, unit, interval, capture points, acceptance
  threshold, missing-data behavior, and artifact path.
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
measurement source, unit, or safety bound is missing. Acceptance mode also
requires every pass/fail threshold; characterization mode explicitly marks
the thresholds it is investigating and cannot report an acceptance pass.

### Phase 5 — Implement preflight and safe scenario execution

Build the scenario workflow in gated stages; preflight must finish successfully
before any state-changing action:

1. **Load and validate inputs:** scenario definition, snapshot ID, current
   system class, target allowlist, and output directory.
2. **Revalidate the environment:** confirm device identities, VM states,
   topology, addresses, management isolation, verifier state, image/tool
   versions, clock synchronization, recovery point, free disk/resources, and
   remoting health. Compare with the referenced snapshot and block on
   unexplained drift. Record guest-to-host clock offsets before setup; an
   offset outside tolerance may proceed only to the explicitly planned clock
   correction, not to the workload.
3. **Show a no-mutation plan:** list target devices, planned configuration
   changes, exact ctsTraffic commands, the approved resource policy, stop
   conditions, artifact paths, and recovery actions. Require explicit operator
   approval before setup.
4. **Run the lifecycle:** implement setup, execution, and cooldown as
   defined in [run lifecycle](run-lifecycle.md) Phases 1–3. Provision through
   Phase 3A or verify the retained lab. Record every Phase 5A measurement at
   its capture point. Do not proceed partially if any participant fails its
   setup gate, and do not revert a checkpoint before post-run measurements and
   evidence collection.
5. **Closeout:** collect and verify artifacts, write a manifest and summary,
   calculate criteria, classify the result as passed, failed, inconclusive, or
   aborted, and retain deviations/incidents.

The first runner must not enable verifiers or inject faults. Those paths need
separate reviewed scenario definitions and safety gates.

**Clock setup deliverable:** create a plan-by-default setup script that, on
explicit apply, sets every participating test VM's UTC clock to the host's
current UTC time after setup reboots. Use the declared management channel and
VM identities; never target unrelated VMs or change the host clock. Capture
before/after host and guest times, offsets, measurement uncertainty and
outcomes; recheck every guest immediately before traffic against an
operator-approved tolerance. Fail closed on unreachable guests, uncertain
changes, excessive offsets, or Windows Time or Hyper-V synchronization undoing
the correction. Preserve time-zone and synchronization settings unless
separately approved, record the host time source and health, and do not assume
the host is externally accurate.
Test plan-only operation, all-target selection, successful correction,
latency/offset measurement, and failed or uncertain changes before integrating
the script into setup.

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
unreadable required evidence must prevent a pass. Report an observed scenario
failure as failed even if other evidence is missing; otherwise use inconclusive
or aborted as appropriate. Record workload outcome, evidence completeness,
and cleanup status separately so one cannot hide another.

#### Setup phase

Capture measurements before any setup mutation, after setup, and immediately
before execution. Compare the observed state with both the approved snapshot
and the scenario's desired state.

| Measurement ID | What to verify and record | Source / unit / timing | Setup gate |
| --- | --- | --- | --- |
| SET-01 Device identity and OS | Host and guest IDs, VM IDs, OS edition/version/build/architecture, boot/reboot state, and guest-to-host clock offset | Snapshot and live host/guest inventory; UTC times, offsets and measurement uncertainty before and after clock setup and immediately before execution | Every expected participant is present, uniquely identified, healthy, and within the approved clock tolerance. A failed, uncertain, or undone clock correction blocks traffic. |
| SET-02 VM configuration | VM state, generation/config version, vCPU count, static/dynamic memory settings, firmware/Secure Boot, integration services, attached disks and recovery point | Hyper-V host configuration query/export compared with approved desired VM configuration | Every owned lab VM matches the approved scenario; missing or unexplained lab resources block execution. Inventory unrelated VMs for capacity but do not modify them. |
| SET-03 vSwitch and port configuration | Switch ID/name/type, isolation mode, physical-adapter binding, management-OS sharing, extensions, switch ports, VLAN/QoS settings, and attached vNICs | Hyper-V switch/port configuration query/export; record each switch and attachment | Each test link maps to the planned isolated switch and expected endpoints. No test mutation can reach the management path. No unexpected attachment or setting is allowed on owned test switches; unrelated switches are not modified. |
| SET-04 Guest vNIC, IP, and firewall configuration | vNIC ID/name/MAC, connected switch, link state, VLAN/QoS, guest interface index, address/prefix, routes, neighbors, DNS, gateways, network profile per adapter, firewall profile settings, and the effective `ctsTraffic Reliability` rules | Hyper-V vNIC inventory plus guest network and firewall configuration; values/counts and before/after comparison; ICMP and short ctsTraffic reachability check per test link | Every endpoint has the exact planned test configuration, no duplicate address or unintended route exists, firewall rules match the scenario's ports and local/remote IP addresses without application, service, or interface filters, every test link is reachable, and the separate management connection is reachable. |
| SET-05 Capacity and recovery readiness | Assigned and available CPU/RAM/storage, recovery-point identity, free artifact space, and declared resource envelope | Host/guest inventory and live capacity counters; counts, bytes, percentages | Available capacity meets the calibrated minimum and remains within the approved envelope; recovery path and artifact space are available. |
| SET-06 Tools, remote operations, verifier state | Declared control channel and session result, ctsTraffic/support-tool versions and hashes, debugger package cache check and installed version with `cdb.exe`/`ntsd.exe`/`appverif.exe` file versions, driver versions, verifier configuration, monitor/counter availability | Remote command result, version/hash records, cache metadata and MSI install log, verifier-state capture; status and exact identifiers | Every device is controllable and has the approved tool/configuration, including the same debugger package version on all guests of an architecture; both verifiers are disabled for G1B; all required monitors can collect data. |
| SET-07 Baseline evidence readiness | Noise-floor snapshots, event-log position, network state, counter sample timestamps, and process-sampler readiness | Counter/snapshot outputs; bytes/counts and capture timestamps | The persistent servers are running, the noise-floor snapshots defined in [leak detection](leak-detection.md) exist for every applicable device with valid timestamps/units, and sampling begins before the warm-up iteration. |
| SET-08 Setup mutation audit | Actual changes made by setup versus the approved plan, including guest clock corrections, VM, vSwitch, vNIC, IP, route, firewall rule, WinRM/host trust, debugger package install/upgrade, host package cache refresh, and verifier changes | Before/after configuration diff and setup operation log | Every change is declared and applied successfully; no unapproved change or unexplained drift remains. |
| SET-09 Crash and hang capture readiness | Complete-dump configuration, dump path and free space, injected-NMI dump setting, WER local-dump settings, heartbeat/probe availability, and KDNET connection if the campaign opted in | Guest configuration query, free-space check, host heartbeat and PowerShell Direct probe | Every guest can write a complete dump and be probed for hangs; an opted-in debugger is connected. Otherwise setup fails. |

#### Execution phase

Capture a timestamped event and measurement stream from coordinated launch
through workload completion or abort. Record actual sample interval and any
missed samples; counters without timestamps or device attribution are not
acceptable evidence.

| Measurement ID | What to verify and record | Source / unit / timing | Scenario criterion |
| --- | --- | --- | --- |
| EXE-01 Invocation and process state | Exact command/config hash, target, process ID, launch/readiness/exit times, exit code, per-process standard output/error files, and listener/client roles | Runner event log and per-device process status; UTC timestamps/status | Required processes start on all assigned devices, execute the approved command, and exit as expected. A nonzero exit code not fully explained by classified `-TimeLimit` cutoff errors fails G1B-07. |
| EXE-02 Connection outcomes | Attempted, established, completed, failed, retried/replaced connections and success rate | ctsTraffic aggregate output and per-connection CSV; counts and percent, from first attempt through final completion | Every failure is counted; zero unexpected failures for this no-fault run. Retries do not erase earlier failures (G1B-01). |
| EXE-03 Payload correctness | Data-verification successes/errors and completed transfers | ctsTraffic `-Verify:data` output; counts and bytes, over the complete run | All completed transfers verify; zero data-integrity errors (G1B-02). |
| EXE-04 Work and elapsed time | Completed connections, transferred bytes, actual duration, and work rate per `-TimeLimit` iteration | ctsTraffic output, status file, and CSV plus coordinated timestamps; counts, bytes, seconds, rate | Each measured iteration meets the calibrated target; iteration-to-iteration and run-to-run variance is assessed only after a tolerance is approved (G1B-03). |
| EXE-05 User-mode memory | Persistent server process private bytes, handles, and threads at each snapshot; client process time series per iteration, with peaks and missing samples | Process counters at snapshots `S0` … `S5` plus per-iteration time series; bytes/counts and UTC timestamps | Complete series with the defined sampling interval; analyzed by [leak detection](leak-detection.md) (G1B-04). |
| EXE-06 System memory and kernel pool | Available/committed memory, paged/nonpaged pool, and system handle count: time series plus values at each snapshot | Per-device Windows performance-counter capture; bytes/counts, timestamps, sample interval | No missing required windows; transient peaks recorded; snapshot values analyzed by leak detection (G1B-05). |
| EXE-07 Pool allocations | Pool-tag snapshots at the noise floor and `S0` … `S5` | Approved pool-tag tool output; per-tag counts/bytes and UTC time | Snapshot capability is mandatory before any workload. Every snapshot in the series is present and attributable; analyzed by leak detection (G1B-06). |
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
| CLN-03 Quiescence and leak series | Quiescence-gate result and wait before each snapshot, residual connections, and the final post-cooldown snapshot after servers stop | Per-device counters/snapshots; bytes/counts/elapsed time | Every snapshot in the series met the quiescence gate or is marked `not quiescent`; the leak analysis outcome is recorded (G1B-04 through G1B-06). |
| CLN-04 User-mode memory closeout | Last live sample and exit time of each client and of the persistent servers; post-exit process memory explicitly marked not applicable | Execution time-series and process monitor; bytes/timestamps/status | Required live samples exist before exit and are linked to G1B-04; do not treat a vanished process as a zero-byte sample. |
| CLN-05 Health and verifier closeout | Final VM/host health, uptime/boot changes, event/crash review, verifier state | Health and verifier queries after cooldown; status/counts | No new bugcheck, unexpected reboot, or verifier activation; system remains usable (G1B-07, G1B-08). |
| CLN-06 Artifact completeness | Expected logs, CSVs, counter files, pool snapshots, configuration diffs, and manifests | Artifact inventory with file size/hash and source device | Every required artifact exists, is readable, time-correlated, and maps to a measurement ID. Missing critical evidence prevents pass and does not erase an already observed failure. |
| CLN-07 Outcome traceability | Each G1B criterion, its measured value, threshold, evidence reference, and final disposition | Generated run summary; criterion IDs and pass/fail/inconclusive result | The summary derives from recorded measurements; every criterion has evidence and an explicit disposition before the overall outcome is assigned. |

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
6. Verify all expected artifacts and analyze connection outcomes, payload
   verification, work rate, user-mode memory, pool deltas, process/system
   health, and verifier state against the declared criteria.
7. Evaluate all criteria with their resolved thresholds. A run still
   establishing thresholds belongs to characterization, not full acceptance;
   missing evidence never counts as success.
8. Retain the lab and repeat the full scenario (each run on a fresh boot with
   its own leak series) enough times to assess run-to-run work-rate
   repeatability. Preserve each run independently and summarize comparisons
   without overwriting raw data.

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

Do not expand the scenario matrix until this first user can complete the
workflow repeatably and all feedback affecting safety, correctness, or
interpretability is resolved.

## Go/no-go checklist for a full run

A full run is **NO-GO** if any item is false:

- [ ] Scenario contract, parameters, measurements, thresholds, and stop
  conditions are approved and have no execution-critical TBDs; any resource
  limits or explicit waiver are recorded with owner approval.
- [ ] Dedicated, recoverable host and guests match a complete reviewed system
  snapshot; snapshot and scenario schemas are versioned.
- [ ] Hyper-V topology, test addresses, management isolation, remote access,
  time synchronization, and recovery procedures have been validated.
- [ ] Tools, scripts, guest OS/build, drivers, hashes, verifier state, and
  permissions match the run definition.
- [ ] Preflight and no-mutation plan pass; resources are within the approved
  preset or characterized envelope; required pool-tag capture, monitoring,
  and artifact storage are ready.
- [ ] Setup-only, short validation run, failure cleanup, retained-lab reuse,
  and a second-operator walkthrough using the rehearsal
  have passed.
- [ ] Operator explicitly approves the exact run plan and target devices.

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
- Exact two-VM and three-VM provisioning steps.
- Approved performance counters, proof that the pool-tag script works on ARM64
  and x64, optional characterization procedure, reviewed preset inventory,
  and the work-rate tolerance and leak-analysis thresholds (proposed from 3
  pilot leak series, then approved).
- Exact settings for each [verifier profile](verifier-profiles.md) and the
  crash-dump space policy.
- How ctsTraffic counts connections in flight at the `-TimeLimit` cutoff
  (confirm in the pilot), CSV interpretation, and supported stop behavior.
