# Readiness Log — 2026-11

Status: **Historical record**. Dated entries moved unchanged from the
[end-to-end readiness plan](../end-to-end-readiness-plan.md). Current state
is in [STATUS](../STATUS.md); do not treat entries here as current facts or
reusable authorization.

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
[reliability tooling tests](../tooling-tests.md) for results and the elevated
checks still outstanding.

### Pilot handoff — 2026-11-28

The immediate goal is a **finite real-traffic pilot**, not the full G1B
profiling series. No ctsTraffic workload has been run yet. The pilot and its
commands are documented in [G1B-CLEAN-BASELINE](../scenarios/goal1b-clean-baseline.md#1024-connection-duplex-pilot).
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

The clock-alignment utility is now implemented in
`TestScripts\Reliability\Set-CtsGuestClock.ps1`. It has not been run, and guest
clocks were not corrected for this run. The operator must choose and approve a
tolerance and validate the utility in the dedicated lab before its execution
gate can pass. The general G1B scenario runner and its setup, measurement,
cleanup, and validation gates remain future work.
Acceptance thresholds and the complete scenario contract remain unresolved.
Before any future workload, refresh the environment and obtain approval for
its exact commands, binary hash, and new run directory. Do not retry an
uncertain start or reservation. A deliberate reboot or bugcheck requires
separate approval.
