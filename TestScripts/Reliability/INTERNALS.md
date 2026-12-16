# CtsReliability Internals

Internal helpers used by the finite-pilot runner, moved unchanged from the
[scripts README](README.md). Read this when changing or reviewing runner
code; operators need only the README.

`Get-CtsPilotGuestSample` reads guest boot time and free resources through an
existing session; `Test-CtsPilotGuestSample` reports resource or reboot
findings against supplied limits. These are individual observations, not a
monitor loop, complete preflight, or authorization to run traffic.

Internal network-sample helpers record the server address and the client's
selected source, route, and adapter without sending traffic. They can report
address, route, and adapter findings against supplied expectations. These
are point-in-time observations, not proof of firewall reachability, VM identity,
future route selection, complete preflight, or authorization to run.

`Test-CtsPilotRunReview` combines the existing input and command checks with
network samples and WER/system-dump baselines for a proposed characterization
run. It does not reserve the proposed run directories or start traffic, always
returns `Blocked`, and does not approve the binary or commands. Snapshot drift,
stale observations, end-to-end execution validation, and operator approval
remain separate gates.

With `-Definition`, the review also resolves the pilot's test link for the
address family of the supplied addresses, observes the host and every
declared VM (using its two sessions and owning any others), and requires
`Isolated`, `Ready` readiness and live reachability in both directions for
that link. Without `-Definition` it blocks. The network sample must use the
test NIC and the link prefix with an unspecified next hop. The output adds
`AddressFamily`, `Link`, `Endpoint`, `Isolation` (with `HostInformation`),
`Readiness` and `Reachability`. The finite-pilot runner passes the lab
definition and credential, binds the client to its planned source with
`-Bind`, and requires the approval's `AddressFamily` and `Link` to match the
resolved endpoint.

`src\TestNetwork.ps1` keeps one guest script with `Observe` and `Reach`
modes, and an apply script that runs one step (GR1 or one NIC's address
change) per call so each step gets journal intent and result records. Host
rule severities are in `$script:CtsHostRuleSeverity`. Route-lookup no-match
patterns (`$script:CtsNoRoutePatterns`) hold exact outcomes captured in the lab,
including the CIM `MessageId`; a failed lookup matching none is `QueryFailed`,
so G3 and reachability report `InsufficientEvidence`.

Its `-FinitePilot` parameter set reviews the separate finite characterization
pilot without requiring the unfinished acceptance-scenario thresholds. It
still checks the shared snapshot, live binary, update, crash-capture, network
and baseline inputs. A successful review returns `ReviewInputsValid`, not
authorization. It does not authorize or start a workload.

Guest setup specifies `C:\Windows\MEMORY.DMP`. The live input check verifies
complete-dump settings, auto-reboot, NMI configuration, guest/boot identity,
the configured and active fixed `C:\pagefile.sys`, and free space for the dump
and copies. It checks host free space on the supplied evidence-directory drive.
Paths traversing reparse points and network drives are rejected. This is a
point-in-time setup gate, not a resource-threshold abort or proof of dump
creation. It does not validate backing VHDX capacity or prove that a different
host output path has sufficient space.

The experimental reboot monitor binds a System startup-event baseline to the
Hyper-V VM ID and requires the original event to remain in the log. It does
not infer reboot from session loss or a changed wall-clock boot time. When
enabled, the coordinator requests peer stopping only after confirming and
persisting a newer startup event; a request does not prove termination.
Closeout can reconnect by VM ID and preserve `C:\Windows\MEMORY.DMP` and
available System events independently of unsettled workers. Copies are
verified and originals retained; an unchanged dump is not attributed to the
run. Missing evidence, event-log truncation, timeouts, and monitor loss remain
incomplete or unknown. These options require fresh baselines and explicit
caller integration; they are not a complete or authorized pilot runner.
Remote session creation, job cleanup, and file transfer are not hard-bounded
by their wait timeouts. Once started, watchers can report a reboot after the
peer finishes, but no peer-stop request is made to a finished worker. Reports
not received before the coordinator exits can still be missed. With recovery
enabled, closeout also checks finished endpoints against their reboot anchors
and attempts recovery on confirmation; an unavailable check makes closeout
incomplete. This is a point-in-time check and cannot detect a later reboot or
prove that a reboot occurred during the workload. Host standby during a run
is not yet automatically classified.

An internal binary check compares one guest snapshot's recorded executable
size and SHA-256 with an expected hash. The snapshot is point-in-time evidence:
the check does not verify its provenance or prevent later binary replacement,
and does not authorize a run. VM-bound workers can also hold a read-only
binary pin after hashing the executable; this prevents write sharing while
the guest session remains open. Session loss releases the handle. This has
been rehearsed with a benign executable, not ctsTraffic.

Internal pilot-process helpers retain process handles in a guest session and
create stdout/stderr files exclusively. Forced stop targets the tracked PID
while its original handle is pinned. Loss of the session also loses the
handles. An optional job wait timeout reports an unknown outcome on timeout;
it does not bound job submission or cleanup, or establish that a timed-out
start did not execute. These helpers are not a complete pilot controller.

`support\PilotGuardian.ps1` is an experimental guardian which starts its
child in a kill-on-close job. Loss of required monitoring, including heartbeat
loss or guardian termination, can stop that child. Resource threshold breaches
are recorded as warnings and do not themselves stop it. A child exit code,
including a nonzero code from connection errors, does not stop the peer.
There is no guardian lifetime cutoff; the configured ctsTraffic time limit
remains separate. Sampling can miss resource breaches, and a stalled guardian
cannot be assumed to enforce monitoring loss.

An internal heartbeat helper creates and updates a guardian heartbeat through
a guest session. A timeout, remoting error, or logging failure leaves the
outcome unknown; the wait timeout does not bound submission or job cleanup.
The helper is not a continuous monitor or a pilot controller.

An internal experimental guardian launcher creates a heartbeat and starts an
already-staged guardian using the session-owned process helper. It checks
guardian source hashes before launch, but does not prevent later modification.
A successful start does not prove that the guardian or child initialized.
An uncertain start must not be retried as if no guardian was launched.
Do not use previously staged guardians: older versions also stop children for
resource thresholds or their own lifetime cutoff.

An internal startup observer pulses one launched guardian while reading its
child-start event and checking the tracked guardian process. A start event is
historical evidence, not proof the child is still alive or listening on TCP;
the child PID must not be used to stop a process. It assumes the receipt and
event file belong to the same reserved run and does not prevent tampering.
The caller must immediately continue heartbeats for a running guardian after
the observer returns; otherwise heartbeat loss can stop its child. A timeout
or unknown result is not proof that no child started. Its timeout does not
bound remote submission, cleanup, or blocking calls, and it does not coordinate
or authorize a run.

An internal one-shot listener observation checks the server's exact IPv4
address, port, and child PID without making a connection, while pulsing and
checking the tracked guardian before and after the query. It requires matching
startup and launch receipts and assumes their event file is trustworthy. A
positive result is only a point-in-time observation, not proof of client
reachability or continuing readiness. The caller must maintain heartbeats
afterward and for any other running guardian. Remote calls may block beyond the
job wait timeout. This check is not a coordinated startup or authorization.
The guardian retains the child's process handle until it exits, preventing PID
reuse while its liveness checks bracket the observation. Older staged guardians
do not provide this guarantee and must not be used for this check.
An internal server-readiness gate combines the startup observer and repeated
listener observations; it does not start the client or maintain heartbeats after
returning. Both timeouts are polling deadlines, not hard remote-call bounds.

An internal staging helper exclusively creates the guardian script, native
source, and specification in a supplied guest directory and checks their
SHA-256 hashes after writing. A failed or interrupted staging operation can
leave partial files; it must not be blindly retried in that directory. It does
not validate directory access controls, prevent later modification, verify the
child executable, or authorize a run. Staging uses a synchronous guest call
without a hard timeout.

An internal completion-evidence reader checks matching guardian launch and
tracked-process completion receipts, then reads and validates the guardian
result. Missing, malformed, contradictory, or inaccessible evidence is
unknown. A normal child exit does not by itself establish the traffic outcome.
The reader assumes its receipts and guest files belong to the same reserved
run; it does not validate their provenance or protect them against changes.
Its job wait timeout does not bound submission or cleanup.

An experimental two-guardian monitor pulses and observes already-started
guardians. On a monitoring failure for one guardian, it stops pulsing that
guardian, which can stop its child on heartbeat loss; it continues observing
the other guardian. A nonzero child exit does not interrupt the peer. The
monitor does not handle coordinated startup, unknown starts, session-loss
recovery, complete preflight, or traffic classification. Calls can block
despite their job wait timeouts.

An experimental endpoint worker uses a separate host job and guest session
to stage, launch, and monitor one guardian. A failed or nonzero child does not
directly stop any process; loss of that worker's monitoring can stop its child.
The worker can start the supplied executable and is not authorization to run
traffic. Its parent must keep the job alive, consume and retain its events,
and never blindly retry an unknown start. This is not a coordinated controller,
does not validate preflight or evidence provenance, and its remote calls can
block despite wait timeouts.

An internal observation helper collects each worker's ordered job events and
marks invalid event ordering or launch identity, missing completion, or job
failures unknown without stopping its peer. It retains received events in
memory; the parent must persist them. It does not fully validate event contents,
detect a stalled worker, prove continued listener readiness, or authorize a
client launch.

`Invoke-CtsPilotCoordinatedWorkers` is an internal orchestration building
block. It starts the server worker first, starts the client only after a
recent server-listener readiness event, checks that the server time cap leaves
the client time cap plus startup allowance and a 30-second margin, and
persists collected worker events to a new JSONL file. It does not validate the
scenario or environment, perform preflight, collect WER/system dumps, produce
a complete result bundle, or authorize a workload. Do not use it to start
ctsTraffic until those gates are implemented and approved. A client worker
start that was invoked but failed is recorded as `ClientStartUnknown`, not
proof that the client did not start; it must not be blindly retried.

The internal pilot command resolver produces the documented finite-pilot
argument vectors and artifact paths without starting traffic. It does not
create or reserve output directories, verify targets, or authorize a run.
The internal layout reserves one new `pilot-<32 lowercase hex digits>` leaf
under the existing host runs root and under the existing runs root in each
distinct guest. `New-CtsPilotRunLayout` takes `RootPath` for the host and
optional `GuestRootPath`; omitting the latter retains the shared C: spelling.
Reservations proceed host, server, then client, using exclusive creation.
Partial or unknown reservations are retained, never deleted or retried.
Missing parent directories are not created.

The internal finite-pilot runner runs only its offline planning and approval
checks. Both legacy and split-path `-Apply` calls terminate with
`ExecutionUnsupported` before definition lookup, lab contact, or evidence
writes. Do not retry. There is no override or persistent store on this path;
the [unattended failure policy](../../documents/reliability/remote-control-and-firewall.md#loss-of-monitoring-or-control)
requires an integrated independent host supervisor and durable launch
interlock before execution can be enabled.

`support\Invoke-PilotSupervisorRehearsal.ps1` is an offline ordering fixture,
not that supervisor. Run it in a separate local PowerShell process with a
test-created, existing `*.pilot-journal` file holding exactly the genesis
frame from `New-CtsPilotRehearsalFrame -Kind Genesis`. The real runner never
reads the journal or the rehearsal's JSON result. The fixture takes an
exclusive handle and appends fixed frames, flushing to disk and rereading
each frame before acknowledging it. It refuses missing, torn, or non-genesis
state on entry. If the process crashes before its first write, no simulated
permit could have escaped. An uncertain append authorizes nothing; any bytes
beyond genesis, including a partial frame or a consumed attempt, block a
restart. There is no clear or reinitialization path.

Use a trusted, stable local fixture parent and direct fixed-volume drive
mapping. The fixture rejects reparse points along the path and checks the
canonical volume and path on the opened journal handle before reading or
writing its contents. The component checks and open are not atomic against
concurrent path replacement; this is not a production filesystem trust boundary.

The timer runs separately from the writer and benign coordinator runspaces.
Only completed work advances progress; a stalled coordinator does not refresh
it. The timer never waits for a write receipt or coordinator response. Abort
advances the epoch, discards pending writes and revokes unused permits. The
fixture records stop intent or unavailability without delivering a stop, keeps
unconfirmed exit `Unknown` at 15 simulated minutes, and ends closeout waiting
at 25. In each deadline observation, `MonotonicTicks` and
`ElapsedMilliseconds` describe the reducer input used to check the crossing
and order hold publication. `CompletionMonotonicTicks` is sampled immediately
after the reducer returns; `CompletionElapsedMilliseconds` uses the same
clock, dispatch origin, scaling, and rounding as the input. `WithinBounds`
uses completion for its upper bound, with a 250 ms wall-clock observation
allowance converted to simulated milliseconds. This is a conservative bound
that includes scheduler delay, not a measurement of reducer latency or a hard
real-time guarantee. Hold samples do not prove a thread entered a kernel wait;
an unpublished hold is not evidence that both workers were held. Remoting,
guardian fencing, stop delivery, and guest evidence collection are not
exercised. This fixture does not establish cross-account filesystem
trust, protection from coherent privileged rollback, or power-loss durability.

`offline\PilotOfflineSupervisor.ps1` is a separate, definition-only host
admission model. Dot-source it explicitly for offline checks; the module
does not load it, and it has no dependency on the rehearsal. Use
`New-CtsPilotOfflineOwner` with a run GUID, two `CtsPilotOfflineBinding`
objects (VM GUID, guest boot GUID, and SHA-256 of the pinned launch spec),
and explicit journal/progress and listener leases in milliseconds. One
caller owns `Step-CtsPilotOfflineOwner` and supplies nondecreasing
monotonic milliseconds. Adapters only call `Send-CtsPilotOfflineMessage`
and drain `Receive-CtsPilotOfflineEffect`. The bounded mailboxes do not wait
for space or items. Global, server, and client control loss and ingress and
effect overflow are sticky bits in one mask per owner. Atomic updates retain
other bits and coalesce duplicates; a retry requires another bit to have been
added. The step performs no adapter calls or disk I/O and does not wait on
adapter I/O.
There is no timer scheduling, process isolation, or IPC implementation here.
Treat the owner and its internals as private.

The injected journal must exclusively claim the fixed mock store and
positively prove pristine state before returning `PristineClaimed`; anything
else must reject or time out. On each journal reply, echo the effect's store,
run, attempt, epoch, role, binding, `Id`, and `ParentId`, and set `Record` to
the request's `Kind`. Return `FlushReadBack` only after a complete durable
append and matching readback, or `JournalRejected` on uncertainty. The
claim must exclude other owners; a prior admission record remains blocking
across owners and run IDs. There is no path, real store adapter, or
repair/release operation. The fixed store ID and typed receipts are fixture
correlations, not authentication or evidence of durability.

For each role, `RequestDispatch` triggers `PersistDispatch`. After verified
readback, `DispatchReady` identifies a reservation but releases no transport
authority. Only a matching `ConsumeDispatch` can yield the one-shot
`SubmitMock` reply. A separate `RequestFinalStart` names that dispatch ID
as `ParentId`; `PersistFinalStart` must be acknowledged before
`FinalStartReady`, and only a matching `ConsumeFinalStart` yields
`StartMockChild`. Echo the ready effect's envelope and its one-use `ReadyToken`
when consuming it. The owner creates the token only after matching readback,
never includes it in a persist request, and invalidates unused tokens on
abort. The token is fixture correlation, not authentication.
Client admission rechecks for a fresh server `ListenerReady` at both actual
release boundaries.
`Progress`, `ListenerReady`, and `ExitConfirmed` name the final-start ID
and dispatch parent and carry increasing sequence numbers plus matching
guardian/child IDs. For `Progress` and `ListenerReady`, the trusted injected
adapter sets `HasObservationTime` and stamps `ObservedAtMilliseconds` at
observation in the owner's monotonic domain, not from an external payload
clock. There is no receive-time fallback. The owner rejects missing,
negative, future, pre-final-release, regressing, or out-of-lease timestamps.
Progress freshness uses the observation time after the first accepted event
and dispatch release before it. Listener freshness also uses observation
time. Expiry wins at the lease boundary and observations never revive an
aborted attempt. An exit needs previously established process identity;
include an explicit exit code. The trusted mock adapter asserts positive exit
evidence, not merely a stop request or session status.

The first releasable server `SubmitMock` reply sets the origin for the
15-minute decision and the 25-minute closeout cutoff. Loss or timeout
revokes unconsumed reservations; a release already made to the mock
adapter is possibly started, never retried. The owner takes one snapshot of
the mask for the abort reason and both endpoints' stop classifications.
Global and corresponding role loss determine stop availability alongside
existing identity and freshness checks. For the abort reason, snapshot facts
take priority in this order: global, server, client, ingress overflow, effect
overflow. Loss recorded after the snapshot remains sticky without rewriting
that decision or its stop evidence, even during closeout. A stop/evidence
effect is an auditable intent or unavailability record, not delivery, exit, or
permission to collect ordinary evidence from an unsettled worker. A late
exit observation does not revise the decision or clear the block.
In-flight release, guest-side fencing under partition, trusted IPC,
production store custody/provisioning and power-loss behavior all remain
unvalidated. The finite runner's `-Apply` refusal is unchanged.

### Standalone offline host fixture (tranche 1)

`offline\Invoke-PilotOfflineHost.ps1` runs the definition-only owner in a
separate Windows PowerShell process. It is not imported by the module or used
by the finite runner. Its fixed coordinator can consume the two reservations
and complete one synthetic listener observation; `SubmitMock` and
`StartMockChild` are data only. It accepts no commands, workload, or transport
address. **This host has no authenticated IPC.** Ingress to the
owner is typed `CtsPilotOfflineMessage`; egress is typed
`CtsPilotOfflineEffect`. Only the local writer supplies journal receipts and
only the trusted local coordinator timestamps work. A later adapter must
authorize which messages a peer may send; it must not forward those trusted
internal inputs verbatim from a wire.

The test provisioner, not the host, creates an exact 512-byte genesis using
`New-CtsPilotOfflineJournalFrame -FixtureId <guid> -StoreId
c1556aa3-4431-4ab8-bfc5-def1d0f62526`. Give it a new existing directory in
session-local scratch on a direct fixed drive. Provision protected DACLs on
the directory and file with the expected owner and only that SID and
optionally LocalSystem as allow principals. Pin `-JournalPath`, `-FixtureId`,
`-Volume` (volume GUID root), `-FileId` (`serial:index`, lowercase hex),
`-ExpectedSid`, `-ParentAcl`, and `-FileAcl` (canonical owner/group/DACL
digests). `Initialize-CtsPilotOfflineJournalInterop`,
`OfflineJournalIdentity.DirectVolume`, `FileId`, `Security`, and
`Get-CtsPilotOfflineCustodyDigest` also let an independent tester compute
these pins. Redirect process-local `TEMP`/`TMP` to disposable fixture scratch
when the PowerShell runtime compiler requires scratch.

Launch with redirected stdin/stdout and a nonempty `-RunId`. The trusted
provisioner retains the first process handle, captures PID and the process
creation time converted to UTC Windows file time, and sends one ASCII
`PID|FileTime` line on that process's inherited stdin before closing it. The
bootstrap times out without arming; process identity mismatch exits 3 before
journal access, even if the bytes are pristine. A replacement must receive the
**original** pin, never a refreshed pin for that fixture. This relies on a
one-shot trusted provisioner and stable ancestors and volume mapping, not
isolation from untrusted same-SID processes or administrators. Do not copy a
genesis over a dirty file or treat reprovisioning as recovery. Use distinct
fixtures only for independent tests.

The writer checks the parent custody before opening, then validates the
exclusive existing handle's canonical volume/path, type, reparse/link
evidence, file ID and custody before reading any journal bytes. Only exact
genesis can be claimed. Five records at most follow it: Attempt, then one
dispatch and one final-start reservation per role, with the server preceding
client admission. Each frame has 480 bytes of ordered versioned ASCII fields
and zero padding, then a 32-byte SHA-256 digest. The writer validates the
sequence and correlation before appending, flushes to disk, and compares
exact bytes and length on the same handle before replying. No missing, dirty,
torn, or uncertain file is initialized, cleared, adopted or repaired. The
filesystem checks assume the trusted ancestor chain cannot be changed during
the check/open window; they do not prove privileged rollback resistance,
power-loss persistence or production store custody.

The deadline loop never waits for read/write operations or joins the writer
or coordinator. Bounded queue saturation and adapter failure inhibit admission.
The host opts into deferred mock release; manually stepped owners retain
release-on-emission behavior. The owner consumes each token once and retains
the exact proposal for that role. A step can drain more ingress and abort
before the host sees the proposal. Only a successful coordinator queue add
commits that proposal as possibly released; it is not proof of receipt or
execution. Rejected, dropped, or known-not-queued proposals do not count as
submissions or final starts. An abort classifies stop and evidence from
committed submissions only. A withheld final start does not undo an earlier
submission. Journal reservations are retained, and no release is retried.
The host uses a monotonic clock with default scale 1; `-FixtureClockScale`
multiplies elapsed time only for this fixture. Before handing a mock submit
or start to the coordinator, the host resamples that clock. The first server
submit must still be within the arming lease; later releases must be within
the decision cutoff and the progress leases of submitted, unsettled endpoints.
Client releases also require a fresh server listener observation. Equality
with a deadline is too late. A rejected release is not enqueued or recorded
as a handoff. This check is not atomic with enqueue; the owner can still be
preempted after the final sample.

The bounded report includes decision/closeout input and post-step completion
samples, fixture hold-entry ticks in the same stopwatch domain, and data-only
effects. `PreviousMilliseconds` is the preceding reducer input, not a later
handoff sample used to classify an abort. For a handed-off
effect, `AtMilliseconds` is the owner's proposal time, not the queue transfer
time. `DispatchAtMilliseconds` likewise retains the conservative proposal time
for an admitted server submit. A hold entry
indicates that the adapter entered the test hold path, not a measured kernel
stall. Reporting is best effort after the loop, with a bounded 500 ms egress
budget. Exit 0 means the mock dispatch path completed its observation window,
not that exit or workload success was confirmed. Exit 4 means admission
blocked before any server dispatch; 5 means egress failed or timed out; 6
means host execution failed, including initialization after a valid bootstrap.

`-HoldWriterAt` and `-HoldCoordinatorAt` use named internal stages, not
supplied code. `ClientDispatch` and `AfterListener` can hold both adapters
after a server release; `-LoseCoordinatorAt` reports sticky control loss.
`-CrashWriterAt BeforeAttempt|TornAttempt|AfterAttemptReadBack` terminates
only the disposable host with exit 7, without cleanup or a receipt, leaving
genesis, a flushed half-frame, or one complete flushed attempt respectively.
These exercise process interruption, not media failure. Use independent
fixtures for contention, invalid pins and bytes, and replay the unchanged
first-host pin to a new process and run ID for restart checks.

### Standalone authenticated pipe fixture (no permits)

From a fresh, unelevated Windows PowerShell 5.1 or PowerShell 7 process,
invoke `offline\Invoke-PilotOfflinePipeFixture.ps1 -ScratchDirectory <dedicated-directory>`.
Use an existing, trusted scratch directory on a fixed drive with no reparse
ancestors. This directory also receives any local `Add-Type` compiler scratch
via process-local `TEMP`/`TMP`. The fixture launches two disposable children
using that same PowerShell executable and script. It does not import the module
or use the standalone offline host, journal, reducer, lab, or `-Apply`.

The trusted launcher retains both original process handles through the
exchange. Each child receives one bounded bootstrap line over its redirected
stdin: generated locator/session IDs, both PID/creation-time pairs, and the
current user SID. Only after the server reports readiness via redirected
stdout does the launcher bootstrap the client. The name is not a secret.
There is no caller-supplied pipe path, alternate name, retry, or reconnect.
This uses conventional process redirection, **not** an explicit inherited-handle
whitelist. Use trusted local scripts and launcher with no ambient sensitive
inheritable handles. Pipe and peer-query handles themselves are non-inheritable.
This is not isolation from hostile code that can tamper with the launcher,
scripts, or handles under the same user, or from administrators; it is not
evidence of product custody.

The pipe is one local first instance with kernel remote-client rejection.
The protected owner/DACL and message-read mode are read back on both ends.
The client uses specific data, attribute, and query rights, not generic
write, instance creation, or ACL/owner modification. Identification QoS
caps impersonation and neither endpoint impersonates. Before exchanging
frames, each endpoint checks the OS-reported peer PID against its launch pin,
opens a restricted query/synchronize handle, verifies its PID, creation
time, liveness and primary-token SID, and retains it through use.

V1 uses one 24-byte message per frame: `CTPF`, version, kind, direction
(1 client, 2 server), sequence, and 16 bytes of `.NET Guid.ToByteArray()`
session ID. The only transcript is `Hello`, `HelloAccepted`, `FixtureRequest`,
`FixtureAccepted`, in sequence 1–4 with alternating directions. No frame
carries a command, path, process identity, timestamp, receipt, or permit.
Short, oversized, malformed, out-of-order, or interrupted transcripts fail
closed. The server keeps the last response readable until the client closes;
closure alone is not receipt. The launcher reports acceptance only when both
children report success and exit zero.

All pipe operations live in the disposable endpoints. Overlapped waits are
bounded to 10 seconds per operation, with 250 ms to observe cancellation;
an undrained operation terminates its endpoint rather than freeing live I/O
memory. The launcher checks one monotonic 30-second budget before child
dispatch, bootstrap writes, and acceptance, including when a wait already
completed. On failure it attempts to stop only its own children and reports
any unconfirmed exit as unknown. These checks do not claim hard real-time
scheduling or bound the launcher's initial compiler setup or failure cleanup.
No permits, deadline-owner integration, remote test, persistent configuration
change, or production control are included in this fixture.

### Enrolled offline store (read-only admission)

`offline\PilotOfflineStore.ps1` is private and is not loaded by the module,
standalone host, or pipe fixture. A trusted fixture provisioner supplies a
new, self-owned scratch directory named `cts-pilot-offline-store-<32 lowercase
hex digits>` on a direct fixed drive. In it the provisioner creates only the
fixed `admission.pilot-journal`, using `New-CtsPilotOfflineJournalFrame` with
the directory GUID and store ID `c1556aa3-4431-4ab8-bfc5-def1d0f62526`.
The directory and file require protected owner/DACL custody under the current
SID (optionally also allowing LocalSystem). Use trusted ancestors and keep
compiler scratch local to the fixture via process-local `TEMP`/`TMP`.

The provisioner calls `Register-CtsPilotOfflineStore -ScratchRoot` exactly
once per newly provisioned fixture. This reads the pristine store and returns
the enrolled root and custody digest; it does not create or alter the store.
Retain this pair **outside** the scratch directory in trusted provisioner
state and supply the original pair to `Open-CtsPilotOfflineStoreClaim
-EnrolledRoot -EnrollmentDigest`, including on a later invocation. Never
re-enroll to recover, refresh a pin from disk, or accept a pair supplied by a
runner. The digest is an identity comparison, not a credential; callers with
access to the provisioner or the same SID, or administrators, are not a
security boundary. Enrollment uniqueness is a provisioner responsibility.

Admission opens only existing objects. Directory opens request list-directory
access so Windows enforces the no-delete sharing restriction, pinning the
canonical no-reparse chain against ordinary rename or deletion. The read-only,
exclusive journal opens by canonical volume-GUID path while that chain is
held. Admission compares the enrolled path, volume, file identities, and root
and leaf custody before reading the bounded genesis. The absolute opens and
handle checks are not atomic against in-place reparse changes or changes to
volume resolution; they assume trusted ancestors and stable volume mapping.
Only a byte-for-byte genesis returns `PristineClaimed`, with a `Claim` the caller
must keep through the disposition and dispose in `finally`. It is not dispatch
authority. Everything else returns `Blocked`: missing enrollment, invalid
path, unavailable or changed custody, busy claim, or non-pristine journal.
Every post-genesis byte blocks, including a verified torn tail; no call
truncates, repairs, recreates, or clears state. A new run or child-process pin
has no bearing on the enrolled identity. This is not a replay engine, a
production custody or boot design, or proof of power-loss durability.

The test harness preserves case scratch on an uncertain probe start, exit, or
output drain. Terminating the direct probe does not verify exit of compiler
descendants that may still use the case-local `TEMP`/`TMP`.

Later integration must treat a write-ahead final-start record as intent, not
proof of start. After asynchronous flush and readback the state owner
rechecks current loss, epoch, and leases (equality loses) before one
host-local invocation. Restart in that window is ambiguous and never retried;
no remote reply is authority. The future supervisor needs a non-droppable
loss/unknown latch, process-confined workers, and monotonic T+15 decision and
T+25 evidence cutoff from first possible server dispatch. None of those
integration behaviors are implemented by this claim.

### Dormant finite-runner execution path

The dormant execution path below retains the recent snapshot and live review,
VM-bound sessions, port checks, exclusive reservations, pool-tag capture,
pinned workers, peer controls, and reboot-aware closeout. Caller-supplied
approval data is not authentication, and a valid input review alone is not
authorization. A failed or uncertain reservation, start, or closeout is not
retried. After an unexpected coordinator exception, it requests shutdown of
its own worker jobs and treats their outcomes as unknown; shutdown is not
proof of child exit.

An unversioned finite approval retains `RunDirectory` for the default C: host
and both guests. For split paths, supply an explicit `Definition` and an
approval with integer `SchemaVersion = 2`, `HostRunDirectory` under
`<Definition.labRoot>\runs`, and `GuestRunDirectory` under
`C:\ctsReliability\runs`, with the same leaf in both. The definition must
declare `C:\ctsReliability` as the guest root. V2 also requires the existing
`ServerVMName`, `ClientVMName`, `ServerAddress`, `ClientAddress`,
`AddressFamily`, `Link`, `Sha256`, `ServerCommand`, and `ClientCommand` fields;
it rejects `RunDirectory` and other extra fields. A split approval never
falls back to the default C: host. The path token labels the reservations; it
is not the coordinator token or either worker token.

The guest executable, exact argv/output paths, stop marker and original
dumps stay guest-local. Host capacity is checked on the host runs root.
The host run directory contains the pool CSVs, coordinator event log, clock
evidence, and closeout including verified transfers where available. Split
closeout binds the event source and coordinator token to that run. Planning
validates path spelling and binding, not filesystem state. The dormant apply
path requires a direct fixed-volume drive mapping and checks the normalized
host directory and its ancestors for aliases and reparse points. Guest
reservation also rejects reparsed ancestors. These are point-in-time checks.
They do not prove trusted ACLs, attest physical storage ownership or prevent
concurrent replacement between a check and a write. Use only dedicated paths protected
from other writers. The split does not change stop behavior or bound remote
operations.

After coordinator preparation, the runner takes one validation-only clock
sample check with explicit `Baseline` policy, a 1000 ms tolerance and a new JSON path in the reserved
host run directory. After ownership verification the check uses the runner's
in-memory guest credential, without falling back to the credential store.
Standalone validation still uses the credential store. The baseline uses
`abs(reported offset) <= 1000 ms`, without uncertainty or drift additions;
any usable out-of-tolerance candidate blocks, not just the minimum-delay
selection. Timing-only inconsistencies are retained as unavailable candidates
and warnings. Sample-age/span, monotonic and decision-age precision diagnostics
do not block the baseline, and external NTP health is diagnostic only.
Identity, guest time-source configuration, transport and evidence persistence
remain hard requirements. Only the current `Ready` or `ReadyWithWarnings`,
with an independent verified identity record for every declared VM and matching
pinned endpoint VM IDs, releases server worker dispatch. Timing evidence may be
unavailable, but is never substituted for identity evidence or reported as
successful alignment. This is the coordinated release point,
not the later guest process start; there is no second check for client dispatch.
The run directory must be trusted and satisfy the clock evidence path rules.
If dispatch is delayed, discard the readiness result and obtain a fresh check and evidence
path; the runner does not pause, retry, or resume from saved evidence.
On confirmed no dispatch the runner keeps its diagnostics and skips worker
closeout; a dispatch exception remains unknown.
Port and preflight checks are point-in-time, and remoting operations are not
hard-bounded. This runner is for finite characterization, not an acceptance
scenario or a traffic pass/fail decision.
The module default and all legacy plan/apply/claim paths remain `Legacy`;
baseline policy cannot set clocks or consume legacy plan approvals.
Internal WER inventories compare dump names and metadata before and after a run,
flagging changed or missing pre-existing files and guest reboots. New or changed
files are candidates, not proof of attribution or completed writes; unchanged
metadata does not prove unchanged content. A separate internal helper can copy
a candidate into a reserved guest run directory with exclusive creation and
hash verification, without deleting the original. A separate helper transfers
that copy into a newly reserved host run subdirectory and verifies its hash and
size. These helpers do not prove attribution, WER completion, directory ACLs,
or protection against later modification. Failed transfers may leave partial
files and must not be blindly retried in the same directory.

Internal system-dump helpers inventory caller-supplied configured dump paths
before and after a run, retaining missing paths, metadata changes, and guest
reboots as evidence. New or changed files are candidates, not proof of
attribution or completed writes. A candidate is copied exclusively into the
guest run directory, hashed there, transferred to a new host subdirectory, and
verified again. Originals are not deleted. The caller must supply paths
validated against the guest crash-dump configuration and ensure the workload
and dump writes have ended; these helpers do not prove either condition,
collect dumps from unconfigured locations, or complete the run artifact
bundle. Failed transfers may leave partial files and must not be retried in the
same directory. Remote calls lack hard deadlines.

An internal endpoint WER cleanup helper takes a pre-run inventory, inventories
again after the workload, and attempts one verified guest copy and host transfer
per new or changed candidate. It records reboots, ambiguous or missing files,
and per-copy unknown outcomes, without deleting originals or retrying uncertain
copies. Its caller must ensure the workload has ended and persist the returned
evidence. Completion describes these operations only, not attribution, WER
write completion, or full run cleanup.

`Invoke-CtsPilotRunCloseout` transfers the coordinator event log, the expected
traffic and guardian files from each endpoint, and WER/system-dump candidates
into unique host subdirectories, then writes a one-shot `closeout.json`
manifest with hashes, missing files, errors, and a readable summary. Guest
collection is withheld unless workers are confirmed finished or the
coordinator explicitly records that the client worker was never invoked.
An uncertain client start is not proof it did not launch.
The result describes evidence-transfer completeness only, not traffic success
or authorization; do not retry an uncertain closeout in the same run directory.

`Get-CtsTrafficTcpSummary -Path <stdout-file>` reads an already-collected
stdout file and reports whether a complete TCP summary is present. It does not
run ctsTraffic, collect files, classify the result, or replace the original
stdout and exit code.

`Get-CtsTrafficTcpConnectionResults -Path <connection-csv>` counts the result
strings in a collected TCP connection CSV. It does not prove the file is
complete, count every attempt, or determine the run outcome. The reader has
only been checked against synthetic CSVs, not an actual traffic run.

`Get-CtsTrafficTcpStatus -Path <status-csv>` reads the last recorded TCP
status sample from a collected file. Rates are interval bytes per second;
completed and error counts are cumulative. It does not prove completeness or
classify the run, and has only been checked against synthetic CSVs.
