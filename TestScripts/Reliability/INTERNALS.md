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

`Set-CtsTestNetwork` also accepts an optional single-use approval envelope and
context (`src\ApprovalEnvelope.ps1`); see [ApprovalEnvelope (S14 approval gate)](#approvalenvelope-s14-approval-gate).
Omitting both leaves the behaviour above unchanged.

`src\TestNetwork.ps1` keeps one guest script with `Observe` and `Reach`
modes, and an apply script that runs one step (GR1 or one NIC's address
change) per call so each step gets journal intent and result records. The journal
order is `start`, then `intent` and `result` per step, then `applied` (written before the
verification reads, with the step outcome status), `verify` and `final`; a plan refused
before any step is `start`, `refused`, `final`. `Get-CtsTestNetworkJournalState` returns the
`final` status; with no `final` it returns `AppliedUnverified` when an `applied` record exists
(interrupted after the apply, before verification finished) and `Unknown` otherwise. Neither is
`Ready`; treat both as Unknown. Step outcomes returned by a guest are limited to
`Completed`, `Refused` and `Unknown` (anything else is `Unknown`), and step details are escaped
and cut to 200 characters. Host
rule severities are in `$script:CtsHostRuleSeverity`. Route-lookup no-match
patterns (`$script:CtsNoRoutePatterns`) hold exact outcomes captured in the lab,
including the CIM `MessageId`; a failed lookup matching none is `QueryFailed`,
so G3 and reachability report `InsufficientEvidence`.

`Resolve-CtsTestEndpoint -Index <n>` picks the planned address with that index on
both NICs. `-Scope LinkLocal` (IPv6, index 0) returns the NIC identities with no
address or zone. `src\LinkLocal.ps1` (not exported; no runner calls it yet, and
the pilot approval and command validation still reject zoned addresses) resolves
the literals at launch with `Resolve-CtsLinkLocalEndpoint`: each guest finds its
NIC by lab-definition MAC, reads its one Preferred `fe80::/64` address and the
on-link route, requires a neighbor entry mapping the peer address to the peer's
lab-definition MAC (probing at most three times on a miss), and a source- and
interface-scoped route lookup that selects that interface with next hop `::`.
One deadline bounds every guest call; anything else blocks, with no routable
fallback. Neighbor states `Incomplete`, `Unreachable` and `Probe` count as
misses, like an absent entry (a `Probe` entry is re-probed within the same
attempt cap and deadline). Two Low known limits: a short residual probe budget
can block spuriously (fail-closed) before the deadline, and `Stop-Job` on a hung
guest can overrun the deadline. The neighbor entry is identity evidence, not
proof of reachability.
`Test-CtsLinkLocalUnchanged` compares the values before and after a run.
`ConvertTo-CtsLinkLocalTarget` is the only accepted zoned form, used also by the
pilot listener and network checks with `-AddressScope LinkLocal`. Known gap: the
scenario translator lists the link-local preflight only when `requires.linkLocal`
is `verify`, even if a bind is `linklocal`.

The plan is `ctsReliability.testNetworkPlan/2` (`/1` plans are rejected). It lists each
NIC's planned addresses (the lab's `test.addresses` counts, at most 24 IPv4 and
64 IPv6) with the sorted adds, the `addressPlanSha256` of the lab address plan
and an `applyPlanSha256` over the host, VMs, operations, guest steps and address
plan; apply recomputes both and refuses on any drift before it changes anything.
The apply script refuses on a Hyper-V host (there is no allow switch), removes
unplanned addresses, adds the planned ones in ordinal order and waits until every
planned address is Preferred. Readiness V1-V6, the I6 isolation checks and
per-pair reachability with a forced source address (`-Mesh` for every pair, refused
before any guest call above 1024 pairs per family; no pair starts after 1800 seconds)
use the same plan. The I6-Active echo probes (the .NET ping API, not ping.exe text)
are corroboration only: a reply fails the check, a missing reply proves nothing. The
forced-source echo reads ping.exe text, so on a non-English guest UI culture a missing
reply is reported `Insufficient` with the culture recorded.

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
not infer reboot from session loss or a changed wall-clock boot time. The
closed coordinator does not relay reboot-triggered stop requests. A reboot
observation is not original child exit evidence.
Closeout can reconnect by VM ID and preserve `C:\Windows\MEMORY.DMP` and
available System events independently of unsettled workers. Copies are
verified and originals retained; an unchanged dump is not attributed to the
run. Missing evidence, event-log truncation, timeouts, and monitor loss remain
incomplete or unknown. These options require fresh baselines and explicit
caller integration; they are not a complete or authorized pilot runner.
Remote session creation, job cleanup, and file transfer are not hard-bounded
by their wait timeouts. With recovery enabled, the experimental closeout
helper also checks finished endpoints against their reboot anchors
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

Internal pilot-process helpers only observe, stop, or complete an existing
session-owned record. Neither the dispatcher nor the guest script can start
or register a process. Forced stop targets the tracked PID while its original
handle is pinned. Loss of the session also loses the handles. An optional
job wait timeout reports an unknown outcome; it does not bound job submission
or cleanup. These helpers are not a complete pilot controller.

`support\PilotGuardian.ps1` retains spec checks, resource/heartbeat sampling
and result reporting, but refuses at the child-creation boundary. The prior
experimental guardian's kill-on-close behavior is not a production guardian;
do not use copies from prior revisions.

An internal heartbeat helper creates and updates a guardian heartbeat through
a guest session. A timeout, remoting error, or logging failure leaves the
outcome unknown; the wait timeout does not bound submission or job cleanup.
The helper is not a continuous monitor or a pilot controller.

The guardian launcher validates inputs locally, then rejects before using
the supplied transport. Separate staging still verifies staged file hashes;
verification is evidence only, not a launch entitlement.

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

The former endpoint-worker start now validates its inputs and refuses before
creating a job or guest session. Staging and legacy observation helpers remain
separate; their receipts, heartbeat files and stop markers do not feed a
finite-pilot supervisor or authorize any start, stop, exit classification or
recovery.

An internal observation helper collects each worker's ordered job events and
marks invalid event ordering or launch identity, missing completion, or job
failures unknown without stopping its peer. It retains received events in
memory; the parent must persist them. It does not fully validate event contents,
detect a stalled worker, prove continued listener readiness, or authorize a
client launch.

`Invoke-CtsPilotCoordinatedWorkers` validates local inputs, including the
server time cap relative to the client cap, startup allowance and 30-second
margin. The unimplemented host provider refuses admission before event log
creation, reboot probes, the dispatch callback or worker activity. Both role
dispatch sites also call that provider instead of the direct worker start.
The callback and legacy listener check are not authority. Observation,
diagnostics and closeout code remain, but the denied request returns neither
a worker job nor a closeout receipt. There is no combined stage/start fallback.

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

### Step 2 offline primitives and internal wiring

The five internal `src` libraries below load alphabetically around the existing
`PilotFiniteFence.ps1`. They are not exported by `CtsReliability.psm1`, do not
create a native workload, and do not replace the throwing live providers.

| Library | Offline contract |
|---|---|
| `PilotCustodyNative.ps1` | Pins every ancestor without delete sharing; validates owners/DACLs from the protected `TrustedRoot` downward (optionally from the volume root). Separate mutable-file identity receipts permit journal evolution. `Open-CtsPilotVerifiedExecutable` requires `VolumeGuid`, `DirectoryFileId`, `FileId`, `ByteLength`, and `Sha256`, uses read sharing only, and rechecks the exact native final path. |
| `PilotGuestReservation.ps1` | A `PilotGuestReservationGuard` acquires exclusive original-file custody and durably writes CLAIMED during construction. Local monotonic expiry, including equality, durably records sticky LOST; host/guest fences enforce exact original-server freshness. A consumed original enrollment ticket cannot be recovered or retried. |
| `PilotHostAdmissionStore.ps1` | Explicit offline provisioning is separate from existing-only admission. Original enrollment pins an append-only journal and Pending/Settled witness across run IDs and restarts. Every existing-state reader/mutator can validate an exact external sequence/hash checkpoint, including a historical checkpoint behind the tail. Dirty, replaced, pending or missing state is never repaired. |
| `PilotOriginalProcessHandle.ps1` | Duplicates a caller-retained original process handle, never reopens by PID. Exact identity, one-shot stop reservation, delivery/unknown and signaled-handle exit with the actual DWORD code are distinct. |
| `PilotProductionStopBoundary.ps1` | Composes inert host dispatch/guest create intents, custody, expected roles and retained handles. An independent managed monotonic supervisor publishes sticky loss independently of owner work and bounded evidence draining. One atomic decision gate arbitrates loss, stop reservations and every expected role's positive exit; detected loss invalidates clean completion. |

Caller enrollment, observations and authorizations explicitly use
`AuthorityModel = 'CallerSuppliedOfflineContract'`. The local admission witness
and reservation lock record
`AntiRollbackBoundary = 'LocalCrashAndJournalTruncationOnly'`; coherent privileged
rollback needs Step 3's external host-service/registry/TPM anchor. A matching
checkpoint is a caller contract, not authenticated external authority.

Production callers must supply an elevated/pre-provisioned protected
`TrustedRoot`. Ancestors above that explicit boundary remain trusted, although
their handles are pinned; `StrictVolumeRootAcl` also validates their ACLs and can
reject an ordinary C: volume root. Protected test-owned roots support unelevated
offline checks. Allowed owners/allow ACEs are SYSTEM, Administrators and
TrustedInstaller, plus the current user only without `RequireAdminOwner`;
inherit-only CREATOR OWNER is allowed on directories. Unsupported/callback ACEs
fail closed rather than bypassing this allowlist.

Executable rechecking narrows but cannot eliminate user-mode pre-CreateProcess
TOCTOU. Protected DACLs remain essential; Step 3 must retain custody through
`CREATE_SUSPENDED`, verify the actual image section and approved specification,
and refuse `ResumeThread` on uncertainty. No offline intent proves that check.
Likewise, transport authentication, independent guest installation/scheduling,
a conservative transport/processing/suspend lease bound and connected
qualification remain unimplemented live-validation debt.

Clean completion requires every expected role bound and positively exited,
with no latched loss, stop reservation or pending required evidence. It does not
release host admission. Reconciliation needs a separate exact authorization and
positive matching exit for every potentially created child, including consumed
but initially unbound launches; absent proof remains blocked. Never-consumed
roles do not require fictional exit evidence. Incomplete writes can permanently
block the local store: there is intentionally no repair/reset path.

### Step 3A offline authority, suspended-launch, and transport primitives

Three additional internal `src` libraries load alongside the Step 2 primitives
(`CtsReliability.psm1` exports and all throwing live refusals remain unchanged):

| Library | Step 3A offline contract |
|---|---|
| `PilotHostAdmissionWrapper.ps1` | Out-of-band Registry + DPAPI checkpoint anchor (`HKLM:\SOFTWARE\ctsReliability\Anchor\<id>` with `Global\` mutex and `LocalMachine` DPAPI for `RequireMachineScope`; explicit `HKCU:\Software\ctsReliability-Test\Anchor\<id>` with `Local\` mutex and `CurrentUser` DPAPI for unelevated tests), atomic `RegCreateKeyExW` protected-ACL creation, full registry ancestor ACL checks, pre-mutation `Pending` intent serialization across `PilotHostAdmissionStore` mutations (never auto-syncing ahead-of-anchor journals), `EnrollmentReceipt` pinning, `AbandonedMutexException` fail-closed release, and mandatory ECDSA-P256 signed reconciliation verification (`Test-CtsPilotSignedReconciliation` Boolean-or-throw), persisted non-exportable `CngKey` signers with protected `Security Descr` ACL validation (`New`/`Open`/`Remove-CtsPilotPersistedAuthoritySigner`), DPAPI-persisted `StoreEnrollment` recovery across host restarts (`Open-CtsPilotHostAuthorityBinding`), and exact 11-key `ConvertTo-CtsPilotConnectedHostUseReceipt` projection. |
| `PilotSuspendedLaunch.ps1` | Immutable `LaunchSpec` + `BindingSnapshot` (`ExecutableHash` and `SpecHash` enforced against `FileCustody`), single-owner `SuspendedSession` state machine calling `CreateProcessW` with `CREATE_SUSPENDED`, pre-resume parent/child bitness checks (64→64 and 64→32 WOW64 supported; 32→64 rejected), `NtQueryVirtualMemory(MemoryMappedFilenameInformation)` + `QueryFullProcessImageNameW` + `PEB` `ProcessParameters` (`CommandLine`, `CurrentDirectory`) verification, pre-resume `PilotOriginalProcessHandle` duplication, exclusive `ResumeThread == 1` gating (`0` reported as `ExecutionUnknown`), and fail-closed termination retaining `RetainedOriginalHandle` on `TerminationUnconfirmed`, and `ResumeArbitrator` pure-CLR watchdog-loss arbitration with lock-free atomic loss publication before `ResumeThread` and post-resume `RequestStop` ownership (one attempt, its result or exception kept in `StopOutcome`); `ConvertTo-CtsWindowsCommandLine` is the single argv-to-arguments join (MSVCRT / `CommandLineToArgvW` quoting, control-character rejection) used by the live adapter, the connected launch and the guardian, and `-CtsTrafficRegistry` (guardian: `argumentPolicy = 'ctsTraffic'` in the spec, required for the ctsTraffic.exe image) gates every token through `Test-CtsTrafficLaunchArgv` of `CtsTrafficArguments.ps1`, which is staged into the guest with `SafePath.ps1` (host-owned output paths) and the guardian dependencies; `-ApplicationPath` enforces the 32767-character command-line limit early. |
| `PilotTransportAuth.ps1` | Per-guardian 32-byte CSPRNG secrets (`(VmId, GuardianPin)`), domain-separated mutual challenge-response peer authentication with constant-time MAC verification and directional monotonic sequence framing, guest-issued single-use lease renewal challenges with locally anchored deadlines and `New-CtsPilotBridgedRenewalChallenge` synchronizing exact `(RenewalId, CurrentDeadlineTicks, CandidateDeadlineTicks)` with `PilotGuestReservationGuard` (alongside `New-CtsPilotGuestReservationConnected` and `New-CtsPilotGuestReservationGuardConnected` creating an exclusive `reservation.attempt` marker on disk before claim), overflow-checked conservative `Get-CtsPilotLeaseBound`, and Step 3 enrollment manifest validation (`LiveActivationAuthorized = $false`). |

Remaining live-validation debt before Step 3B connected qualification: elevated
machine-scope `HKLM` / `Global\` mutex and `LocalMachine` CNG KSP enforcement,
out-of-band privilege separation against an administrator controlling both
filesystem and Registry (`PrivilegeSeparatedAdminRollback`), connected guest
guardian installation/scheduling, real PowerShell Direct / Hyper-V
suspend-margin calibration, and connected benign + replacement `ctsTraffic.exe` qualification.

### ApprovalEnvelope (S14 approval gate)

`src\ApprovalEnvelope.ps1` loads with the module but its functions are **not
exported** (the module exports 76 functions). Slice S14 is closed for the offline
scope (see [HANDOFF-amd64](../../documents/reliability/HANDOFF-amd64.md)); the
AMD64 workstation is enrolled (for the smoke runs), ARM64 is not.
`networkApply` is wired through `Set-CtsTestNetwork`; the minimal S16 runner
also consumes `run`, `firewall` and `binaryStage`.
It requires PowerShell 7.5 or later.

`cleanup` and `enrollment` fail closed (SEC-S14-06): `Get-CtsExpectedApprovalSha256`,
`Assert-CtsApprovalEnvelope` (and so `Test-CtsApprovalEnvelope` and
`Use-CtsApprovalEnvelope`) and `Use-CtsApprovalLedgerEntry` refuse them with code
`Subject`, and no caller-supplied operation digest is accepted. Envelopes for them
can still be built and parsed. S16 design obligations are in the
[handoff](../../documents/reliability/HANDOFF-amd64.md#s16-approval-obligations).

| Part | Behaviour |
|---|---|
| Build and sign | `New-CtsApprovalEnvelope` builds canonical JSON (S13 helper) over `domain` (`ctsReliability.approvalEnvelope/1`), `envelopeSchemaVersion`, `subject`, `approvalSha256`, `attemptId` (fresh lower-case GUID), `epoch`, `endpoint` (`vmId`, `guestName`, `hostMachineId`), `machineScope`, `authority` (`enrolledAuthorityId`, `publicKeySha256`), `notBeforeUtc` and `notAfterUtc`, plus `signatureBase64`. The signature is ECDSA P-256 / SHA-256 (IEEE P1363, 64 bytes) over the ASCII canonical text, made by `CtsPilotAuthoritySigner`. It refuses, before signing, an envelope whose text would exceed the 8192 reader limit, and `ConvertTo-CtsApprovalEnvelopeJson` refuses to serialize one. The algorithm is fixed; no algorithm or key comes from the input. Subjects: `run`, `networkApply`, `firewall`, `binaryStage`, `cleanup`, `enrollment`. |
| Parse and shape | `ConvertFrom-CtsApprovalEnvelopeJson` refuses text over 8192 characters or bytes before parsing, requires canonical form (at most one trailing LF), exact members, a lifetime of at most 86400 s, at most 16 `machineScope` entries and integers up to 2^53. It uses `ConvertFrom-Json -DateKind String` so date-like tokens stay strings. |
| Verify | `Assert-CtsApprovalEnvelope` / `Test-CtsApprovalEnvelope` check, in order: shape, authority (looked up in the **enrolled key store only**; duplicate ids or a malformed record mean nothing is trusted), key hash, signature with the enrolled key, subject, digest (`approvalSha256` recomputed), epoch (must equal the enrolled record's epoch), endpoint (`vmId`, `guestName`, `hostMachineId`), machine (`MachineId` in `machineScope`) and time (`notBeforeUtc` <= now < `notAfterUtc`). Refusals carry `Data['Code']` (for example `Shape`, `Signature`, `Epoch`, `Expired`, `AlreadyConsumed`). Production uses the real clock; tests pin `$script:CtsApprovalTestNowUtcEpoch`. |
| Ledger | `Use-CtsApprovalLedgerEntry` creates `<HostLabRoot>\approvals\consumed\<approvalSha256>.json` with `FileMode.CreateNew`, `FileShare.None` and write-through, then checks the final path of the open handle with `PinnedFileNative.Inspect` (not a reparse point). An existing entry is `AlreadyConsumed`. A failure after the file exists is `LedgerWriteFailed`: the approval counts as consumed, the outcome is `Unknown`, a new approval is required and nothing retries automatically. A failure to dispose the stream is ignored, so it replaces neither that refusal nor a completed (flushed) consumption. `Test-CtsApprovalConsumed` is a read-only existence check. The record holds `approvalSha256`, `subject`, `attemptId`, `epoch`, `consumedUtcEpoch` and `consumerId`. |
| Plan gate | `Assert-CtsApprovalPlanUsable` refuses a plan with blockers (`PlanBlocked`) or no approvals (`PlanNoApprovals`), recomputes `planSha256` and each subject digest and `approvalSha256` (`PlanMismatch` on a difference), recomputes the firewall `ruleSetSha256` from `setup.firewall.rules`, and requires exactly one entry per subject. `binaryStage` maps to the plan's `binary`; `cleanup` and `enrollment` have no plan entry and are refused (SEC-S14-06, above). |
| `networkApply` binding | `Get-CtsNetworkApplyApprovalSha256` hashes canonical JSON of `approvalSchemaVersion`, `subject`, the scenario `planSha256` and approval digest, `applyPlanSha256` (recomputed with `Get-CtsApplyPlanSha256`), the SHA-256 of the apply-plan file bytes, `labId`, `addressFamily`, `schema`, `host` and `addressPlanSha256`. The scenario plan and apply plan must agree on `labId` and `addressPlanSha256`. `Assert-CtsNetworkApplyNoDrift` refuses a changed host, lab, family, schema, address plan, status (must be `ApplyRequired`), non-empty blockers, differing `vms`, `operations` or `guestSteps`, or a different `applyPlanSha256`, **before** anything is consumed. `Use-CtsNetworkApplyApproval` runs drift, binding digest, the single-host rule (`MachineId` equals `ExpectedEndpoint.hostMachineId` and the approved plan's host), envelope verification, `machineScope` exactly equal to that host, then the ledger. |
| Seam | `Set-CtsTestNetwork` takes optional `-ApprovalEnvelope` and `-ApprovalContext`; giving only one throws, and omitting both leaves behaviour unchanged. `-ApprovalContext` is a strict dictionary: `ScenarioPlan`, `EnrolledAuthorities`, `ExpectedEndpoint`, `HostLabRoot`, `ConsumerId` (printable ASCII, at most 128 characters) and optional `MachineId` (default `$env:COMPUTERNAME`); there is no clock key. The gate runs after the read-only refusals and immediately before the first change; any refusal is `Blocked` with nothing consumed. A `LedgerWriteFailed` result is `Unknown` with an `approvalConsumed` journal record; success journals `approvalConsumed` (`approvalSha256`, `attemptId`, `epoch`). The `Set-CtsTestNetwork.ps1` wrapper requires `-ApprovalEnvelopePath`, `-ScenarioPath`, `-SnapshotPath` and `-RunId` with `-Apply` and builds the context from the runner config and the scenario plan (`Get-CtsScenarioNetworkApproval`). The function itself still allows running without an envelope. |

`HostLabRoot` and `EnrolledAuthorities` must come from fixed host configuration and
the ACL-verified key store, and `ExpectedEndpoint` and `MachineId` from the plan and
host; the current callers supply them, and slice S16 will derive them. Accepted
residuals (administrator-created or deleted ledger files, equality-only epoch, no
`attemptId` registry) are in the handoff ledger. Nothing here enrolls a host or writes
a key store.

### Finite pilot: requirements before activation

`src\PilotFiniteFence.ps1` models the private single-owner transitions:
fixed identity, one spend per site, lease/listener equality denial, sticky
loss, exact original-child observation and one-shot stop reservation.
Each client site uses its own monotonic clock and the exact server start and
child binding. Stop reservation makes delivery unknown; even matching later
delivery does not set an exit code. Only an exact original-child exit
observation sets it. These transitions do not authenticate their inputs,
open handles, establish durability, start anything or clear admission.
The source-wired providers always throw and never accept an in-memory model
result, caller token, callback, or staged file as authority.

The following production requirements remain unimplemented:

| Boundary | Required evidence or behavior |
|---|---|
| Host admission | A privilege-separated installer/provisioner retains the enrolled original host-wide store and supervisor identity across restarts. Protected, existing-only state is mandatory. Missing, dirty, replaced or unavailable state, uncertain writes, and loss of custody deny admission across run IDs. There is no auto-repair, reset or re-enrollment. |
| Dispatch and creation | The host supervisor alone owns dispatch; staging, relay and observation carry no launch right. The installed guest guardian authenticates the original peer and consumes its exact protected, single-use guest reservation durably before native child creation; a write receipt proves intent, not creation. Missing or non-pristine guest state denies. Recheck epoch, loss and local monotonic lease immediately before start; expiry at equality latches for that attempt, and a resumed heartbeat cannot revive it. Both the host client-dispatch fence and the guest client-start fence need fresh listener evidence for the exact run, attempt, epoch, server role and original endpoint identity. Compare age in each verifier's own monotonic domain; host/guest clock agreement is not proof. Separately establish a conservative guest lease bound accounting for transport, processing, scheduling and suspend behavior. |
| Image custody | `CreateProcess` resolves a path, not a preverified executable handle. A production guardian must hold a protected, verified image and stable path from verification through native image open (including trusted directory/volume resolution and prevention of file replacement, rename, write or reparse redirection). Pin the approved spec and the guardian/channel identities as well. A path hash, a legacy session pin or successful staging does not prove this custody. |
| Loss, stop and exit | Publish sticky loss independently of bounded work queues. Reserve one stop attempt before sending, bound to the exact run, attempt, epoch, role, VM/boot, spec/hash, guardian, start and child. Record stop request, delivery, positive exit on the original retained child handle and unknown separately. Never reopen by PID; elapsed time, stop intent, a disconnect, reboot or unproved delivery is not exit evidence. Under partition the guest self-fences locally; the host cannot assume stop or exit and cannot retry, reset, replace or fall back to a VM-level action. Preserve the admission block until positive matching exit evidence plus separately approved reconciliation. A new enrollment or run ID is not reconciliation. |

After those boundaries exist, connected qualification still needs a separately
approved exact benign run packet: bound hosts, guest VM/boot and process
identities, approved artifacts and hashes, protected configuration, exact
stop/disconnect/recovery scenarios, independent deadline samples and retained
request/delivery/exit or unknown evidence, with original-admission denial on
restart. Replacement-binary qualification separately needs the exact same
approved image hash and recorded process specification for natural completion
and active `-TimeLimit` cases, with positive original-handle results, timing
evidence and artifacts for both. Neither packet is approved by this revision.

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

### Enrolled offline store (private writable claim)

`Open-CtsPilotOfflineWritableStoreClaim` accepts the same original enrolled
root/digest from the trusted provisioner. It is not called by either
standalone fixture or by the runner. It checks and retains the same parent
chain, then opens the fixed `admission.pilot-journal` once, existing-only,
read/write, non-inheritable, with no sharing. The same kernel handle is
checked for type, link count, reparse state, canonical path, direct volume,
file identity, custody and exact genesis; it backs all subsequent writes
and readback. There is no read-only fallback or second leaf open. The
returned `WritablePristineClaimed` has one disposable writer claim, exposing
neither a journal stream nor a handle; keep it in the writer, never pass it
between processes. Dispose it once done, closing the journal before the
directory chain.

`Write-CtsPilotOfflineEnrolledJournalRecord` accepts one ordered request at a
time: attempt, then each role's dispatch and final-start intent, server before
client. A `FlushReadBack` echoes the exact kind (as `Record`), store, run,
attempt, epoch, role, binding, ID and parent only after the bounded 512-byte
append, `Flush(true)`, length and exact readback on the held handle. A write
or readback exception gives no receipt, poisons that claim and preserves the
file. Every byte beyond genesis is blocking across acquisitions and run IDs.
A previously granted writable enrollment is also spent in that process,
even if no bytes were written. A fresh process does not inherit that latch:
the trusted provisioner must retain the original first-host process pin,
refuse a replacement, and retain an uncertain disposition even if the file
still reads as genesis. The store does not check the process pin. Neither
changing the run ID nor re-enrolling is recovery. These checks assume trusted,
stable ancestors/volume mapping and a trusted provisioner. They do not prove
freshness outside this fixture, protection from same-SID or privileged
tampering, or persistence after hardware/power loss.

For a disposable fixture writer only, the first append has three fixed
`FixtureInterruption` seams (exit 7, no observable acknowledgment).
`BeforeAppend` leaves the original 512-byte genesis. `TornAppend` flushes and
leaves exactly 768 bytes: genesis followed by the first 256 bytes of the
expected attempt frame. `AfterReadBack` leaves exactly 1024 bytes with the
complete expected frame after genesis. Compare bytes, not just lengths; an
unchanged read-only probe with the original enrollment can distinguish
pristine bytes from stale state independently of the first-host pin. Never
refresh that pin to exercise recovery.

### Deterministic owner-side mock fence (opt-in)

`New-CtsPilotOfflineOwner -OwnerFencedMock` opts the manually stepped owner
into the fenced path and cannot be combined with `-DeferMockRelease`. The
standalone host and default reducer still use the earlier behavior. Drain the
fixed `ClaimPristine` and `Persist*` requests, and enqueue matching typed
responses using `Send-CtsPilotOfflineMessage`. After a writable store claim,
the adapter reports `PristineClaimed`; for each persist, the trusted writer
uses the receipt from `Write-CtsPilotOfflineEnrolledJournalRecord` (or
reports rejection). The step performs no I/O and waits on neither adapter.
The owner's pending copy, not the drained effect, is authoritative. Exact
kind, store/run/attempt/epoch, role, binding, ID and parent must match.

The owner reserves dispatch and final-start IDs before publishing their
write-ahead intents. An exact flush/readback receipt yields
`JournalAcknowledged` (`Detail` names the persisted request), not authority.
For dispatch and final start, only a **later** owner step can spend the
reservation. That step drains ingress, reapplies the monotonic deadline and
loss checks, compares the pending epoch and binding, and rechecks the fresh
server listener for both client actions. The lease boundary is exclusive.
The owner clears the pending reservation in the same step as recording
`MockDispatchRecorded` or `MockStartRecorded`; the latter records synthetic
guardian/child IDs. These effects are evidence only. There are no ready
tokens, `SubmitMock` or `StartMockChild` effects, arbitrary callbacks, or
authority transferable to a worker. `ExitObserved` requires a separate
identity-matched observation and is not inferred from intent, acknowledgment
or action. The first server dispatch records the monotonic origin before its
audit effect can leave the owner.

Tester seams: step exactly once with the valid receipt and check that only
acknowledgment is recorded; before the next step, inject loss or advance
to lease equality (or submit regressing/invalid time). For a client
reservation, expire listener readiness without expiring progress, or offer
otherwise-current server progress with mismatched pinned guardian/child
identity. Neither client boundary may record the action. With all other
fields valid, change exactly the receipt ID, parent, epoch or binding and
verify that acknowledgment/action do not advance. Replay the valid receipt
and try legacy consume messages before and after the action; only one action
may be recorded. To model interruption after intent or acknowledgment,
discard the owner without running the next step; those bytes/receipts do not
prove start, and a journal with attempt data cannot seed another owner.
An ambiguous interruption is never retried. These are deterministic ordering
checks, not a concurrency/loss-latch guarantee or a test of live worker
lifetimes or scheduled T+15/T+25 timing.

### Authenticated offline session fixture (transport only)

Run `offline\Invoke-PilotOfflineSessionFixture.ps1 -ScratchDirectory
<dedicated-existing-scratch>` from a fresh, unelevated Windows PowerShell
5.1 or PowerShell 7 process on a direct fixed drive. Like the unchanged
standalone v1 entry, the launcher retains its two original child process
handles and pins PID, creation time and SID. Bootstrap travels over the
children's inherited standard input. The locator and session do not
authenticate a process. Trust the launcher, scripts and ambient inheritable
handles; this is not protection from same-SID or privileged tampering.

The receiver and requester own all named-pipe operations. V2 shares v1's
local first-instance, remote-client rejection, exact ACL, noninheritable
handles, least client access, identification QoS, and held process pin
checks. There is one attempt, no reconnect, and no parsing before the
OS-reported peer PID, creation time, SID and liveness are checked. Workers
check the held peer's liveness before transfer and again before parsing an
inbound frame. Each overlapped operation uses the same bounded wait and
cancel grace as v1. Only a disposable endpoint exits if cancellation cannot
be drained. The launcher checks one monotonic 30-second budget from before
child dispatch, and its bounded cleanup attempts only target the children it
started. Initial interop setup and OS scheduling are not hard-real-time bounds.

V2 is a fixed 112-byte message with `CTPF`, version, phase, direction and
sequence; session, store, run and attempt GUIDs; little-endian epoch 1;
role, zero padding, request ID and parent ID. The launcher supplies all
expected correlations independently to both children. The transcript is
hello/observation, server dispatch and final-start requests, client dispatch
and final-start requests, and end/observation. Each request can receive
one observation **only** after its exact envelope and correlation match.
There is no journal receipt, time, path, command, credential, token or
authority on the wire. Wrong or replayed input faults the session without
advancing the acceptance cursor or observing that request. The `SessionFault`
report describes transport failure only; it is not yet a deadline-owner
loss latch. `SessionAccepted` requires both endpoints' exact successful
transcripts and exit codes. A response write is not positive peer exit or
proof that the response was parsed.

For author/independent probes, `-FixtureFault` selects one fixed fault, not
caller data. Wrong self/peer pins fail before any accepted business frame.
Malformed framing, replay, and role/direction/phase/sequence or correlation
faults are injected on the second request after one valid request and
observation: receiver cursor 3, requester cursor 4, receiver request/observation
counts both 1, no observation of the bad request. `Disconnect` closes at that
barrier; `Stall` leaves the receiver waiting until its bounded read expires.
This fixture does not import the owner or writer, access the enrolled store,
stage a worker, or record any mock action. Its synthetic correlations are
not inputs to admission.

Before any integrated mock action is enabled, the remaining offline driver
must retain the original **owner/writer** process pins and enrollment as
well as the transport pins, reject fresh-child adoption even with pristine
bytes, and independently drive the owner while transport, writer, and
reporting actors are stalled or gone. Forward only authenticated,
phase-appropriate observations or requests after validating against pinned
owner context; never forward a wire journal acknowledgment or lease time.
Verify that loss published at a held pre-fence barrier or under saturated
queues prevents later admission, with explicit scheduler/observation limits.
Verify that a held writer, failed closeout or unavailable stop cannot postpone
the T+15 decision or T+25 evidence cutoff, anchored before first possible
dispatch. Stop is a scoped, one-shot inert operation tied to the exact
run/attempt/role/start/guardian and child identity. Unknown stop/exit is not
success; positive matching exit is separate evidence, and late evidence
cannot revise the frozen disposition or clear admission. Cover no-dispatch
and mock-action paths, and restart using the original pins against pristine,
torn, dirty and replaced stores. Under partition, guest self-fencing is a
separate requirement, not evidence of stop or permission for an automatic
replacement, bypass, or VM-level fence. The transport fixture claims none
of those integrated checks, and `-Apply` still fails closed.

### Supervised custody rehearsal (no dispatch)

`offline\Invoke-PilotOfflineCustodyFixture.ps1 -ScratchDirectory <owned
scratch> -EnrolledRoot <original-root> -EnrollmentDigest <original-digest>`
accepts an existing enrollment retained by the trusted fixture provisioner.
It does not enroll, reset, repair, adopt an attempt, load the finite runner,
or run either wire fixture. This is the writer/supervisor custody slice of
1D, not an integrated admission or stop rehearsal. Every disposition has
zero mock actions and no dispatch anchor.

| Actor | Custody and lifetime |
| --- | --- |
| Provisioner | Retains the first supervisor and writer process handles and PID/creation/SID pins. Owns the separate redirected channels, verifies the live original writer pin at claim and acknowledgment relay, and tears down only its owned fixture actors. The writer is assigned to a non-inheritable kill-on-close job before bootstrap; if the provisioner disappears, that job closes. |
| Supervisor | Verifies the pinned provisioner and writer by held process handles before the loop. Its input, output and lifetime adapters run separately from the monotonic owner loop, which polls only bounded queues and sticky state. No owner wait on a stream, process, or report. No `PersistAttempt` intent is emitted before the exact pristine claim response. |
| Writer | Checks its original self pin and retains the provisioner pin. Only this process receives the enrolled path, takes the 1A exclusive writable claim, and holds the same journal handle through disposition. It accepts exactly one attempt intent and returns the structured 1A receipt over its dedicated inherited channel; there is no wire parser or self-reported sender identity in the receipt path. |
| Wire receiver/requester | Still the independent 1B transport fixture. Native cancellation and any failure exit belong to disposable endpoints. Their fixed transcript is **not** connected to this rehearsal and cannot make an owner request. |

This uses trusted provisioner code and conventional redirected inherited
handles, not an inherited-handle allowlist or a boundary from hostile same-SID
or privileged processes. The launcher never substitutes endpoints after a
failed pin, failed association or failed channel. The `RestartWriter` fault
probe starts a disposable second writer but sends the unchanged first
writer's bootstrap; it must refuse before opening the pristine leaf. If
the trusted provisioner and retained original pins are lost, there is no
resume; these checks do not prove protection from a new trusted provisioner
adopting pristine or rolled-back state. Keep scratch on uncertain cleanup.

Input/output failure, held process exit, queue overflow and invalid records
publish sticky bits (1, 2, 4, 8/16 and 32) independently of a successful
notification. The supervisor's interlocked update records **attempt-receipt
evidence only**; an already published loss wins. Physical actor exit can
race sampler publication. No actor state or wall-clock observation in a
message advances the owner's clock. Claim waiting has a 12,000 ms budget
after pinned setup; attempt acknowledgment has a separate 1,500 ms budget
from intent. Equality is too late. Report data retain previous and crossing
input samples and completion elapsed time. A 250 ms completion allowance in
held-actor probes includes scheduler delay and is not a hard-real-time bound.
The provisioner has a separate bounded relay/evidence wait and reserves
cleanup against its original handles; report loss cannot imply success.
After the owner freezes its report, the disposable supervisor bounds the
report drain, then terminates itself without waiting for its input adapter.
The provisioner verifies actual process exit. This is not a stop path for
an action, and the supervisor owns no writable journal handle.

| `-FixtureCase` | Expected distinguishing evidence |
| --- | --- |
| `AttemptOnly` | Exact matching ack observed; genesis plus one exact attempt frame (1,024 bytes). No dispatch. |
| `WrongWriterPin`, `RestartWriter` | Supervisor rejects mismatched writer creation time, or replacement rejects original self pin; no attempt intent and unchanged 512-byte genesis. |
| `HoldClaim`, `HoldAck` | Writer reports entry to the selected hold path. Supervisor reaches its own claim or ack cutoff while writer remains held. Genesis remains 512 bytes before claim; the held ack leaves one complete attempt (1,024 bytes), not a receipt the supervisor saw. |
| `WrongAck`, `SaturateAck` | Exact record is present, but a wrong record ID or actual full input mailbox prevents receipt acceptance. The saturation probe holds the ordinary inbox reader at a valid ack and sends a fixed bounded burst. |
| `WriterExit`, `ProvisionerInputLost` | Process-exit or channel-EOF loss, respectively. Neither is exit proof for any mock action; this fixture has no child action. The latter is not a test of killing the provisioner process. |
| Pre-existing dirty, replaced or unavailable leaf | No attempt intent, no fallback, no repair. Preserve and compare the prior bytes where readable. |

No host-local mock release path is exposed by this rehearsal. The separate
integrated fixture below opts into one; it does not change this entry.

### Integrated offline actor fixture

`offline\Invoke-PilotOfflineIntegratedFixture.ps1 -ScratchDirectory <owned
scratch> -EnrolledRoot <original-root> -EnrollmentDigest <original-digest>
-FixtureCase <case>` uses only disposable local PowerShell processes and
the original enrolled journal. It does not enroll, reconnect, launch a
workload, or enable `-Apply`.

- **Provisioner:** starts the supervisor, writer, receiver, requester, and
  two already-running inert role processes. It owns their original handles,
  PID/creation-time/SID pins and separate I/O streams. Job membership,
  except for the supervisor, is established before actor bootstrap.
  Bootstrap supplies fixed run/session/correlation IDs; actors do not accept
  new identities from the pipe. A restarted writer using the first pin
  refuses before interop compilation or opening the journal.
- **Wire:** only the two disposable endpoints call the native local pipe
  operations (10 seconds per transfer, bounded cancellation). They
  authenticate the held kernel peer before inspecting frame meanings. An
  owner offer opens a request phase; the receiver validates the full frame
  and relays it upstream. Only an exact owner acceptance allows the receiver
  to send `RequestObserved` and advance. This is not a storage receipt or
  an action permit. Idle between offers uses the control channel, not an
  outstanding native pipe read.
- **Writer and owner:** the writer's dedicated channel carries one pristine
  claim and one outstanding append at a time, at most five 512-byte records
  after genesis. The provisioner relays receipts only from the pinned
  writer. The owner matches the full intent and consumes its acknowledgment
  on a later step. The owner takes its server-dispatch anchor before emitting
  the dispatch write or accepting its acknowledgment. At both client fences
  it rechecks the exact server listener binding and freshness. An accepted
  exact server exit invalidates listener eligibility in that same owner step,
  even if the independent endpoint watcher has not yet published loss. A fresh
  owner clock sample checks expiry immediately before the final same-word CAS.
  Published loss wins; actor failure not yet sampled can race this operation.
  The CAS records an inert event, not an instruction to start a process.
- **Closeout:** ordinary channels have four entries; full drops a frame and
  publishes sticky capacity loss. Started-role reports and one stop request
  per started role each get a separate one-use slot. The provisioner checks
  run/attempt/role/start/guardian/child IDs and the original child pin, and
  takes stop I/O off the deadline owner. Reported write, exact delivery reply,
  and exit observed from a signalled held kernel handle are different facts.
  Even a reserved stop can be unavailable or unknown. Neither an unrelated
  PID nor the final forced cleanup counts as an observed exit.

The owner polls at a nominal 2 ms and uses a fixed private 100× monotonic
fixture scale: the 900,000/1,500,000 ms thresholds correspond to about
9/15 seconds of elapsed scheduler time after the anchor. Equality loses.
T+15 freezes disposition before processing new evidence; T+25 freezes the
evidence set. At successful close the owner atomically samples the loss word
once for both report and witness; the unanchored `Blocked` path samples once
at termination. Only the separate report-delivery check consults later live
provisioner loss. The parent relay is separately bounded to 32 seconds after
bootstrap, with at most two seconds per parent write/flush and a 500 ms
supervisor report drain. This is scheduler evidence, not hard real time.
The exact, one-use server readiness probe inherits the owner's sample from
before the start notification is published. Both client fences check that
sample against the listener lease; reply transit and queue time consume the
lease, and expiry equality denies. Stop delivery is `Unavailable` only for
a known non-attempt, `Unknown` after possible I/O without an exact delivery
reply, and `Delivered` only for that reply. Held-handle exit is independent.
Exact readiness and stop/exit forwarding use one native write on the original
redirected input handle, because the Desktop managed stream can swallow
broken-pipe errors. The relay records readiness as forwarded only on success.
If forwarding fails, the relay sends no more evidence or ordinary traffic.
Within the original budget it still drains the report and may deliver one
exact stop on the separate channel for each already-recorded role, before a
report is observed and while the original supervisor is observed live. That
check cannot make process exit and the ensuing write atomic.
`EvidenceForwardingFailure` describes the relay fault
separately, including the native error when available; it never replaces the
frozen evidence or excuses a missing/invalid report or unsuccessful original
supervisor exit.
The provisioner relay and bootstraps are trusted; this is not protection
against hostile same-SID/privileged actors, provisioner replacement,
pristine rollback, or power loss.

| `-FixtureCase` | Evidence to distinguish |
| --- | --- |
| `BothRoles` | Five records; two inert starts; both stops delivered and matching exits observed during closeout. Late exits do not rewrite `StopUnknown`. |
| `NoDispatch`, `RestartWriter`, `WrongWriterPin` | Attempt only with no anchor, pristine genesis and refused replacement with the first pin, or pristine genesis and a supervisor startup refusal for mismatched writer creation time. |
| `HoldWriter`, `HoldWire`, `WrongReceipt` | Complete but unacknowledged final intent, missing final intent while the receiver waits, or receipt for the wrong ID. No inert start. |
| `SaturateAck` | Full inbox around a valid final receipt; no inert start. |
| `SaturateAfterStart`, `LossAfterStart` | Published saturation or requester exit after the recorded server start. Preserve that start and route only the server stop. |
| `WrongExit`, `HoldStop` | Wrong process pin or held role process does not confirm the server's exit. The other role's exact evidence is still collected. |
| `DelayedReady` | The original server returns its exact reply after the listener lease, so neither client record is admitted. |
| `StopReplyMissing` | The original server reads its exact stop and exits without a delivery reply. Delivery stays `Unknown`; its signalled handle can still confirm exit. |
| `CloseDuringEvidence` | Keep the original result read posted. Engage the one client evidence send before the original supervisor exits (`Barriers.EvidenceSendEngagedWhileOpen`), but gate native dispatch on its retained process handle. This models closure winning against a pending sender, not against an already-pending kernel write. On release the same native transport must return a real closed-pipe error. The original frozen report still drains without the withheld client evidence. |
| Pre-existing dirty enrollment | Denied before any intent. Original byte length and contents remain unchanged. |

This fixture does not test connected stop delivery, a real workload exit,
cross-provisioner restart, or a physical fault that was not yet observed.
An independent offline gate and separate approvals are required before
finite-runner integration or connected qualification.

#### Terminal fault probes

`ProvisionerDeath` and `WedgedReport` require a separate unelevated test
controller and `-ProbeId <fresh-guid>`. Dot-source the fixture to load its
definitions, call `Initialize-CtsPilotOfflineIntegratedInterop`, and create
`PilotOfflineIntegratedProbe.Create(id)` and a non-inheritable kill-on-close
outer job (`PilotOfflineCustody.OpenWriterJob`). Start the **fixture
provisioner** with redirected stdin/stdout/stderr, retain its original process
handle, assign it to the outer job, verify `IsMember`, and only then write the
exact ASCII `BOUND|<guid-N>` line. The provisioner waits there before loading
interop or creating descendants. Its original job still owns the writer,
wire endpoints and inert children, but not the supervisor.

The provisioner publishes seven original PID/creation pins at `ActorsReady`.
Before writing `Permit = 1`, independently verify each held handle's PID,
creation, SID, image/session, and membership in the original outer job.
The actors wait for their own bootstrap and the provisioner refuses if the
permit is not observed within five seconds. Do not select actors by name or
terminate a PID from the witness. Close the controller's outer job on any
failure and positively verify every retained fixture handle exited; preserve
uncertain scratch. The witness is scoped to the trusted same-SID test, not
proof that production bootstrap or evidence storage is authenticated.

| Probe | Required independent observations |
| --- | --- |
| `ProvisionerDeath` | After `StartBoundary`, terminate only the retained original provisioner. Observe that process exited while the original supervisor remains live in the outer job. `ProvisionerHandleExited = 1` is sampled by the supervisor from its held handle, separately from stdin EOF. Witness T+15 and T+25, loss bit 1, server-only `StartedMask = 1`, `ExitMask = 0`, and `Report = 2` / supervisor exit 23. Inner-job cleanup is not an exit receipt. |
| `WedgedReport` | At `StartBoundary` the provisioner stops reading the supervisor's actual stdout pipe. The egress adapter tries up to 1,024 bounded ASCII frames. Observe `PipePending > 0` from `PeekNamedPipe` and `WriteEntered > WriteReturned` with the same counts at least 250 ms apart. Witness the deadline samples while the sink remains unread. At close require `Report = 2`, supervisor exit 23, parent outcome `ReportUnavailable`, and no observed role exit (`ExitMask = 0`). Do not treat the witness as a delivered report. |
| `LateEvidence` | No outer witness is needed. The server role remains live and acknowledges only a hold before T+25. The provisioner waits for the frozen report and original supervisor exit, then releases that inert role. It confirms the original child exit and attempts to send the exact `EXIT` frame over the closed original input. `LateProbe` records the closed-pipe error, exit code, and matching journal hashes before/after. The server exit is not in the frozen report; this proves a **rejected delivery attempt**, not reception by an exited owner. |

The mapped witness is copied by a separate adapter from fixed in-process
slots: the deadline owner does not wait on it or write directly to it.
`DecisionBefore/At` and `CloseBefore/At` bracket the 900,000/1,500,000 ms
thresholds with the original `Anchor`; `Decision = 3` means `StopUnknown`.
Report drain remains bounded to 500 ms, with a separate 250 ms terminal
witness flush. Verify that the exact depleted enrollment still blocks a new
attempt with no writes, and compare journal bytes before/after that attempt.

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
