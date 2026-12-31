# Guest Clock Alignment

Current policy approved **2026-12-14**: read-only isolated-lab baseline,
**one second (1000 ms)** relative to the host. This supersedes the earlier
100 ms conservative baseline and host-NTP prerequisite. Legacy clock-setting
operations below retain their separate safety rules. Implementation and
validation evidence are recorded in [tooling results](../history/tooling-results.md).

## Validation-only workflow

Configure Hyper-V-only guest time once during provisioning. Keep Hyper-V
Time Synchronization enabled and W32Time running, with the NTP client off.
After setup and approvals, perform one read-only sample check for every
declared guest at the coordinated start barrier, immediately before releasing
the workload (including characterization or warm-up). Verify the time source
and record the offset, uncertainty and measurement warnings. A usable reported
offset satisfies **`abs(offsetMilliseconds) <= 1000`**, inclusive at both
boundaries. Do not add uncertainty, drift allowance or sample age to this
comparison. This baseline does not promise external UTC accuracy or alignment
between guests. The workflow never calls `Set-Date`.

Transient timing inconsistencies are **warnings**, not deployment failures.
Keep valid samples when another candidate has inconsistent timing; retain the
failed timing diagnostics. If no usable measurement exists, report alignment
as **Unavailable**, not aligned, zero offset, or a successful clock check.
`ReadyWithWarnings` operation may proceed under this approved baseline when identity,
guest configuration, transport and evidence persistence are sound. A confirmed
reported offset **over 1000 ms is Blocked**, not a transient warning; a better
sample must not conceal a confirmed out-of-tolerance observation.

Sample age/span, wall-versus-monotonic discrepancies, decision age and drift
estimates are diagnostics for this path, not hidden precision or uncertainty
gates. Preserve their warnings without reviving the old 510 ms, 32 ms or
500 ppm acceptance budgets. These are point-in-time guest reports; no check
guarantees future alignment. Identity/security/configuration/transport failures
remain blocking; evidence-write or uncertain cleanup failures retain Unknown
handling. An unavailable timing measurement does not waive identity checks.

Run `Set-CtsGuestClock.ps1 -PreTrafficCheck -ToleranceMilliseconds 1000
-EvidencePath <new-json>`, omitting both `-PlanPath` and `-ApprovedPlanSha256`.
Always pass `-LabDefinitionPath` explicitly and use a new evidence path under the
host's lab root. The lab root is a parameter (`D:\ctsReliability` on the
earlier AMD64 host, `C:\ctsReliability` on the current ARM64 host), not a
constant.
Direct module callers must explicitly add `-Policy Baseline`; the module's
default is `Legacy`, and plan-bound checks retain that policy.
The check verifies the entire declared topology against the existing
provisioning ownership journal before authenticating to any guest, then opens
PowerShell Direct sessions by the verified VM IDs. It captures live host and
guest identities as baselines for this invocation. It does not create an
apply claim or require a prior apply. Use a new evidence file on a local
drive, outside the lab's `clock-alignment` and `lab` state directories (even
if those directories do not exist yet), with no reparse points along the path.
A relative path is resolved from the PowerShell location. Validation requires
FullLanguage mode and blocks if Windows cannot establish the filesystem
identity. This assumes a trusted local filesystem; it does not protect
against concurrent adversarial path changes. Release
the workload only on the command's current `Ready` or `ReadyWithWarnings` result,
with warnings and unavailable alignment retained in the run evidence. If launch is delayed,
repeat the check with a new evidence path; a prior `Ready` or evidence on
disk is not a launch signal. The operator's 2026-12-10
decision is to retain the legacy `Unknown` claim unchanged for audit and not
consult it during validation-only checks. This is not a finding that the
legacy apply succeeded. The existing per-lab operation lock excludes active
local clock operations that hold it; it cannot establish whether a guest
command outlived a terminated or timed-out operation.

### Host Windows Time: baseline diagnostics only

Healthy external NTP synchronization is **not required** to deploy or manage
this isolated lab. Host synchronization state and external-source health are
diagnostic evidence, not the baseline alignment prerequisite. An unsynchronized
or unavailable external NTP measurement is not proof of guest misalignment.
Host identity and the guest's Hyper-V-only time configuration remain required.
This policy authorizes no resync, time-source change or clock write.

### Host Windows Time health (legacy apply and plan-bound check only)

The legacy plan-bound pre-traffic mode and legacy apply require live Windows Time health.
`w32tm /query /source` must agree with the `Source` in
`w32tm /query /status /verbose` and report the approved source
`time.windows.com,0x9`. The gate requires readable, unambiguous English
field labels: leap indicator 0–2, stratum 1–15, state `Sync` (2) or
`Hold` (1), last sync error 0, a positive poll interval in seconds, a finite
nonnegative age since the last good sync, and a signed phase offset whose
magnitude is at most 100 ms. Missing, malformed or ambiguous results block.
Host health evidence records `stateMachine`, `lastGoodSyncAgeSeconds`,
`phaseOffsetMilliseconds`, and whether `Hold` was accepted (`holdAccepted`).

The effective sync age (reported age plus monotonic time since before the
query) must be at most the smaller of twice the reported poll interval and
2048 seconds. This provisional lab policy does not prove external UTC
accuracy or change the legacy approved guest tolerance. Legacy pre-traffic checks host health
before guest authentication, after setup and after the sample burst, and
checks the remaining age budget at both readiness decisions without querying
again. Legacy apply also checks health before each clock write and at the
stability rechecks. The gate does not resynchronize the host.

## Existing implementation (legacy workflow)

`TestScripts\Reliability\Set-CtsGuestClock.ps1` plans by default. Planning
enumerates every VM in the lab definition and pins the local Hyper-V host name
and hardware UUID, each exact VM name and Hyper-V VM ID, and each expected
guest computer name and MachineGuid. It also captures the host's Windows Time
source/status, each guest's UTC sample and uncertainty, guest time zone and
Windows Time state, and the Hyper-V Time Synchronization setting. It refuses
missing/ambiguous targets or unavailable identity/time-health evidence.
Planning can record a readable unhealthy host for diagnosis; a plan does not
authorize clock writes or substitute for live host health. Failed queries,
unusable status or disagreeing sources block planning. Existing approved
plans need no new saved health fields; the live gate still applies.

For the committed `lab.v1.json`, `vm.count` is 2 (an uncommitted change in the
working tree raises it to 3, one set of files; see [STATUS](../STATUS.md)) and
`namePrefix` is `ctsRel`; the planned guest names are `ctsRel-A` / `CTSREL-A`
and `ctsRel-B` / `CTSREL-B` (plus `ctsRel-C` / `CTSREL-C` when `vm.count` is 3), addressed only over PowerShell Direct. These are
configured names, not live identity evidence: the host UUID, Hyper-V VM IDs,
guest MachineGuids, and live policy were not queried. A plan-only run must
collect and pin those values before independent review; until then the exact
live targets remain unverified.

The operator must review and retain the generated plan, explicitly approve its
SHA-256 and tolerance, then use `-Apply` with the same plan, hash, and
`-ToleranceMilliseconds`. No target subset is supported. Before the first
clock write, all declared guests and host/guest identities and policies are
revalidated. Each guest receives a fresh host UTC reading immediately before
its one-shot correction. The script converts UTC to local time inside the
guest, using that guest's existing time zone and DST rules; it does not set the
host clock or alter guest time zones, Windows Time service configuration, or
Hyper-V synchronization settings. A changed or unavailable policy blocks
readiness. At a daylight-saving fall-back, a local time can be ambiguous;
the post-set and later UTC observations must detect an incorrect conversion
and block readiness. This has not been validated on a guest at a DST boundary.

Each measurement brackets guest UTC reads with host UTC reads and calculates
offset using both endpoints; the uncertainty includes half the measured
round-trip network delay plus a conservative 64 ms allowance for the independently
tolerated host and guest wall/monotonic discrepancies. This is not a hardware
accuracy guarantee. Readiness requires
`abs(offset) + uncertainty <= approved tolerance`, not merely a point estimate
inside tolerance. A host wall-clock interval or guest wall-clock interval that
differs from its corresponding monotonic interval by more than 32 ms blocks the
sample. The guest monotonic interval is captured alongside the two guest UTC
observations; it is not compared across the intentional `Set-Date` operation.
The guest receive and send timestamps are the first and last statements of
the guest command, so every guest-side read (identity, Windows Time state and
time source) falls inside the guest interval and is subtracted. Each
observation takes 3 back-to-back samples and keeps the one with the smallest
uncertainty (latest host send on a tie). Every sample must pass the
consistency, identity and policy checks, and all must report the same policy
and time source; any failing or differing sample blocks, so selection cannot
hide a step. A correction adds the guest's own elapsed time from receiving the
command to just before `Set-Date`; the remaining send-leg error is caught by
the immediate check.

At 100 ms the fixed 64 ms allowance leaves about 36 ms, so a sample is usable
only while `|offset| + round trip / 2` stays at or below about 33 ms (Windows
PowerShell 5.1 timestamp granularity included). Measurement feasibility (the
uncertainty is small enough) and alignment (the corrected offset fits) are
separate criteria: a precisely measured large initial offset is what apply
corrects, not a measurement failure. This is the historical 100 ms example, not the current read-only baseline.

Immediately after each correction, the utility checks offset plus uncertainty
before proceeding to the next guest. A failing check records `Unknown` (the
guest clock was changed but not verified), which leaves an unresolved claim, and
leaves later guests unchanged. The later stability check still blocks if
Windows Time or Hyper-V synchronization has reverted a correction.

The legacy plan-bound `-PreTrafficCheck` retains the following strict checks;
they do not describe the current planless baseline policy above.
Run it immediately before traffic. It runs in four stages:

1. **Setup:** open and identity-check a PowerShell Direct session to every
   guest. The Hyper-V VM ID and Time Synchronization setting are checked here.
   The setup sample is recorded as `setupSample` and is not used for the
   decision.
2. **Burst:** sample every guest back to back over the open sessions. The
   burst rechecks only the guest computer name, MachineGuid and guest time
   policy. Immediately after the burst, each sample must be no older than
   510 ms from host send, and the all-guest host-send span must be no greater
   than 510 ms. The result is recorded as `measurementFreshness`.
3. **Host recheck:** recheck host identity, time source and Windows Time
   health; a change in identity or source, or unhealthy time, blocks.
4. **Decision:** after evidence persistence and session cleanup, then
   again after the final evidence write. Validation-only holds the lab lock
   through these checks; the legacy mode releases it during session cleanup.
   Each guest must satisfy the drift
   budget `|offset| + uncertainty + 500 ppm x decision age <= tolerance`. This
   is the safety bound between sample and decision; its terms are recorded per
   guest as `driftBudget`. A failure after the Ready write replaces the saved
   evidence with `Blocked`. Separately, a decision age over 5000 ms blocks.
   This limit catches a stalled check, it is not the accuracy bound, and its
   value is provisional until set from lab measurements.

Throughout, host UTC progression is checked against monotonic time through the
final decision; observed deviations over 32 ms block. Setup and cleanup time
outside the burst no longer prevents `Ready`. The 510 ms bounds are 10 times
the largest RTT (51 ms) among 12 read-only observations; this basis is to be
replaced by the L0b/L1 lab measurements once recorded. Each guest costs 3
invocations in the burst (one per sample). At an estimated, unmeasured 40 ms
per invocation the span bound holds up to about 4 guests; the lab definition
allows up to 5. A guest count whose burst exceeds the 510 ms age or span bound
is unsupported: it blocks and cannot produce a false `Ready`. The supported
counts are to be stated from the L0b measurement. The bounds gate evidence freshness
only. They do not establish external UTC accuracy or prevent clock steps after
the check. A later step remains possible, so the check must be immediately
before traffic. The clock utility is not integrated into a general G1B runner.

An apply claim is created before the first correction and is unique to the
approved plan hash. Apply and pre-traffic checks hold an exclusive per-lab
operation lock. A timeout, interrupted command, incomplete result, or
process interruption is unknown; an unresolved claim blocks subsequent applies
and the legacy pre-traffic check, including under a different plan.
The legacy check (with a plan and approval hash) requires a successful
stability-checked claim for the approved plan. Validation-only shares the lock
but does not read or change the claim.
Claim updates use atomic file replacement and retain `.writing` markers on
failure. Any orphan `.writing` claim replacement is treated as unresolved, even
if the prior JSON claim is absent or appears complete. Cleanup or evidence-write
failures block readiness.
The lock and claim protection is local to the configured lab root; operators
must not use a different lab root to bypass an unresolved claim.
Do not blindly retry or make a new plan after an unknown result: independently
inspect state and obtain fresh operator approval first. Session establishment
itself is not hard-time-bounded. Local focused tests use mocked guests. See
[current status](../STATUS.md) for the outcome of the legacy
lab apply.

### Trust assumption

Every guest time value (UTC reads, monotonic intervals, time zone, Windows
Time and identity fields) is reported by the guest itself over PowerShell
Direct. The host brackets each read with its own UTC and monotonic readings
and checks consistency, but it has no independent way to read a guest's
clock. A guest that controls its PowerShell Direct endpoint could report
consistent false values and produce `Ready`. Clock evidence is therefore the
guest's own report, not an attestation. This is acceptable because the guests
are dedicated lab endpoints built from the golden image and controlled by the
operator; do not use this utility, or treat its evidence as proof, for a guest
that is not trusted. Accepted by the operator (Keith Horton, 2026-12-05) after
independent security review.

In the legacy strict path, between each guest sample and the readiness decision,
the check allows only for
clock drift: 500 ppm of the elapsed time, charged against the tolerance. It
does not detect a guest clock step in that interval, or after the decision.
This is acceptable only if the guests' Windows Time service uses no external
source. Hyper-V Time Synchronization stays enabled on both VMs (operator
decision, 2026-12-05): it steps or slews a guest toward the host clock, the same
reference the check measures against, so an undetected step moves the guest
toward alignment rather than away from it. The read-only lab plan run must
confirm from live evidence that no guest uses an external source before a lab
`Ready` is relied on. Re-evaluate the assumption if a guest gains another time
source, such as a domain or NTP source. Accepted by the operator (Keith Horton,
2026-12-05).

"No external source" means Hyper-V only (operator decision, 2026-12-05):

- `VMICTimeProvider` is the only enabled input provider; `NtpClient` and any
  other provider are not, and Secure Time Seeding (`UtilizeSslTimeData`) is 0.
  Local and policy values are both read; each present value must comply, and a
  missing, malformed or unreadable value blocks.
- W32Time is Automatic and Running. Continuous discipline comes from
  `VMICTimeProvider`, which runs inside W32Time; the `vmictimesync`
  integration service may also set the clock directly.
- Guest provisioning (`TimeSync` item) enforces this. It refuses, before any
  write, a policy or provider it cannot repair. It records a guest-side
  pending-activation marker before changing anything; the marker has a
  volatile per-boot subkey. Provisioning always reboots each guest after
  setup, verifies, then clears the marker before the clean checkpoint.
- Every clock sample reads the registry state and the marker; plan, apply and
  pre-traffic block on any deviation or on any marker still present. The
  plan, apply setup and pre-traffic setup also confirm with `w32tm` that the
  running service loaded this configuration and reports
  `VM IC Time Synchronization Provider` as its source. Some builds (seen on
  10.0.26300) print no `UtilizeSslTimeData` line in
  `w32tm /query /configuration`; only then, the same guest operation reads
  `W32Time\Config\UtilizeSslTimeData` from the registry and accepts it only
  if it is a readable DWORD 0, otherwise it blocks. That value is registry
  state, not proof the running service loaded it; the required reboot after
  a change covers activation. The runtime evidence
  records which was used (`utilizeSslTimeDataSource`: `w32tm` or
  `registry`). The plan records this
  evidence as `guestTimeSource` and requires W32Time Automatic and Running.
- A guest changed outside a completed provisioning run, or restored from a
  checkpoint taken before the change, is blocked until it is rebooted,
  verified and its marker cleared.

## Legacy operator procedure (not part of the planned workflow)

Run clock alignment as a separate, operator-approved step after guest setup
and reboots. Choose an evidence directory and a tolerance appropriate to the
scenario; no tolerance is selected by this example. Generate and inspect the
all-VM plan and retain its printed SHA-256. Apply requires the exact plan, hash
and tolerance and a new evidence path; the pre-traffic check uses its own
separate evidence path. Any status other than `Ready`, including an unknown
result, blocks traffic.

```powershell
$plan = 'C:\ctsReliability\clock-alignment\clock-plan.json'
$evidence = 'C:\ctsReliability\clock-alignment\clock-apply.json'
$toleranceMs = [int](Read-Host 'Enter the operator-approved tolerance in milliseconds (no default)')
.\TestScripts\Reliability\Set-CtsGuestClock.ps1 -ToleranceMilliseconds $toleranceMs -PlanPath $plan
# Review the plan and explicitly approve its printed ApprovalSha256 and tolerance.
.\TestScripts\Reliability\Set-CtsGuestClock.ps1 -ToleranceMilliseconds $toleranceMs -PlanPath $plan `
    -ApprovedPlanSha256 '<approved-sha256>' -Apply -EvidencePath $evidence
.\TestScripts\Reliability\Set-CtsGuestClock.ps1 -ToleranceMilliseconds $toleranceMs -PlanPath $plan `
    -ApprovedPlanSha256 '<approved-sha256>' -PreTrafficCheck `
    -EvidencePath 'C:\ctsReliability\clock-alignment\clock-pretraffic.json'
```