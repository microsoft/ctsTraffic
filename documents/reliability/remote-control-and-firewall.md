# Remote Control Channels and Guest Firewall

Status: **Draft**. This is the authoritative document for how the host controls
test guests and how guest firewalls are configured for test traffic. Other
documents summarize and link here.

## Decision: evaluate both channels on real work

Both PowerShell Direct and PowerShell Remoting over WinRM will be implemented
and compared on the operations the runbook actually performs. Neither is
chosen in advance. The evaluation may select one channel, or keep both with a
documented split of responsibilities.

The lab tooling must call guest operations through one small transport layer,
not through `-VMName` or `-ComputerName` directly. The scenario chooses the
channel with a single input (`PowerShellDirect` or `WinRM`). The minimum
operations are:

- Open a session, and re-open it after a guest reboot.
- Run a command and return its output, errors, and exit status.
- Copy files to the guest and collect files from the guest.
- Start a long-running process, check it, and stop it.
- Close the session.

Each call records the channel, target, start/end time, duration, result, and
error text in the run log.

## Known properties

| Property | PowerShell Direct | WinRM |
| --- | --- | --- |
| Transport | VMBus (`New-PSSession -VMName`); no guest network needed | TCP 5985/5986 over a guest network adapter |
| Network and firewall setup | None | Management vNIC, address, WinRM listener, firewall rule, host client trust (TrustedHosts or HTTPS certificate) |
| Reachability during network faults | Unaffected by test or management NIC state | Depends on the management NIC staying up and isolated from faults |
| Scope | Hyper-V guests on the local host only | Any reachable host: multi-host labs and bare metal |
| Credentials | Guest administrator credential on every connection | Depends on authentication mode; domain or local accounts |
| After guest reboot | Session is lost; reconnect once the guest is up | Session is lost; reconnect once the network and WinRM are up |
| Effect on the system under test | Uses VMBus, not the guest TCP/IP stack | Adds management traffic through the guest TCP/IP stack under test |
| File copy | `Copy-Item -ToSession/-FromSession` over VMBus | `Copy-Item -ToSession/-FromSession` over WinRM |

The comparison also reviewed the separate WESP networking project. That
project has no remote-control code; it copies files into each VM and runs
scripts interactively. Its useful lessons are reflected in the
[unattended run rules](#unattended-run-rules) and the
[firewall policy](#guest-firewall-policy).

## Required lab support for the evaluation

To compare both channels, the first lab includes:

- A management vNIC on each guest connected to a dedicated management switch,
  with static addresses, separate from every test switch. The management
  switch and its addresses are recorded in
  [lab configuration](lab-configuration.md#management-path).
- A WinRM listener in each guest, with its inbound firewall rule scoped to the
  management adapter only.
- A guest administrator credential for PowerShell Direct, and the selected
  WinRM authentication mode.

Credentials are supplied at run time from the source recorded in
[lab configuration](lab-configuration.md#remote-control). They never appear in
command lines, scripts in the repo, or
run artifacts. Any host-side change made for WinRM, such as TrustedHosts, is a
declared setup mutation and is recorded in the setup log.

## Evaluation use cases

Run each case with each channel on the two-VM lab, repeating it enough times
to see failures and timing variation. Record the measurements listed.
RC-07 through RC-09 need network faults and a verifier profile. They are
deferred until Goal 2 tooling exists and must be completed before the first
Goal 2 run; see Phase 3B of the
[readiness plan](end-to-end-readiness-plan.md).

| ID | Use case | Measurements |
| --- | --- | --- |
| RC-01 | Bootstrap a new guest: first connection, configure static IPs, firewall rules, crash capture | Steps needing console or manual action; success; elapsed time |
| RC-02 | Stage tools: copy ctsTraffic, scripts, and support tools to every guest | Throughput, elapsed time, hash verification result |
| RC-03 | Launch the ctsTraffic server and client with redirected output and a coordinated start | Start-time skew between guests; success; elapsed time |
| RC-04 | Monitor during a long run: periodic status and counter polling | Polling success rate, call latency, management traffic on the guest |
| RC-05 | Collect artifacts: CSVs, logs, counter files, pool snapshots, and a large dump-size file | Throughput, elapsed time, completeness |
| RC-06 | Reconnect after a guest reboot, including a verifier-enable reboot | Time until the channel is usable; failures before then |
| RC-07 | Control during host link-loss faults on test links | Whether control continues; errors |
| RC-08 | Control during guest adapter-lifecycle faults on test links | Whether control continues; errors; no effect on the management path |
| RC-09 | Control while the guest runs the low-resource verifier profile | Session failures, latency, timeouts |
| RC-10 | Hang probe used by [crash capture and triage](crash-capture-and-triage.md) | False positive/negative results; probe latency |
| RC-11 | Operate on all guests concurrently | Success; elapsed time compared with sequential operation |

Also record the operator setup effort, credential handling, and any guest or
host change each channel required.

## Interim two-guest evaluation

The 2026-11-26/27 UTC checks below are **partial**. They used the ARM64 lab
and benign helpers, not a ctsTraffic workload. No channel has been selected
and the Phase 3B exit gate remains open. Evidence paths are under the lab
host's `C:\ctsReliability\lab`; they are not repository files.

| Check | Observation | Evidence directory |
| --- | --- | --- |
| Sessions and small files | Three Direct collections and three WinRM upload/collection trials per guest succeeded with matching hashes. Both channels propagated a synthetic process exit and remote error on each guest. | `remote-eval-20261127T001331Z`, `winrm-eval-20261127T004135Z` |
| Concurrent queries | Three sequential and three concurrent two-guest query trials succeeded per channel. These are short, differently timed samples, not a long-run comparison. | `remote-concurrency-20261127T001922Z`, `winrm-eval-20261127T004135Z` |
| Reboot recovery | Both channels reconnected after one ordinary reboot per guest. Guest A's first successful post-boot queries finished about 27 s (Direct) and 32 s (WinRM) after the request; guest B's recorded checks finished about 31 s for each. | `reboot-eval-20261127T005026Z` |
| Process control | Two benign-helper trials per channel per guest started, were checked three times, stopped by signal, exited with code 0, and had output collected. All recorded helper PIDs had exited. | `process-eval-corrected-20261127T010433Z` |
| Management traffic | In two short five-poll windows per guest, WinRM recorded 104,691-105,367 bytes received and 62,903-67,542 bytes sent on the guest management adapter. Idle and Direct windows recorded zero bytes. Sessions were opened before the measured windows; background traffic is included. | `management-traffic-eval-20261127T011619Z` |
| Artifact collection | A 32 MiB random fixture was staged by Direct and collected once per guest over each channel, with size and SHA-256 verified. Direct collection took 3.08-3.63 s and WinRM 22.08-22.38 s. This is not a dump-size test. | `artifact-transfer-eval-20261127T012012Z` |

The first guest A reboot evaluation falsely reported a timeout because its
one-off command converted a UTC time to a timezone-less string and reparsed
it as local time. The original logs and corrected analysis are both retained;
the first successful query's returned boot time was not retained per attempt.
The first helper evaluation did not retain the process handle and could not
reliably read exit codes. The corrected repeat retained the handle and
captured all eight exit codes.

Host WinRM was changed from Disabled/Stopped to Manual/Running, and the empty
TrustedHosts value was set to the two guest management addresses. Starting the
service activated an existing wildcard HTTP listener on port 5985; the
built-in inbound WinRM rules were disabled, but other firewall rules may
affect exposure. These approved changes remain in place and are recorded in
`winrm-setup-20261127T003655Z`.

Remaining work includes the actual coordinated ctsTraffic launch, long-run
monitoring and its network impact, dump-size and remaining artifact types,
repeated reboot recovery, and hang-probe false-positive/negative evaluation.
RC-07 through RC-09 remain deferred. Guest B's Windows Update service changed
from Disabled to Manual under LocalSystem. On 2026-11-27 UTC, its startup type
was restored to Disabled while stopped; both channels verified the service and
`NoAutoUpdate=1` after a short interval. The cause remains unknown, so
recurrence must be checked during preflight. Evidence is in
`guest-b-update-remediation-20261127T013331Z`. The Defender Tamper Protection
findings recorded then are superseded: provisioning now leaves real-time
protection on and requires lab Defender exclusions instead
([lab configuration](lab-configuration.md)). The checks above do not authorize
a workload.

On 2026-11-29, read-only snapshots and live queries found the service Manual
and stopped on both guests, with `NoAutoUpdate=1`. System event 7040 records
Disabled-to-demand-start changes under LocalSystem at `06:16:34Z` on guest A
and `06:16:03Z` on guest B. The initiating cause remains unknown, and no
remediation was made in this investigation. This drift remains a preflight
blocker.

Both services were subsequently restored to Disabled while stopped; an
independent later query confirmed Disabled, Stopped and `NoAutoUpdate=1`.
Evidence is in `update-drift-remediation-20261129T205857Z`. The cause remains
unknown, so recurrence still requires monitoring and preflight checks.

Superseded 2026-12-08: the OS returns the service to Manual after every boot,
so provisioning no longer disables it. Automatic updates are now turned off by
policy and the service stays Manual ([lab configuration](lab-configuration.md)).

## Selection criteria

Choose per operation, in this order:

1. **Correctness:** completes the operation reliably in every tested condition.
2. **Isolation:** does not depend on, or add load to, the networking paths
   under test during measured or faulted periods.
3. **Recovery:** reconnects predictably after reboots and faults.
4. **Reach:** supports the planned multi-host and bare-metal extensions.
5. **Cost:** setup effort and elapsed time.

Until RC-07 through RC-09 are complete, operations during network faults and
hang probes use PowerShell Direct, because they must not depend on any guest
network path.

G1B work-over-time measurements always record which channel performed polling
during the measured interval, so runs using different channels are not
compared as equivalent.

Record the outcome and supporting data in this document. The outcome closes
the remote-control item in the [open decisions](README.md#open-decisions).

## Unattended run rules

These rules apply to either channel:

- Never pause for input. Scripts used in runs must not call `Read-Host`,
  `ReadKey`, `pause`, or show prompts. A failure records its error and
  returns a non-zero result.
- Start ctsTraffic and helpers with separate standard output and standard
  error files per process, for example with `Start-Process
  -RedirectStandardOutput -RedirectStandardError -PassThru`. Keep these files
  as run evidence.
- Record every process exit code. On normal completion ctsTraffic returns the
  sum of network and protocol errors, capped at `MAXINT`; early failures can
  return other error codes.
- Stop processes by the documented clean shutdown path first. Use forced
  termination only after a timeout, and record it as a cleanup finding.
- Setup and cleanup never delete previous run output or evidence. Each run
  writes to a new run directory.

### Loss of monitoring or control

Approved by Keith Horton on 2026-12-15. The finite pilot and unattended
scenario automation must not depend on an attending operator or backup.
Pre-run authorization remains required; no person is expected to intervene
while the scripts run.

- Persist a run/attempt record before any possible launch. A host supervisor
  independent of blocking coordinator operations owns the monotonic decision
  and evidence-wait deadlines. Loss of required monitoring, control, or
  process identity immediately inhibits further launches.
- Automatically request stop only through the approved, identity-bound path
  for run-owned processes. A guest guardian's heartbeat-loss behavior is a
  separate backstop when host control is unavailable. A stop request, closed
  session, elapsed timeout, or loss of telemetry is not proof of exit.
- If exit cannot be confirmed, record `Unknown` (or `StopUnknown` for a stop
  outcome). Keep a durable block on new launches, including after a runner
  restart or a different run ID. Missing, unreadable, or unpersisted state
  must not be interpreted as permission to dispatch. Do not retry an uncertain
  launch or stop, kill by process name, reboot a guest, or restore a checkpoint.
- Preserve all safely reachable evidence for offline analysis: identity,
  launch and stop receipts, last observations, timestamps, errors, and partial
  artifacts. Record what could not be collected and end closeout waiting at
  its deadline. Failure to reach a guest does not prove that it stopped or
  justify ordinary artifact collection from unsettled workers. Later
  reconciliation and release of the block require positive evidence and
  separate authorization.

These are required behaviors, not claims about the existing runner.
Implementation and rehearsal must demonstrate that blocked coordinator calls
cannot prevent the supervisor from inhibiting launches and retaining available
host evidence. No policy can guarantee process exit or complete guest
evidence if both control paths are lost.

## Guest firewall policy

Keep Windows Firewall enabled on every guest. Disabling it changes the packet
path and is not a customer configuration. Add only the rules the scenario
needs.

Network adapters on isolated Private or Internal switches typically have no
identified network and get the Public firewall profile. Rules must apply to
that profile, scoped tightly as described below.

### Rules

All lab rules belong to one rule group, `ctsTraffic Reliability`, so they can
be listed, verified, and removed together.

| Rule | Direction | Scope | Purpose |
| --- | --- | --- | --- |
| ctsTraffic TCP | Inbound, allow | Protocol TCP; local ports from the scenario; local test IP addresses; remote test IP subnets | Server listeners |
| ctsTraffic UDP (deferred) | Inbound, allow | Protocol UDP; scenario ports; local test IP addresses; remote test IP subnets | Added with UDP scenarios |
| ICMPv4 echo | Inbound, allow | Echo request; local and remote test IPv4 addresses/subnets | Reachability checks |
| ICMPv6 echo | Inbound, allow | Echo request; local and remote test IPv6 addresses/subnets | Reachability checks |
| WinRM | Inbound, allow | TCP 5985 or 5986; local management IP addresses; remote management subnet | Only when the WinRM channel is used |

Outbound traffic is allowed by the default policy and needs no rule. IPv6
Neighbor Discovery is covered by the built-in Core Networking rules; verify
those rules are enabled rather than adding new ones.

Firewall rule scope is limited to protocol/port and local/remote IP addresses.
Do not scope rules by executable, package, service, or interface. Direction,
action, profile, and rule-group identity still describe the rule itself; they
must not be used as substitutes for the port/IP scope.

### Setup

1. Read and record each guest's firewall state before any change: profile
   settings per profile, network profile per adapter, and existing rules in
   the `ctsTraffic Reliability` group.
2. Create or update the rules above from the scenario's ports and local/remote
   IP addresses. Record each change as a setup mutation.
3. Verify the effective rules: enabled state, profile, protocol, ports,
   local/remote addresses, and that application, service, and interface
   filters are unrestricted. Then verify reachability on every test link with
   ICMP and a short ctsTraffic connection before the run.

### Cleanup

The firewall rules are part of the retained lab, like the VMs and switches.
Cleanup keeps them and verifies they still match the post-setup state.
Remove the rule group only when the lab is torn down, or when a later scenario
needs different rules; record that removal as a mutation.

### Diagnostics

If a reachability check fails, check the adapter's network profile and the
effective port/IP rule filters first. Firewall drop logging may be enabled
temporarily for diagnosis. Record it as a mutation, and turn it off before
measured runs.
