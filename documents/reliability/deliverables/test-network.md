# Test Network Setup and External Isolation

Status: **Implementation and mocked unit tests present; lab validation
pending** (one no-route pattern captured in L0 on 2026-12-06; other route lookup
failures report `InsufficientEvidence`).
This covers `TestScripts\Reliability\Set-CtsTestNetwork.ps1`, which
implements item 1 of
[IPv4 and IPv6 scripting and execution](../end-to-end-readiness-plan.md#ipv4-and-ipv6-scripting-and-execution)
and the guest-side check of the
[external connectivity boundary](../topologies.md#external-connectivity-boundary).

## What it does

- **Plan (default, read-only).** For one address family, it observes the
  host and every declared lab VM over PowerShell Direct, evaluates the
  isolation rules, and computes the test-NIC address changes. It writes a
  new plan file (schema `ctsReliability.testNetworkPlan/2`) and prints its
  SHA-256.
- **Apply (`-Apply`).** Needs the plan, the approved SHA-256 and a new
  evidence (journal) path. Running a family needs that family's approved
  plan hash; there is no apply without it. It changes only guests: test-NIC
  addresses for the selected family, and the guest RRAS remediation (GR1) if
  the plan contains it. It then verifies readiness, isolation and
  reachability.
- **Verify (`-Verify`, read-only).** Checks isolation, readiness, TCP 5985
  to each guest management address, and test-link reachability in both
  directions. It writes new evidence. `-AddressFamily Both` is valid only
  here (see [Verify evidence](#verify-evidence)).
- **`-Mesh` (apply and verify).** Reachability pairs address k with address k
  by default (diagonal). `-Mesh` checks every source address against every
  peer address. The 1024-pair cap and the 1800-second deadline are
  infrastructure safety limits, not scenario thresholds (see
  [Reachability](#apply-preconditions-and-readiness)).

Plan, journal and evidence files are always created new; nothing is
overwritten. A non-`Ready` apply or verify throws. Running the tool needs
Hyper-V Administrators, not host elevation.

Both families are always configured on the test NICs (dual-stack deployment is
required). Plan and apply handle one family per invocation, and applying a
family never touches the other family's addresses; that is a tool safety
boundary, not a statement that a lab or a scenario run is single-family. A
dual-stack run applies once per family, each journal recorded separately, and
may verify both families in one evidence file with `-Verify -AddressFamily
Both`; the scenario template declares address counts. Address count,
link-local handling and the link model are in
[topologies](../topologies.md#link-and-address-model-decisions-owner-2026-12-28).

## Claim and accepted risk

The check establishes, from guest configuration and Hyper-V switch
configuration:

- **No guest-configured route to off-lab destinations.** Learned
  configuration is disabled, so no such route can be learned between
  checks.
- **No layer-2 extension of a lab segment** (H1, H2, H5).

It does **not** establish the following. Both are accepted host-trust risk
(see [topologies](../topologies.md#external-connectivity-boundary)):

- **No host application relays traffic.** The host port proxy (H7) is one
  such relay, and is covered by the accepted application-relay risk.
- **No host-mediated network-layer path exists.** A host with forwarding
  enabled could answer for an in-subnet management address through proxy
  ARP, then forward or NAT the traffic.

Accepting the port proxy does **not** mean that host forwarding, NAT or
RRAS are harmless. They are accepted host-trust risk in their own right.
The tool records them as information (H4, H6, H8, H9) so the evidence
shows whether they were present.

**The host is never changed.** The tool changes only guests. Blocking host
findings name the configuration that an operator must fix by hand.

## Assumptions

- **Trusted writers.** Only the operator, provisioning and this tooling
  reconfigure the guests, the lab switches and the host.
- **No concurrent changes.** Nothing reconfigures the lab while a check or
  run is in progress.
- **Point in time.** Every check is a snapshot. Checks repeat in each
  apply, each verify, the pilot review immediately before ctsTraffic
  starts, and the post-run verify. Nothing monitors the lab during a run.

## Rules

Findings carry stable rule IDs. A blocking rule that could not be observed
gives `InsufficientEvidence`. Isolation status is `Isolated`, `Blocked`,
`InsufficientEvidence`, or, in a plan only, `RemediationPlanned` (the only
open item is a planned GR1).

### Guest rules (every declared VM, both families, every run)

| Rule | Requirement |
| --- | --- |
| G1-Adapter | Every adapter that is Up with a connected IP interface, or has a routable address, maps by MAC to one declared NIC |
| G1-Tunnel | No enabled transition or tunnel interface (Teredo, ISATAP, 6to4, IP-HTTPS) |
| G2 | Routes in the active and persistent stores are only: the exact declared on-link prefixes, own-address host routes, broadcast, multicast and link-local. No next-hop routes, no default route, no wider on-link route |
| G3 | The stack's route lookup for `192.0.2.1` and `2001:db8::1` finds no route |
| G4 | Forwarding and Advertising disabled on every interface |
| G5-DHCP, G5-RA, G5-Temp, G5-DNS | No DHCP-origin, router-advertisement-origin or temporary addresses, no RA routes, no DNS servers (the Windows `fec0:0:0:ffff::1-3` defaults are ignored) |
| G5-Cfg | Provisioning's interface learning settings: IPv4 DHCP and RouterDiscovery off on every NIC; on test NICs IPv6 RouterDiscovery, Dhcp, ManagedAddressConfiguration and OtherStatefulConfiguration off. Fixed by provisioning, not by this tool |
| G6 | Management NIC: only its declared IPv4 address, IPv6 unbound, no gateway |
| G7 | RemoteAccess is Stopped and Disabled. G7-Transitional: RemoteAccess or a dependent in a pending or paused state blocks with no remediation |
| G8 | The existing guest firewall compliance check passes |

### Cross-link gates (I6, `Test-CtsExternalIsolation`)

| Gate | Check |
| --- | --- |
| I6-Fwd | Not a separate finding: it is G4 plus G5 (forwarding, advertising and router discovery disabled), reported under those rule names |
| I6-Route | The route lookup toward probe addresses on a link the VM is not attached to finds no route; toward an attached link it selects only that link's NICs and is on-link (no next hop). An unrecognized lookup failure is `InsufficientEvidence` |
| I6-Active | Echo probes (the .NET ping API, returning an `IPStatus` value, not localized text) toward non-attached-link addresses. **Corroboration only**: a reply fails the check, but a missing reply never proves isolation; no usable echo result is `InsufficientEvidence` |
| I6-Mgmt | Static: no enabled inbound allow rule (`ActiveStore`), generated or pre-existing, admits a test port from the management range; and the Domain, Private and Public profiles (`ActiveStore`) are each enabled, block inbound by default and have no disabled interface aliases. Unobserved rules, or unobserved, missing or ambiguous profiles, are `InsufficientEvidence`; a rule value that cannot be parsed counts as admitting. Management TCP 5985 evidence is separate (see Verify) |

**Lab guest prep for I6-Mgmt.** Rule scoping by program, service or package is
not an exemption. Before verification, disable the stock Windows inbound allow
rules with an `Any` or keyword local port (for example `CoreNet-IPHTTPS-In`) in
each lab guest; the gate flags them. It also flags any other rule that admits a
test port from the management range.

### Hyper-V and host rules (read-only)

| Rule | Check | Severity |
| --- | --- | --- |
| H1 | Lab switches have the declared type, none is External, none is bound to a physical adapter | Block |
| H2 | Only declared adapters are on lab switches | Block |
| H3 | Management host vNIC address (for example, ICS re-addressing) | Information |
| H4 | Host forwarding on the management vNIC | Information |
| H5 | Network bridge bound to the management vNIC | Block |
| H6 | Host NAT overlapping a lab prefix | Information |
| H7 | Host PortProxy entries | Information |
| H8 | Host RemoteAccess status and startup configuration | Information |
| H9 | Host published routes, or a route on the management vNIC wider than the management subnet | Information |

A query error in an information rule is recorded as `Unavailable` and does
not change the status.

### Apply preconditions and readiness

- **P1-P5 (block before any change):**
  - NIC identity (MAC, VM, switch, name)
  - a duplicate planned address
  - IPv4 DHCP enabled or IPv6 unbound on a test NIC
  - a DHCP- or RA-origin address
  - drift between plan and apply

  A missing planned address is a planned add; an extra manual address of the
  selected family is a planned remove.
- **V1-V6 (after apply and in verify; per test NIC and family, for every
  planned address):**
  - V1: each planned address is present exactly once in the lab, Preferred,
    with the planned prefix
  - V2: no other routable address of the family on the test NIC
  - V3: the on-link route of each planned prefix
  - V4: firewall compliance
  - V5: (IPv6) Neighbor Discovery inbound rules
  - V6: (IPv6) a Preferred link-local address, its on-link `fe80::/64` route
    and no link-local route through a next hop

  TCP 5985 to each management address is separate management evidence in
  verify, not a V rule; an unreachable management address makes the verify
  status `Blocked`.
- **Reachability (RCH), both directions:**
  - the route lookup selects the test NIC and the planned source, with no
    next hop
  - an echo to the peer succeeds
  - the peer's neighbor entry is on the test NIC

Pairing is diagonal by default (address k to address k); an address with no
counterpart on the other side is `Unpaired` (evidence, not a failure).
`-Mesh` checks every source with every peer address and is refused before
any guest call when a family would need more than 1024 pairs; no pair
starts after 1800 seconds (`Test-CtsTestNetworkReachability`). Both are
infrastructure safety limits, not scenario thresholds. Each link direction
needs at least one reachable pair; no pair, or only unpaired addresses, is
`InsufficientEvidence`.

**Reach culture gate.** The forced-source echo uses `ping.exe` (full path),
and its wording is only understood for an English UI culture. With another
culture and no parsed reply, `Test-CtsReachResult` reports `Insufficient`
with the culture recorded, not `Failed`.

**I6-Active is corroboration only** (see the cross-link gates above): it uses
the .NET ping API with a locale-independent `IPStatus`, and only adds
evidence to the static I6 checks (routes, firewall, DNS, tunnels).

A route lookup failure is `NoRoute` only when it exactly matches a no-match
pattern captured in the lab (L0), including the CIM `MessageId`; any other
failure makes G3 and RCH report `InsufficientEvidence`.

## Plan, approval binding and guest apply

**Plan schema `ctsReliability.testNetworkPlan/2`.** `Read-CtsApprovedTestNetworkPlan`
rejects any other schema, including `/1`; re-plan. Each address operation
(`New-CtsTestNetworkPlanObject`, `Get-CtsTestNetworkChange`) carries `before`,
`remove` (addresses), `adds[]` (objects with `address` and `prefixLength`) and
`expected`. The planned, `before`, `remove` and `adds[]` lists are sorted
by ordinal key, so the steps do not depend on observation order.

**Hash binding.** The approved SHA-256 is of the plan file bytes. Inside the
file:

- `addressPlanSha256` (from `Lab.ps1`) hashes the canonical address plan: the
  schema, every test address (VM, link, family, address, prefix length, index,
  source) and the link prefixes. It does not include the lab id or the
  host, observations or status.
- `applyPlanSha256` (`Get-CtsApplyPlanSha256`) hashes the host name, `vms`,
  `operations`, `guestSteps` and `addressPlanSha256`. It does **not** hash
  `createdUtc`, `labId`, `addressFamily`, `blockers`, `isolation` or `status`;
  the reader checks the lab id, family and `ApplyRequired` status separately.

Apply refuses unless the file hash matches, both digests are valid and match
the plan content, the lab's current address plan equals `addressPlanSha256`,
and a fresh observation reproduces the same `vms`, `operations`,
`guestSteps`, address plan hash and apply plan hash with no blockers.

**Address caps.** At most 24 IPv4 and 64 IPv6 addresses per test NIC and
family, set in `Lab.ps1` (`$script:CtsAddrLimit`). A larger
`test.addresses` count is `LAB-ADDR-COUNT-RANGE`. The reader's separate
enabled-count cap equals 64 now, so `LAB-ADDR-NOTENABLED` can no longer
fire (`Get-CtsLabAddressCapErrors`). The guest apply script repeats the
24 / 64 limit on each step.

**Optional approval gate (slice S14, closed offline).** `Set-CtsTestNetwork` also accepts
`-ApprovalEnvelope` and `-ApprovalContext`, given together. Omitted, behaviour is
unchanged and the plan-hash binding above is the only gate. Given, a signed,
single-use approval from an enrolled authority must verify against the plan, the
apply plan and its file bytes, the host and the time window, and is consumed in a
ledger file under `<HostLabRoot>\approvals\consumed\` immediately before the first
change; a refusal changes nothing, and an approval consumed by an unknown outcome
is never retried. The `Set-CtsTestNetwork.ps1` wrapper does not pass these
parameters. See [INTERNALS](../../../TestScripts/Reliability/INTERNALS.md#approvalenvelope-s14-approval-gate).

**Guest apply script** (`$script:CtsTestNetworkApplyScript`; one step per call):

- **Hyper-V host guard.** Before any change it runs the host probe and guard
  (`Test-CtsGuestApplyBlockedByHyperVHost`) and returns `Refused` on a
  Hyper-V host or when that cannot be ruled out. There is no override
  switch.
- **Address step validation (nothing changes unless all pass).** The NIC
  is found by MAC and name; its current addresses equal the step's `before`;
  `adds` exists; every added address is canonical text (no brackets, scope,
  prefix or spaces), a unicast non-wildcard address of the right family
  (no loopback, link-local, site-local, multicast, mapped or wildcard), with
  a valid prefix length, inside `192.168.0.0/16` (IPv4) or `fd00::/8` (IPv6);
  no duplicate adds; every removal is an address in `before`; an add that
  shares an address with `before` is allowed only if that address is removed;
  the expected set is not empty, not over the family limit and equals the
  recomputed set. Oversize, duplicate, empty or inconsistent steps are
  `Refused`.
- **Apply and wait.** Removals, then adds in ordinal order, then polling
  until the address set equals `expected` and every expected address is
  `Preferred`. A timeout is `Unknown`. An error after a change is `Unknown`;
  before any change it is `Refused`.
- **GR1 step.** Guarded the same way; see the next section.

**Journal** (`Set-CtsTestNetwork`, `ctsReliability.testNetworkJournal/1`,
created before any change). Record order: `start` (plan path and hashes,
host, family, prior state), then `intent` and `result` for each step (GR1
steps, then address steps, per VM in plan order), then `applied` (written
before the verification reads, with the step outcome status), `verify`,
`final`. A plan refused before any step is `start`, `refused`, `final`. Apply
stops at the first step that does not complete. A `Refused` step before any
completed step leaves the guests unchanged (`Blocked`); any other
non-`Completed` outcome is `Unknown`. The final status is `Ready`,
`Blocked` or `Unknown`.

The guest is not trusted for step results. `Set-CtsTestNetwork` accepts only
the outcomes `Completed`, `Refused` and `Unknown`, compared ordinally; any other
value becomes `Unknown` with the fixed detail "The guest returned an
unrecognized outcome." The returned step `Detail` is escaped and cut to 200
characters (the raw `result` record is still journaled).
`Get-CtsTestNetworkJournalState` returns the `final` status; with no `final`
record it returns `AppliedUnverified` when an `applied` record exists and
`Unknown` otherwise. Consumers treat `AppliedUnverified` like `Unknown` (not
`Ready`).

## Verify evidence

A single family writes `ctsReliability.testNetworkVerify/1`. With
`-AddressFamily Both` (verify only) the evidence is
`ctsReliability.testNetworkVerify/2` with `families` containing `IPv4` and
`IPv6` sections, each with its own `readiness` and `reachability`; the
`isolation`, `management` and `observation` sections are shared. `Ready`
needs isolation `Isolated`, every requested family `Ready` and `Reachable`,
and every management address connected. `-Mesh` with `Both` checks the
1024-pair cap for each family first.

## Guest RRAS remediation (GR1)

If RemoteAccess runs in a guest, or is stopped but not disabled, the plan
includes GR1:

- It lists RemoteAccess and every transitive dependent, with status,
  startup type and delayed start.
- Apply disables RemoteAccess first, then stops running dependents (deepest
  first), then stops RemoteAccess.
- Dependents are stopped, not disabled. A dependent cannot restart a
  disabled RemoteAccess.
- A new dependent or any state drift since the plan blocks before any change.

The prior configuration is journaled for audit only. There is no service
restore path. **To restore a guest, restore its VM checkpoint.** An
interrupted apply is `Unknown`; recover by re-planning or by restoring a
checkpoint. Host RRAS is never changed (H8 is information).

## Addressing

Test addresses follow [topologies](../topologies.md#address-and-adapter-inventory):
`192.168.L.V/24` and `fd00:L::V/64`. The IPv6 prefix is deliberately
`fd00::/8` space without a random global ID (RFC 4193 recommends one). This
is acceptable on isolated private switches; a randomized prefix is needed
only if lab segments are ever joined to another ULA network. The
harness emits IPv6 literals without brackets, for example
`-Target:fd00:1::1`; it does not rely on ctsTraffic accepting brackets.
The primary address is index 0; further derived addresses add 10 to the IPv4
host octet (`192.168.L.(V+10k)`) or insert the index as a hex group in IPv6
(`fd00:L::k:V`), and explicit `test.addresses` overrides are validated in
`Lab.ps1` (`Get-CtsTestAddressPlan`). Caps: 24 IPv4 and 64 IPv6 per NIC and
family (see [Plan, approval binding and guest apply](#plan-approval-binding-and-guest-apply)).

## Operator procedure (per family)

1. Provision (or re-provision) the guests so G5-Cfg passes.
2. `Set-CtsTestNetwork.ps1 -AddressFamily IPv4 -PlanPath <new plan>`.
   Review the plan, including `HostInformation`, and approve its SHA-256.
3. `Set-CtsTestNetwork.ps1 -AddressFamily IPv4 -Apply -PlanPath <plan>
   -ApprovedPlanSha256 <hash> -EvidencePath <new journal>
   -ApprovalEnvelopePath <networkApply envelope> -ScenarioPath <scenario>
   -SnapshotPath <snapshot> -RunId <RunId>`. The envelope, runner config and
   elevation requirements are in the [scenario runner](../scenario-runner.md).
4. `Set-CtsTestNetwork.ps1 -AddressFamily IPv4 -Verify -EvidencePath <new
   file>` until `Ready`. `-AddressFamily Both` verifies both families in one
   evidence file; add `-Mesh` to check every address pair.
5. Run the pilot. Its review repeats isolation, readiness and reachability
   for the pilot's link immediately before any ctsTraffic start. The client
   binds to its planned source address (`-Bind`).
6. After the run, verify again with a new evidence path, and keep the
   evidence with the run.
7. Repeat for IPv6.
