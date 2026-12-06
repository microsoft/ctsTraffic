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
  new plan file and prints its SHA-256.
- **Apply (`-Apply`).** Needs the plan, the approved SHA-256 and a new
  evidence (journal) path. It changes only guests: test-NIC addresses for
  the selected family, and the guest RRAS remediation (GR1) if the plan
  contains it. It then verifies readiness, isolation and reachability.
- **Verify (`-Verify`, read-only).** Checks isolation, readiness, TCP 5985
  to each guest management address, and test-link reachability in both
  directions. It writes new evidence.

Plan, journal and evidence files are always created new; nothing is
overwritten. A non-`Ready` apply or verify throws. Running the tool needs
Hyper-V Administrators, not host elevation.

Both families are configured on the test NICs. Each run uses one family.
Applying a family never touches the other family's addresses.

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
- **V1-V6 (after apply and in verify):**
  - each planned address is present exactly once, Preferred, with the planned
    prefix
  - no other routable address of the family on test NICs
  - the on-link route
  - firewall compliance
  - (IPv6) Neighbor Discovery inbound rules
  - (verify) TCP 5985 to each management address
- **Reachability (RCH), both directions:**
  - the route lookup selects the test NIC and the planned source
  - an echo to the peer succeeds
  - the peer's neighbor entry is on the test NIC

A route lookup failure is `NoRoute` only when it exactly matches a no-match
pattern captured in the lab (L0), including the CIM `MessageId`; any other
failure makes G3 and RCH report `InsufficientEvidence`.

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

## Operator procedure (per family)

1. Provision (or re-provision) the guests so G5-Cfg passes.
2. `Set-CtsTestNetwork.ps1 -AddressFamily IPv4 -PlanPath <new plan>`.
   Review the plan, including `HostInformation`, and approve its SHA-256.
3. `Set-CtsTestNetwork.ps1 -AddressFamily IPv4 -Apply -PlanPath <plan>
   -ApprovedPlanSha256 <hash> -EvidencePath <new journal>`.
4. `Set-CtsTestNetwork.ps1 -AddressFamily IPv4 -Verify -EvidencePath <new
   file>` until `Ready`.
5. Run the pilot. Its review repeats isolation, readiness and reachability
   for the pilot's link immediately before any ctsTraffic start. The client
   binds to its planned source address (`-Bind`).
6. After the run, verify again with a new evidence path, and keep the
   evidence with the run.
7. Repeat for IPv6.
