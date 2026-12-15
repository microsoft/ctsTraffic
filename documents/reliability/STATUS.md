# Reliability Automation Status

Last updated: **2026-12-14**. Current handoff only; dated evidence belongs in
[tooling results](history/tooling-results.md). The
[readiness plan](end-to-end-readiness-plan.md) owns phases and gates.

## Current lab

A **fresh two-VM lab is created, configured and running on the current
AMD64 Hyper-V host**. This is not the earlier reference host. Earlier VM IDs,
checkpoints, snapshots, binary approvals and workload approvals do not apply.

| Item | Current state |
| --- | --- |
| Host lab definition | `D:\ctsReliability\lab.v1.json`; pass it explicitly with `-LabDefinitionPath` to every entry script |
| Host lab storage | `D:\ctsReliability`: ISO, debugger cache, golden image, VM disks/configuration, snapshots and new validation evidence |
| Guest lab directory | `C:\ctsReliability` inside each guest; its backing virtual disk is on host D: |
| Guest image | Windows 11 Pro AMD64 `10.0.26300.9457` |
| VM resources | Each guest: Generation 2, 4 vCPU, static 8 GiB; Secure Boot On |
| Management | Internal `ctsRel-Mgmt`; host `192.168.250.254/24`, A `.1`, B `.2`; PowerShell Direct used for administration |
| Test link | Private `ctsRel-Private-AB`; A `192.168.1.1` / `fd00:1::1`, B `192.168.1.2` / `fd00:1::2` |
| Guest credential | New `ctsadmin` credential stored locally as `ctsReliability/guest`; never record its password here |
| Debugger | Cached Microsoft-signed AMD64 MSI `10.0.29708.1000`; installed during provisioning |
| Ownership | Fresh `D:\ctsReliability\lab\ownership.json`; unrelated VM/switch identities preserved |

| VM | Current VM ID | Recorded `ctsReliability-clean` checkpoint ID |
| --- | --- | --- |
| `ctsRel-A` | `3fdb0afb-69cf-4bbd-833b-a328ae0d0ab6` | `ec8bbac1-9304-4b45-bdde-b9a5d89eeb79` |
| `ctsRel-B` | `a9b62da3-ae29-410e-933f-3ab8d32754cc` | `fdc1cb45-4de6-4605-9060-b8de8a804d38` |

These are identity records, not authorization to restore, replace or crash
either VM.

## Verified on this host

- Official ISO SHA-256 matched the operator-supplied published hash.
- Golden image built successfully, marked read-only and passed `Test-VHD`.
- Existing provisioning script created the two switches and two VMs,
  configured guests, installed the debugger, restarted each guest once,
  verified configuration, and recorded clean checkpoints.
- Fresh read-only guest checks: **19/19 items Compliant on each guest**.
- Provisioning rerun in plan mode: **9 Keep, 0 Create, 0 Drift, 0 Collision**.
- Post-provision snapshot is complete; schema and manifest/hash checks pass.
- IPv4 and IPv6 verification each returned **Ready**, **Isolated**, and
  bidirectional **Reachable**. The isolation claim remains network-layer
  only; accepted host-relay/NAT risks are not proof of total disconnection.
- No ctsTraffic workload, deliberate crash, checkpoint restore, legacy guest
  clock apply, host peer/service configuration change or system-wide trace
  was performed.

Provisioning evidence: `D:\ctsReliability\lab\provision-20261214T222445Z`.
Fresh verification evidence: `D:\ctsReliability\validation\fresh-lab`.
Snapshots are under `D:\ctsReliability\snapshots`; the fresh capture's
timestamp is `20261214T223146Z`.

**After the restart:** Both running VM IDs still matched the ownership
journal. Fresh IPv4 and IPv6 verification each returned `Ready`, `Isolated`
and bidirectionally `Reachable`. The standalone 1000 ms clock baseline
returned `Ready` with no warnings and verified both guest identities.
This was a point-in-time check, not a workload approval. See
[post-restart evidence](history/tooling-results.md#2026-12-14---post-restart-network-and-clock-baseline).

## Blockers and limitations

**Offline AMD64 G1B planner and stop model:** The v2 IPv4 planner supports
host `D:\ctsReliability` and guest `C:\ctsReliability`. The 100-minute
watchdog and bounded stop ladder produce data-only intents. Both planner
versions still report `ExecutionUnsupported`: there is no live adapter,
durable intent consumption, or capture-bound calibration. The final
[mock validation and re-review](history/tooling-results.md#2026-12-15---offline-g1b-planner-and-stop-model)
passed for the pinned code in both PowerShell editions. Agency Review was not
run because the plugin was unavailable. The batch is uncommitted.

**Finite IPv4 pilot: blocked, not authorized.** The operator packet is
`ctsTraffic-ipv4-pilot-draft.md` in the session artifacts. The finite runner
still needs independently reviewed support for separate D: host and C: guest
paths. The candidate binary's provenance and runtime option/default behavior
have not been established for the pinned bytes. Launch also requires a reviewed
bounded live stop and escalation procedure, fresh staging/hash, snapshot,
network and integrated clock evidence, and separate operator approval.
Historical `Ready` evidence does not release a pilot.

**Clock policy changed by operator approval on 2026-12-14.** The current
[read-only baseline](deliverables/clock-alignment.md#validation-only-workflow)
accepts absolute reported guest-to-host offset **<=1000 ms**, without adding
uncertainty. Timing inconsistency/unavailability warns (unavailable is not
aligned); confirmed >1000 ms blocks. Healthy external NTP is not required.
Identity, guest policy, transport and evidence-write failures remain
blocking/Unknown. Legacy apply and claim safety are unchanged.
The read-only implementation and focused offline validation are recorded in
[tooling results](history/tooling-results.md#2026-12-14---clock-baseline-implementation-and-focused-validation).
No live baseline result or workload readiness is claimed by those mocked tests.
The [round-four correction](history/tooling-results.md#2026-12-14---clock-baseline-final-recheck-correction)
closed the remaining evidence defect: a failed final Hyper-V recheck retains
the completed burst and warnings without marking the VM verified or permitting
dispatch. All 205 Clock tests passed in both PowerShell editions. Static
security and Vault passed; no confirmed bug-hunter candidates remain.
Agency Review was not run because its plugin was unavailable. The change is
published at `e306d4e`; the standalone live baseline passed after restart.
The integrated pilot gate has not run on this lab, and there is no workload
authorization.

Earlier 100 ms host-health blocks and relative-clock observations remain
historical in [tooling results](history/tooling-results.md). The tenth relative
observation rejected inconsistent timing without retaining its raw predicate;
neither genuine drift nor a specific cause was established. No new clock write,
resync or host remediation is authorized.

**Offline clock intermittency remains unexplained.** Earlier complete
non-live suites had 1,463 passed, 1 failed, 1 skipped and 25 not run in each
edition. Later Clock-only runs with D: scratch passed 171/171 in each
edition, but these isolated passes do not explain earlier real
`File.Replace` failures. Those earlier runs preceded the current policy change. Diagnostic
artifacts are under `D:\ctsReliability\validation\clock-fix`; an external
source-probe helper has an unresolved diagnostic error-handler finding and
must not be treated as trusted evidence collection. No WPR capture started.
The diagnostic security scan reported no vulnerability candidates; broader
diagnostic SDL/Vault review remained incomplete or blocked, not PASS.

**Path selection needs a usability follow-up.** Scripts currently select the
root through `-LabDefinitionPath`; a consistent `-LabRoot` convenience option
was proposed, not implemented. Omitting the definition still selects the
checked-in C: default. No host `C:\ctsReliability` directory was created.
Process-local temporary paths were redirected to D: for image/provisioning
work. However, the golden-image script does not explicitly plumb DISM
scratch/log parameters: its Windows-managed DISM log was written to
`C:\Windows\Logs\DISM\dism.log`. Do not claim that every OS/tool-managed write
stayed on D:, and do not delete or relocate shared Windows logs.

The G1B planner remains offline/plan-only. Its IPv4 draft preset accepts only
ARM64 and emits a C: host run path, so it cannot plan for this AMD64/D: lab.
The general runner, persistent-server watchdog/stop procedure and calibration
thresholds are unfinished. Insider build expiry must be checked before
unattended multi-day testing.

## Next steps

1. Prepare a short pilot for separate approval: pin the binary and SHA-256,
   exact client/server commands, selected family, and a new run directory.
   Refresh both-family network checks and take a new clock baseline at
   release; do not reuse the saved result or retry an uncertain start.
2. Resolve or explicitly disposition the intermittent atomic-evidence
   failure before relying on unattended clock operations. Any system-wide
   trace needs separate bounded privacy/storage authorization.
3. Implement and validate consistent host-root selection and explicit
   scratch/log routing if approved; preserve the distinction between host
   and guest roots.
4. Continue the [G1B offline runner work](scenarios/goal1b-execution.md):
   approve the proposed watchdog and stop contract, and make the offline
   scenario target this lab's AMD64 guests and D: host root while preserving
   guest C: paths. Calibration requires separately approved live series.

Earlier reference-lab work, including successful finite pilots and crash
capture, remains historical. See [tooling results](history/tooling-results.md)
and [readiness history](history/readiness-log-2026-11.md); the prior STATUS
at source revision `749d3b36800dbf38c15bd58bb09757905a6e59ea` preserves its
older handoff details.
