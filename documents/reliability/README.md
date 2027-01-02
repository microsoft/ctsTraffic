# Windows Networking Reliability Test Plan

Status: **Draft**. This document set defines the plan and run-record contract;
it is not yet an executable VM orchestration runbook.

## Purpose

Build reliable infrastructure that can set up, run and verify any user-defined
reliability scenario that follows the versioned scenario schema (implemented
offline in S3/S4/S5/S6/S7/S9a/S9b; minimal generic runner S16 done, rest pending), for
the Windows networking stack using ctsTraffic. The project does not author or
hard-code scenarios: scenario design happens after the infrastructure is
reliable. Each run must identify its topology, workload, verifier
configuration, duration, fault model, optional pass/fail criteria, and
collected artifacts so that results can be reproduced and compared. The lab is
not final hardware, so no baselines or thresholds are calibrated now; without
scenario-supplied thresholds a run reports `collected, complete, no verdict`.

For ctsTraffic's design goals and component contracts, see its
[architecture](../ctsTraffic_Architecture.md).

Current scope, in brief (each item is defined in the linked document):

- **Topology:** two Hyper-V VMs on one Private switch first, then three, up to
  five; see [topologies](topologies.md).
- **Workload:** TCP only (UDP deferred), IOCP duplex first, VMs always
  deployed dual-stack (IPv4 + IPv6 + link-local; address counts per scenario),
  ctsTraffic verification mode per goal; see
  [goals and scenarios](goals-and-scenarios.md).
- **Control and firewall:** PowerShell Direct and WinRM are both evaluated;
  guest firewalls stay enabled with rules scoped only by protocol/port and
  local/remote IP addresses; see
  [remote control and firewall](remote-control-and-firewall.md).
- **Out of initial scope:** custom drivers and bare-metal runs.

## Test promises

| Goal | Customer promise | Evidence |
| --- | --- | --- |
| 1 — Repeatable workload reliability | For a declared IO pattern and configuration, socket applications complete the expected work reliably and consistently. | Instrumented correctness runs plus separate uninstrumented, fixed-duration work and memory observations. |
| 2 — Stress recovery | After resource pressure or connectivity/protocol faults, systems do not bugcheck and return to a healthy, usable state. | Stress-run evidence, host/guest health, and a post-stress verification workload. |
| 3 — Control-path configuration reliability | IP-address, route, and neighbor-entry changes on test links do not fail connections when the path remains usable; if a change breaks connectivity, retries and recovery meet the scenario contract. | Before/after configuration state, operation results, connection failures/retries, traffic stalls, recovery, system/verifier health, and post-churn verification. |

## Documents

Each topic has one authoritative document. Other documents summarize and link
to it; if they disagree, the authoritative document wins and the summary must
be corrected.

**Where we left off: [HANDOFF-amd64](HANDOFF-amd64.md)** (slice status, resume
checklist, safety and process rules, carry-forward ledger, and the work that
must be done on an ARM64 device). The frozen slice contract (S0-S17) is
[design/plan-reconciled.md](design/plan-reconciled.md). Then
**[STATUS](STATUS.md)** for the current state and next steps. AI agents: see
[AGENTS](AGENTS.md). Read only the documents the task needs.

| Topic | Authoritative document | Read for |
| --- | --- | --- |
| Where we left off, resume checklist, ARM64-only work, carry-forward ledger | [HANDOFF-amd64](HANDOFF-amd64.md) | First read on a new machine |
| Frozen slice contract (S0-S17) and amendments | [Reconciled contract](design/plan-reconciled.md) | Changing or reviewing any slice |
| Current state, lab, approvals, blockers, next steps | [STATUS](STATUS.md) | Every session |
| Goals, promises, scenario families (examples and later catalog), IO models, address families, verification mode, CSV policy, fault types, optional-criteria matrix | [Goals and scenario catalog](goals-and-scenarios.md) | Designing or judging any scenario |
| Run inputs, phase steps, and result bundle for any run | [Run lifecycle](run-lifecycle.md) | Runner design, result bundles |
| Operator commands for the live smoke runner (config, enrollment, envelopes, phases) | [Scenario runner](scenario-runner.md) | Running a smoke scenario |
| Build order, gates, phase measurement IDs (SET/EXE/CLN) | [End-to-end readiness plan](end-to-end-readiness-plan.md) | Choosing the next phase, gate checks |
| Guest clock alignment requirements and operator procedure | [Clock alignment](deliverables/clock-alignment.md) | Clock script work or lab use; current 1000 ms baseline versus legacy apply |
| Test-NIC IPv4/IPv6 setup, external isolation rules and operator procedure | [Test network](deliverables/test-network.md) | Address setup, isolation evidence, pilot per family |
| Network layout, addressing, external isolation, churn scope | [Initial topology](topologies.md) | Addressing, IPv4/IPv6, Goal 3 |
| Leak detection method | [Leak detection workflow](leak-detection.md) | G1B measurement and analysis |
| Crash dumps, hang detection, debugger, failure buckets | [Crash capture and triage](crash-capture-and-triage.md) | Crash handling, triage |
| Application Verifier and Driver Verifier settings | [Verifier profiles](verifier-profiles.md) | Goals 1A, 2, 3 |
| Debugger and Application Verifier package: host cache and guest install | [Debugging tools](debugging-tools.md) | Debugger setup |
| Host-to-guest control channels, unattended run rules, guest firewall | [Remote control and firewall](remote-control-and-firewall.md) | Transport or firewall changes |
| Values chosen for the lab: host paths, guest image, VM shape, management path, credential source | [Lab configuration](lab-configuration.md) | Lab setup or provisioning |
| Lab tooling tests: why they exist, how to run them, what each file proves | [Reliability tooling tests](tooling-tests.md) | Writing or running tests |
| Scenario and device record formats | [Scenario template](scenario-template.md), [device profile template](device-profile-template.md) | Writing a new scenario |
| Example scenario fixture (infrastructure proof only) and finite-pilot commands | [G1B-CLEAN-BASELINE](scenarios/goal1b-clean-baseline.md) | G1B example runner, pilot approval |
| Cross-cutting open decisions | This README ([open decisions](#open-decisions)); topic-specific open items stay in their own documents | Planning |
| Dated implementation and pilot records (historical) | [Readiness log](history/readiness-log-2026-11.md), [tooling results](history/tooling-results.md) | Provenance of a specific run or result only |

## First day on a different host

1. Read [STATUS](STATUS.md), then [lab configuration](lab-configuration.md).
   The lab root is a parameter, not a constant: `C:\ctsReliability` on the
   current ARM64 host and `D:\ctsReliability` on the earlier AMD64 host. Use
   `-LabDefinitionPath` explicitly; `lab.local.json` holds host-specific
   values.
2. Select the architecture (`amd64` or `arm64`) for the ISO, golden image,
   debugger package and ctsTraffic binary; it is a parameter, never inferred.
3. The example fixtures (G1B clean baseline and one other traffic shape) are
   the only scenarios that apply, and only to prove the infrastructure; see the
   [completion roadmap](completion-roadmap.md).
4. Artifacts recorded under `%TEMP%` or in local copies (for example
   `ctsarm64-*` result folders, `lab.3vm.json`) are local to the ARM64 host and
   are not reproducible from the repository.
5. Approval gates still apply under `--allow-all` / `--autopilot`; those flags
   only suppress prompts for ordinary tool use.

## Planning guardrails

- A run definition is a versioned input; do not compare runs with different
  workload, topology, verifier, IP family, IO model, or OS/driver configuration
  as if they were equivalent.
- Preserve separate results for verifier-enabled diagnostics and
  verifier-disabled work-over-time measurements.
- Record injected faults and expected outcomes explicitly. Do not treat
  expected connection teardown as a system-health failure, or suppress
  unexplained errors as expected.
- Preserve raw logs and measurements alongside summaries. A summary must link
  to the run configuration and collected artifacts.
- Mandatory infrastructure and safety incidents (bugcheck, unexpected reboot,
  monitoring loss, incomplete evidence, isolation breach) are always reported
  and stop the run; workload pass/fail exists only if a scenario supplies
  criteria. See [run outcomes](goals-and-scenarios.md#run-outcomes-mandatory-incidents-versus-optional-verdicts).
  Verifier findings, incomplete cleanup, and a failed post-stress health check
  are triaged as incidents, not successful runs.
- Do not enable verifiers or inject faults on a shared or production system;
  run only on explicitly assigned, recoverable test VMs.
- Treat the Hyper-V host as part of the test environment. Record its build
  (including Insider/pre-release builds), architecture, and load; a host
  failure or host-side noise is a lab issue, not a guest product failure.
  Do not run verifier or stress campaigns on a host that is also someone's
  primary workstation without accepting that risk explicitly.
- Every test VM always writes a complete memory dump on bugcheck; see
  [crash capture and triage](crash-capture-and-triage.md).

## Open decisions

Before turning this plan into an executable runbook, confirm:

1. Remote control channel: result of the PowerShell Direct versus WinRM
   evaluation in [remote control and firewall](remote-control-and-firewall.md).
2. Per-system load-sizing signals and safe resource envelope (mandatory
   safety bounds) for later configurations. Work-rate tolerance and leak-analysis thresholds are
   optional scenario-supplied inputs for later use on final hardware (see
   [leak detection](leak-detection.md)); nothing is calibrated or approved now.
3. Exact settings for each [verifier profile](verifier-profiles.md), reboot
   policy, fault-injection boundaries, and recovery/reset policy for Goal 2.
4. IO model coverage/priority and the post-stress verification workload.
   UDP is deferred until the TCP workflow works end to end.
5. Control-path operation counts/rates, per-scenario requirements for existing
   versus replacement connections after recovery, and the allowed rare-stall
   threshold.
6. Whether a campaign opts in to an attached KDNET debugger.

Resolved for the first lab and recorded in
[lab configuration](lab-configuration.md) or the owning topic document:
test addressing ([topologies](topologies.md#address-and-adapter-inventory)),
WinRM authentication and credential source, pool-tag tool
([leak detection](leak-detection.md#scope-and-preconditions)), hang timeout
([crash capture](crash-capture-and-triage.md#hang-detection)), and guest
image and build.
