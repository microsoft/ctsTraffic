# Reliability Automation Status

Last updated: **2026-12-05**. Rewrite this file at each handoff; do not append
history here. Dated records go in [history](history/). The
[readiness plan](end-to-end-readiness-plan.md) owns phases and gates.

## Where we are

The finite characterization pilot works end to end on the two-VM lab. The
general G1B scenario runner, acceptance thresholds and full scenario contract
do not exist yet, so no acceptance (pass/fail) run is possible.

## Lab

| Item | Value |
| --- | --- |
| Host | Windows ARM64 Hyper-V host (`DESKTOP-BCUQIHL`) |
| Server VM | `ctsRel-A`, test address `192.168.1.1`, 4 vCPU, 8 GiB |
| Client VM | `ctsRel-B`, test address `192.168.1.2`, 4 vCPU, 8 GiB |
| Guest OS | Windows 11 Pro ARM64 10.0.26300.9457 (golden image) |
| Control | PowerShell Direct; credential target `ctsReliability/guest` |
| Lab root | `C:\ctsReliability` (runs under `runs\pilot-<id>`) |
| Last reference snapshot | `C:\ctsReliability\snapshots\snap-20261130T212824Z-DESKTOP-BCUQIHL` (point in time, not authorization) |
| ctsTraffic binary used | SHA-256 `326FAB9679C5AA9C909CD5D0CD343A92B35AC6ECA0E157B8CCD2264AB68C4D0A` |

## Done

- Lab tooling (`TestScripts/Reliability`): golden image, provisioning, guest
  configuration, port/IP-only firewall rules, snapshot and drift comparison,
  pool-tag capture, debugger cache. See [tooling tests](tooling-tests.md).
- Finite-pilot runner: preflight review, VM-bound pinned workers, coordinated
  server-then-client start, reboot watchers, WER/system-dump collection and
  verified closeout. Internals: [INTERNALS](../../TestScripts/Reliability/INTERNALS.md).
- Pilot 1 (2026-11-30): 451 of 1,024 connections before the 300 s client cap;
  8 server network errors coincide with the cutoff (not proven causal).
- Pilot 2 (2026-11-30): 1,024 of 1,024 connections, 0 errors, exit 0 on both
  endpoints, finished at 588 s of a 600 s cap; 27 artifacts hash-verified.
  Evidence: `C:\ctsReliability\runs\pilot-c4fb0ba9188e4e6989879636f3c34523`.
  Details: [readiness log](history/readiness-log-2026-11.md#second-finite-pilot-approval--2026-11-30).

## Recent work (2026-12-05, committed locally, not pushed)

On branch `docs/windows-networking-reliability-plan`:

- **Guest clock alignment utility**: `Set-CtsGuestClock.ps1`, `src/Clock.ps1`,
  `Tests/Clock.Tests.ps1`, module exports and entry-script tests. Spec:
  [clock alignment](deliverables/clock-alignment.md). Full review findings are
  fixed: evidence never overwritten, PowerShell-relative paths, and a
  pre-traffic redesign (back-to-back sample burst, 500 ppm drift budget,
  provisional 5000 ms decision-age limit) intended to make `Ready` reachable on
  real VMs. Run `20261206T062044Z`: 663 passed, 0 failed in both editions.
  Targeted re-review passed (security, bug-hunting and validation reviewers).
  Never run against the VMs.
- **Pilot server cap**: `src/PilotCommand.ps1` server `-TimeLimit:810000`; the
  test fixture override is removed and a test proves the production pair passes.
- **IPv4/IPv6 requirements** in the
  [readiness plan](end-to-end-readiness-plan.md#ipv4-and-ipv6-scripting-and-execution)
  and the [external connectivity boundary](topologies.md#external-connectivity-boundary).
  Requirements only; an implementation plan is in progress.
- **Documentation reorganization** (this file, `AGENTS.md`, `history/`,
  `deliverables/`).

Deferred, non-blocking clock follow-ups from review:

- When the first readiness check fails, set top-level `evidence.failure` from
  the returned reason. Today a span-only failure is explained only in
  `measurementFreshness.reason`; the status is still `Blocked`.
- Add a test for a supplied tolerance that differs from the approved plan
  (`Clock.ps1` tolerance check, about line 594).
- The short drift-budget test needs the decision in under 1000 ms; watch for
  flakiness on a slow host.

## Active operator decisions

- Next finite-pilot caps: client `-TimeLimit:720000`, server `-TimeLimit:810000`
  (raised from 780000 on 2026-12-05: the coordinator requires the server cap to
  exceed client + 30 s startup + 30 s margin, so 780000 was always rejected).
  Changed commands need fresh approval; earlier approvals are historical.
- Clock evidence is the guest's own report, not an attestation; accepted for
  operator-controlled lab guests (security review SEC-1, 2026-12-05).
- Clock tolerance: 100 ms (chosen 2026-12-05; not yet used in the lab).
- Pre-traffic clock check: 500 ppm drift budget charged against tolerance;
  guest clock steps between sample and decision are accepted only if the guests
  use no external time source (to confirm in the read-only lab plan run).
- Guardians may stop ctsTraffic only for loss of required monitoring.
  Free-memory (100 MiB) and free-disk (10 GiB) thresholds are warnings.
- Host VPN (`MSFT-AzVPN-Auto`) address changes are nonblocking drift.
- A deliberate reboot or bugcheck needs separate approval.

## Open blockers

- Clock utility unvalidated in the lab; the 5000 ms
  decision-age limit is provisional until set from lab measurements.
- G1B scenario validator reports 10 blockers (execution unsupported, five
  calibration thresholds missing, four unresolved requirements).
- Work-rate tolerance and leak thresholds not set (need 3 pilot leak series).
- Remote-control channel selection (PowerShell Direct vs WinRM) incomplete.
- Tamper Protection keeps Defender `Blocked` in both guests (reported finding).
- Real bugcheck and complete-dump recovery never exercised.

## Next steps

1. Run the read-only clock plan against the two VMs with the 100 ms tolerance
   (approved 2026-12-05), confirming each guest's Windows Time source and
   Hyper-V Time Synchronization.
2. Apply clock alignment and the pre-traffic check in the lab (approval needed);
   set the decision-age limit from the recorded timing.
3. Implement IPv4/IPv6 setup and the external-connectivity isolation check
   (plan in progress; plan review before code).
4. Build the general G1B runner, close the scenario contract, then readiness
   plan Phases 6–7 and the second-operator walkthrough.

Before any workload: refresh the environment, then get approval for the exact
commands, binary hash and new run directory. Never retry an uncertain start.
