# Reliability Automation Status

Last updated: **2026-12-12**. Rewrite this file at each handoff; do not append
history here. Dated records go in [history](history/). The
[readiness plan](end-to-end-readiness-plan.md) owns phases and gates.

## Where we are

The finite characterization pilot works end to end on the two-VM lab. The
general G1B scenario runner, acceptance thresholds and full scenario contract
do not exist yet, so no acceptance (pass/fail) run is possible.

The working tree now has an internal offline planner for the draft IPv4 G1B
baseline. It resolves the persistent server and six client slots from a
compatible snapshot and declared binary. It cannot approve or execute a
workload. It fails closed on duplicate or tentative addresses, enabled or
unverified Verifier state, an incomplete Application Verifier scan, and
mismatched AB VLAN settings. Snapshots captured before the scan marker was
added must be recaptured before planning. The final offline run reported
1,451 passed, 0 failed, 1 skipped and 25 not run in each PowerShell edition;
independent reviews found no open findings. The planner is committed and
pushed, and no live recapture has been run. The server watchdog, stop
procedure and acceptance calibration remain proposals only.

The current working-tree pilot change requires a fresh, read-only 100 ms
clock check before releasing the server worker. It uses the pilot's supplied
guest credential; the standalone command still uses its existing credential
source. The non-live suite reported 1,408 passed, 0 failed, 1 skipped and 25
not run in each PowerShell edition. Three targeted checks failed before the
credential correction and passed afterward in both editions. The live clock
check ran on the VMs and blocked three times at 100 ms; the revised pilot has
not run. Both families passed the isolation and peer-reachability checks.

The working-tree clock change also checks verbose Windows Time status and
last-good-sync age on the host before trusting it as the time reference.
The final offline run reported 1,422 passed, 0 failed, 1 skipped and 25 not
run in each PowerShell edition. A separate live read-only host probe blocked
guest validation: the approved source (`time.windows.com,0x9`) still reported
`Hold` about 12 minutes after a successful one-time resync, despite error 0
and a last good sync within the 2,048 s freshness limit. The new guard has
not run through the standalone guest entry point.

Live validation is parked. The revised [host guard](deliverables/clock-alignment.md#host-windows-time-health)
accepts `Sync` or `Hold` with a fresh sample and bounded phase offset on the
approved source. Resume with a read-only host health check before rerunning
the unchanged 100 ms guest check. Pilot traffic remains on hold; offline G1B
scenario and runner work can proceed independently.

## Lab

| Item | Value |
| --- | --- |
| Host | Windows AMD64 Hyper-V host (`DESKTOP-3QI97NR`) |
| Server VM | `ctsRel-A`, test address `192.168.1.1`, 4 vCPU, 8 GiB |
| Client VM | `ctsRel-B`, test address `192.168.1.2`, 4 vCPU, 8 GiB |
| Guest OS | Windows 11 Pro AMD64 10.0.26300.9457 (golden image) |
| Clean checkpoints | `ctsRel-A` `f0b28e17-297f-4dd1-bdb4-eadaa366e302`, `ctsRel-B` `8c34c255-55b8-4126-87d9-3bcebc9522d6` (2026-12-09, after the Windows Update policy provisioning; replaces `0adfc781-ef3b-4f0c-9129-868044233fc4` (A) and `5a1f62a7-6812-4075-be77-90ea42cc6718` (B), removed 2026-12-09. Approvals that cite the old Ids, including bugcheck-test approvals, are void and must be re-issued) |
| Control | PowerShell Direct; credential target `ctsReliability/guest` |
| Lab root | `C:\ctsReliability` (runs under `runs\pilot-<id>`) |
| Last reference snapshot | `C:\ctsReliability\snapshots\snap-20261210T064907Z-DESKTOP-3QI97NR` (after restoring the clean checkpoints; point in time, not authorization) |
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
- Bugcheck capture test passed on the rerun (2026-12-09 UTC, `ctsRel-A`):
  bugcheck 0xD1 with identical parameters in cdb `.bugcheck`, `DUMP_HEADER64`,
  event 41 and event 1001; an 8,584,875,560-byte full-address-space Bitmap
  MEMORY.DMP (`HeaderSize` 0x44000, 0x1FFA7B pages, 99.997% of guest memory);
  guest and host copies share one SHA-256; no Defender detection. Evidence:
  `C:\ctsReliability\lab\bugcheck-20261209T070656Z-ctsRel-A`. The first real
  crash (2026-12-08) produced a complete dump that the old parser rejected;
  the parser was rewritten from that output before the rerun.
- Windows Update by policy verified in the lab (2026-12-09): settings
  evidence gate passed before and after; old clean checkpoints replaced;
  provisioning applied the policy values (the start type was already Manual:
  the guest reset it from Disabled itself after the earlier restore of the old
  checkpoint, before provisioning ran), with no crash,
  Defender, debugger or boot-debug setting changes; after restoring the new
  checkpoints a 30-minute soak passed (start type stayed Manual, policy
  values unchanged, no pending update reboot, no unplanned boot).

## Recent work (2026-12-05, pushed as c07fa98 and 707f581)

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

Deferred, non-blocking follow-ups from review:

- When the first readiness check fails, set top-level `evidence.failure` from
  the returned reason. Today a span-only failure is explained only in
  `measurementFreshness.reason`; the status is still `Blocked`.
- Add a test for a supplied tolerance that differs from the approved plan
  (`Clock.ps1` tolerance check, about line 594).
- The short drift-budget test needs the decision in under 1000 ms; watch for
  flakiness on a slow host.
- Legacy approved-plan clock sessions still open by VM name. VM-ID binding
  for that legacy path remains deferred.

## Recent work (2026-12-06, pushed as e58ae76)

- **Lab R1 read-only record (2026-12-06)**: stopped as designed. Besides the
  expected `TimeSync` WouldChange, both guests report interface learning
  WouldChange (guests predate the isolation settings), `WindowsUpdate`
  WouldChange (`wuauserv` drifted to Manual again) and Defender Blocked. W32Time
  baseline: Stopped/Manual, `Type=NTP`, `UtilizeSslTimeData=1`, NtpClient and
  VMICTimeProvider enabled, no policy key or marker. Evidence:
  `C:\ctsReliability\lab\timesync-20261206T215736Z\`. Operator chose a full
  configuration apply (with L1b and the Windows Update fix) before the reboot.
- **R2 / L0 no-route capture (2026-12-06)**: `Find-NetRoute` with no route
  raises `CimException`, MessageId `Windows System Error 1231`, HResult
  -2146233088, NativeErrorCode `Failed` (both guests, families and editions).
  Only on-link routes; no persistent routes; test-NIC IPv6 Dhcp and router
  discovery were still Enabled.
- **M1 stopped on ctsRel-A (2026-12-06)**: Learning and WindowsUpdate applied;
  TimeSync registry values applied (marker PendingSameBoot, source VMIC) but
  reported Failed because `w32tm` on build 26300 prints no
  `UtilizeSslTimeData` line. ctsRel-B untouched. Not reverted.
- **Follow-up fixes committed in `7e2a245`**: no-route pattern with
  `MessageId` (TestNetwork.ps1); `UtilizeSslTimeData` registry fallback
  (exactly DWORD 0) and a failed-job message that no longer says "timeout"
  (Clock.ps1, GuestConfig.ps1).
- **Read-only clock plan, first lab run (2026-12-05)**: plan file
  `C:\ctsReliability\clock-alignment\clock-plan-20261205.json` is unusable
  (round trips about 1.05-1.09 s, so uncertainty 590-610 ms against 100 ms).
  Cause: guest `Win32_Service` query timed inside the round trip, plus a cold
  first call. Both guests were `Type=NTP`, `NtpServer=time.windows.com`, with
  NtpClient and VMICTimeProvider enabled and W32Time Stopped/Manual.
- **Clock measurement fix and Hyper-V-only time source** (implemented, mocked
  tests pass, reviewed, not lab-run): guest-edge timestamps, best of 3 samples,
  guest time source verified on every sample; provisioning `TimeSync` item
  (NtpClient off, VMICTimeProvider on, `UtilizeSslTimeData=0`, W32Time Automatic
  and Running) behind a pending-activation marker; one unconditional reboot
  after setup. Spec: [clock alignment](deliverables/clock-alignment.md).
- **IPv4/IPv6 test network and isolation check** (implemented, mocked tests
  pass, reviewed, not lab-run): `Set-CtsTestNetwork.ps1`, `src/TestNetwork.ps1`,
  pilot `-Bind` and per-family endpoints (existing pilot approvals must be
  re-created). Spec: [test network](deliverables/test-network.md).
  The L0 no-route signature was captured; unrecognized route errors still
  produce insufficient evidence.
- Suite `-ExcludeLive`: 991 passed, 0 failed in both editions (2026-12-06).

## Active operator decisions

- Next finite-pilot caps: client `-TimeLimit:720000`, server `-TimeLimit:810000`
  (raised from 780000 on 2026-12-05: the coordinator requires the server cap to
  exceed client + 30 s startup + 30 s margin, so 780000 was always rejected).
  Changed commands need fresh approval; earlier approvals are historical.
- Clock evidence is the guest's own report, not an attestation; accepted for
  operator-controlled lab guests (security review SEC-1, 2026-12-05).
- Guest time (2026-12-10): use the [validation-only workflow](deliverables/clock-alignment.md#validation-only-workflow):
  configure Hyper-V-only time once during provisioning, then do a read-only
  100 ms sample check before execution. No per-run clock setting.
- Provisioning reboots each guest once, unconditionally, after the full setup
  phase (covers CrashControl, page file and time settings).
- Host: the tooling never changes host configuration other than VMs and Hyper-V
  (for example the virtual switch). Host forwarding, NAT, RRAS and PortProxy
  are informational; a host bridge on the management adapter blocks.
- Isolation is network-layer only: the claim is "no guest-configured route to
  off-lab destinations". Host-mediated relay, proxy ARP and NAT are an accepted
  risk. Non-running VMs block. See
  [external connectivity boundary](topologies.md#external-connectivity-boundary).
- Guest RRAS must be Stopped and Disabled; remediation may stop its dependents
  recursively. No RRAS restore: restore a saved VM checkpoint instead.
- Guardians may stop ctsTraffic only for loss of required monitoring.
  Free-memory (100 MiB) and free-disk (10 GiB) thresholds are warnings.
- Host VPN (`MSFT-AzVPN-Auto`) address changes are nonblocking drift.
- A deliberate reboot or bugcheck needs separate approval.
- Windows Update (2026-12-08): automatic updates are turned off by policy
  (`AU\NoAutoUpdate=1`, Delivery Optimization `DODownloadMode=99`), not by a
  disabled service; `wuauserv` must be exactly Manual (provisioning and the
  snapshot gate). Preflight blocks on the policy values, the Manual start type
  (snapshot gate) and a pending update or servicing reboot; the live probe,
  rechecked immediately before launch, blocks on the policy values and a
  pending reboot. Any future longhaul runner must call the same recheck.
  Deadline, pause and deferral policy values are recorded only, not blocking
  (accepted risk). Verification (2026-12-09) was one 30-minute soak after
  restoring the new clean checkpoint, a smoke test, not a qualification run
  (accepted risk: later triggers such as daily scans or maintenance windows
  are unverified). Windows Update activity is recorded as
  raw evidence only, never classified. Defender definition updates stay
  allowed. Insider build expiry is tracked separately (`insider-expiry`).

## Open blockers

- Insider build expiry not checked (`insider-expiry`); blocks the first
  unattended multi-day longhaul run.
- The lab has not passed the live 100 ms validation-only clock check. The
  host was observed in NTP Hold with stale data. Confirm fresh host
  synchronization before retesting; the tool does not resync the host.
  The legacy apply returned `Unknown` after writing both guest clocks. Per the [2026-12-10
  decision](deliverables/clock-alignment.md#validation-only-workflow), leave
  the claim unchanged for audit: it still blocks legacy operations, but is
  not a prerequisite for validation-only checks.
- Before any future legacy clock apply, resolve how to enforce the host
  time-health freshness deadline if a guest job is delayed before setting
  its clock. Checking on the host before dispatch cannot bound that delay.
- Pilot readiness has not been established. Refresh the passing IPv4/IPv6
  isolation checks before any workload.
- G1B scenario validator reports 10 blockers (execution unsupported, five
  calibration thresholds missing, four unresolved requirements).
- Work-rate tolerance and leak thresholds not set (need 3 pilot leak series).
- Remote-control channel selection (PowerShell Direct vs WinRM) incomplete.
- Confirm Defender exclusions and evidence readability on both guests under
  the current policy; the earlier `Blocked` finding predates the change to
  exclusions with real-time protection left on.

## Next steps

1. Finish validating the host time-health guard. Confirm the host has a
   fresh successful sync, then run the standalone validation-only clock
   check for both guests at 100 ms with a new evidence path. Leave the
   historical claim untouched; do not rerun legacy clock apply. Stop on
   unexpected state rather than applying configuration or restoring
   checkpoints.
2. Complete the per-family [test-network procedure](deliverables/test-network.md#operator-procedure-per-family)
   and validate the integrated pilot guard with separately approved short
   IPv4 and IPv6 pilots.
3. In parallel with the parked live checks, rehearse the
   [G1B plan-only slice](scenarios/goal1b-clean-baseline.md#first-offline-runner-slice-plan-only)
   with synthetic inputs in both PowerShell editions. The general
   runner and readiness plan Phases 6–7 follow; plan output is not execution
   readiness.
4. Later: make today's lab constraints (RRAS stopped, on-link routes only, no
   VPN interface, and so on) scenario-declared defaults so future scenarios can
   relax them. See the
   [work item](end-to-end-readiness-plan.md#later-work-item--declared-lab-constraints-become-scenario-parameters).

Before any workload: refresh the environment, then get approval for the exact
commands, binary hash and new run directory. Never retry an uncertain start.
