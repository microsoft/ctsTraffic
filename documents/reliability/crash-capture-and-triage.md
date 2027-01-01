# Crash Capture, Hang Detection, and Failure Triage

Status: **Draft; policy approved, settings TBD**. This document is the
authoritative definition of how test VMs capture crash and hang evidence and
how run failures are classified.

## Crash-capture policy

- **Always:** every test VM is configured to write a **complete memory dump**
  on bugcheck. Setup verifies the configuration and that the dump target has
  enough free space (at least VM memory plus margin) before any workload.
- **Optional:** a deployment may additionally attach a kernel debugger over
  **KDNET**. This is an opt-in per campaign, not a requirement. The dump
  configuration stays enabled when a debugger is attached.

### Complete memory dump (required)

Setup applies and records:

- Crash-dump type set to complete memory dump, the fixed dump file path
  `C:\Windows\MEMORY.DMP`, and
  automatic reboot after the dump is written so the runner can detect the
  bugcheck and recover the VM.
- A page file or dedicated dump file large enough for a complete dump.
- Injected-NMI crash dumps enabled, so the host can force a dump of a hung VM.
- Windows Error Reporting local dumps (full) for `ctsTraffic.exe` and other
  scenario-owned processes, written to a known folder.

Detection and collection:

- The runner detects an unexpected reboot and reconnects to the recovered
  guest. A changed boot time or a new dump alone does not establish a bugcheck;
  collect the relevant system event evidence and record the code if available.
- Before the next run, copy a new or changed `C:\Windows\MEMORY.DMP` and
  available event-log evidence into the run's result bundle. Verify dump size
  and hash, preserve the original, and record missing or uncertain evidence.
- Test recovery and verified dump transfer, including missing and uncertain
  evidence. Deliberately inducing a real bugcheck requires separate explicit
  operator approval; synthetic tests do not prove dump creation.
- `Invoke-CtsBugcheckCaptureTest.ps1` is the real bugcheck test, run on one
  guest with Defender real-time protection on and the lab exclusions in place
  (`C:\Windows\MEMORY.DMP` is not excluded). `-Architecture amd64|arm64` (default `amd64`) selects the NotMyFault build and must
  equal the host architecture (rule: [roadmap](completion-roadmap.md#decisions-and-work-that-cut-across-steps)). `-Stage Prepare -Apply` stages
  Sysinternals NotMyFault and verifies its EULA; `-Stage Crash -Apply` runs
  `crash 0x01` once (expected bugcheck 0xD1). Both stages can crash the guest,
  so each needs separate approval and neither is retried automatically; both
  plans block unless the VM's clean checkpoint is recorded in the ownership
  journal and still exists with the recorded Id. Recovery and dump transfer run under an overall
  deadline; a timeout keeps partial evidence and reports the outcome as
  unknown. The test passes only when the dump is complete, the guest,
  preserved and host copies match by hash, the host `cdb` reading of the dump
  agrees with at least one bugcheck event (41 or 1001), and Defender reports no
  new or changed detection. An unresolved attempt blocks the next one until it is reviewed.
  If a `Prepare` tool call does not exit and its stop is not confirmed, the
  outcome is `Unknown` with a reason (not `AcceptanceTimedOut` or
  `ProbeTimedOut`), so the attempt stays unresolved. A `cdb` that times out
  is reported as `DumpReaderTimedOut`, plus `DumpReaderKillUnconfirmed` when
  its exit was not seen within 10 s of the kill.
- The dump is complete only when `cdb` reports the full address space. The
  format was taken from the first lab crash (2026-12-08, `ctsRel-A`, cdb
  10.0.26100.6584), whose dump the earlier parser wrongly rejected; the
  parser was rewritten from that output. The rerun passed on 2026-12-09 (UTC)
  on `ctsRel-A`: bugcheck 0xD1 with identical parameters in cdb `.bugcheck`,
  `DUMP_HEADER64`, event 41 and event 1001; an 8,584,875,560-byte
  full-address-space Bitmap MEMORY.DMP (`HeaderSize` 0x44000, 0x1FFA7B
  pages, 99.997% of guest memory); guest and host copies share one SHA-256;
  no Defender detection. Evidence is in
  `C:\ctsReliability\lab\bugcheck-20261209T070656Z-ctsRel-A`. A Bitmap dump needs the banner
  `Kernel Bitmap Dump File: Full address space is available`, the matching
  `64 bit Kernel Bitmap Dump Analysis - full address space is available`
  line, a `DUMP_HEADER64` block with the bugcheck code and four parameters,
  and a `BITMAP_DUMP` block with `DumpOptions 0`, a `HeaderSize` and a nonzero
  page count. Other
  `DumpOptions` values fail until a real dump shows what they mean. A legacy
  `Kernel Complete Dump File: Full address space is available` dump (known
  only from public `cdb` output) needs the `64 bit Kernel Full Dump Analysis`
  line, the `DUMP_HEADER64` block and no bitmap detail. Kernel, automatic,
  active, summary and Mini (triage) dumps fail as not complete. Output without
  a dump banner, or without a bugcheck code and four parameters from either
  `.bugcheck` or `DUMP_HEADER64`, fails as unrecognized; the parser does not
  check every line, and ignores lines after a block ends, lines inside a block
  that are not `Name value`, and fields it does not read (including another
  block's field names). The lab output prints one dump
  banner, one analysis line, one `Bugcheck code` and one `Arguments` line, one
  `DUMP_HEADER64` and one `BITMAP_DUMP` block, and each block field once: a
  second banner or analysis line fails as `dump kind inconsistent`, and a
  repeated `.bugcheck` line, block or field within a block fails as
  unrecognized output.
  When both the `.bugcheck` line and `DUMP_HEADER64` are printed, they must
  agree. The header stands in for `.bugcheck` only when neither the
  `Bugcheck code` nor the `Arguments` line is printed; if either is printed but
  the code and all four parameters do not parse, the output is unrecognized.
- `cdb` warnings: output containing `dump file has been truncated` or
  `partially corrupt` (any case) fails. These phrases come from known `cdb`
  warnings (`WARNING: Dump file has been truncated.  Data may be missing.` and
  `THIS DUMP FILE IS PARTIALLY CORRUPT.`); their exact wording in cdb
  10.0.26100.6584 is not confirmed, so only the key phrases are matched. The
  output also fails when the Debugger Extensions Gallery banner lists a
  repository other than the local `LocalInstalled` and `UserExtensions`.
- Size: a Complete dump must be at least as large as guest memory. A Bitmap
  dump holds only the pages its bitmap marks, stored after `HeaderSize` bytes
  of `DUMP_HEADER64` and bitmap (`HeaderSize` is the file offset of the first
  page), so it must be at least `HeaderSize` plus its page count times 4 KiB
  instead. The first lab dump (8,584,873,160 bytes) had 68 pages (272 KiB)
  fewer than guest memory (8,584,425,472 bytes); its `HeaderSize` 0x44000
  (272 KiB) and another 437 KiB after the page data made the file larger than
  memory.
- Coverage: a Bitmap dump's pages times 4 KiB must also be at least 99% of
  guest memory, and fails when guest memory is unknown. The first lab dump's
  0x1FFA7B pages were 68 pages (0.003%) short of guest memory and 1,413 pages
  (0.067%) short of 8 GiB, which firmware and reserved ranges
  explain; the 1% allowance leaves wide room for those ranges on other VMs
  while failing a dump that leaves out a real share of memory.

**Known limitations (open, not blocking):**

- A `HeaderSize` of 0 or a very small value is accepted.
- Only the two `cdb` warning phrases above are matched, and their wording is
  unconfirmed; another truncation or corruption warning would pass.
- The gallery check passes when the banner is absent or printed in another
  format.
- Lines after the end of a block, fields from other blocks and lines that are
  not `Name value` pairs are ignored rather than rejected.
- The Complete-dump size check treats unknown guest memory as 0.
- `cdb`'s online extension repository and network symbol lookup are not
  disabled on the host; disabling them (`ExtensionRepository=Disable`,
  `-netsyms no`) changes host configuration and needs operator approval.
- The 99% coverage allowance is based on a single lab dump.

### Kernel debugger over KDNET (optional)

| Consideration | Guidance |
| --- | --- |
| Transport | Use a dedicated debug vNIC on the management or a debug-only switch. Never use a test link, because debugger traffic would perturb the system under test. |
| When attached | A break-in freezes the VM. The runner must treat a VM that stops responding while a debugger is attached as **held at debugger**, not inject an NMI or reset it. |
| When not attached | Do not leave kernel debugging enabled without an attached debugger; a break-in could stall the VM waiting for one. |
| Setup check | Verify the debugger connects before the workload starts and record the connection details (no keys in artifacts). |
| Value | Live inspection of break-ins, assertions, and verifier stops that would otherwise only appear as a dump, and live analysis of hangs. |

## Hang detection

A VM can hang without bugchecking, which produces no dump on its own.

1. Monitor each VM with the Hyper-V heartbeat and a PowerShell Direct probe,
   every 60 seconds.
2. If a VM misses 5 consecutive probes (5 minutes) and no debugger is
   attached, the host injects an NMI to force a complete dump.
3. Record the trigger time, last good probe, and dump result. Classify as a
   hang (below), not as an ordinary bugcheck.

## Failure triage buckets

Every run failure is assigned exactly one primary bucket. Product-bug buckets
are kept separate from harness and lab problems.

| Bucket | Typical evidence | First response |
| --- | --- | --- |
| Bugcheck | Complete memory dump, bugcheck code, faulting module | Analyze the dump; bucket by bugcheck code and faulting module/stack. |
| Hang | NMI-forced dump, last-good-probe time | Analyze waits, locks, and stuck threads in the dump. |
| Kernel verifier violation | Driver Verifier bugcheck dump | Analyze as a bugcheck; identify the verified driver at fault. |
| User-mode verifier stop | Application Verifier log and process dump | Analyze the verifier stop and stack. |
| Process crash | WER dump of `ctsTraffic.exe` or a scenario helper | Determine whether ctsTraffic or the stack is at fault. |
| Unexpected connection or data error | ctsTraffic error output, connection CSV, status file | Correlate with time series, faults, and system events. |
| Suspected leak | [Leak detection](leak-detection.md) analysis | A suspicious scenario is rerun for a much longer time for stronger evidence; no verdict is issued now. |
| Work-rate regression | Normalized work compared with a scenario-supplied reference, if any | Rerun to rule out noise; compare configuration and host load. |
| Harness or lab failure | Runner logs, WinRM/PowerShell Direct errors, host issues | Fix the harness; the run is aborted, not a product failure. |
| Inconclusive | Missing or unreadable required evidence | Fix evidence collection; never counted as a pass. |

Deduplicate product failures by bucket plus signature (bugcheck code and
faulting module, verifier stop code, or top stack frames) so repeat hits are
counted against one issue.
