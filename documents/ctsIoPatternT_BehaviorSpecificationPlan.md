# Plan: establish the legacy IO-pattern behavior contract

## Completed prerequisite; resume in the refactor plan

**Status: the deliverable below is complete at
[ctsIoPattern_BehaviorContract.md](ctsIoPattern_BehaviorContract.md),
independently challenged, and the refactor plan is reconciled with it. Q3 and
Q7 are decided. Implementation batch 1 is committed (`66c2e9a`); the
[refactor plan](ctsIoPatternT_RefactorPlan.md#remaining-work-and-exit-criteria)
tracks current status and next steps.**

The rest of this file is the original 2026-12-06 investigation plan, kept
for context. Its instruction to complete the behavior specification before
implementation was a prerequisite, not a remaining step.

Saved 2026-12-06 before reboot at Keith Horton's request.
Work only in `C:\Users\khorton\source\repos\ctsTraffic_refactor`.
The inspected source baseline is
`4468b8085b6ac58c531596216f10e812287174ea`; verify the checkout and preserve
existing changes when resuming.

At intake, the refactor plan was a proposed roadmap, not a sufficient
implementation specification. No source changes, builds, unit-test
execution, or network testing had been performed at that point. This
prerequisite covered documentation and read-only investigation, not source
implementation or runtime operations.

## What is already understood, and what is not

The initial investigation read TCP task orchestration/completion, buffer and
RIO management, verification, pacing, Push/Pull/PushPull/Duplex scheduling,
socket integration, the draft policy headers, and representative unit tests.
It supports the proposed coexistence approach.

It did not exhaustively trace all protocol transitions, error and
late-completion paths, cleanup interactions, or UDP timer/callback behavior.
Do not treat the initial investigation or its advisory plan challenge as
completion of those checks.

## Required deliverable

Write `documents\ctsIoPattern_BehaviorContract.md`: a source-backed legacy
behavior and proposed policy-contract specification, not another broad
architecture overview. Keep current behavior separate from proposed design.
Use file/function or file/line citations pinned to the inspected revision;
do not copy large code blocks or logs.

| Area | Required detail |
| --- | --- |
| Task lifecycle | Exact initiation/completion sequence; legal pipelining; tracked versus control tasks; byte accounting; statistics ordering; `None` as temporary lack of work versus terminal status. |
| State transitions | Both TCP roles: connection ID, payload, completion message, graceful/hard shutdown, FIN/reset handling, failure, and late completion. For each transition, identify trigger, preconditions, state updates, next work, and observable result. |
| Traffic scheduling | Push/Pull role reversal, PushPull segment changes and partial completions, Duplex directional budgets/odd totals, fixed preposts, ISB updates, resource exhaustion, and resumption. |
| Resource ownership | Shared/private payload storage, control storage, pattern offsets, buffer leases, RIO registrations and capacity, recycling on each completion outcome, partial construction, and destruction order. |
| Synchronization and lifetime | Socket lock ownership and acquisition order, callback reentry, ISB/completion interactions, timers, outstanding IO, parent references, shutdown/cancellation, and final destruction. Identify exactly which caller guarantees each precondition. |
| Pacing and configuration | Rate quantum boundaries, idle gaps, burst count/delay, no-op behavior, control-task treatment, invalid option combinations, and when randomized settings are sampled. |
| Errors and reporting | Running/completed/failed distinction, first-error precedence, benign late errors, external status codes/text, statistics boundaries, connection IDs, and TCP-detail reporting. |
| UDP boundary | MediaStream framing, out-of-band tasks, server pacing, client timers/rendering/jitter, and teardown. Identify which common contracts must accommodate UDP even if its template migration comes later. |
| Policy contracts | Precise construction inputs, outputs, state ownership, request/lease semantics, issue commit point, completion/error ordering, cleanup, lock requirements, and a normal/failure interaction sequence. Avoid overlapping owners. |
| Behavioral coverage | Map each required behavior to existing test file/methods or a concrete missing test. Distinguish isolated policy tests, real composed-engine tests, and live integration evidence. |

## Investigation sequence

1. Re-establish the repository/revision and read the refactor plan, existing
   architecture/code-flow documents, and applicable repository instructions.
   Treat documentation as a navigation aid; reconcile claims against source.
2. Read the complete legacy pattern declarations/implementations and protocol
   state machine. Trace each task producer through issuance, completion,
   resource return, status propagation, and teardown.
3. Follow necessary consumers in socket/socket-state and all three TCP IO
   functors. Include the UDP media implementations where shared lifetime,
   callback, or interface decisions depend on them.
4. Compare the draft template/protocol/buffer/rate policies against recovered
   behavior. Identify missing contracts and differences without silently
   accepting changes or fixing unrelated legacy issues.
5. Inspect the relevant existing tests in detail. Build the behavior-to-test
   matrix and identify specific gaps, including failure/resource paths.
6. Write the specification and reconcile the refactor plan with it. Resolve
   design-affecting ambiguities before implementation; record remaining
   product questions explicitly rather than filling gaps with assumptions.

Keep one owner on this continuous investigation. Use narrowly scoped
independent challenge only for a concrete review obligation, not parallel
agents retracing the same code.

## Completion criteria and implementation boundary

- Every public pattern operation and significant state/resource transition
  has a documented contract and source evidence.
- The task lifecycle, ownership, synchronization, error, and accounting
  sequences agree with their actual producers and consumers.
- Proposed policies have clear, non-overlapping responsibilities and enough
  interface detail for implementation and independent test authors.
- Required scenarios map to existing tests or explicit missing cases; source
  inspection is never labeled runtime validation.
- Contradictions and design-affecting unknowns are resolved or presented for
  decision. Any TCP-first milestone remains a proposal until confirmed.
- The refactor roadmap reflects the recovered contracts. The specification
  receives the applicable independent plan challenge before source work.

Only then prepare the concrete implementation handoff and its required gates.
Builds, test execution, live traffic, commits, pushes, and PRs retain their
separate authorization requirements. Finishing this document does not
authorize replacing the legacy engine or changing its default.
