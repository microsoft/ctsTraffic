# Guidance for AI agents

Read only what the task needs.

1. **Always start with [STATUS](STATUS.md)** (about 5 KB): lab, current work,
   approvals, blockers and next steps.
2. Then use the "Read for" column in the [README](README.md#documents) to
   pick one or two topic documents.
3. Do **not** read [history](history/) unless you need the provenance of a
   specific run, result or decision. Its entries are not current facts or
   reusable authorization.
4. For script work, read [TestScripts/Reliability/README.md](../../TestScripts/Reliability/README.md);
   read its [INTERNALS](../../TestScripts/Reliability/INTERNALS.md) only when
   changing or reviewing pilot-runner code.

When you finish a work session:

- Rewrite [STATUS](STATUS.md) to the current state. Keep it short.
- Put dated narrative (what ran, evidence paths, approvals) in a
  `history/` file, not in the plan or topic documents.
- Record test results in [tooling results](history/tooling-results.md).
- Keep each fact in its one authoritative document and link to it.
