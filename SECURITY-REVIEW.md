# Finite IPv4 pilot: security review summary

**Result: No confirmed vulnerabilities in the reviewed scope.** The SDL
reviewer withdrew SDL-1 after checking the Windows process-handle lifetime
contract. The built-in security scan reported no additional candidates.
Both reviews were bounded; this is not a full security audit or pilot approval.

## Finding disposition

| ID | Location | Disposition |
|---|---|---|
| SDL-1 | `TestScripts/Reliability/src/PilotProcess.ps1:32-43` | Withdrawn. The stop path requires a pinned process handle. Windows does not reuse a process ID until all handles to the process are closed and the process object is freed. The reviewer found no reachable path that releases the pin before the stop call. |

The `Complete` path releases the pin after exit and output drain
(`PilotProcess.ps1:47-64`). See Microsoft's
[`PROCESS_INFORMATION` documentation](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/ns-processthreadsapi-process_information)
for the process ID lifetime contract. Reassess that contract if a future
caller permits stop and completion to overlap.

## Scope and limits

- Reviewed candidate: base `552f54698f42e29f275870c84e870a520349f70f`,
  HEAD `b306eccb8b08ad82563e34e5ddd5119916f0665f`, plus the pinned offline
  harness overlay (50 tracked changes from base and two untracked harness
  files). The tested snapshot manifest SHA-256 was
  `ED7606D1650ED5593A66B753585CC1749BF9162FF8FB72FB6D259A564AA5FE5B`.
- The security reviewers did not run tests, build code, or contact the lab.
  Agency Review did not run because its plugin was not installed.
- This summary does not clear the remaining independent correctness or
  connected qualification gates. `-Apply` remains disabled, and the live
  pilot is not authorized.
