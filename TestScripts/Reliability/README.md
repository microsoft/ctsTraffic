# CtsReliability lab scripts

PowerShell tooling for the Windows networking reliability lab described in
[documents/reliability](../../documents/reliability/README.md). The lab values
come from [`lab.v1.json`](lab.v1.json) and are explained in
[lab configuration](../../documents/reliability/lab-configuration.md).

Every script that changes the system **plans by default** and changes nothing
until you add `-Apply`.

Guest firewall rules created by provisioning are scoped only by protocol,
ports, and local/remote IP addresses. Do not set application, package,
service, or interface filters; the guest configurator detects legacy filters.

| Script | Purpose | Needs elevation |
| --- | --- | --- |
| `Set-CtsLocalConfig.ps1 [-DebuggerSourceAmd64 <msi>] [-DebuggerSourceArm64 <msi>] [-Apply]` | Plan or write the internal debugger share paths to `C:\ctsReliability\lab.local.json`, outside the repository. Prompts for this host's architecture if no path is given | No |
| `Set-CtsGuestCredential.ps1` | Prompt for the guest `ctsadmin` password and store it in Windows Credential Manager | No |
| `Update-CtsDebuggerCache.ps1` | Refresh the host's cached debugger MSI when the share has a newer version | No |
| `Get-CtsWindowsIso.ps1 [-Source <url-or-path>] [-ExpectedSha256 <hash>] [-Apply]` | Plan or cache the Windows ISO under `C:\ctsReliability\iso`, verifying its SHA-256. A cached ISO is reused and only replaced with `-Refresh` | No |
| `New-CtsGoldenImage.ps1 [-IsoPath <iso>] [-Apply]` | Plan or build the read-only golden VHDX, from the cached ISO by default | For `-Apply` |
| `Invoke-CtsLabProvision.ps1 [-Apply]` | Plan or create switches, VMs and disks, configure guests, install the debugger, reboot each guest once, verify, and take the clean checkpoint | For `-Apply` |
| `Set-CtsGuestClock.ps1 -ToleranceMilliseconds <ms> [-PlanPath <json>] [-Apply -ApprovedPlanSha256 <hash> -EvidencePath <json>] [-PreTrafficCheck]` | Plan all declared guest UTC alignment; apply only against a reviewed, hash-pinned plan, or perform a read-only pre-traffic check | Hyper-V Administrators (all modes) |
| `Set-CtsTestNetwork.ps1 -AddressFamily IPv4\|IPv6 [-PlanPath <json>] [-Apply -ApprovedPlanSha256 <hash> -EvidencePath <jsonl>] [-Verify -EvidencePath <json>]` | Plan one family's test-NIC addresses and the external-isolation check; apply only a reviewed, hash-pinned plan (guests only, never the host), or verify read-only before and after each run | Hyper-V Administrators (all modes) |
| `New-CtsSystemSnapshot.ps1 [-HostOnly]` | Capture a read-only host and guest snapshot | Hyper-V Administrators |
| `Compare-CtsSystemSnapshot.ps1 -Reference <dir> -Difference <dir>` | Report drift between two snapshots | No |
| `Get-CtsPoolTagSnapshot.ps1 [-Path <csv>]` | Capture kernel pool usage per tag | Yes |
| `Compare-CtsPoolTagSnapshot.ps1 -Reference <csv> -Difference <csv>` | Report pool growth per tag | No |

First-time setup order, run from an elevated session. Never commit internal
server names or paths to this repository; `Set-CtsLocalConfig.ps1` keeps them
in `C:\ctsReliability\lab.local.json`, outside it.

```powershell
.\TestScripts\Reliability\Set-CtsLocalConfig.ps1                                             # prompts; review the plan
.\TestScripts\Reliability\Set-CtsLocalConfig.ps1 -DebuggerSourceArm64 '<path-to-dbg_arm64.msi>' -Apply
.\TestScripts\Reliability\Set-CtsGuestCredential.ps1
.\TestScripts\Reliability\Update-CtsDebuggerCache.ps1
.\TestScripts\Reliability\Get-CtsWindowsIso.ps1 -Source '<url-or-path>' -ExpectedSha256 <hash>          # review the plan
.\TestScripts\Reliability\Get-CtsWindowsIso.ps1 -Source '<url-or-path>' -ExpectedSha256 <hash> -Apply
.\TestScripts\Reliability\New-CtsGoldenImage.ps1                                             # review the plan
.\TestScripts\Reliability\New-CtsGoldenImage.ps1 -Apply
.\TestScripts\Reliability\Invoke-CtsLabProvision.ps1                                         # review the plan
.\TestScripts\Reliability\Invoke-CtsLabProvision.ps1 -Apply
```

Clock alignment is a separate, operator-approved step after guest setup and
reboots: plan, review and approve the plan's SHA-256 and tolerance, apply,
then run the read-only `-PreTrafficCheck` immediately before traffic. It never
changes host time, guest time zones, Windows Time configuration or Hyper-V
time synchronization; provisioning sets the guests to use only the Hyper-V
time provider, and the clock steps block on any other guest time source. The code has not been exercised against lab VMs. See
[guest clock alignment](../../documents/reliability/deliverables/clock-alignment.md)
for the requirements and the exact commands.

Test-network setup is another operator-approved step: plan one family,
approve the plan's SHA-256, apply, then `-Verify` before and after each run.
Provisioning disables interface learning (IPv4 DHCP and router discovery on
every guest NIC; IPv6 router discovery, DHCP and managed or other stateful
configuration on test NICs) so the isolation check can rely on it. The tool
changes guest addresses and, if planned, stops and disables RemoteAccess in a
guest; it never changes the host. The code has not been exercised against lab
VMs. See [test network](../../documents/reliability/deliverables/test-network.md)
for the rules, the accepted host-trust risk and the commands.

Microsoft does not offer a stable download URL for the Windows ISO, so
`Get-CtsWindowsIso.ps1` does not scrape microsoft.com. Get a link from the
[Windows 11 Arm64 download page](https://www.microsoft.com/en-us/software-download/windows11arm64)
(it expires after about 24 hours) and pass it, quoted, with the SHA-256 the
page publishes. Only the URL without its query string is recorded. If no hash
is published, `-AllowUnverified` caches the ISO and records it as unverified.

The implementation is the `CtsReliability` module: `CtsReliability.psm1`
loads `src\*.ps1`.

The device inventory records both configured and active Driver Verifier query
output; a failed or empty query marks the verifier section unavailable.

The draft G1B scenario can be inspected with `Test-CtsScenario -Path
<scenario.json>` after importing the module. This preliminary check always
blocks execution; full scenario validation and a runner are not implemented.

Internal pilot-runner building blocks (guardians, workers, coordinator,
WER/system-dump collection, closeout, CSV readers) and their limits are
described in [INTERNALS](INTERNALS.md).

Pool-tag CSV usage values and comparison deltas are **bytes**; allocation,
free, and outstanding-allocation values are counts. New CSV headings include
the units. The comparison script also accepts older CSVs with unlabeled
headings; module-returned PowerShell objects retain their original names.

## Tests

Every script has Pester tests in `Tests\`. Run them under both PowerShell
editions with:

```powershell
.\TestScripts\Reliability\Tests\Invoke-CtsReliabilityTests.ps1
```

See [reliability tooling tests](../../documents/reliability/tooling-tests.md)
for why the tests exist, what each file proves, tags, recorded results, and
the manual elevated checks still to be done.
