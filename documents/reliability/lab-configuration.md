# Lab Configuration (v1)

Status: **Approved for the first G1B runs**. This is the authoritative record
of the lab-wide settings for the first Hyper-V lab. Topic documents own the
rules; this document records the values chosen for this lab. A change to any
value here is a recorded configuration change, and runs on either side of it
are not compared as if nothing had changed.

## Host

| Setting | Value |
| --- | --- |
| Host | Windows 11 Insider build (recorded per run), ARM64, 12 cores, 31.6 GiB RAM |
| Lab root | `C:\ctsReliability` (outside the repository) |
| Run result bundles | `C:\ctsReliability\runs\<runId>` |
| Debugger package cache | `C:\ctsReliability\cache\dbg`; see [debugging tools](debugging-tools.md) |
| Local overrides | `C:\ctsReliability\lab.local.json`, never committed. Its values replace those in `lab.v1.json`. It holds internal values, such as the debugger share paths, that must not be in this public repository. |
| Windows ISO cache | `C:\ctsReliability\iso`, file name from `goldenImage.iso.fileName` (`win11-{arch}.iso`) |
| Guest images | `C:\ctsReliability\vhdx`, file name from `goldenImage.fileName` (`golden-win11-{arch}.vhdx`) |
| Debugger package on host | Installed, for dump analysis and optional KDNET |

The host's own networks must not overlap any lab subnet that the host can
see. Setup checks the management subnet against every host adapter and fails
on an overlap. The Private test switches are not visible to the host.

## Guest image

- Source: the public Windows 11 multi-edition ISO for the host's
  architecture from microsoft.com:
  [x64](https://www.microsoft.com/en-us/software-download/windows11) or
  [Arm64](https://www.microsoft.com/en-us/software-download/windows11arm64).
- Target: Windows 11 24H2 (build 26100). The public download serves the
  current release, which may be newer; record the actual edition, version,
  build, and UBR after installation. A build other than 26100 is acceptable
  only if recorded as the run's guest build.
- Cache the ISO with `Get-CtsWindowsIso.ps1`, from a download link or a file
  path, verifying the SHA-256 published with it. The cached ISO is read-only,
  with a metadata file recording its hash and source, and is replaced only
  with `-Refresh`. Setting `goldenImage.iso.sha256.amd64` or `.arm64` in
  `lab.v1.json` pins the ISO for that architecture: a source or cached file
  with another hash is refused.
- The scripts replace `{arch}` in the ISO and golden image file names with
  the host architecture, `amd64` or `arm64`, so one lab definition serves
  both. Guests always match the host architecture.
- Build the golden VHDX under `C:\ctsReliability\vhdx` from the cached ISO with
  `New-CtsGoldenImage.ps1`, without booting it. The script applies the Windows
  11 Pro edition from `install.wim` to the VHDX and makes it bootable. An
  image that has never booted is already in the generalized out-of-box state,
  so no sysprep is needed. The script records the ISO and VHDX SHA-256 in a
  metadata JSON file beside the VHDX, and marks the VHDX read-only. Every
  test VM boots a differencing disk of that golden image. Each VM's first
  boot completes OOBE from an injected unattend file that sets its computer
  name and the guest account.

## Test VMs

| Setting | Value |
| --- | --- |
| Count | 2 for the first runs (VM-A, VM-B), then 3; up to 5 |
| Generation | 2 |
| vCPU | 4 |
| Memory | 4–8 GiB **Dynamic Memory** (`minimumMemoryGB: 4`, `startupMemoryGB: 4`, `memoryGB: 8` maximum ceiling; `memoryGB` acts as the maximum when `dynamicMemoryEnabled` is true and as the static allocation when false or omitted) |
| Checkpoints | Automatic checkpoints disabled. One clean checkpoint after provisioning, one unconditional guest reboot, and setup verification; revert is manual only, never automatic. The 2026-11-25 clean checkpoints predate the guest time configuration and are to be replaced (separately approved lab step) |
| Guest time | Hyper-V time provider only, applied and verified by provisioning: `VMICTimeProvider` the only enabled input provider, `NtpClient` disabled, Secure Time Seeding (`UtilizeSslTimeData`) 0, W32Time Automatic and Running. A W32Time policy or provider that provisioning cannot repair blocks provisioning before any change. A guest-side marker blocks clock alignment until the guest has rebooted and verified after the change. The [read-only baseline](deliverables/clock-alignment.md#validation-only-workflow) uses reported offset <=1000 ms without uncertainty; timing unavailability warns, confirmed excess blocks. Healthy external host NTP is not a deployment/management prerequisite |
| Crash capture | Per [crash capture and triage](crash-capture-and-triage.md) |
| Guest settings | Applied and verified by provisioning: static adapter addresses by MAC, `ctsTraffic Reliability` firewall rules scoped only by protocol/ports and local/remote IP addresses, one rule per protocol, port and test link with that link's local addresses paired with that link's remote prefixes (no application, service, or interface filters; owned names, port cap and Hyper-V host guard: see [remote control and firewall](remote-control-and-firewall.md#rules)), complete dumps with a page file of memory + 1 GiB, WER local dumps, interface learning disabled (IPv4 DHCP and router discovery on every NIC; on test NICs IPv6 router discovery, DHCP and managed/other stateful configuration), both IPv4 and IPv6 test addresses on test NICs (one family is verified and repaired at a time by [test network](deliverables/test-network.md) setup), High performance power plan with hibernation off, automatic updates turned off by policy (`AU\NoAutoUpdate=1`), Delivery Optimization Simple mode (`DODownloadMode=99`: no peering; it does not block HTTP downloads), the Windows Update service left at its default Manual start type (the OS resets a Disabled service; provisioning no longer disables it), and Defender exclusions for the guest `C:\ctsReliability\tools`, `dumps` and `runs` folders and the full `C:\ctsReliability\tools\ctsTraffic.exe` process path. The lab definition is rejected unless `guest.rootPath` is a dedicated folder below a drive root (such as `C:\ctsReliability`): not a drive root, UNC, device or relative path, no `.`/`..` segments, wildcards, `%`/`$`/`~` characters, and not in or under Windows, Program Files, Program Files (x86), ProgramData, Users or another system folder. As a second check, the guest refuses any exclusion path or process that is not a drive letter followed by at least two path components (the last may be the file name), so a drive root, a top-level folder or file, a UNC path or a bare file name is refused; this guest check does not reject `.`/`..` segments, which the lab definition check does. Defender real-time protection stays on (Tamper Protection on these unmanaged guests cannot be turned off without a person) and `C:\Windows\MEMORY.DMP` is not excluded. A process exclusion covers every file ctsTraffic.exe opens, anywhere. If the exclusions cannot be read or applied, provisioning stops before the clean checkpoint. Inventory records only the lab exclusions and whether the list was readable. By procedure (the snapshot script does not check), reference and current snapshots must both be captured from an elevated host session over the same guest channel, because Defender exclusions are only readable when elevated. |

Provisioning usage is in the
[`TestScripts/Reliability` README](../../TestScripts/Reliability/README.md);
its tests are in [reliability tooling tests](tooling-tests.md).

Two VMs use 8 of 12 cores and 8–16 GiB of the host's memory (16 GiB at the
maximum ceiling); three use all 12 cores and 12–24 GiB. Record host CPU and
memory load during every run, and treat host saturation as host-side noise per
the [README](README.md#planning-guardrails).

### Memory policy reversal

- **Decision reversed:** `8 GiB static` -> `4–8 GiB Dynamic Memory`
  (`dynamicMemoryEnabled: true`, `minimumMemoryGB: 4`, `startupMemoryGB: 4`,
  `memoryGB: 8` maximum ceiling). Guest page file sizing remains
  `memoryGB + 1 GiB` (`9 GiB` at the `8 GiB` ceiling) for complete dumps.
- **Trigger:** Host physical memory contention (`31 GiB` host RAM) prevented
  booting two `8 GiB` static VMs concurrently (`0x800705AA`).
- **Cost and limitations:**
  - Dynamic memory ballooning can perturb Goal 1B (G1B) memory and pool-tag
    measurements; G1B example runs will need memory
    ballooning evidence or static pinning accounted for before comparing runs
    (no baseline is calibrated now; the lab is not final hardware).
  - Host Hyper-V inventory (`TestScripts/Reliability/src/Inventory.ps1`)
    currently records `memoryStartupBytes` and `dynamicMemoryEnabled` (not
    `MemoryMinimum` / `MemoryMaximum`) in guest snapshots.
  - When `Invoke-CtsLabProvision -Apply` creates a new `vhdx\vms` directory, it
    grants Hyper-V `S-1-5-83-0` (`NT VIRTUAL MACHINE\Virtual Machines`,
    `(CI)(R,WD,AD)`) and `CREATOR OWNER` (`(OI)(CI)(IO)(F)`) ACEs on that
    directory; existing `Keep` disks are not retroactively altered.

## Management path

- One Internal switch, `ctsRel-Mgmt`, with a host vNIC.
- IPv4 only: `192.168.250.0/24`. Host is `.254`; VM-A is `.1`, VM-B `.2`,
  and so on. No gateway or DNS on guest management adapters. A changed
  `management.subnet` gives each VM the network address plus its number (VM-A
  1), and its prefix length must be 29 or less.
- Used for WinRM evaluation only; never for test traffic. Test addressing is
  in [topologies](topologies.md#address-and-adapter-inventory).
- The Internal switch provides host-to-guest management only, not external
  connectivity. Verify the isolation boundary across all guest adapters and
  host forwarding, bridging and NAT as specified in
  [topologies](topologies.md#external-connectivity-boundary).

## Remote control

The channel used for runs is chosen by the Phase 3B evaluation in
[remote control and firewall](remote-control-and-firewall.md). Settings for
both channels:

| Setting | Value |
| --- | --- |
| Guest account | Local administrator `ctsadmin`, same name on every guest |
| Credential source | Windows Credential Manager generic credential `ctsReliability/guest` on the host, stored with `Set-CtsGuestCredential.ps1` and read at run time. Never written to scripts, logs, or artifacts. The unattend file holds only the encoded form, and first-boot setup deletes it. |
| WinRM | HTTP (5985) on the management adapter only, Negotiate authentication with the local account |
| Host client trust | `TrustedHosts` set to exactly the guest management addresses; recorded as a host setup mutation |

HTTP is acceptable only because the management switch is Internal and
isolated; WinRM still encrypts the session with Negotiate. Revisit this if the
lab moves to multiple hosts.
